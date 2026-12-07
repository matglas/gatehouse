package ui

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/passphrase"
)

const (
	passphraseSetupAttempts = 5
	passphraseSetupWindow   = 5 * time.Minute
	maxPassphraseSetupBody  = 64 * 1024
)

// ensurePassphraseSetupCode returns the human-only code that gates /setup. It
// generates or preserves the code while no valid passphrase record exists, and
// removes a stale code once one does. The code itself is never returned over
// HTTP or written to the journal; only its path is ever logged.
func (s *Server) ensurePassphraseSetupCode() (string, error) {
	s.passphraseCodeMu.Lock()
	defer s.passphraseCodeMu.Unlock()

	path := s.store.Paths().PassphraseSetupCode
	if s.passphraseEnrolled() {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return "", err
		}
		return "", nil
	}

	if raw, err := os.ReadFile(path); err == nil {
		if code := strings.TrimSpace(string(raw)); validSetupCode(code) {
			_ = os.Chmod(path, setupCodeFilePerms)
			return code, nil
		}
	}
	code := core.Nonce()
	if err := writeFileAtomic0600(path, []byte(code+"\n")); err != nil {
		return "", err
	}
	log.Printf("gatehouse: no shared passphrase; setup code written to %s (read outside nono)", path)
	return code, nil
}

func (s *Server) passphraseSetupRateLimited(ip string) bool {
	if ip == "" {
		ip = "loopback"
	}
	now := time.Now()
	s.passphraseSetupRateMu.Lock()
	defer s.passphraseSetupRateMu.Unlock()
	if s.passphraseSetupRate == nil {
		s.passphraseSetupRate = make(map[string][]time.Time)
	}
	hits := s.passphraseSetupRate[ip]
	kept := make([]time.Time, 0, len(hits)+1)
	for _, at := range hits {
		if now.Sub(at) < passphraseSetupWindow {
			kept = append(kept, at)
		}
	}
	if len(kept) >= passphraseSetupAttempts {
		s.passphraseSetupRate[ip] = kept
		return true
	}
	kept = append(kept, now)
	s.passphraseSetupRate[ip] = kept
	return false
}

// handlePassphraseSetup is the loopback-only first-run form for the shared
// passphrase. A non-loopback peer is refused before any form is rendered, even
// when it holds a valid remote session.
func (s *Server) handlePassphraseSetup(w http.ResponseWriter, r *http.Request) {
	if !isLocalAddr(remoteIP(r)) {
		http.Error(w, "passphrase setup is loopback only", http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.renderPassphraseSetup(w, r, http.StatusOK, "")
	case http.MethodPost:
		s.handlePassphraseSetupPost(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handlePassphraseSetupPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPassphraseSetupBody)
	if err := r.ParseForm(); err != nil {
		s.renderPassphraseSetup(w, r, http.StatusBadRequest, "the setup form could not be read; reload and try again")
		return
	}
	if s.passphraseEnrolled() {
		// Never overwrite an enrolled passphrase through the first-run form.
		s.renderPassphraseSetup(w, r, http.StatusOK, "")
		return
	}
	if !s.csrfValid(r.PostForm.Get("csrf")) {
		s.renderPassphraseSetup(w, r, http.StatusForbidden, "your setup form expired; reload and try again")
		return
	}
	if s.passphraseSetupRateLimited(remoteIP(r)) {
		s.renderPassphraseSetup(w, r, http.StatusTooManyRequests, "too many setup attempts; try again later")
		return
	}

	code, err := s.ensurePassphraseSetupCode()
	if err != nil {
		log.Printf("gatehouse: passphrase setup code: %v", err)
		s.renderPassphraseSetup(w, r, http.StatusServiceUnavailable, "could not read the setup code; check the state directory and restart serve")
		return
	}
	if code == "" {
		// A passphrase appeared between the check above and here.
		s.renderPassphraseSetup(w, r, http.StatusOK, "")
		return
	}
	got := strings.TrimSpace(r.PostForm.Get("setup_code"))
	if subtle.ConstantTimeCompare([]byte(got), []byte(code)) != 1 {
		s.renderPassphraseSetup(w, r, http.StatusForbidden, "the setup code was rejected")
		return
	}

	password := r.PostForm.Get("passphrase")
	if password != r.PostForm.Get("confirm") {
		s.renderPassphraseSetup(w, r, http.StatusBadRequest, "the passphrases do not match")
		return
	}
	if err := passphrase.ValidatePassword(password); err != nil {
		s.renderPassphraseSetup(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := passphrase.SetFile(s.store.Paths().Passphrase, password, false); err != nil {
		if errors.Is(err, passphrase.ErrExists) {
			if s.passphraseEnrolled() {
				s.renderPassphraseSetup(w, r, http.StatusOK, "")
			} else {
				s.renderPassphraseSetup(w, r, http.StatusConflict, fmt.Sprintf("a passphrase file already exists but is not valid; run %s", s.helperCommand("gatehouse-passphrase", "set", "--rotate")))
			}
			return
		}
		// The error carries a path or policy detail, never the passphrase.
		log.Printf("gatehouse: save shared passphrase: %v", err)
		s.renderPassphraseSetup(w, r, http.StatusInternalServerError, "could not save the shared passphrase")
		return
	}
	if err := os.Remove(s.store.Paths().PassphraseSetupCode); err != nil && !os.IsNotExist(err) {
		log.Printf("gatehouse: remove passphrase setup code: %v", err)
	}
	redirect(w, "/", "shared passphrase configured")
}

func (s *Server) renderPassphraseSetup(w http.ResponseWriter, r *http.Request, status int, message string) {
	if _, err := s.ensurePassphraseSetupCode(); err != nil {
		log.Printf("gatehouse: passphrase setup code: %v", err)
		if message == "" {
			message = "could not create the setup code; check the state directory and restart serve"
		}
	}
	data := s.basePage(r, "Shared passphrase", "inbox", cspHTML)
	data.PassphraseConfigured = s.passphraseEnrolled()
	data.PassphraseSetupError = message
	data.PassphraseSetupCodePath = core.HomeShort(s.store.Paths().PassphraseSetupCode)
	data.PassphraseMinLength = passphrase.MinLength
	s.render(w, status, "passphrase_setup.html", data)
}
