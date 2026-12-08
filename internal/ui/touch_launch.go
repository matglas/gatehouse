package ui

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

const (
	// A human may click the button a few times while a prompt is open or after
	// cancelling, but the endpoint must not become a prompt-spam amplifier.
	touchLaunchRateHits   = 6
	touchLaunchRateWindow = 5 * time.Minute
	// The helper prints the full request context before prompting. Cap what we
	// keep so a noisy helper cannot grow memory without bound.
	touchLaunchMaxOutput = 32 * 1024
	touchLaunchBody      = 16 * 1024
)

// touchHelperAvailable reports whether the click-to-prompt path can run on this
// host: an executable gatehouse-touch next to gatehouse (or in
// GATEHOUSE_HELPER_DIR). The helper is macOS-only and `make install` only puts
// it there on Darwin. The Keychain key itself is checked separately by
// loadTouchKey, so the page only offers this when touch.pub is enrolled too.
func (s *Server) touchHelperAvailable() bool {
	path := s.helperPath("gatehouse-touch")
	if !filepath.IsAbs(path) {
		// Never resolve the helper through PATH for the spawn path; serve must
		// execute the copy installed next to it (or GATEHOUSE_HELPER_DIR).
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func (s *Server) touchLaunchRateLimited(ip string) bool {
	if ip == "" {
		ip = "loopback"
	}
	now := time.Now()
	s.touchLaunchRateMu.Lock()
	defer s.touchLaunchRateMu.Unlock()
	if s.touchLaunchRate == nil {
		s.touchLaunchRate = make(map[string][]time.Time)
	}
	hits := s.touchLaunchRate[ip]
	kept := make([]time.Time, 0, len(hits)+1)
	for _, at := range hits {
		if now.Sub(at) < touchLaunchRateWindow {
			kept = append(kept, at)
		}
	}
	if len(kept) >= touchLaunchRateHits {
		s.touchLaunchRate[ip] = kept
		return true
	}
	kept = append(kept, now)
	s.touchLaunchRate[ip] = kept
	return false
}

// beginTouchLaunch marks a token as prompting. A second click while the native
// sheet is open gets a clear refusal instead of stacking prompts.
func (s *Server) beginTouchLaunch(token string) bool {
	s.touchLaunchMu.Lock()
	defer s.touchLaunchMu.Unlock()
	if s.touchLaunches == nil {
		s.touchLaunches = make(map[string]bool)
	}
	if s.touchLaunches[token] {
		return false
	}
	s.touchLaunches[token] = true
	return true
}

func (s *Server) endTouchLaunch(token string) {
	s.touchLaunchMu.Lock()
	delete(s.touchLaunches, token)
	s.touchLaunchMu.Unlock()
}

// execTouchHelper runs the installed helper with no shell. The helper prints
// its context to stdout and its error to stderr; both are captured so the page
// can show why a prompt did not complete.
func execTouchHelper(ctx context.Context, path string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	out := &cappedBuffer{max: touchLaunchMaxOutput}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	return out.String(), err
}

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.max - b.buf.Len(); room > 0 {
		if len(p) > room {
			p = p[:room]
		}
		_, _ = b.buf.Write(p)
	}
	return n, nil
}

func (b *cappedBuffer) String() string { return b.buf.String() }

// handleTouchLaunch runs the local Touch ID helper for one live ceremony. It is
// the only path where serve executes a helper binary, and it is deliberately
// narrow: loopback socket peer, localhost origin, CSRF, a live ceremony bound
// to this request, fixed argv, and no shell.
func (s *Server) handleTouchLaunch(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, touchLaunchBody)
	if err := r.ParseForm(); err != nil {
		s.renderRefused(w, r)
		return
	}
	if !s.csrfValid(r.PostForm.Get("csrf")) {
		s.renderRefused(w, r)
		return
	}
	if !proofOriginAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "Touch ID can only be triggered from localhost")
		return
	}

	req, found := s.findView(id)
	if !found {
		s.renderNotFound(w, r)
		return
	}
	dest := "/r/" + req.ID
	if !core.IsOpen(req.State) {
		s.respondTouchLaunch(w, r, dest, http.StatusConflict,
			"the request is no longer open; it cannot be approved now")
		return
	}
	if back := r.PostForm.Get("back"); back == "/m" || strings.HasPrefix(back, "/m/") {
		dest = back
	}

	if !s.touchHelperAvailable() {
		s.respondTouchLaunch(w, r, dest, http.StatusServiceUnavailable,
			"the local Touch ID helper is not installed; use the passphrase or the Terminal command")
		return
	}

	token := strings.TrimSpace(r.PostForm.Get("token"))
	cer, ok := s.peekTouchCeremony(token)
	if token == "" || !ok || cer.RequestID != req.ID {
		s.respondTouchLaunch(w, r, dest, http.StatusConflict,
			"confirmation expired, already used, or unknown")
		return
	}
	if !s.touchBindingValid(cer) {
		s.respondTouchLaunch(w, r, dest, http.StatusConflict,
			"the request or runbook changed after confirmation began")
		return
	}
	if s.touchLaunchRateLimited(remoteIP(r)) {
		s.respondTouchLaunch(w, r, dest, http.StatusTooManyRequests,
			"too many Touch ID prompts; try again later")
		return
	}
	if !s.beginTouchLaunch(token) {
		s.respondTouchLaunch(w, r, dest, http.StatusConflict,
			"a Touch ID prompt is already open for this confirmation")
		return
	}
	defer s.endTouchLaunch(token)

	// The helper has its own 90-second prompt timeout. Give it until shortly
	// after the ceremony expires, but never tie it to the browser request: a
	// page navigation must not cancel an open Touch ID prompt.
	timeout := time.Until(cer.ExpiresAt) + 10*time.Second
	if timeout < 5*time.Second {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	runner := s.launchTouch
	if runner == nil {
		runner = execTouchHelper
	}
	out, err := runner(ctx, s.helperPath("gatehouse-touch"),
		"confirm", "--token", token, "--server", s.localhostOrigin())
	if err != nil {
		msg := touchLaunchFailure(ctx, err, out)
		log.Printf("touch launch %s: %s", req.ID, msg)
		s.respondTouchLaunch(w, r, dest, http.StatusConflict, msg)
		return
	}
	s.respondTouchLaunch(w, r, dest, http.StatusOK, "")
}

// respondTouchLaunch keeps the no-script flow usable: a normal form POST is
// redirected, while touch.js asks for JSON and shows the failure inline.
func (s *Server) respondTouchLaunch(w http.ResponseWriter, r *http.Request, dest string, status int, message string) {
	if wantsJSON(r) {
		if status == http.StatusOK {
			writeJSONResponse(w, http.StatusOK, map[string]any{"ok": true, "redirect": dest})
			return
		}
		writeJSONError(w, status, message)
		return
	}
	if status == http.StatusOK {
		redirect(w, dest, "")
		return
	}
	redirect(w, dest, "Touch ID: "+message)
}

func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json")
}

// touchLaunchFailure turns the helper's combined output into one short message.
// The Swift helper prefixes its own errors with "gatehouse-touch: " and prints
// the context before that, so the last marker wins.
func touchLaunchFailure(ctx context.Context, err error, output string) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "Touch ID did not finish before the confirmation expired; start again from the request page"
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return "Touch ID was cancelled"
	}
	const marker = "gatehouse-touch: "
	text := strings.TrimSpace(output)
	if i := strings.LastIndex(text, marker); i >= 0 {
		text = strings.TrimSpace(text[i+len(marker):])
	}
	if text == "" {
		text = err.Error()
	}
	const maxMessage = 400
	if len(text) > maxMessage {
		text = text[:maxMessage] + "…"
	}
	return text
}
