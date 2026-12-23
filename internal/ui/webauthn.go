package ui

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/matglas/gatehouse/internal/core"
)

const (
	ceremonyTTL        = 5 * time.Minute
	maxCeremonyBody    = 256 * 1024
	passkeyRPID        = "localhost"
	passkeyRPDisplay   = "gatehouse"
	setupCodeAttempts  = 5
	setupCodeWindow    = 10 * time.Minute
	setupCodeHeader    = "X-Gatehouse-Setup-Code"
	setupCodeFilePerms = 0o600
)

// passkeyRecord is the single credential persisted under the state root.
type passkeyRecord struct {
	UserID     []byte              `json:"userId"`
	Credential webauthn.Credential `json:"credential"`
	CreatedAt  int64               `json:"createdAt"`
}

// passkeyUser adapts the one stored credential to webauthn.User.
type passkeyUser struct {
	id          []byte
	name        string
	displayName string
	creds       []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte                         { return u.id }
func (u *passkeyUser) WebAuthnName() string                       { return u.name }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// proofVerifier is the seam that lets tests exercise registration and the
// decision flow without a real platform authenticator. The real implementation
// is always wired by New.
type proofVerifier interface {
	BeginRegistration(origin string, user *passkeyUser) (*protocol.CredentialCreation, *webauthn.SessionData, error)
	FinishRegistration(origin string, user *passkeyUser, session webauthn.SessionData, r *http.Request) (*webauthn.Credential, error)
	BeginLogin(origin string, user *passkeyUser) (*protocol.CredentialAssertion, *webauthn.SessionData, error)
	FinishLogin(origin string, user *passkeyUser, session webauthn.SessionData, r *http.Request) (*webauthn.Credential, error)
}

type realVerifier struct{ server *Server }

func (v *realVerifier) BeginRegistration(origin string, user *passkeyUser) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	wa, err := v.server.webauthnFor(origin)
	if err != nil {
		return nil, nil, err
	}
	return wa.BeginRegistration(user, webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
}

func (v *realVerifier) FinishRegistration(origin string, user *passkeyUser, session webauthn.SessionData, r *http.Request) (*webauthn.Credential, error) {
	wa, err := v.server.webauthnFor(origin)
	if err != nil {
		return nil, err
	}
	return wa.FinishRegistration(user, session, r)
}

func (v *realVerifier) BeginLogin(origin string, user *passkeyUser) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	wa, err := v.server.webauthnFor(origin)
	if err != nil {
		return nil, nil, err
	}
	return wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
}

func (v *realVerifier) FinishLogin(origin string, user *passkeyUser, session webauthn.SessionData, r *http.Request) (*webauthn.Credential, error) {
	wa, err := v.server.webauthnFor(origin)
	if err != nil {
		return nil, err
	}
	return wa.FinishLogin(user, session, r)
}

// ceremony is one pending dangerous confirmation. Its fields are the binding:
// a proof minted for an earlier request/verb/hash cannot authorize another.
type ceremony struct {
	ID             string
	RequestID      string
	Verb           string
	Note           string
	FromStep       int
	RunbookSha     string
	InvocationSha  string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	Session        webauthn.SessionData
	HasSession     bool
	InputValues    map[string]string
	SecretBindings map[string]string
}

type setupCeremony struct {
	Session   webauthn.SessionData
	ExpiresAt time.Time
}

func (s *Server) webauthnFor(origin string) (*webauthn.WebAuthn, error) {
	s.webauthnMu.Lock()
	defer s.webauthnMu.Unlock()
	if s.webauthnCache == nil {
		s.webauthnCache = make(map[string]*webauthn.WebAuthn)
	}
	if wa, ok := s.webauthnCache[origin]; ok {
		return wa, nil
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          passkeyRPID,
		RPDisplayName: passkeyRPDisplay,
		RPOrigins:     []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			AuthenticatorAttachment: protocol.Platform,
			ResidentKey:             protocol.ResidentKeyRequirementRequired,
			UserVerification:        protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL},
		},
	})
	if err != nil {
		return nil, err
	}
	s.webauthnCache[origin] = wa
	return wa, nil
}

/* ── credential storage ───────────────────────────────── */

func (s *Server) loadPasskey() (*passkeyRecord, bool) {
	raw, err := os.ReadFile(s.store.Paths().Passkey)
	if err != nil {
		return nil, false
	}
	var record passkeyRecord
	if err := json.Unmarshal(raw, &record); err != nil || len(record.UserID) == 0 || len(record.Credential.ID) == 0 {
		return nil, false
	}
	return &record, true
}

func (s *Server) savePasskey(record *passkeyRecord) error {
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomic0600(s.store.Paths().Passkey, raw)
}

// persistPasskey saves the one credential and invalidates the enrollment code.
// It returns false when a credential already exists.
func (s *Server) persistPasskey(record *passkeyRecord) (bool, error) {
	s.passkeyMu.Lock()
	defer s.passkeyMu.Unlock()
	if _, exists := s.loadPasskey(); exists {
		return false, nil
	}
	if err := s.savePasskey(record); err != nil {
		return false, err
	}
	if err := os.Remove(s.store.Paths().SetupCode); err != nil && !os.IsNotExist(err) {
		log.Printf("gatehouse: remove passkey setup code: %v", err)
	}
	return true, nil
}

// ensureSetupCode returns the human-only enrollment code, generating or
// preserving it as needed. It never returns a code when a passkey already
// exists. The code is written to a 0600 file outside the agent sandbox; only
// the path is ever logged.
func (s *Server) ensureSetupCode() (string, error) {
	if s.cfg.Dev {
		return "", nil
	}
	s.setupCodeMu.Lock()
	defer s.setupCodeMu.Unlock()

	s.passkeyMu.Lock()
	_, hasPasskey := s.loadPasskey()
	s.passkeyMu.Unlock()
	if hasPasskey {
		if err := os.Remove(s.store.Paths().SetupCode); err != nil && !os.IsNotExist(err) {
			return "", err
		}
		return "", nil
	}

	path := s.store.Paths().SetupCode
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
	log.Printf("gatehouse: no passkey registered; setup code written to %s (read it outside nono)", path)
	return code, nil
}

func validSetupCode(code string) bool {
	if len(code) != 32 {
		return false
	}
	for _, r := range code {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func (s *Server) setupCodeMatches(got string) bool {
	code, err := s.ensureSetupCode()
	if err != nil || code == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(code)) == 1
}

func (s *Server) allowSetupAttempt() bool {
	s.setupRateMu.Lock()
	defer s.setupRateMu.Unlock()
	cutoff := time.Now().Add(-setupCodeWindow)
	kept := s.setupAttempts[:0]
	for _, at := range s.setupAttempts {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	s.setupAttempts = kept
	if len(s.setupAttempts) >= setupCodeAttempts {
		return false
	}
	s.setupAttempts = append(s.setupAttempts, time.Now())
	return true
}

func writeFileAtomic0600(file string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.%s.tmp", file, os.Getpid(), core.Nonce()[:8])
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, setupCodeFilePerms)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if dir, err := os.Open(filepath.Dir(file)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func (s *Server) passkeyUserWith(creds []webauthn.Credential) *passkeyUser {
	id := []byte("gatehouse:" + s.cfg.User)
	if len(id) > 64 {
		id = id[:64]
	}
	return &passkeyUser{
		id:          id,
		name:        s.cfg.User,
		displayName: s.cfg.User,
		creds:       creds,
	}
}

func (s *Server) passkeyUserFrom(record *passkeyRecord) *passkeyUser {
	return &passkeyUser{
		id:          record.UserID,
		name:        s.cfg.User,
		displayName: s.cfg.User,
		creds:       []webauthn.Credential{record.Credential},
	}
}

/* ── origins ──────────────────────────────────────────── */

func (s *Server) localhostOrigin() string {
	_, port, err := net.SplitHostPort(s.Addr())
	if err != nil || port == "" || port == "0" {
		_, current := s.listenAddr()
		port = strconv.Itoa(current)
	}
	return "http://localhost:" + port
}

func requestHostname(r *http.Request) string {
	host := strings.TrimSpace(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return strings.ToLower(host)
}

func isLocalhostRequest(r *http.Request) bool {
	return requestHostname(r) == passkeyRPID
}

// proofOriginAllowed requires both the browser-visible localhost origin and a
// loopback socket peer. A mesh listener could otherwise receive a spoofed Host
// header and attempt registration/assertion from another machine.
func proofOriginAllowed(r *http.Request) bool {
	ip := remoteIP(r)
	return isLocalhostRequest(r) && ip != "" && isLocalAddr(ip)
}

func (s *Server) csrfHeaderValid(r *http.Request) bool {
	token := r.Header.Get("X-Gatehouse-CSRF")
	if token == "" {
		token = r.Header.Get("X-CSRF-Token")
	}
	return token != "" && s.csrfValid(token)
}

func writeJSONResponse(w http.ResponseWriter, status int, value any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSONResponse(w, status, map[string]any{"ok": false, "error": message})
}

/* ── setup (registration) ─────────────────────────────── */

func (s *Server) handleSetupPage(w http.ResponseWriter, r *http.Request) {
	if !proofOriginAllowed(r) {
		s.renderLocalhostRequired(w, r, s.localhostOrigin()+"/setup/passkey")
		return
	}
	if s.cfg.Dev {
		s.renderSetupStatus(w, r, "Passkey setup is disabled in dev mode. Dangerous approvals use the local-confirm checkbox; use this only with temp state.", false)
		return
	}
	if _, ok := s.loadPasskey(); ok {
		s.renderSetupStatus(w, r, "A passkey is already registered for this state root. Insufficient proof is never bypassed; remove the state file deliberately if you need to re-enroll.", false)
		return
	}
	if _, err := s.ensureSetupCode(); err != nil {
		s.renderSetupStatus(w, r, "Could not create the human enrollment code. Check the state directory and restart serve.", false)
		return
	}
	s.renderSetup(w, r)
}

func (s *Server) handleSetupBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !proofOriginAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "passkey setup only runs on http://localhost")
		return
	}
	if !s.csrfHeaderValid(r) {
		writeJSONError(w, http.StatusForbidden, "missing or invalid CSRF token")
		return
	}
	if s.cfg.Dev {
		writeJSONError(w, http.StatusForbidden, "passkey setup is disabled in dev mode")
		return
	}
	s.passkeyMu.Lock()
	_, exists := s.loadPasskey()
	s.passkeyMu.Unlock()
	if exists {
		writeJSONError(w, http.StatusConflict, "a passkey is already registered")
		return
	}
	if !s.allowSetupAttempt() {
		writeJSONError(w, http.StatusTooManyRequests, "too many setup attempts; try again later")
		return
	}
	if !s.setupCodeMatches(r.Header.Get(setupCodeHeader)) {
		writeJSONError(w, http.StatusForbidden, "missing or invalid setup code; read passkey.setup-code in the state root outside nono")
		return
	}

	user := s.passkeyUserWith(nil)
	creation, session, err := s.verifier.BeginRegistration(s.localhostOrigin(), user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := core.Nonce()
	s.setupMu.Lock()
	s.cleanupSetupLocked()
	s.setups[id] = &setupCeremony{Session: *session, ExpiresAt: time.Now().Add(ceremonyTTL)}
	s.setupMu.Unlock()
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"setup":     id,
		"publicKey": creation.Response,
	})
}

func (s *Server) handleSetupFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !proofOriginAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "passkey setup only runs on http://localhost")
		return
	}
	if !s.csrfHeaderValid(r) {
		writeJSONError(w, http.StatusForbidden, "missing or invalid CSRF token")
		return
	}
	if s.cfg.Dev {
		writeJSONError(w, http.StatusForbidden, "passkey setup is disabled in dev mode")
		return
	}
	setupID := r.Header.Get("X-Gatehouse-Ceremony")
	s.setupMu.Lock()
	cer, ok := s.setups[setupID]
	delete(s.setups, setupID)
	s.setupMu.Unlock()
	if !ok || time.Now().After(cer.ExpiresAt) {
		writeJSONError(w, http.StatusBadRequest, "setup challenge expired; reload /setup/passkey")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCeremonyBody)
	user := s.passkeyUserWith(nil)
	credential, err := s.verifier.FinishRegistration(s.localhostOrigin(), user, cer.Session, r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !credential.Flags.UserVerified {
		writeJSONError(w, http.StatusForbidden, "the authenticator did not verify the user")
		return
	}

	record := &passkeyRecord{
		UserID:     user.id,
		Credential: *credential,
		CreatedAt:  time.Now().UnixMilli(),
	}
	saved, err := s.persistPasskey(record)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !saved {
		writeJSONError(w, http.StatusConflict, "a passkey is already registered")
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) cleanupSetupLocked() {
	if s.setups == nil {
		s.setups = make(map[string]*setupCeremony)
		return
	}
	now := time.Now()
	for id, cer := range s.setups {
		if now.After(cer.ExpiresAt) {
			delete(s.setups, id)
		}
	}
}

/* ── confirm ceremonies ───────────────────────────────── */

func isDangerousApproval(req core.Request, verb string) bool {
	if verb != "approve-scoped" && verb != "full" && verb != "resume" {
		return false
	}
	return req.Mode == core.ModeHost || req.Risk.Creds || req.Risk.Shell || req.Risk.WriteOutside
}

// isExecutionVerb reports whether a verb can execute the frozen runbook. Every
// execution approval needs a verified proof; deny/needs-info/info/profile do
// not execute and stay click-only.
func isExecutionVerb(verb string) bool {
	return verb == "approve-scoped" || verb == "full" || verb == "resume"
}

func (s *Server) confirmFromStep(req core.Request, verb string) (int, bool) {
	if verb != "resume" {
		return 0, true
	}
	status := s.store.Status(req.ID)
	if status == nil || status.State != core.StatePaused {
		return 0, false
	}
	from := -1
	if status.PausedFrom != nil {
		from = *status.PausedFrom
	}
	return from + 1, true
}

func (s *Server) createCeremony(req core.Request, verb, note string, fromStep int, plan confirmPlan) (*ceremony, bool) {
	record := s.store.Request(req.ID)
	if record == nil {
		return nil, false
	}
	frozen, ok := s.store.Frozen(*record)
	if !ok || fromStep < 0 || fromStep >= len(frozen.Steps) {
		return nil, false
	}
	invocation := plan.InvocationSha
	if invocation == "" {
		narrowed := verb != "full"
		invocation = frozen.InvocationHashFor(req.ID, fromStep, narrowed)
	}
	now := time.Now()
	cer := &ceremony{
		ID:             core.Nonce(),
		RequestID:      req.ID,
		Verb:           verb,
		Note:           note,
		FromStep:       fromStep,
		RunbookSha:     record.RunbookSha,
		InvocationSha:  invocation,
		CreatedAt:      now,
		ExpiresAt:      now.Add(ceremonyTTL),
		InputValues:    plan.Inputs.InputValues,
		SecretBindings: plan.Inputs.SecretBindings,
	}
	s.ceremonyMu.Lock()
	s.cleanupCeremoniesLocked()
	if s.ceremonies == nil {
		s.ceremonies = make(map[string]*ceremony)
	}
	s.ceremonies[cer.ID] = cer
	s.ceremonyMu.Unlock()
	return cer, true
}

func (s *Server) cleanupCeremoniesLocked() {
	now := time.Now()
	for id, cer := range s.ceremonies {
		if now.After(cer.ExpiresAt) {
			delete(s.ceremonies, id)
		}
	}
}

// peekCeremony returns a copy of a live ceremony without consuming it.
func (s *Server) peekCeremony(id string) (*ceremony, bool) {
	s.ceremonyMu.Lock()
	defer s.ceremonyMu.Unlock()
	cer, ok := s.ceremonies[id]
	if !ok {
		return nil, false
	}
	if time.Now().After(cer.ExpiresAt) {
		delete(s.ceremonies, id)
		return nil, false
	}
	cp := *cer
	return &cp, true
}

// setCeremonySession records the WebAuthn challenge for a ceremony that is
// still live. It deliberately updates by id rather than through a shared
// pointer.
func (s *Server) setCeremonySession(id string, session webauthn.SessionData) bool {
	s.ceremonyMu.Lock()
	defer s.ceremonyMu.Unlock()
	cer, ok := s.ceremonies[id]
	if !ok || time.Now().After(cer.ExpiresAt) {
		return false
	}
	cer.Session = session
	cer.HasSession = true
	return true
}

// takeCeremony atomically consumes a ceremony. Single-use is enforced here.
func (s *Server) takeCeremony(id string) (*ceremony, bool) {
	s.ceremonyMu.Lock()
	defer s.ceremonyMu.Unlock()
	cer, ok := s.ceremonies[id]
	if !ok {
		return nil, false
	}
	delete(s.ceremonies, id)
	if time.Now().After(cer.ExpiresAt) {
		return nil, false
	}
	cp := *cer
	return &cp, true
}

func (s *Server) ceremonyBindingValid(cer *ceremony) bool {
	record := s.store.Request(cer.RequestID)
	if record == nil || record.RunbookSha != cer.RunbookSha {
		return false
	}
	fromStep := cer.FromStep
	if cer.Verb == "resume" {
		status := s.store.Status(cer.RequestID)
		if status == nil || status.State != core.StatePaused {
			return false
		}
		from := -1
		if status.PausedFrom != nil {
			from = *status.PausedFrom
		}
		fromStep = from + 1
		if fromStep != cer.FromStep {
			return false
		}
	}
	narrowed := cer.Verb != "full"
	_, invocation, err := s.store.PreviewApprovalInputs(cer.RequestID, cer.InputValues, cer.SecretBindings, fromStep, narrowed)
	return err == nil && invocation == cer.InvocationSha
}

func (s *Server) handleConfirmBegin(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !proofOriginAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "human-presence proof only runs on http://localhost")
		return
	}
	if !s.csrfHeaderValid(r) {
		writeJSONError(w, http.StatusForbidden, "missing or invalid CSRF token")
		return
	}
	cer, ok := s.peekCeremony(r.Header.Get("X-Gatehouse-Ceremony"))
	if !ok || cer.RequestID != id {
		writeJSONError(w, http.StatusBadRequest, "confirmation expired or invalid; reload the request")
		return
	}
	record, ok := s.loadPasskey()
	if !ok {
		writeJSONError(w, http.StatusConflict, "no passkey is registered; open /setup/passkey on localhost")
		return
	}
	user := s.passkeyUserFrom(record)
	assertion, session, err := s.verifier.BeginLogin(s.localhostOrigin(), user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !s.setCeremonySession(cer.ID, *session) {
		writeJSONError(w, http.StatusBadRequest, "confirmation expired; reload the request")
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"publicKey": assertion.Response,
	})
}

func (s *Server) handleConfirmFinish(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !proofOriginAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "human-presence proof only runs on http://localhost")
		return
	}
	if !s.csrfHeaderValid(r) {
		writeJSONError(w, http.StatusForbidden, "missing or invalid CSRF token")
		return
	}
	cer, ok := s.takeCeremony(r.Header.Get("X-Gatehouse-Ceremony"))
	if !ok || cer.RequestID != id || !cer.HasSession {
		writeJSONError(w, http.StatusBadRequest, "confirmation expired or already used; reload the request")
		return
	}
	if !s.ceremonyBindingValid(cer) {
		writeJSONError(w, http.StatusConflict, "the request or runbook changed after confirmation began")
		return
	}
	record, ok := s.loadPasskey()
	if !ok {
		writeJSONError(w, http.StatusConflict, "no passkey is registered; open /setup/passkey on localhost")
		return
	}
	user := s.passkeyUserFrom(record)
	r.Body = http.MaxBytesReader(w, r.Body, maxCeremonyBody)
	credential, err := s.verifier.FinishLogin(s.localhostOrigin(), user, cer.Session, r)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	if !credential.Flags.UserVerified || !credential.Flags.UserPresent {
		writeJSONError(w, http.StatusForbidden, "the authenticator did not prove user presence and verification")
		return
	}

	res := s.store.Decide(cer.RequestID, core.DecideInput{
		Verb:                  cer.Verb,
		Note:                  cer.Note,
		Actor:                 s.cfg.User,
		Ceremony:              core.CeremonyTouchID,
		ProofVerified:         true,
		Remote:                !isLocalAddr(remoteIP(r)),
		InputValues:           cer.InputValues,
		SecretBindings:        cer.SecretBindings,
		ExpectedInvocationSha: cer.InvocationSha,
	})
	if !res.OK {
		writeJSONError(w, res.Status, res.Message)
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"ok":       true,
		"redirect": "/r/" + cer.RequestID,
	})
}

/* ── small helpers ────────────────────────────────────── */

func (s *Server) confirmPage(w http.ResponseWriter, data pageData) {
	data.CSP = cspJS
	s.render(w, http.StatusOK, "confirm.html", data)
}
