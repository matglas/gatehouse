package ui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/passphrase"
)

const (
	touchTTL             = 5 * time.Minute
	touchRateHits        = 20
	touchRateWindow      = 10 * time.Minute
	passphraseRateHits   = 5
	passphraseRateWindow = 5 * time.Minute
	touchMaxBody         = 64 * 1024
)

// touchKeyRecord is the pinned public half of the local Keychain key.
type touchKeyRecord struct {
	V         int    `json:"v"`
	Alg       string `json:"alg"`
	PublicKey string `json:"publicKey"`
	CreatedAt int64  `json:"createdAt"`
	Label     string `json:"label"`
}

// touchPayload is the exact JSON string the helper signs. The server stores
// this string verbatim so the signature is checked over the same bytes the
// helper displayed and approved.
type touchPayload struct {
	V             int    `json:"v"`
	ID            string `json:"id"`
	Verb          string `json:"verb"`
	Note          string `json:"note"`
	FromStep      int    `json:"fromStep"`
	RunbookSha    string `json:"runbookSha"`
	InvocationSha string `json:"invocationSha"`
	Token         string `json:"token"`
	ExpiresAt     int64  `json:"expiresAt"`
}

// touchCeremony is one pending local Touch ID confirmation.
type touchCeremony struct {
	Token          string
	RequestID      string
	Verb           string
	Note           string
	FromStep       int
	RunbookSha     string
	InvocationSha  string
	Payload        string
	ExpiresAt      time.Time
	InputValues    map[string]string
	SecretBindings map[string]string
}

type touchStep struct {
	Name string   `json:"name"`
	Argv []string `json:"argv"`
	Cwd  string   `json:"cwd"`
}

type touchContext struct {
	Token         string      `json:"token"`
	ID            string      `json:"id"`
	Verb          string      `json:"verb"`
	Note          string      `json:"note"`
	FromStep      int         `json:"fromStep"`
	Summary       string      `json:"summary"`
	Mode          string      `json:"mode"`
	RunbookSha    string      `json:"runbookSha"`
	InvocationSha string      `json:"invocationSha"`
	ExpiresAt     int64       `json:"expiresAt"`
	Payload       string      `json:"payload"`
	Steps         []touchStep `json:"steps"`
	Risk          core.Risk   `json:"risk"`
}

// loadTouchKey reads and validates the pinned key. A missing, malformed, or
// unsupported file disables the touch path.
func (s *Server) loadTouchKey() (*ecdsa.PublicKey, error) {
	raw, err := os.ReadFile(s.store.Paths().TouchKey)
	if err != nil {
		return nil, err
	}
	var record touchKeyRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, fmt.Errorf("touch.pub: invalid JSON: %w", err)
	}
	if record.V != 1 {
		return nil, fmt.Errorf("touch.pub: unsupported version %d", record.V)
	}
	if record.Alg != "" && record.Alg != "ES256" {
		return nil, fmt.Errorf("touch.pub: unsupported algorithm %q", record.Alg)
	}
	point, err := base64.StdEncoding.DecodeString(strings.TrimSpace(record.PublicKey))
	if err != nil {
		return nil, fmt.Errorf("touch.pub: invalid publicKey encoding: %w", err)
	}
	if len(point) != 65 || point[0] != 0x04 {
		return nil, fmt.Errorf("touch.pub: publicKey must be a 65-byte X9.63 uncompressed point")
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), point)
	if x == nil || y == nil {
		return nil, fmt.Errorf("touch.pub: publicKey is not a valid P-256 point")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
}

// passphraseEnrolled reports whether a valid passphrase verifier exists. A
// missing or malformed file disables the passphrase path.
func (s *Server) passphraseEnrolled() bool {
	_, err := passphrase.ReadFile(s.store.Paths().Passphrase)
	return err == nil
}

func (s *Server) passphraseRateLimited(ip string) bool {
	if ip == "" {
		ip = "loopback"
	}
	now := time.Now()
	s.passphraseRateMu.Lock()
	defer s.passphraseRateMu.Unlock()
	if s.passphraseRate == nil {
		s.passphraseRate = make(map[string][]time.Time)
	}
	hits := s.passphraseRate[ip]
	kept := make([]time.Time, 0, len(hits)+1)
	for _, at := range hits {
		if now.Sub(at) < passphraseRateWindow {
			kept = append(kept, at)
		}
	}
	if len(kept) >= passphraseRateHits {
		s.passphraseRate[ip] = kept
		return true
	}
	kept = append(kept, now)
	s.passphraseRate[ip] = kept
	return false
}

func (s *Server) touchRateLimited(ip string) bool {
	if ip == "" {
		ip = "loopback"
	}
	now := time.Now()
	s.touchRateMu.Lock()
	defer s.touchRateMu.Unlock()
	if s.touchRate == nil {
		s.touchRate = make(map[string][]time.Time)
	}
	hits := s.touchRate[ip]
	kept := make([]time.Time, 0, len(hits)+1)
	for _, at := range hits {
		if now.Sub(at) < touchRateWindow {
			kept = append(kept, at)
		}
	}
	if len(kept) >= touchRateHits {
		s.touchRate[ip] = kept
		return true
	}
	kept = append(kept, now)
	s.touchRate[ip] = kept
	return false
}

func (s *Server) createTouchCeremony(req core.Request, verb, note string, fromStep int, plan confirmPlan) (*touchCeremony, bool) {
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
	expiresAt := now.Add(touchTTL)
	token := core.Nonce()
	raw, err := json.Marshal(touchPayload{
		V:             1,
		ID:            req.ID,
		Verb:          verb,
		Note:          note,
		FromStep:      fromStep,
		RunbookSha:    record.RunbookSha,
		InvocationSha: invocation,
		Token:         token,
		ExpiresAt:     expiresAt.UnixMilli(),
	})
	if err != nil {
		return nil, false
	}
	cer := &touchCeremony{
		Token:          token,
		RequestID:      req.ID,
		Verb:           verb,
		Note:           note,
		FromStep:       fromStep,
		RunbookSha:     record.RunbookSha,
		InvocationSha:  invocation,
		Payload:        string(raw),
		ExpiresAt:      expiresAt,
		InputValues:    plan.Inputs.InputValues,
		SecretBindings: plan.Inputs.SecretBindings,
	}
	s.touchMu.Lock()
	s.cleanupTouchesLocked()
	if s.touches == nil {
		s.touches = make(map[string]*touchCeremony)
	}
	s.touches[token] = cer
	s.touchMu.Unlock()
	return cer, true
}

func (s *Server) cleanupTouchesLocked() {
	now := time.Now()
	for token, cer := range s.touches {
		if now.After(cer.ExpiresAt) {
			delete(s.touches, token)
		}
	}
}

// peekTouchCeremony returns a copy without consuming the token.
func (s *Server) peekTouchCeremony(token string) (*touchCeremony, bool) {
	s.touchMu.Lock()
	defer s.touchMu.Unlock()
	cer, ok := s.touches[token]
	if !ok {
		return nil, false
	}
	if time.Now().After(cer.ExpiresAt) {
		delete(s.touches, token)
		return nil, false
	}
	cp := *cer
	return &cp, true
}

// takeTouchCeremony atomically consumes a ceremony. Single-use is enforced
// here, including for proofs that later fail verification.
func (s *Server) takeTouchCeremony(token string) (*touchCeremony, bool) {
	s.touchMu.Lock()
	defer s.touchMu.Unlock()
	cer, ok := s.touches[token]
	if !ok {
		return nil, false
	}
	delete(s.touches, token)
	if time.Now().After(cer.ExpiresAt) {
		return nil, false
	}
	cp := *cer
	return &cp, true
}

func (s *Server) touchBindingValid(cer *touchCeremony) bool {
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

func touchLoopbackAllowed(r *http.Request) bool {
	return isLocalAddr(remoteIP(r))
}

func (s *Server) handleTouchContext(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !touchLoopbackAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "touch endpoints are loopback only")
		return
	}
	if s.touchRateLimited(remoteIP(r)) {
		writeJSONError(w, http.StatusTooManyRequests, "too many touch requests; try again later")
		return
	}
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	cer, ok := s.peekTouchCeremony(token)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "touch ceremony expired or unknown")
		return
	}
	if !s.touchBindingValid(cer) {
		writeJSONError(w, http.StatusConflict, "the request or runbook changed after confirmation began")
		return
	}
	record := s.store.Request(cer.RequestID)
	if record == nil {
		writeJSONError(w, http.StatusNotFound, "no such request")
		return
	}
	frozen, err := s.store.PreviewFrozen(cer.RequestID, cer.InputValues, cer.SecretBindings)
	if err != nil {
		writeJSONError(w, http.StatusConflict, "the frozen runbook is missing or the inputs changed")
		return
	}
	steps := make([]touchStep, 0, len(frozen.Steps)-cer.FromStep)
	for i := cer.FromStep; i < len(frozen.Steps); i++ {
		step := frozen.Steps[i]
		cwd := step.Cwd
		if cwd == "" {
			cwd = record.Requester.Cwd
		}
		steps = append(steps, touchStep{Name: step.Name, Argv: step.Argv, Cwd: cwd})
	}
	summary := core.Summarize(frozen.Steps, record.Requester.Cwd)
	writeJSONResponse(w, http.StatusOK, touchContext{
		Token:         cer.Token,
		ID:            cer.RequestID,
		Verb:          cer.Verb,
		Note:          cer.Note,
		FromStep:      cer.FromStep,
		Summary:       record.Summary,
		Mode:          string(frozen.Mode),
		RunbookSha:    cer.RunbookSha,
		InvocationSha: cer.InvocationSha,
		ExpiresAt:     cer.ExpiresAt.UnixMilli(),
		Payload:       cer.Payload,
		Steps:         steps,
		Risk:          summary.Risk,
	})
}

func (s *Server) handleTouchProof(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !touchLoopbackAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "touch endpoints are loopback only")
		return
	}
	if s.touchRateLimited(remoteIP(r)) {
		writeJSONError(w, http.StatusTooManyRequests, "too many touch requests; try again later")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, touchMaxBody)
	var in struct {
		Token     string `json:"token"`
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(in.Token) == "" || strings.TrimSpace(in.Signature) == "" {
		writeJSONError(w, http.StatusBadRequest, "token and signature are required")
		return
	}
	cer, ok := s.takeTouchCeremony(in.Token)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "touch ceremony expired, already used, or unknown")
		return
	}
	if !s.touchBindingValid(cer) {
		writeJSONError(w, http.StatusConflict, "the request or runbook changed after confirmation began")
		return
	}
	pub, err := s.loadTouchKey()
	if err != nil {
		writeJSONError(w, http.StatusConflict, fmt.Sprintf("no local Touch ID key is enrolled; run %s enroll", shellQuote(s.helperPath("gatehouse-touch"))))
		return
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.Signature))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "signature is not valid base64")
		return
	}
	digest := sha256.Sum256([]byte(cer.Payload))
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		writeJSONError(w, http.StatusForbidden, "Touch ID signature did not verify")
		return
	}
	res := s.store.Decide(cer.RequestID, core.DecideInput{
		Verb:                  cer.Verb,
		Note:                  cer.Note,
		Actor:                 s.cfg.User,
		Ceremony:              core.CeremonyTouchID,
		ProofVerified:         true,
		Remote:                false,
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

func (s *Server) handlePassphraseProof(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !touchLoopbackAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "passphrase proof is loopback only")
		return
	}
	if s.passphraseRateLimited(remoteIP(r)) {
		writeJSONError(w, http.StatusTooManyRequests, "too many passphrase attempts; try again later")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, touchMaxBody)
	var in struct {
		Token      string `json:"token"`
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(in.Token) == "" {
		writeJSONError(w, http.StatusBadRequest, "token is required")
		return
	}
	// The token is shared with the Touch ID helper and consumed even when the
	// passphrase is wrong, so neither option can be retried against one
	// ceremony.
	cer, ok := s.takeTouchCeremony(in.Token)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "confirmation expired, already used, or unknown")
		return
	}
	if !s.touchBindingValid(cer) {
		writeJSONError(w, http.StatusConflict, "the request or runbook changed after confirmation began")
		return
	}
	matches, err := passphrase.VerifyFile(s.store.Paths().Passphrase, in.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusConflict, fmt.Sprintf("no usable passphrase is enrolled; run %s set", shellQuote(s.helperPath("gatehouse-passphrase"))))
		return
	}
	if !matches {
		writeJSONError(w, http.StatusForbidden, "passphrase rejected")
		return
	}
	res := s.store.Decide(cer.RequestID, core.DecideInput{
		Verb:                  cer.Verb,
		Note:                  cer.Note,
		Actor:                 s.cfg.User,
		Ceremony:              core.CeremonyPassphrase,
		ProofVerified:         true,
		Remote:                false,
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

func (s *Server) touchCommand(token string) string {
	return s.helperCommand("gatehouse-touch", "confirm", "--token", token, "--server", s.localhostOrigin())
}

func (s *Server) passphraseCommand(token string) string {
	return s.helperCommand("gatehouse-passphrase", "confirm", "--token", token, "--server", s.localhostOrigin())
}

// helperPath returns the installed path of a local proof helper (enroll/set or
// confirm). The proof page must show a command that works after a global
// install, not the relative ./bin path from the source checkout.
func (s *Server) helperPath(name string) string {
	if s.cfg.HelperDir == "" {
		return name
	}
	return filepath.Join(s.cfg.HelperDir, name)
}

func (s *Server) helperCommand(name string, args ...string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, shellQuote(s.helperPath(name)))
	parts = append(parts, args...)
	return strings.Join(parts, " ")
}

// shellQuote renders a path as one POSIX shell word, including paths with
// spaces and single quotes.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// renderProofConfirm creates one single-use ceremony and renders the no-JS page
// that offers every locally enrolled proof option. Both helper commands carry
// the same token; whichever completes first consumes it.
func (s *Server) renderProofConfirm(w http.ResponseWriter, r *http.Request, req core.Request, verb, note, back string, hasTouch, hasPassphrase bool, plan confirmPlan) {
	fromStep, ok := s.confirmFromStep(req, verb)
	if !ok {
		redirect(w, "/r/"+req.ID, "refused: nothing to resume")
		return
	}
	cer, ok := s.createTouchCeremony(req, verb, note, fromStep, plan)
	if !ok {
		redirect(w, "/r/"+req.ID, "refused: the runbook changed or has no remaining steps")
		return
	}
	s.renderTouchPage(w, r, req, cer, back, hasTouch, hasPassphrase)
}

// renderPendingProof re-renders the local proof page while a ceremony is live.
// The proof page polls itself with a <meta refresh>, which is a GET; without
// this the poll would redirect away from the page after two seconds and hide
// the helper command before the human can act on it.
func (s *Server) renderPendingProof(w http.ResponseWriter, r *http.Request, id string) bool {
	// Local helpers are only usable on the Mac itself. A remote session gets
	// the detail page instead of local commands and a token.
	if !isLocalAddr(remoteIP(r)) {
		return false
	}
	req, found := s.findView(id)
	if !found || !core.IsOpen(req.State) {
		return false
	}
	cer, ok := s.liveTouchCeremony(id)
	if !ok {
		return false
	}
	touchEnrolled := false
	if _, err := s.loadTouchKey(); err == nil {
		touchEnrolled = true
	}
	s.renderTouchPage(w, r, req, cer, "", touchEnrolled, s.passphraseEnrolled())
	return true
}

// liveTouchCeremony returns the newest unexpired ceremony for a request. The
// proof page has no token in its URL, so the poll looks it up here; a consumed
// or expired token makes the poll fall through to the detail page.
func (s *Server) liveTouchCeremony(requestID string) (*touchCeremony, bool) {
	s.touchMu.Lock()
	defer s.touchMu.Unlock()
	now := time.Now()
	var best *touchCeremony
	for token, cer := range s.touches {
		if now.After(cer.ExpiresAt) {
			delete(s.touches, token)
			continue
		}
		if cer.RequestID != requestID {
			continue
		}
		if best == nil || cer.ExpiresAt.After(best.ExpiresAt) {
			best = cer
		}
	}
	if best == nil {
		return nil, false
	}
	cp := *best
	return &cp, true
}

func (s *Server) renderTouchPage(w http.ResponseWriter, r *http.Request, req core.Request, cer *touchCeremony, back string, hasTouch, hasPassphrase bool) {
	data := s.basePage(r, req.ID, "inbox", cspJS)
	data.Request = req
	data.BackURL = back
	data.Verb = cer.Verb
	data.Note = cer.Note
	data.RunbookSha = cer.RunbookSha
	data.InvocationSha = cer.InvocationSha
	data.FromStep = cer.FromStep
	data.TouchToken = cer.Token
	data.HasTouch = hasTouch
	data.HasPassphrase = hasPassphrase
	// The click-to-prompt button needs the installed helper as well as an
	// enrolled key; the Terminal command stays available either way.
	data.CanLaunchTouch = hasTouch && s.touchHelperAvailable()
	data.ProofExpiresAt = cer.ExpiresAt.UnixMilli()
	data.ProofTotalMs = ceremonyTTL.Milliseconds()
	if hasTouch {
		data.TouchCommand = s.touchCommand(cer.Token)
	}
	if hasPassphrase {
		data.PassphraseCommand = s.passphraseCommand(cer.Token)
	}
	s.render(w, http.StatusOK, "touch.html", data)
}
