package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/passphrase"
)

const (
	sessionCookieName   = "gatehouse_session"
	loginCSRFCookieName = "gatehouse_login_csrf"

	sessionTTL = 12 * time.Hour
	// The login CSRF token is a double-submit check bound to this browser, not
	// a credential: the passphrase still gates the login and is rate limited.
	// Let it live as long as a session so a login page left open on a phone
	// does not expire while the human goes to fetch the passphrase.
	loginCSRFTTL    = sessionTTL
	loginRateHits   = 5
	loginRateWindow = 5 * time.Minute

	maxLoginBody = 64 * 1024
)

// randomToken returns n cryptographically random bytes as lowercase hex.
func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("ui: cannot read crypto/rand: " + err.Error())
	}
	return hex.EncodeToString(b)
}

/* ── sessions ──────────────────────────────────────────── */

// newSession registers a fresh session id. Every successful login creates a
// new id; the previous cookie (if any) is never reused, so there is no session
// fixation.
func (s *Server) newSession() string {
	id := randomToken(32)
	expires := time.Now().Add(sessionTTL)
	s.sessionMu.Lock()
	s.cleanupSessionsLocked(time.Now())
	if s.sessions == nil {
		s.sessions = make(map[string]time.Time)
	}
	s.sessions[id] = expires
	s.sessionMu.Unlock()
	return id
}

func (s *Server) cleanupSessionsLocked(now time.Time) {
	for id, expires := range s.sessions {
		if now.After(expires) {
			delete(s.sessions, id)
		}
	}
}

// validSession reports whether id is a live session and prunes expired entries.
func (s *Server) validSession(id string) bool {
	if id == "" {
		return false
	}
	now := time.Now()
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	s.cleanupSessionsLocked(now)
	expires, ok := s.sessions[id]
	if !ok {
		return false
	}
	if now.After(expires) {
		delete(s.sessions, id)
		return false
	}
	return true
}

// sessionID reads and validates the session cookie.
func (s *Server) sessionID(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", false
	}
	if !s.validSession(cookie.Value) {
		return "", false
	}
	return cookie.Value, true
}

// hasRemoteSession is used by page rendering: only an authenticated remote
// request gets the logout affordance. Loopback is unauthenticated by design.
func (s *Server) hasRemoteSession(r *http.Request) bool {
	if isLocalAddr(remoteIP(r)) {
		return false
	}
	_, ok := s.sessionID(r)
	return ok
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
		Expires:  time.Now().Add(sessionTTL),
	})
}

func (s *Server) clearCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
	})
}

/* ── rate limits ───────────────────────────────────────── */

func (s *Server) loginRateLimited(ip string) bool {
	if ip == "" {
		ip = "loopback"
	}
	now := time.Now()
	s.loginRateMu.Lock()
	defer s.loginRateMu.Unlock()
	if s.loginRate == nil {
		s.loginRate = make(map[string][]time.Time)
	}
	hits := s.loginRate[ip]
	kept := make([]time.Time, 0, len(hits)+1)
	for _, at := range hits {
		if now.Sub(at) < loginRateWindow {
			kept = append(kept, at)
		}
	}
	if len(kept) >= loginRateHits {
		s.loginRate[ip] = kept
		return true
	}
	kept = append(kept, now)
	s.loginRate[ip] = kept
	return false
}

/* ── login CSRF ────────────────────────────────────────── */

// loginCSRF returns a fresh token, sets it in a short-lived SameSite=Lax
// cookie, and renders the same value into the form. No server-side state is
// needed: the POST must echo the cookie value in constant time.
func (s *Server) loginCSRF(w http.ResponseWriter, r *http.Request) string {
	token := randomToken(32)
	http.SetCookie(w, &http.Cookie{
		Name:     loginCSRFCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(loginCSRFTTL.Seconds()),
		Expires:  time.Now().Add(loginCSRFTTL),
	})
	return token
}

func (s *Server) loginCSRFValid(r *http.Request, field string) bool {
	cookie, err := r.Cookie(loginCSRFCookieName)
	if err != nil || cookie.Value == "" || field == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(field)) == 1
}

// sanitizeNext only allows a local path on this server. A full URL, a
// protocol-relative URL (//evil), and a backslash variant are refused.
func sanitizeNext(next string) string {
	next = strings.TrimSpace(next)
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	if strings.ContainsAny(next, "\\\r\n") {
		return "/"
	}
	return next
}

/* ── gate ──────────────────────────────────────────────── */

// requireSession is the remote half of the auth gate. Loopback is handled by
// the caller and never needs a session. It returns true when the request may
// continue; otherwise it has already written a redirect to /login.
func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) bool {
	if isLocalAddr(remoteIP(r)) {
		return true
	}
	if _, ok := s.sessionID(r); ok {
		return true
	}
	next := r.URL.RequestURI()
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		s.redirectToLogin(w, next)
	} else {
		// A form POST has no useful body to preserve; send the human to the
		// login page for the same path so they can sign in and retry.
		s.redirectToLogin(w, next)
	}
	return false
}

func (s *Server) redirectToLogin(w http.ResponseWriter, next string) {
	next = sanitizeNext(next)
	w.Header().Set("Location", "/login?next="+url.QueryEscape(next))
	w.WriteHeader(http.StatusSeeOther)
}

/* ── login page and handlers ───────────────────────────── */

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	local := isLocalAddr(remoteIP(r))
	switch r.Method {
	case http.MethodGet:
		if local {
			redirect(w, "/", "")
			return
		}
		if _, ok := s.sessionID(r); ok {
			redirect(w, sanitizeNext(r.URL.Query().Get("next")), "")
			return
		}
		s.renderLogin(w, r, http.StatusOK, "", sanitizeNext(r.URL.Query().Get("next")))
	case http.MethodPost:
		if local {
			redirect(w, "/", "")
			return
		}
		s.handleLoginPost(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	if err := r.ParseForm(); err != nil {
		s.renderLogin(w, r, http.StatusBadRequest, "the login form could not be read; reload and try again", "/")
		return
	}
	next := sanitizeNext(r.PostForm.Get("next"))
	if !s.passphraseEnrolled() {
		s.renderLogin(w, r, http.StatusForbidden, "", next)
		return
	}
	if s.loginRateLimited(remoteIP(r)) {
		s.renderLogin(w, r, http.StatusTooManyRequests, "too many login attempts; try again later", next)
		return
	}
	if !s.loginCSRFValid(r, r.PostForm.Get("csrf")) {
		s.renderLogin(w, r, http.StatusForbidden, "your login form expired; reload and try again", next)
		return
	}
	matches, err := passphrase.VerifyFile(s.store.Paths().Passphrase, r.PostForm.Get("passphrase"))
	if err != nil {
		s.renderLogin(w, r, http.StatusForbidden, "", next)
		return
	}
	if !matches {
		s.renderLogin(w, r, http.StatusUnauthorized, "passphrase rejected", next)
		return
	}

	id := s.newSession()
	s.setSessionCookie(w, r, id)
	s.clearCookie(w, r, loginCSRFCookieName)
	redirect(w, next, "")
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		s.sessionMu.Lock()
		delete(s.sessions, cookie.Value)
		s.sessionMu.Unlock()
	}
	s.clearVaultSession(r)
	s.clearCookie(w, r, vaultSessionCookieName)
	s.clearCookie(w, r, sessionCookieName)
	s.clearCookie(w, r, loginCSRFCookieName)
	redirect(w, "/login", "")
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, status int, message, next string) {
	data := s.basePage(r, "Sign in", "login", cspHTML)
	// Do not leak queue counts to an unauthenticated visitor through the nav.
	data.Counts = core.Counts{}
	data.Total = 0
	data.Waiting = 0
	data.LoginDisabled = !s.passphraseEnrolled()
	data.LoginError = message
	data.Next = sanitizeNext(next)
	if !data.LoginDisabled {
		data.LoginCSRF = s.loginCSRF(w, r)
	}
	s.render(w, status, "login.html", data)
}

/* ── remote execution passphrase form ──────────────────── */

// renderRemoteProof creates one single-use ceremony and renders the no-JS web
// passphrase form. It never shows Touch ID or a CLI command: a remote human
// re-enters the shared passphrase for this approval only.
func (s *Server) renderRemoteProof(w http.ResponseWriter, r *http.Request, req core.Request, verb, note string, plan confirmPlan) {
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
	data := s.basePage(r, req.ID, "inbox", cspHTML)
	data.Request = req
	data.RemoteProof = true
	data.Verb = verb
	data.Note = note
	data.RunbookSha = cer.RunbookSha
	data.InvocationSha = cer.InvocationSha
	data.FromStep = cer.FromStep
	data.TouchToken = cer.Token
	data.HasPassphrase = true
	data.BackURL = "/r/" + req.ID
	s.render(w, http.StatusOK, "remote_proof.html", data)
}

// handleExecutionPassphrase applies the remote web passphrase proof. The token
// is consumed even when the passphrase is wrong; the session alone never
// authorizes execution.
func (s *Server) handleExecutionPassphrase(w http.ResponseWriter, r *http.Request, id string) {
	remote := !isLocalAddr(remoteIP(r))
	if remote {
		if _, ok := s.sessionID(r); !ok {
			s.redirectToLogin(w, r.URL.RequestURI())
			return
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	if err := r.ParseForm(); err != nil {
		s.renderRefused(w, r)
		return
	}
	if !s.csrfValid(r.PostForm.Get("csrf")) {
		s.renderRefused(w, r)
		return
	}
	req, found := s.findView(id)
	if !found {
		s.renderNotFound(w, r)
		return
	}
	dest := "/r/" + req.ID
	if back := r.PostForm.Get("back"); back == "/m" || strings.HasPrefix(back, "/m/") {
		dest = back
	}
	if s.passphraseRateLimited(remoteIP(r)) {
		redirect(w, dest, "refused: too many passphrase attempts; try again later")
		return
	}
	token := strings.TrimSpace(r.PostForm.Get("token"))
	cer, ok := s.takeTouchCeremony(token)
	if !ok {
		redirect(w, dest, "refused: confirmation expired, already used, or unknown")
		return
	}
	if cer.RequestID != req.ID {
		redirect(w, dest, "refused: the confirmation token does not match this request")
		return
	}
	if !s.touchBindingValid(cer) {
		redirect(w, dest, "refused: the request or runbook changed after confirmation began")
		return
	}
	matches, err := passphrase.VerifyFile(s.store.Paths().Passphrase, r.PostForm.Get("passphrase"))
	if err != nil {
		redirect(w, dest, "refused: no usable passphrase is enrolled; run ./bin/gatehouse-passphrase set")
		return
	}
	if !matches {
		redirect(w, dest, "refused: passphrase rejected")
		return
	}
	res := s.store.Decide(cer.RequestID, core.DecideInput{
		Verb:                  cer.Verb,
		Note:                  cer.Note,
		Actor:                 s.cfg.User,
		Ceremony:              core.CeremonyPassphrase,
		ProofVerified:         true,
		Remote:                remote,
		InputValues:           cer.InputValues,
		SecretBindings:        cer.SecretBindings,
		ExpectedInvocationSha: cer.InvocationSha,
	})
	redirectDecide(w, dest, res)
}
