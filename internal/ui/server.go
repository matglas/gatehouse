// Package ui serves the human gate: a server-rendered HTTP UI and the
// newline-JSON Unix socket RPC used by the CLI. It reads and writes through a
// core.Store and never exposes a path that runs a step.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/matglas/gatehouse/internal/core"
)

// Config controls the HTTP and socket listeners.
type Config struct {
	Host       string
	Port       int
	User       string
	SocketPath string
	// HelperDir is where the local proof helpers (gatehouse-touch,
	// gatehouse-passphrase) live. Empty falls back to GATEHOUSE_HELPER_DIR,
	// then the directory of the running executable.
	HelperDir string
	// Dev explicitly disables the WebAuthn human-presence requirement for
	// dangerous approvals. It is only settable through `serve --dev` /
	// GATEHOUSE_DEV=1, which also refuses a non-loopback HOST.
	Dev bool
}

// runState holds the per-run lifecycle. A Server keeps a fresh runState ready
// for the next Run, so Ready() called between runs waits for the next startup
// instead of observing the previous run's closed channel.
type runState struct {
	ready     chan struct{}
	readyOnce sync.Once

	done     chan struct{}
	doneOnce sync.Once

	serveErr chan error

	servers  []*http.Server
	socketLn net.Listener
	addr     string

	stopping bool
	stopped  bool
}

func newRunState() *runState {
	return &runState{
		ready:    make(chan struct{}),
		done:     make(chan struct{}),
		serveErr: make(chan error, 8),
	}
}

// Server is the UI component. Create it with New, then Run it under the
// supervisor. It implements the supervisor's component shape.
type Server struct {
	store *core.Store
	cfg   Config
	csrf  string

	mu      sync.Mutex
	cur     *runState
	active  bool
	ranOnce bool

	rateMu sync.Mutex
	rate   map[string][]time.Time

	// Remote UI authentication. Loopback requests bypass all of this.
	sessionMu sync.Mutex
	sessions  map[string]time.Time

	loginRateMu sync.Mutex
	loginRate   map[string][]time.Time

	verifier proofVerifier

	webauthnMu    sync.Mutex
	webauthnCache map[string]*webauthn.WebAuthn

	passkeyMu sync.Mutex

	setupCodeMu   sync.Mutex
	setupRateMu   sync.Mutex
	setupAttempts []time.Time

	passphraseCodeMu      sync.Mutex
	passphraseSetupRateMu sync.Mutex
	passphraseSetupRate   map[string][]time.Time

	ceremonyMu sync.Mutex
	ceremonies map[string]*ceremony

	touchMu     sync.Mutex
	touches     map[string]*touchCeremony
	touchRateMu sync.Mutex
	touchRate   map[string][]time.Time

	passphraseRateMu sync.Mutex
	passphraseRate   map[string][]time.Time

	setupMu sync.Mutex
	setups  map[string]*setupCeremony
}

// New builds a UI server over store. Zero values in cfg fall back to the same
// defaults as the TypeScript app.
func New(store *core.Store, cfg Config) *Server {
	// Accept the bracketed IPv6 host form used by some env files.
	if strings.HasPrefix(cfg.Host, "[") && strings.HasSuffix(cfg.Host, "]") {
		cfg.Host = cfg.Host[1 : len(cfg.Host)-1]
	}
	// A wholly zero Config keeps the historical default port. An explicit
	// host/socket with Port 0 asks the kernel for an ephemeral port.
	if cfg.Host == "" && cfg.Port == 0 && cfg.SocketPath == "" {
		cfg.Port = 4137
	}
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.User == "" {
		cfg.User = os.Getenv("GATEHOUSE_USER")
		if cfg.User == "" {
			cfg.User = core.DefaultUser()
		}
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = core.Socket
	}
	if cfg.HelperDir == "" {
		cfg.HelperDir = os.Getenv("GATEHOUSE_HELPER_DIR")
	}
	if cfg.HelperDir == "" {
		if exe, err := os.Executable(); err == nil {
			cfg.HelperDir = filepath.Dir(exe)
		}
	}
	s := &Server{
		store:          store,
		cfg:            cfg,
		csrf:           newCSRFToken(),
		cur:            newRunState(),
		rate:           make(map[string][]time.Time),
		sessions:       make(map[string]time.Time),
		loginRate:      make(map[string][]time.Time),
		ceremonies:     make(map[string]*ceremony),
		touches:        make(map[string]*touchCeremony),
		touchRate:      make(map[string][]time.Time),
		passphraseRate: make(map[string][]time.Time),
		setups:         make(map[string]*setupCeremony),

		passphraseSetupRate: make(map[string][]time.Time),
	}
	s.verifier = &realVerifier{server: s}
	return s
}

// Name implements the supervisor component interface.
func (s *Server) Name() string { return "ui" }

// Ready is closed once every listener for the current (or next) run is bound.
func (s *Server) Ready() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur.ready
}

// Addr is the actual primary HTTP address after Ready (host:port).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur.addr
}

// SocketPath is the Unix socket the RPC listener uses.
func (s *Server) SocketPath() string { return s.cfg.SocketPath }

var (
	errAlreadyRunning = errors.New("ui: server is already running")
	errRunStopped     = errors.New("ui: run stopped during startup")
)

// Run starts the listeners and blocks until ctx is cancelled or Shutdown is
// called. It removes the socket before returning. After Shutdown a new Run on
// the same Server starts a fresh generation and serves again.
func (s *Server) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		return errAlreadyRunning
	}
	st := s.cur
	if st == nil || st.stopped {
		st = newRunState()
		s.cur = st
	}
	s.active = true
	s.ranOnce = true
	s.mu.Unlock()

	if err := s.start(st); err != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.stop(st, shutdownCtx)
		cancel()
		return err
	}

	var runErr error
	select {
	case <-ctx.Done():
	case <-st.done:
	case runErr = <-st.serveErr:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.stop(st, shutdownCtx); err != nil && runErr == nil {
		runErr = err
	}
	return runErr
}

// Shutdown closes the HTTP listeners and the Unix socket and removes the
// socket file. It is safe to call before, during, or after Run, and more than
// once. A fresh runState is left ready for the next Run.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	st := s.cur
	active := s.active && s.ranOnce
	s.mu.Unlock()
	if !active || st == nil {
		return nil
	}
	return s.stop(st, ctx)
}

func (s *Server) stateLive(st *runState) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active && s.cur == st && !st.stopping && !st.stopped
}

func (s *Server) start(st *runState) error {
	if !s.stateLive(st) {
		return errRunStopped
	}

	sockLn, err := s.listenSocket()
	if err != nil {
		return fmt.Errorf("ui: unix socket %s: %w", s.cfg.SocketPath, err)
	}
	if !s.stateLive(st) {
		_ = sockLn.Close()
		_ = os.Remove(s.cfg.SocketPath)
		return errRunStopped
	}
	s.mu.Lock()
	st.socketLn = sockLn
	s.mu.Unlock()
	go s.acceptLoop(sockLn)

	primary, err := net.Listen("tcp", net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port)))
	if err != nil {
		_ = sockLn.Close()
		_ = os.Remove(s.cfg.SocketPath)
		return fmt.Errorf("ui: http listen %s:%d: %w", s.cfg.Host, s.cfg.Port, err)
	}
	if !s.stateLive(st) {
		_ = primary.Close()
		return errRunStopped
	}

	s.mu.Lock()
	st.addr = primary.Addr().String()
	s.mu.Unlock()
	if !s.addServer(st, primary) {
		_ = primary.Close()
		return errRunStopped
	}

	// A non-loopback primary bind also gets a canonical loopback listener on
	// the exact same port. Wildcard binds already include loopback.
	if hostNeedsLoopback(s.cfg.Host) {
		_, port, splitErr := net.SplitHostPort(primary.Addr().String())
		if splitErr == nil {
			loop, loopErr := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
			if loopErr != nil {
				log.Printf("gatehouse: loopback listener on 127.0.0.1:%s failed: %v", port, loopErr)
			} else if !s.addServer(st, loop) {
				_ = loop.Close()
				return errRunStopped
			}
		}
	}

	if !s.stateLive(st) {
		return errRunStopped
	}
	if _, err := s.ensureSetupCode(); err != nil {
		log.Printf("gatehouse: passkey setup code: %v", err)
	}
	if _, err := s.ensurePassphraseSetupCode(); err != nil {
		log.Printf("gatehouse: passphrase setup code: %v", err)
	}
	go s.expireLoop(st)
	st.readyOnce.Do(func() { close(st.ready) })
	return nil
}

func (s *Server) addServer(st *runState, ln net.Listener) bool {
	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.mu.Lock()
	if !s.active || s.cur != st || st.stopping || st.stopped {
		s.mu.Unlock()
		return false
	}
	st.servers = append(st.servers, srv)
	s.mu.Unlock()

	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case st.serveErr <- err:
			default:
			}
		}
	}()
	return true
}

// stop tears down one generation. It is idempotent: a concurrent or repeated
// call returns without touching the listeners of a later run.
func (s *Server) stop(st *runState, ctx context.Context) error {
	s.mu.Lock()
	if st == nil || st.stopping || st.stopped {
		s.mu.Unlock()
		return nil
	}
	st.stopping = true
	servers := st.servers
	st.servers = nil
	sock := st.socketLn
	st.socketLn = nil
	s.mu.Unlock()

	var firstErr error
	for _, srv := range servers {
		if err := srv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if sock != nil {
		_ = sock.Close()
		// Only remove the socket file this generation actually bound. A failed
		// bind can mean another serve owns the path; never delete that one.
		if path := s.cfg.SocketPath; path != "" {
			_ = os.Remove(path)
		}
	}
	st.doneOnce.Do(func() { close(st.done) })

	s.mu.Lock()
	st.stopped = true
	st.stopping = false
	if s.cur == st {
		// Prepare the next generation. Ready() observed between runs then
		// waits for the next startup rather than the closed old channel.
		s.cur = newRunState()
		s.active = false
	}
	s.mu.Unlock()
	return firstErr
}

func (s *Server) expireLoop(st *runState) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-st.done:
			return
		case <-ticker.C:
			_ = s.store.ExpireOverdue()
			_, _ = core.FoldJournal(s.store.Paths().Journal, core.DefaultJournalPolicy())
		}
	}
}

func (s *Server) listenSocket() (net.Listener, error) {
	path := s.cfg.SocketPath
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Only remove an existing path when nobody is listening there. A live
	// socket means another gatehouse serve owns it; do not steal it.
	if _, err := os.Lstat(path); err == nil {
		conn, dialErr := net.DialTimeout("unix", path, 250*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("gatehouse UI is already listening at %s", path)
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func newCSRFToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("ui: cannot read crypto/rand for CSRF token: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func (s *Server) csrfValid(got string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.csrf)) == 1
}

func (s *Server) handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	query := r.URL.Query()
	flash := query.Get("flash")
	framed := query.Get("frame") == "1"

	if path == "/styles.css" {
		writeCSS(w, stylesCSS)
		return
	}
	if path == "/mobile.css" {
		writeCSS(w, mobileCSS)
		return
	}
	if path == "/favicon.svg" || path == "/favicon.ico" {
		writeSVG(w, faviconSVG)
		return
	}

	// Login and logout are the only unauthenticated remote routes. Loopback
	// bypasses authentication entirely, so /login from loopback is a no-op
	// redirect to the inbox.
	if path == "/login" {
		s.handleLogin(w, r)
		return
	}
	if path == "/logout" {
		s.handleLogout(w, r)
		return
	}

	if !s.requireSession(w, r) {
		return
	}

	if path == "/confirm.js" {
		writeJS(w, confirmJS)
		return
	}
	if path == "/touch.js" {
		writeJS(w, touchJS)
		return
	}
	if path == "/setup.js" {
		writeJS(w, setupJS)
		return
	}

	if path == "/setup" {
		s.handlePassphraseSetup(w, r)
		return
	}

	if r.Method == http.MethodGet && path == "/setup/passkey" {
		s.handleSetupPage(w, r)
		return
	}

	if path == "/touch/context" {
		s.handleTouchContext(w, r)
		return
	}
	if path == "/touch/proof" {
		s.handleTouchProof(w, r)
		return
	}
	if path == "/passphrase/proof" {
		s.handlePassphraseProof(w, r)
		return
	}

	if r.Method == http.MethodGet && path == "/m" {
		s.renderMobileInbox(w, r, query.Get("f"), framed, flash)
		return
	}
	if r.Method == http.MethodGet && path == "/m/audit" {
		s.renderMobileAudit(w, r, framed, flash)
		return
	}
	if r.Method == http.MethodGet {
		if rest, ok := strings.CutPrefix(path, "/m/r/"); ok {
			if id, ok := strings.CutSuffix(rest, "/reply"); ok && id != "" && !strings.Contains(id, "/") {
				if req, found := s.findView(id); found {
					s.renderMobileReply(w, r, req, framed, flash)
				} else {
					s.renderMobileInboxStatus(w, r, "all", framed, flash, http.StatusNotFound)
				}
				return
			}
			if rest != "" && !strings.Contains(rest, "/") {
				if req, found := s.findView(rest); found {
					s.renderMobileDetail(w, r, req, framed, flash)
				} else {
					s.renderMobileInboxStatus(w, r, "all", framed, flash, http.StatusNotFound)
				}
				return
			}
		}
	}

	if r.Method == http.MethodPost {
		if path == "/setup/passkey/begin" {
			s.handleSetupBegin(w, r)
			return
		}
		if path == "/setup/passkey/finish" {
			s.handleSetupFinish(w, r)
			return
		}
		if rest, ok := strings.CutPrefix(path, "/r/"); ok {
			if id, ok := strings.CutSuffix(rest, "/retrieve"); ok && id != "" && !strings.Contains(id, "/") {
				s.handleRetrieve(w, r, id)
				return
			}
			if id, ok := strings.CutSuffix(rest, "/confirm/begin"); ok && id != "" && !strings.Contains(id, "/") {
				s.handleConfirmBegin(w, r, id)
				return
			}
			if id, ok := strings.CutSuffix(rest, "/confirm/finish"); ok && id != "" && !strings.Contains(id, "/") {
				s.handleConfirmFinish(w, r, id)
				return
			}
			if id, ok := strings.CutSuffix(rest, "/confirm"); ok && id != "" && !strings.Contains(id, "/") {
				s.handleConfirm(w, r, id)
				return
			}
			if id, ok := strings.CutSuffix(rest, "/passphrase"); ok && id != "" && !strings.Contains(id, "/") {
				s.handleExecutionPassphrase(w, r, id)
				return
			}
			// The old endpoint is kept as an alias, but it runs the exact same
			// human-presence flow so it cannot bypass production proof.
			if id, ok := strings.CutSuffix(rest, "/decision"); ok && id != "" && !strings.Contains(id, "/") {
				s.handleConfirm(w, r, id)
				return
			}
		}
	}

	if r.Method == http.MethodGet && path == "/" {
		s.renderInbox(w, r, query.Get("f"), flash)
		return
	}
	if r.Method == http.MethodGet && path == "/audit" {
		s.renderAudit(w, r, flash)
		return
	}
	if r.Method == http.MethodGet {
		if rest, ok := strings.CutPrefix(path, "/r/"); ok && rest != "" {
			// The touch page refreshes itself with a <meta> poll. A GET is
			// never a confirmation, but while a local ceremony is live it must
			// keep rendering that page: the poll lands here, and redirecting
			// immediately would hide the helper command before the human can
			// read or run it. Once the token is consumed or expires, the GET
			// falls through to the detail page where the decision is visible.
			if id, ok := strings.CutSuffix(rest, "/confirm"); ok && id != "" && !strings.Contains(id, "/") {
				if s.renderPendingProof(w, r, id) {
					return
				}
				redirect(w, "/r/"+id, "")
				return
			}
			if req, found := s.findView(rest); found {
				s.renderDetail(w, r, req, flash)
			} else {
				s.renderNotFound(w, r)
			}
			return
		}
	}

	s.renderNotFound(w, r)
}

func (s *Server) findView(id string) (core.Request, bool) {
	return findView(s.store.Views(), id)
}

func (s *Server) handleRetrieve(w http.ResponseWriter, r *http.Request, id string) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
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
	index, err := strconv.Atoi(r.PostForm.Get("step"))
	if err != nil || index < 0 {
		redirect(w, dest, "refused: bad step")
		return
	}
	ok, msg := s.store.ApproveRetrieval(req.ID, index, s.cfg.User)
	if !ok {
		redirect(w, dest, "refused: "+msg)
		return
	}
	redirect(w, dest, "agent retrieval approved for step "+strconv.Itoa(index+1))
}

func (s *Server) handleConfirm(w http.ResponseWriter, r *http.Request, id string) {
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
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

	verb := r.PostForm.Get("verb")
	note := r.PostForm.Get("note")
	back := r.PostForm.Get("back")
	dest := "/r/" + req.ID
	if back == "/m" || strings.HasPrefix(back, "/m/") {
		dest = back
	}
	remote := !isLocalAddr(remoteIP(r))
	execution := isExecutionVerb(verb)

	ceremony := core.CeremonyClick
	if r.PostForm.Get("local_confirm") == "on" {
		ceremony = core.CeremonyLocalConfirm
	}

	if !execution {
		// Deny, needs-info, info, and profile do not execute. They stay
		// click-only after the remote session gate.
		res := s.store.Decide(req.ID, core.DecideInput{
			Verb:     verb,
			Note:     note,
			Actor:    s.cfg.User,
			Ceremony: ceremony,
			Remote:   remote,
		})
		redirectDecide(w, dest, res)
		return
	}

	if s.cfg.Dev {
		// Explicit development mode only: loopback plus the local-confirm
		// checkbox. Production never reaches this branch. Remote is still
		// forwarded so a misbound dev server cannot approve from the network.
		res := s.store.Decide(req.ID, core.DecideInput{
			Verb:              verb,
			Note:              note,
			Actor:             s.cfg.User,
			Ceremony:          ceremony,
			Remote:            remote,
			AllowLocalConfirm: true,
		})
		redirectDecide(w, dest, res)
		return
	}

	if remote {
		// The remote session only got here after login. Execution still
		// requires re-entering the shared passphrase for this single token.
		if !s.passphraseEnrolled() {
			redirect(w, dest, "refused: remote approval is disabled because no shared passphrase is enrolled")
			return
		}
		s.renderRemoteProof(w, r, req, verb, note)
		return
	}

	// Local production execution: prefer the local helpers. They share one
	// single-use ceremony token and are the no-iCloud path; WebAuthn remains an
	// explicit alternative and a fallback when neither helper is enrolled.
	if !proofOriginAllowed(r) {
		s.renderLocalhostRequired(w, r, s.localhostOrigin()+"/r/"+req.ID)
		return
	}
	// The proof page offers a browser Touch ID button only when a passkey is
	// registered. It is a passkey (possibly backed by iCloud Keychain), not the
	// local-only Keychain key the helpers use.
	if r.PostForm.Get("method") == "webauthn" {
		if !s.renderWebAuthnConfirm(w, r, req, verb, note) {
			redirect(w, dest, "refused: no passkey is registered on this Mac")
		}
		return
	}
	touchEnrolled := false
	if _, err := s.loadTouchKey(); err == nil {
		touchEnrolled = true
	}
	passphraseEnrolled := s.passphraseEnrolled()
	if touchEnrolled || passphraseEnrolled {
		s.renderProofConfirm(w, r, req, verb, note, back, touchEnrolled, passphraseEnrolled)
		return
	}
	if !s.renderWebAuthnConfirm(w, r, req, verb, note) {
		s.renderSetupRequired(w, r, req, s.localhostOrigin()+"/setup/passkey?next=/r/"+req.ID)
	}
}

// renderWebAuthnConfirm starts a WebAuthn confirmation ceremony and renders the
// JavaScript confirm page. It returns false when no passkey is registered.
func (s *Server) renderWebAuthnConfirm(w http.ResponseWriter, r *http.Request, req core.Request, verb, note string) bool {
	if _, ok := s.loadPasskey(); !ok {
		return false
	}
	fromStep, ok := s.confirmFromStep(req, verb)
	if !ok {
		redirect(w, "/r/"+req.ID, "refused: nothing to resume")
		return true
	}
	cer, ok := s.createCeremony(req, verb, note, fromStep)
	if !ok {
		redirect(w, "/r/"+req.ID, "refused: the runbook changed or has no remaining steps")
		return true
	}
	data := s.basePage(r, req.ID, "inbox", cspJS)
	data.Request = req
	data.Ceremony = cer.ID
	data.Verb = verb
	data.Note = note
	data.RunbookSha = cer.RunbookSha
	data.InvocationSha = cer.InvocationSha
	data.FromStep = cer.FromStep
	data.BeginURL = "/r/" + req.ID + "/confirm/begin"
	data.FinishURL = "/r/" + req.ID + "/confirm/finish"
	s.confirmPage(w, data)
	return true
}

func redirectDecide(w http.ResponseWriter, dest string, res core.DecideResult) {
	text := res.Message
	if !res.OK {
		text = "refused: " + res.Message
	}
	redirect(w, dest, text)
}

func writeCSS(w http.ResponseWriter, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "text/css; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func writeJS(w http.ResponseWriter, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/javascript; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func writeSVG(w http.ResponseWriter, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "image/svg+xml")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func redirect(w http.ResponseWriter, dest, flash string) {
	location := dest
	if flash != "" {
		// encodeURIComponent-style escaping: spaces become %20 so both
		// query-unescape and decodeURIComponent recover the message.
		location = dest + "?flash=" + encodeFlash(flash)
	}
	w.Header().Set("Location", location)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusSeeOther)
}

func encodeFlash(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// isLocalAddr reports whether a request source is a canonical loopback address.
// It is deliberately based on the socket peer, never forwarded headers.
func isLocalAddr(ip string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		// Mirrors the TypeScript server: no observable peer is treated as local.
		return true
	}
	ip = strings.TrimPrefix(ip, "[")
	ip = strings.TrimSuffix(ip, "]")
	switch ip {
	case "127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost":
		return true
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		return parsed.IsLoopback()
	}
	return false
}

func hostNeedsLoopback(host string) bool {
	h := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(host)), "[")
	h = strings.TrimSuffix(h, "]")
	if h == "" {
		return false
	}
	if h == "localhost" || h == "127.0.0.1" || h == "::1" ||
		h == "::ffff:127.0.0.1" || h == "0.0.0.0" || h == "::" {
		return false
	}
	if parsed := net.ParseIP(h); parsed != nil {
		return !parsed.IsLoopback() && !parsed.IsUnspecified()
	}
	return true
}
