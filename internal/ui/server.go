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

	"github.com/matglas/gatehouse/internal/config"
	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/nonoapproval"
)

// Config controls the HTTP and socket listeners.
type Config struct {
	// Hosts and Port are the initial listen address. Host is a single
	// comma-separated value kept for callers that predate Hosts. The
	// loopback-only /config page may change the list at runtime; the live
	// values are inside Server.
	Hosts      []string
	Host       string
	Port       int
	User       string
	SocketPath string
	// ApprovalSocketPath is the HTTP-over-Unix-socket endpoint nono posts
	// host approvals to. Empty falls back to GATEHOUSE_NONO_APPROVAL_SOCKET,
	// then "nono" beside SocketPath.
	ApprovalSocketPath string
	// HelperDir is where the local proof helpers (gatehouse-touch,
	// gatehouse-passphrase) live. Empty falls back to GATEHOUSE_HELPER_DIR,
	// then the directory of the running executable.
	HelperDir string
	// ProfileDir is where nono profiles are installed. Empty falls back to
	// ~/.config/nono/profiles. Tests point it at a temp directory.
	ProfileDir string
	// ProfileLister returns the profiles nono can run. Nil uses
	// `nono profile list --json` and falls back to ProfileDir. Tests inject a
	// fixed list so the page never depends on the developer's nono install.
	ProfileLister func(context.Context) ([]config.Profile, error)
	// Dev explicitly disables the WebAuthn human-presence requirement for
	// dangerous approvals. It is only settable through `serve --dev` /
	// GATEHOUSE_DEV=1, which also refuses a non-loopback HOST.
	Dev bool
	// Notifier controls the optional native approval popup. Nil means the
	// integration is unavailable (for example in a UI-only test).
	Notifier Notifier
}

// Notifier is the optional native approval popup controller. The UI only shows
// and toggles it; the process itself is supervised beside the UI.
type Notifier interface {
	Available() bool
	Enabled() bool
	Running() bool
	Detail() string
	SetEnabled(bool) error
}

// runState holds the per-run lifecycle. A Server keeps a fresh runState ready
// for the next Run, so Ready() called between runs waits for the next startup
// instead of observing the previous run's closed channel.
type runState struct {
	ready     chan struct{}
	readyOnce sync.Once

	done     chan struct{}
	doneOnce sync.Once

	// restart asks Run to hand the generation back to the supervisor. It is
	// closed once by a config change that needs a new listen address.
	restart     chan struct{}
	restartOnce sync.Once

	serveErr chan error

	servers      []*http.Server
	socketLn     net.Listener
	approvalLn   net.Listener
	approvalPath string
	addr         string
	addrs        []string

	stopping bool
	stopped  bool
}

func newRunState() *runState {
	return &runState{
		ready:    make(chan struct{}),
		done:     make(chan struct{}),
		restart:  make(chan struct{}),
		serveErr: make(chan error, 8),
	}
}

// Server is the UI component. Create it with New, then Run it under the
// supervisor. It implements the supervisor's component shape.
type Server struct {
	store *core.Store
	cfg   Config
	csrf  string

	// approvals holds nono's live host-approval requests. The Unix-socket
	// webhook and the loopback page share it; it never touches the runbook
	// store or the executor.
	approvals      *nonoapproval.Manager
	approvalSocket string

	// The listen address is mutable: the loopback-only /config page may change
	// it. Dev, User, SocketPath, and HelperDir are fixed for the process.
	listenMu sync.Mutex
	hosts    []string
	port     int
	// lastGood is the last address set that actually bound; bindWarn explains
	// a fallback after a saved address failed to bind.
	lastGoodHosts []string
	lastGoodPort  int
	bindWarn      string

	// pending holds listeners bound before a restart handoff so a bad address
	// or an occupied port cannot leave the human without a UI.
	pendingMu sync.Mutex
	pending   *pendingListeners

	// saveMu serializes configuration saves so two concurrent posts cannot
	// interleave the file write, profile change, and listener swap.
	saveMu sync.Mutex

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

	// Click-to-prompt Touch ID. launchTouch is injectable so tests never open
	// a real biometric prompt; nil means exec the installed helper.
	touchLaunchMu     sync.Mutex
	touchLaunches     map[string]bool
	touchLaunchRateMu sync.Mutex
	touchLaunchRate   map[string][]time.Time
	launchTouch       func(ctx context.Context, path string, args ...string) (string, error)

	passphraseRateMu sync.Mutex
	passphraseRate   map[string][]time.Time

	setupMu sync.Mutex
	setups  map[string]*setupCeremony

	// outputWaits is the in-memory retrieval-approval window armed by
	// `gatehouse wait --output`.
	outputWaits *outputWaits

	// Human-held vault unlock sessions. A vault session is separate from a
	// remote login session and exists only after the human enters the vault
	// unlock secret. Secret UI operations require both the session cookie and
	// CSRF, and agents never receive either.
	vaultSessionMu sync.Mutex
	vaultSessions  map[string]time.Time
	vaultRateMu    sync.Mutex
	vaultRate      map[string][]time.Time

	// temperCache holds the last shallow journal verification, keyed to the
	// journal and head files' identity so any change invalidates it.
	temperMu    sync.Mutex
	temperCache *temperCacheEntry
}

// New builds a UI server over store. Zero values in cfg fall back to the same
// defaults as the TypeScript app.
func New(store *core.Store, cfg Config) *Server {
	// A wholly zero Config keeps the historical default port. An explicit
	// host/socket with Port 0 asks the kernel for an ephemeral port.
	if len(cfg.Hosts) == 0 && cfg.Host == "" && cfg.Port == 0 && cfg.SocketPath == "" {
		cfg.Port = 4137
	}
	hosts := cfg.Hosts
	if len(hosts) == 0 {
		hosts = config.SplitHosts(cfg.Host)
	}
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1"}
	}
	cfg.Hosts = hosts
	cfg.Host = strings.Join(hosts, ",")
	if cfg.User == "" {
		cfg.User = os.Getenv("GATEHOUSE_USER")
		if cfg.User == "" {
			cfg.User = core.DefaultUser()
		}
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = core.Socket
	}
	if cfg.ApprovalSocketPath == "" {
		cfg.ApprovalSocketPath = os.Getenv("GATEHOUSE_NONO_APPROVAL_SOCKET")
	}
	if cfg.ApprovalSocketPath == "" {
		// Keep the name short: macOS caps sun_path at 104 bytes and the state
		// directory under a per-test temp dir is already long.
		cfg.ApprovalSocketPath = filepath.Join(filepath.Dir(cfg.SocketPath), "nono")
	}
	if cfg.HelperDir == "" {
		cfg.HelperDir = os.Getenv("GATEHOUSE_HELPER_DIR")
	}
	if cfg.HelperDir == "" {
		if exe, err := os.Executable(); err == nil {
			cfg.HelperDir = filepath.Dir(exe)
		}
	}
	if cfg.ProfileDir == "" {
		cfg.ProfileDir = config.ProfileDir(core.Home)
	}
	s := &Server{
		store:          store,
		cfg:            cfg,
		csrf:           newCSRFToken(),
		approvals:      nonoapproval.New(),
		approvalSocket: cfg.ApprovalSocketPath,
		hosts:          cfg.Hosts,
		port:           cfg.Port,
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
		outputWaits:         newOutputWaits(),
		vaultSessions:       make(map[string]time.Time),
		vaultRate:           make(map[string][]time.Time),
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

// Addr is the first actual HTTP address after Ready (host:port).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cur.addrs) > 0 {
		return s.cur.addrs[0]
	}
	return s.cur.addr
}

// Addrs is every actual HTTP address bound for the current generation.
func (s *Server) Addrs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cur.addrs...)
}

// SocketPath is the Unix socket the RPC listener uses.
func (s *Server) SocketPath() string { return s.cfg.SocketPath }

// ApprovalSocketPath is the HTTP-over-Unix-socket endpoint nono posts host
// approvals to.
func (s *Server) ApprovalSocketPath() string { return s.approvalSocket }

// listenHosts returns the current listen host list and port.
func (s *Server) listenHosts() ([]string, int) {
	s.listenMu.Lock()
	defer s.listenMu.Unlock()
	return append([]string(nil), s.hosts...), s.port
}

// listenAddr returns the first host and the current port.
func (s *Server) listenAddr() (string, int) {
	hosts, port := s.listenHosts()
	if len(hosts) == 0 {
		return "", port
	}
	return hosts[0], port
}

func (s *Server) setListenHosts(hosts []string, port int) {
	s.listenMu.Lock()
	s.hosts = append([]string(nil), hosts...)
	s.port = port
	s.listenMu.Unlock()
}

// restartError is returned by Run when a config change asked for a new listen
// address. The supervisor recognizes RestartRequested and restarts without
// backoff.
type restartError struct{ reason string }

func (e restartError) Error() string        { return "ui: restart requested: " + e.reason }
func (restartError) RestartRequested() bool { return true }

// requestRestart asks Run for the current generation to hand back to the
// supervisor. It reports false when the generation already stopped.
func (s *Server) requestRestart(st *runState) bool {
	if st == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active || s.cur != st || st.stopping || st.stopped {
		return false
	}
	st.restartOnce.Do(func() { close(st.restart) })
	return true
}

// currentRun returns the live generation, or nil when the server is not
// running.
func (s *Server) currentRun() *runState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active {
		return nil
	}
	return s.cur
}

// pendingListeners are bound but not yet serving. start adopts them for the
// next generation when the address still matches.
type pendingListeners struct {
	hosts     []string
	port      int
	listeners []net.Listener
}

func (p *pendingListeners) close() {
	if p == nil {
		return
	}
	for _, ln := range p.listeners {
		if ln != nil {
			_ = ln.Close()
		}
	}
	p.listeners = nil
}

// stashPending installs p for the next start. Any earlier pending set is
// closed: a second change before the restart would otherwise leak listeners.
func (s *Server) stashPending(p *pendingListeners) {
	s.pendingMu.Lock()
	old := s.pending
	s.pending = p
	s.pendingMu.Unlock()
	old.close()
}

// takePending adopts listeners bound for exactly hosts:port. A mismatch closes
// them and returns nil so start binds normally.
func (s *Server) takePending(hosts []string, port int) *pendingListeners {
	s.pendingMu.Lock()
	p := s.pending
	s.pending = nil
	s.pendingMu.Unlock()
	if p == nil {
		return nil
	}
	if p.port != port || !sameHosts(p.hosts, hosts) {
		p.close()
		return nil
	}
	return p
}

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
	restart := false
	select {
	case <-ctx.Done():
	case <-st.done:
	case runErr = <-st.serveErr:
	case <-st.restart:
		restart = true
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.stop(st, shutdownCtx); err != nil && runErr == nil {
		runErr = err
	}
	if runErr == nil && restart && ctx.Err() == nil {
		return restartError{reason: "listen address changed"}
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

	hosts, port := s.listenHosts()
	effective := withLoopbackCompanion(hosts)
	// Listeners bound by a config change are adopted here so the address set is
	// already proven bindable before the old generation was torn down.
	pending := s.takePending(hosts, port)
	defer func() { pending.close() }()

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

	var listeners []net.Listener
	var fallbackMsg string
	if pending != nil && len(pending.listeners) > 0 {
		listeners = pending.listeners
		pending.listeners = nil
	} else {
		listeners, err = bindAll(effective, port)
		if err != nil {
			// A saved address set that cannot bind (or a same-port host change
			// that could not be pre-bound) must not leave the human without a
			// UI. Stay on the last set that worked and say so on /config.
			if fb, fbHosts, fbPort, ok := s.bindFallback(hosts, port); ok {
				fallbackMsg = fmt.Sprintf(
					"The saved listen address %s:%d could not be bound (%v); still serving %s:%d.",
					strings.Join(hosts, ","), port, err,
					strings.Join(fbHosts, ","), fbPort)
				log.Printf("gatehouse: %s", fallbackMsg)
				listeners = fb
				hosts, port = fbHosts, fbPort
				s.setListenHosts(fbHosts, fbPort)
				err = nil
			}
		}
		if err != nil {
			_ = sockLn.Close()
			_ = os.Remove(s.cfg.SocketPath)
			return fmt.Errorf("ui: http listen %s:%d: %w", strings.Join(hosts, ","), port, err)
		}
	}
	if !s.stateLive(st) {
		closeListeners(listeners)
		return errRunStopped
	}

	// An ephemeral bind (PORT=0) becomes one concrete port shared by the set.
	if len(listeners) > 0 && port == 0 {
		if _, actual, splitErr := net.SplitHostPort(listeners[0].Addr().String()); splitErr == nil {
			if n, convErr := strconv.Atoi(actual); convErr == nil {
				port = n
				s.setListenHosts(hosts, port)
			}
		}
	}

	addrs := make([]string, 0, len(listeners))
	for _, ln := range listeners {
		if !s.addServer(st, ln) {
			closeListeners(listeners)
			return errRunStopped
		}
		addrs = append(addrs, ln.Addr().String())
	}
	s.mu.Lock()
	st.addrs = addrs
	st.addr = ""
	if len(addrs) > 0 {
		st.addr = addrs[0]
	}
	s.mu.Unlock()

	if !s.stateLive(st) {
		return errRunStopped
	}
	s.listenMu.Lock()
	s.lastGoodHosts = append([]string(nil), hosts...)
	s.lastGoodPort = port
	s.bindWarn = fallbackMsg
	s.listenMu.Unlock()
	if _, err := s.ensureSetupCode(); err != nil {
		log.Printf("gatehouse: passkey setup code: %v", err)
	}
	if _, err := s.ensurePassphraseSetupCode(); err != nil {
		log.Printf("gatehouse: passphrase setup code: %v", err)
	}
	if err := s.startApprovalSocket(st); err != nil {
		return err
	}
	go s.expireLoop(st)
	st.readyOnce.Do(func() { close(st.ready) })
	return nil
}

// startApprovalSocket binds the HTTP-over-Unix-socket listener nono uses as
// its approval backend. It is separate from the RPC socket on purpose: the
// sandbox is granted the RPC socket, never this one.
func (s *Server) startApprovalSocket(st *runState) error {
	ln, err := listenUnixSocket(s.approvalSocket)
	if err != nil {
		return fmt.Errorf("ui: nono approval socket %s: %w", s.approvalSocket, err)
	}
	if !s.stateLive(st) {
		_ = ln.Close()
		_ = os.Remove(s.approvalSocket)
		return errRunStopped
	}
	s.mu.Lock()
	st.approvalLn = ln
	st.approvalPath = s.approvalSocket
	s.mu.Unlock()
	if !s.addServerHandler(st, ln, s.approvalHandler()) {
		_ = ln.Close()
		_ = os.Remove(s.approvalSocket)
		return errRunStopped
	}
	return nil
}

// bindAll binds every host on one port. Port 0 asks the kernel for the first
// ephemeral port; the rest of the set reuses it.
func bindAll(hosts []string, port int) ([]net.Listener, error) {
	listeners := make([]net.Listener, 0, len(hosts))
	actual := port
	for _, host := range hosts {
		ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(actual)))
		if err != nil {
			closeListeners(listeners)
			return nil, fmt.Errorf("listen %s:%d: %w", host, actual, err)
		}
		listeners = append(listeners, ln)
		if actual == 0 {
			if _, p, splitErr := net.SplitHostPort(ln.Addr().String()); splitErr == nil {
				if n, convErr := strconv.Atoi(p); convErr == nil {
					actual = n
				}
			}
		}
	}
	return listeners, nil
}

func closeListeners(listeners []net.Listener) {
	for _, ln := range listeners {
		if ln != nil {
			_ = ln.Close()
		}
	}
}

// bindFallback binds the last address set that worked after the requested set
// failed. It returns false when there is no different known-good set or that
// set also fails.
func (s *Server) bindFallback(failedHosts []string, failedPort int) ([]net.Listener, []string, int, bool) {
	s.listenMu.Lock()
	hosts := append([]string(nil), s.lastGoodHosts...)
	port := s.lastGoodPort
	s.listenMu.Unlock()
	if len(hosts) == 0 || (sameHosts(hosts, failedHosts) && port == failedPort) {
		return nil, nil, 0, false
	}
	listeners, err := bindAll(withLoopbackCompanion(hosts), port)
	if err != nil {
		return nil, nil, 0, false
	}
	return listeners, hosts, port, true
}

func (s *Server) addServer(st *runState, ln net.Listener) bool {
	return s.addServerHandler(st, ln, s.handler())
}

func (s *Server) addServerHandler(st *runState, ln net.Listener, handler http.Handler) bool {
	srv := &http.Server{
		Handler:           handler,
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
	approval := st.approvalLn
	approvalPath := st.approvalPath
	st.approvalLn = nil
	st.approvalPath = ""
	s.mu.Unlock()

	// Release webhook handlers first: each one is blocked waiting for a human,
	// and Shutdown would otherwise wait its full grace period for them.
	s.approvals.CancelAll()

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
	if approval != nil {
		_ = approval.Close()
		if approvalPath != "" {
			_ = os.Remove(approvalPath)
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
			_ = s.store.ExpireSecrets()
			_, _ = core.FoldJournal(s.store.Paths().Journal, core.DefaultJournalPolicy())
		}
	}
}

func (s *Server) listenSocket() (net.Listener, error) {
	return listenUnixSocket(s.cfg.SocketPath)
}

// listenUnixSocket binds a 0600 Unix listener and refuses to steal a live
// socket owned by another process.
func listenUnixSocket(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Only remove an existing path when nobody is listening there. A live
	// socket means another gatehouse serve owns it; do not steal it.
	if _, err := os.Lstat(path); err == nil {
		conn, dialErr := net.DialTimeout("unix", path, 250*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("gatehouse is already listening at %s", path)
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
	start := time.Now()
	path := r.URL.Path
	if path != "/styles.css" && path != "/mobile.css" && path != "/favicon.svg" && path != "/favicon.ico" {
		defer core.TraceDuration("http "+r.Method+" "+path, start)
	}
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
	if path == "/watch.js" {
		writeJS(w, watchJS)
		return
	}
	if path == "/detail.js" {
		writeJS(w, detailJS)
		return
	}
	if path == "/inbox.js" {
		writeJS(w, inboxJS)
		return
	}
	if path == "/countdown.js" {
		writeJS(w, countdownJS)
		return
	}

	if path == "/inbox/version" {
		s.handleInboxVersion(w, r)
		return
	}
	if path == "/inbox/notify" {
		s.handleInboxNotify(w, r)
		return
	}

	// Human-only vault and one-use secret surfaces. Remote callers must be
	// signed in (requireSession above); loopback callers still need the
	// human-held vault unlock secret before any secret operation.
	if path == "/vault" {
		s.handleVault(w, r)
		return
	}
	if path == "/vault/setup" {
		s.handleVaultSetup(w, r)
		return
	}
	if path == "/vault/unlock" {
		s.handleVaultUnlock(w, r)
		return
	}
	if path == "/vault/lock" {
		s.handleVaultLock(w, r)
		return
	}
	if path == "/secrets" {
		s.handleSecrets(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if rest, ok := strings.CutPrefix(path, "/secrets/"); ok {
			if id, ok := strings.CutSuffix(rest, "/delete"); ok && id != "" && !strings.Contains(id, "/") {
				s.handleSecretDelete(w, r, id)
				return
			}
		}
	}

	// nono host approvals are a local-only surface: the webhook arrives on a
	// separate Unix socket, and the human decides here on loopback. A remote
	// session is redirected to the localhost origin rather than allowed to
	// click; no password is involved because there is no remote path at all.
	if path == "/nono" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isLocalAddr(remoteIP(r)) {
			s.renderNonoLocalhost(w, r)
			return
		}
		s.renderNono(w, r, flash)
		return
	}
	if r.Method == http.MethodPost {
		if id, ok := strings.CutPrefix(path, "/nono/"); ok && id != "" && !strings.Contains(id, "/") {
			s.handleNonoDecide(w, r, id)
			return
		}
	}

	if path == "/setup" {
		s.handlePassphraseSetup(w, r)
		return
	}

	if path == "/config" {
		switch r.Method {
		case http.MethodGet:
			s.handleConfigPage(w, r, http.StatusOK, "")
		case http.MethodPost:
			s.handleConfigSave(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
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
	if r.Method == http.MethodGet && path == "/m/tools" {
		s.renderMobileTools(w, r, framed, flash)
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
			if id, ok := strings.CutSuffix(rest, "/touch"); ok && id != "" && !strings.Contains(id, "/") {
				s.handleTouchLaunch(w, r, id)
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
			if id, ok := strings.CutSuffix(rest, "/live"); ok && id != "" && !strings.Contains(id, "/") {
				s.handleRequestLive(w, r, id)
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

	var plan confirmPlan
	if execution {
		var ok bool
		plan, ok = s.previewConfirmInputs(w, r, req, verb)
		if !ok {
			return
		}
	}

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
		// Inputs are applied inside Decide only after the authorization checks.
		res := s.store.Decide(req.ID, core.DecideInput{
			Verb:              verb,
			Note:              note,
			Actor:             s.cfg.User,
			Ceremony:          ceremony,
			Remote:            remote,
			AllowLocalConfirm: true,
			InputValues:       plan.Inputs.InputValues,
			SecretBindings:    plan.Inputs.SecretBindings,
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
		s.renderRemoteProof(w, r, req, verb, note, plan)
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
		if !s.renderWebAuthnConfirm(w, r, req, verb, note, plan) {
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
		s.renderProofConfirm(w, r, req, verb, note, back, touchEnrolled, passphraseEnrolled, plan)
		return
	}
	if !s.renderWebAuthnConfirm(w, r, req, verb, note, plan) {
		s.renderSetupRequired(w, r, req, s.localhostOrigin()+"/setup/passkey?next=/r/"+req.ID)
	}
}

// renderWebAuthnConfirm starts a WebAuthn confirmation ceremony and renders the
// JavaScript confirm page. It returns false when no passkey is registered.
func (s *Server) renderWebAuthnConfirm(w http.ResponseWriter, r *http.Request, req core.Request, verb, note string, plan confirmPlan) bool {
	if _, ok := s.loadPasskey(); !ok {
		return false
	}
	fromStep, ok := s.confirmFromStep(req, verb)
	if !ok {
		redirect(w, "/r/"+req.ID, "refused: nothing to resume")
		return true
	}
	cer, ok := s.createCeremony(req, verb, note, fromStep, plan)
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
	data.ProofExpiresAt = cer.ExpiresAt.UnixMilli()
	data.ProofTotalMs = ceremonyTTL.Milliseconds()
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

// needsLoopbackCompanion reports whether a listen set has no address that
// already covers loopback. A specific non-loopback-only set gets 127.0.0.1 on
// the same port so the loopback-only UI, including /config, stays reachable.
func needsLoopbackCompanion(hosts []string) bool {
	if len(hosts) == 0 {
		return false
	}
	for _, host := range hosts {
		if !hostNeedsLoopback(host) {
			return false
		}
	}
	return true
}

func withLoopbackCompanion(hosts []string) []string {
	if !needsLoopbackCompanion(hosts) {
		return hosts
	}
	out := make([]string, 0, len(hosts)+1)
	out = append(out, hosts...)
	return append(out, "127.0.0.1")
}

func sameHosts(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
