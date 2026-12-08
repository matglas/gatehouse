package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/matglas/gatehouse/internal/core"
)

type testServer struct {
	srv    *Server
	store  *core.Store
	dir    string
	base   string
	host   string
	cancel context.CancelFunc
}

func runbook(over map[string]any) string {
	doc := map[string]any{
		"gatehouse": 1,
		"summary":   "e2e echo",
		"rationale": "end-to-end test",
		"mode":      "sandboxed",
		"steps": []any{
			map[string]any{"name": "echo", "run": []string{"/bin/echo", "hi"}, "timeout": "10s"},
		},
	}
	for k, v := range over {
		doc[k] = v
	}
	raw, _ := json.Marshal(doc)
	return string(raw)
}

func provenance(dir, session string) core.Provenance {
	return core.Provenance{
		Agent:     "test",
		Pane:      "pane-test",
		Workspace: "ws-test",
		Session:   session,
		Host:      "localhost",
		Cwd:       dir,
		CapSha:    "attested",
		UID:       os.Getuid(),
	}
}

// newTestServer defaults to an explicit dev serve: tests that submit decisions
// must never exercise a production approval path. Production-only behavior has
// its own constructor and refusal/proof tests.
func newTestServer(t *testing.T) *testServer {
	return newTestServerWithConfig(t, Config{Dev: true})
}

func newDevTestServer(t *testing.T) *testServer {
	return newTestServerWithConfig(t, Config{Dev: true})
}

func newProdTestServer(t *testing.T) *testServer {
	return newTestServerWithConfig(t, Config{})
}

func newTestServerWithConfig(t *testing.T, cfg Config) *testServer {
	t.Helper()
	dir := t.TempDir()
	store, err := core.New(dir, "test")
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.User == "" {
		cfg.User = "tester"
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = filepath.Join(dir, "ui.sock")
	}
	srv := New(store, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Run(ctx) }()

	select {
	case <-srv.Ready():
	case err := <-errCh:
		cancel()
		t.Fatalf("server failed to start: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for Ready")
	}

	_, port, _ := net.SplitHostPort(srv.Addr())
	ts := &testServer{
		srv:    srv,
		store:  store,
		dir:    dir,
		base:   "http://" + srv.Addr(),
		host:   "localhost:" + port,
		cancel: cancel,
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(5 * time.Second):
			t.Errorf("server did not stop")
		}
	})
	return ts
}

func (ts *testServer) create(t *testing.T, session string, over map[string]any) core.CreateResult {
	t.Helper()
	created, err := ts.store.Create(core.RequestInput{
		Doc:        runbook(over),
		Provenance: provenance(ts.dir, session),
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return created
}

func (ts *testServer) get(t *testing.T, path string) (int, string, http.Header) {
	t.Helper()
	res, err := http.Get(ts.base + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res.Header
}

func (ts *testServer) postForm(t *testing.T, path string, values url.Values) (*http.Response, string) {
	t.Helper()
	return ts.postFormHost(t, path, "", values)
}

func (ts *testServer) postFormHost(t *testing.T, path, host string, values url.Values) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.base+path, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatalf("new POST %s: %v", path, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if host != "" {
		req.Host = host
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

func (ts *testServer) getHost(t *testing.T, path, host string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.base+path, nil)
	if err != nil {
		t.Fatalf("new GET %s: %v", path, err)
	}
	if host != "" {
		req.Host = host
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res.Header
}

func (ts *testServer) postJSONHost(t *testing.T, path, host, body string, headers map[string]string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.base+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("new JSON POST %s: %v", path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if host != "" {
		req.Host = host
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("JSON POST %s: %v", path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(raw)
}

var csrfPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrfFrom(t *testing.T, html string) string {
	t.Helper()
	m := csrfPattern.FindStringSubmatch(html)
	if m == nil {
		t.Fatalf("no CSRF token in page")
	}
	return m[1]
}

func decisionFiles(t *testing.T, store *core.Store, id string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(store.Paths().Decisions, id+"-*.json"))
	if err != nil {
		t.Fatalf("glob decisions: %v", err)
	}
	return files
}

func rpcAt(t *testing.T, socket string, msg any) map[string]any {
	t.Helper()
	conn, err := net.DialTimeout("unix", socket, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	encoded, _ := json.Marshal(msg)
	if _, err := conn.Write(append(encoded, '\n')); err != nil {
		t.Fatalf("write rpc: %v", err)
	}
	var reply map[string]any
	if err := json.NewDecoder(conn).Decode(&reply); err != nil {
		t.Fatalf("decode rpc: %v", err)
	}
	return reply
}

func TestNewDefaults(t *testing.T) {
	s := New(nil, Config{})
	if s.cfg.Host != "127.0.0.1" || s.cfg.Port != 4137 {
		t.Fatalf("defaults = %s:%d", s.cfg.Host, s.cfg.Port)
	}
	if s.cfg.SocketPath != core.Socket {
		t.Fatalf("default socket = %s", s.cfg.SocketPath)
	}
	if s.cfg.User == "" {
		t.Fatal("default user is empty")
	}

	ephemeral := New(nil, Config{Host: "127.0.0.1", Port: 0, User: "x", SocketPath: "x.sock"})
	if ephemeral.cfg.Port != 0 {
		t.Fatalf("explicit Port 0 became %d", ephemeral.cfg.Port)
	}
}

func TestRunRestartSameInstance(t *testing.T) {
	dir := t.TempDir()
	store, err := core.New(dir, "test")
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	socket := filepath.Join(dir, "ui.sock")
	srv := New(store, Config{
		Host:       "127.0.0.1",
		Port:       0,
		User:       "tester",
		SocketPath: socket,
	})

	// Shutdown before the first Run is a safe no-op.
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("pre-run Shutdown: %v", err)
	}

	run := func() (context.CancelFunc, chan error) {
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Run(ctx) }()
		select {
		case <-srv.Ready():
		case err := <-errCh:
			cancel()
			t.Fatalf("Run failed: %v", err)
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("timed out waiting for Ready")
		}
		return cancel, errCh
	}
	stop := func(cancel context.CancelFunc, errCh chan error) {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("Run returned error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not stop")
		}
	}
	check := func(label string) {
		base := "http://" + srv.Addr()
		res, err := http.Get(base + "/")
		if err != nil {
			t.Fatalf("%s: GET /: %v", label, err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "Inbox") {
			t.Fatalf("%s: GET / status=%d", label, res.StatusCode)
		}

		hello := rpcAt(t, socket, map[string]any{"op": "hello", "session": "ses-" + label})
		if hello["ok"] != true {
			t.Fatalf("%s: socket hello: %#v", label, hello)
		}
		if token, _ := hello["token"].(string); !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(token) {
			t.Fatalf("%s: socket token %q", label, token)
		}
	}

	cancel1, errCh1 := run()
	check("first")
	stop(cancel1, errCh1)

	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after shutdown: %v", err)
	}
	select {
	case <-srv.Ready():
		t.Fatal("Ready is closed between runs; next Run would not be awaited")
	default:
	}

	cancel2, errCh2 := run()
	check("second")
	stop(cancel2, errCh2)

	// A repeated Shutdown after stopping is also safe.
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("post-run Shutdown: %v", err)
	}
}

func TestSecondServerRefusesLiveSocket(t *testing.T) {
	ts := newTestServer(t)
	socket := ts.srv.SocketPath()

	// Same socket, independent ephemeral HTTP port.
	second := New(ts.store, Config{
		Host:       "127.0.0.1",
		Port:       0,
		User:       "tester",
		SocketPath: socket,
	})
	t.Cleanup(func() { _ = second.Shutdown(context.Background()) })

	errCh := make(chan error, 1)
	go func() { errCh <- second.Run(context.Background()) }()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("second Run succeeded on a live socket")
		}
		if !strings.Contains(err.Error(), "already listening") {
			t.Fatalf("second Run error = %q, want 'already listening'", err)
		}
	case <-time.After(5 * time.Second):
		_ = second.Shutdown(context.Background())
		t.Fatal("second Run did not fail; it may have stolen the live socket")
	}

	// The first server must still answer on both transports.
	status, html, _ := ts.get(t, "/")
	if status != http.StatusOK || !strings.Contains(html, "Inbox") {
		t.Fatalf("first server GET / status=%d", status)
	}
	hello := rpcAt(t, socket, map[string]any{"op": "hello", "session": "ses-still-live"})
	if hello["ok"] != true {
		t.Fatalf("first server socket hello: %#v", hello)
	}
}

func TestSocketHelloRequestStatus(t *testing.T) {
	ts := newTestServer(t)
	socket := ts.srv.SocketPath()
	if info, err := os.Stat(socket); err != nil {
		t.Fatalf("socket: %v", err)
	} else if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %o, want 600", info.Mode().Perm())
	}

	hello := rpcAt(t, socket, map[string]any{"op": "hello", "session": "ses-one"})
	if hello["ok"] != true {
		t.Fatalf("hello failed: %#v", hello)
	}
	token, _ := hello["token"].(string)
	if !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(token) {
		t.Fatalf("unexpected token %q", token)
	}

	created := rpcAt(t, socket, map[string]any{
		"op":         "request",
		"doc":        runbook(nil),
		"provenance": provenance(ts.dir, "ses-one"),
		"source":     "explicit",
		"token":      token,
		"session":    "ses-one",
	})
	if created["ok"] != true {
		t.Fatalf("request failed: %#v", created)
	}
	id, _ := created["id"].(string)
	if !strings.HasPrefix(id, "GH-") {
		t.Fatalf("unexpected id %q", id)
	}
	if _, ok := created["runbookSha"].(string); !ok {
		t.Fatalf("missing runbookSha: %#v", created)
	}

	status := rpcAt(t, socket, map[string]any{"op": "status", "id": id, "token": token})
	if status["ok"] != true || status["state"] != "needs_you" {
		t.Fatalf("status: %#v", status)
	}

	// A token for another session cannot read the request.
	other := rpcAt(t, socket, map[string]any{"op": "hello", "session": "ses-stranger"})
	if other["ok"] != true {
		t.Fatalf("second hello: %#v", other)
	}
	refused := rpcAt(t, socket, map[string]any{"op": "status", "id": id, "token": other["token"]})
	if refused["ok"] != false {
		t.Fatalf("cross-session status should fail: %#v", refused)
	}

	// No token at all also fails.
	anon := rpcAt(t, socket, map[string]any{"op": "status", "id": id})
	if anon["ok"] != false {
		t.Fatalf("anonymous status should fail: %#v", anon)
	}
}

func TestDecisionCSRF(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-csrf", nil)

	_, html, _ := ts.get(t, "/r/"+created.ID)
	token := csrfFrom(t, html)
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(token) {
		t.Fatalf("unexpected CSRF token %q", token)
	}

	// Missing token: 403 before any state change.
	res, _ := ts.postForm(t, "/r/"+created.ID+"/decision", url.Values{"verb": {"approve-scoped"}})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d, want 403", res.StatusCode)
	}
	if len(decisionFiles(t, ts.store, created.ID)) != 0 {
		t.Fatal("missing CSRF wrote a decision")
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("state changed to %s", st.State)
	}

	// Wrong token: 403.
	res, _ = ts.postForm(t, "/r/"+created.ID+"/decision", url.Values{
		"verb": {"approve-scoped"},
		"csrf": {"deadbeef"},
	})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("bad CSRF status = %d, want 403", res.StatusCode)
	}
	if len(decisionFiles(t, ts.store, created.ID)) != 0 {
		t.Fatal("bad CSRF wrote a decision")
	}

	// Correct token plus the dev checkbox: 303 and a decision. Dev mode still
	// requires the local-confirm checkbox for every execution approval.
	res, _ = ts.postForm(t, "/r/"+created.ID+"/decision", url.Values{
		"verb":          {"approve-scoped"},
		"local_confirm": {"on"},
		"csrf":          {token},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("good CSRF status = %d, want 303", res.StatusCode)
	}
	if got := res.Header.Get("Location"); !strings.Contains(got, "/r/"+created.ID) {
		t.Fatalf("Location = %q", got)
	}
	if len(decisionFiles(t, ts.store, created.ID)) != 1 {
		t.Fatal("expected one decision file")
	}
	if st := ts.store.Status(created.ID); st.State != core.StateApproved {
		t.Fatalf("state = %s, want approved", st.State)
	}
}

func TestDesktopAndMobileFormsSubmit(t *testing.T) {
	ts := newTestServer(t)
	desktop := ts.create(t, "ses-desktop", nil)

	_, html, _ := ts.get(t, "/r/"+desktop.ID)
	token := csrfFrom(t, html)

	res, _ := ts.postForm(t, "/r/"+desktop.ID+"/decision", url.Values{
		"verb":          {"approve-scoped"},
		"local_confirm": {"on"},
		"csrf":          {token},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("desktop status = %d", res.StatusCode)
	}
	if st := ts.store.Status(desktop.ID); st.State != core.StateApproved {
		t.Fatalf("desktop state = %s", st.State)
	}

	mobile := ts.create(t, "ses-mobile", nil)
	_, mobileHTML, _ := ts.get(t, "/m/r/"+mobile.ID)
	if got := csrfFrom(t, mobileHTML); got != token {
		t.Fatalf("mobile token %q differs from desktop %q", got, token)
	}

	res, _ = ts.postForm(t, "/r/"+mobile.ID+"/decision", url.Values{
		"verb":          {"approve-scoped"},
		"back":          {"/m/r/" + mobile.ID},
		"local_confirm": {"on"},
		"csrf":          {token},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("mobile status = %d", res.StatusCode)
	}
	if got := res.Header.Get("Location"); !strings.Contains(got, "/m/r/"+mobile.ID) {
		t.Fatalf("mobile Location = %q", got)
	}
	if st := ts.store.Status(mobile.ID); st.State != core.StateApproved {
		t.Fatalf("mobile state = %s", st.State)
	}
}

func TestHostModeNeedsLocalConfirmationInDev(t *testing.T) {
	ts := newDevTestServer(t)
	created := ts.create(t, "ses-host", map[string]any{"mode": "host"})

	_, html, _ := ts.get(t, "/r/"+created.ID)
	token := csrfFrom(t, html)

	res, _ := ts.postForm(t, "/r/"+created.ID+"/decision", url.Values{
		"verb": {"approve-scoped"},
		"csrf": {token},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d", res.StatusCode)
	}
	loc, _ := url.QueryUnescape(res.Header.Get("Location"))
	if !strings.Contains(loc, "refused") || !strings.Contains(loc, "local confirmation") {
		t.Fatalf("Location = %q", loc)
	}
	if len(decisionFiles(t, ts.store, created.ID)) != 0 {
		t.Fatal("unconfirmed host approval wrote a decision")
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("state = %s", st.State)
	}

	res, _ = ts.postForm(t, "/r/"+created.ID+"/decision", url.Values{
		"verb":          {"approve-scoped"},
		"local_confirm": {"on"},
		"csrf":          {token},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirmed status = %d", res.StatusCode)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateApproved {
		t.Fatalf("confirmed state = %s", st.State)
	}
}

func TestSourceIPGating(t *testing.T) {
	cases := map[string]bool{
		"":                 true,
		"127.0.0.1":        true,
		"::1":              true,
		"::ffff:127.0.0.1": true,
		"localhost":        true,
		"192.0.2.20":       false,
		"203.0.113.9":      false,
		"2001:db8::1":      false,
	}
	for ip, want := range cases {
		if got := isLocalAddr(ip); got != want {
			t.Errorf("isLocalAddr(%q) = %v, want %v", ip, got, want)
		}
	}

	if hostNeedsLoopback("127.0.0.1") || hostNeedsLoopback("::1") ||
		hostNeedsLoopback("localhost") || hostNeedsLoopback("0.0.0.0") ||
		hostNeedsLoopback("::") {
		t.Fatal("loopback/wildcard host should not get an extra listener")
	}
	if !hostNeedsLoopback("192.0.2.20") {
		t.Fatal("non-loopback host should get an extra loopback listener")
	}

	if !needsLoopbackCompanion([]string{"192.0.2.20"}) ||
		!needsLoopbackCompanion([]string{"192.0.2.20", "198.51.100.5"}) {
		t.Fatal("a non-loopback-only list should get a loopback companion")
	}
	for _, hosts := range [][]string{
		{"127.0.0.1"},
		{"192.0.2.20", "127.0.0.1"},
		{"0.0.0.0"},
		{"::1"},
	} {
		if needsLoopbackCompanion(hosts) {
			t.Errorf("needsLoopbackCompanion(%v) = true", hosts)
		}
	}

	// Exercise the handler directly with an explicit non-loopback peer. A host
	// mode decision is dangerous, so it must be refused even in dev.
	ts := newDevTestServer(t)
	created := ts.create(t, "ses-remote", map[string]any{"mode": "host"})
	_, html, _ := ts.get(t, "/r/"+created.ID)
	token := csrfFrom(t, html)

	form := url.Values{
		"verb":          {"approve-scoped"},
		"local_confirm": {"on"},
		"csrf":          {token},
	}
	req := httptest.NewRequest(http.MethodPost, "/r/"+created.ID+"/decision", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "203.0.113.9:4567"
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ts.srv.newSession()})
	rec := httptest.NewRecorder()
	ts.srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("remote handler status = %d", rec.Code)
	}
	loc, _ := url.QueryUnescape(rec.Header().Get("Location"))
	if !strings.Contains(loc, "refused") {
		t.Fatalf("remote Location = %q", loc)
	}
	if len(decisionFiles(t, ts.store, created.ID)) != 0 {
		t.Fatal("remote approval wrote a decision")
	}

	// The same decision from loopback is accepted.
	req = httptest.NewRequest(http.MethodPost, "/r/"+created.ID+"/decision", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "127.0.0.1:4567"
	rec = httptest.NewRecorder()
	ts.srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("loopback handler status = %d", rec.Code)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateApproved {
		t.Fatalf("loopback state = %s", st.State)
	}
}

func TestInlineStylesUseCSPHash(t *testing.T) {
	ts := newTestServer(t)

	status, html, headers := ts.get(t, "/")
	if status != http.StatusOK {
		t.Fatalf("GET / = %d", status)
	}
	if strings.Contains(html, `rel="stylesheet"`) {
		t.Fatal("desktop page still references an external stylesheet")
	}
	if !strings.Contains(html, "<style>") {
		t.Fatal("desktop page has no inline style")
	}
	style := styleContents(t, html)
	if strings.Contains(style, "</style>") {
		t.Fatal("embedded desktop CSS contains </style>")
	}
	if got := cspStyleHash([]byte(style)); got != stylesHash {
		t.Fatalf("desktop inline hash = %s, want %s", got, stylesHash)
	}
	header := headers.Get("Content-Security-Policy")
	want := "style-src 'self' 'sha256-" + stylesHash + "'"
	if !strings.Contains(header, want) {
		t.Fatalf("desktop CSP header %q missing %q", header, want)
	}
	if !strings.Contains(metaCSP(t, html), "sha256-"+stylesHash) {
		t.Fatal("desktop meta CSP missing the inline style hash")
	}

	status, mobileHTML, mobileHeaders := ts.get(t, "/m")
	if status != http.StatusOK || !strings.Contains(mobileHTML, "Inbox") {
		t.Fatalf("GET /m = %d", status)
	}
	if strings.Contains(mobileHTML, `rel="stylesheet"`) {
		t.Fatal("mobile page still references an external stylesheet")
	}
	mobileStyle := styleContents(t, mobileHTML)
	if got := cspStyleHash([]byte(mobileStyle)); got != mobileHash {
		t.Fatalf("mobile inline hash = %s, want %s", got, mobileHash)
	}
	mobileHeader := mobileHeaders.Get("Content-Security-Policy")
	if !strings.Contains(mobileHeader, "style-src 'self' 'sha256-"+mobileHash+"'") {
		t.Fatalf("mobile CSP header = %q", mobileHeader)
	}
	if mobileHeader == header {
		t.Fatal("mobile page reused the desktop CSP header")
	}
	if !strings.Contains(metaCSP(t, mobileHTML), "sha256-"+mobileHash) {
		t.Fatal("mobile meta CSP missing the inline style hash")
	}

	// The compatibility routes still serve the same bytes as text/css.
	res, err := http.Get(ts.base + "/styles.css")
	if err != nil {
		t.Fatalf("GET /styles.css: %v", err)
	}
	defer res.Body.Close()
	css, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/css; charset=utf-8" {
		t.Fatalf("GET /styles.css status=%d content-type=%q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if string(css) != string(stylesCSS) {
		t.Fatal("/styles.css does not serve the embedded stylesheet bytes")
	}
}

var metaCSPPattern = regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]*)">`)

func metaCSP(t *testing.T, doc string) string {
	t.Helper()
	m := metaCSPPattern.FindStringSubmatch(doc)
	if m == nil {
		t.Fatal("no meta CSP")
	}
	return html.UnescapeString(m[1])
}

func styleContents(t *testing.T, html string) string {
	t.Helper()
	start := strings.Index(html, "<style>")
	if start < 0 {
		t.Fatal("no <style> element")
	}
	rest := html[start+len("<style>"):]
	end := strings.Index(rest, "</style>")
	if end < 0 {
		t.Fatal("unclosed <style> element")
	}
	return rest[:end]
}

func TestPagesRender(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-pages", nil)

	for _, path := range []string{"/", "/audit", "/m", "/m/audit", "/styles.css", "/mobile.css"} {
		status, _, _ := ts.get(t, path)
		if status != http.StatusOK {
			t.Errorf("GET %s = %d", path, status)
		}
	}

	status, html, _ := ts.get(t, "/")
	if status != http.StatusOK || !strings.Contains(html, created.ID) {
		t.Fatalf("inbox missing %s", created.ID)
	}
	status, html, _ = ts.get(t, "/audit")
	if status != http.StatusOK || !strings.Contains(html, "chain verified") || !strings.Contains(html, created.ID) {
		t.Fatal("audit page missing records")
	}
	status, _, _ = ts.get(t, "/r/GH-99999")
	if status != http.StatusNotFound {
		t.Fatalf("missing request status = %d", status)
	}
}

func TestFaviconServed(t *testing.T) {
	ts := newTestServer(t)

	status, body, header := ts.get(t, "/favicon.svg")
	if status != http.StatusOK {
		t.Fatalf("GET /favicon.svg = %d", status)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "image/svg+xml") {
		t.Fatalf("favicon Content-Type = %q", ct)
	}
	if !strings.Contains(body, "<svg") {
		t.Fatalf("favicon body missing <svg: %q", body)
	}

	for _, path := range []string{"/", "/m"} {
		status, html, _ := ts.get(t, path)
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d", path, status)
		}
		if !strings.Contains(html, `rel="icon"`) || !strings.Contains(html, "/favicon.svg") {
			t.Fatalf("%s HTML missing favicon link", path)
		}
	}

	// Remote unauthenticated clients must reach the icon for the login page.
	prod := newProdTestServer(t)
	status, svg, header := remoteGet(t, prod, "/favicon.ico", "")
	if status != http.StatusOK {
		t.Fatalf("remote GET /favicon.ico = %d", status)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "image/svg+xml") {
		t.Fatalf("remote favicon Content-Type = %q", ct)
	}
	if !strings.Contains(svg, "<svg") {
		t.Fatal("remote favicon body missing <svg")
	}
}

func TestInboxWatchesInsteadOfReloading(t *testing.T) {
	ts := newTestServer(t)
	// Nothing is running yet; a request is merely waiting for a decision.
	created := ts.create(t, "ses-inbox-refresh", nil)

	for _, path := range []string{"/", "/?f=needs_you"} {
		status, html, headers := ts.get(t, path)
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d", path, status)
		}
		for _, want := range []string{
			`id="gh-inbox"`,
			`data-version-url="/inbox/version"`,
			`data-total="1"`,
			`src="/inbox.js"`,
			// The scriptless fallback keeps old behaviour without a browser
			// that can poll.
			`<noscript><meta http-equiv="refresh" content="5"></noscript>`,
		} {
			if !strings.Contains(html, want) {
				t.Fatalf("GET %s missing %q:\n%s", path, want, html)
			}
		}
		if !strings.Contains(html, `data-updated="`) || strings.Contains(html, `data-updated="0"`) {
			t.Fatalf("GET %s has no inbox version baseline:\n%s", path, html)
		}
		// The watcher baseline must not leak the ids of filtered-out rows.
		if strings.Contains(html, `data-newest=`) {
			t.Fatalf("GET %s embeds request ids in the watcher baseline:\n%s", path, html)
		}
		// Only the <noscript> fallback may navigate on a timer; the visible
		// page must stay put until the inbox actually changes.
		if n := strings.Count(html, `http-equiv="refresh"`); n != 1 {
			t.Fatalf("GET %s has %d meta refreshes, want only the noscript fallback:\n%s", path, n, html)
		}
		csp := headers.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "connect-src 'self'") {
			t.Fatalf("GET %s CSP does not allow the inbox watcher: %q", path, csp)
		}
	}

	// A running request must not sneak in the layout's 5s fallback refresh.
	st := *ts.store.Status(created.ID)
	st.State = core.StateRunning
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	_, runningHTML, _ := ts.get(t, "/")
	if n := strings.Count(runningHTML, `http-equiv="refresh"`); n != 1 {
		t.Fatalf("running inbox has %d meta refreshes, want only the noscript fallback:\n%s", n, runningHTML)
	}

	// Mobile keeps the server-rendered meta refresh, slower than before, and
	// must not pull in the desktop script.
	status, mobile, mobileHeaders := ts.get(t, "/m")
	if status != http.StatusOK {
		t.Fatalf("GET /m = %d", status)
	}
	if !strings.Contains(mobile, `http-equiv="refresh" content="15"`) {
		t.Fatal("mobile inbox does not auto-refresh")
	}
	if strings.Contains(mobile, "/inbox.js") {
		t.Fatal("mobile inbox references the desktop watcher")
	}
	if csp := mobileHeaders.Get("Content-Security-Policy"); strings.Contains(csp, "script-src") {
		t.Fatalf("mobile inbox opted into scripts: %q", csp)
	}
}

func TestInboxScriptServed(t *testing.T) {
	ts := newTestServer(t)

	status, js, header := ts.get(t, "/inbox.js")
	if status != http.StatusOK {
		t.Fatalf("GET /inbox.js = %d", status)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
		t.Fatalf("inbox.js Content-Type = %q", ct)
	}
	for _, want := range []string{"gh-inbox", "data-version-url", "data-ts"} {
		if !strings.Contains(js, want) {
			t.Fatalf("inbox.js missing %q", want)
		}
	}
}

func TestInboxVersionReportsNewInboxItems(t *testing.T) {
	ts := newTestServer(t)

	read := func() (int, string, struct {
		Total   int    `json:"total"`
		Newest  string `json:"newest"`
		Updated int64  `json:"updated"`
	}) {
		var v struct {
			Total   int    `json:"total"`
			Newest  string `json:"newest"`
			Updated int64  `json:"updated"`
		}
		status, body, header := ts.get(t, "/inbox/version")
		if status != http.StatusOK {
			t.Fatalf("GET /inbox/version = %d", status)
		}
		if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("version Content-Type = %q", ct)
		}
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatalf("version JSON: %v\n%s", err, body)
		}
		return status, body, v
	}

	_, _, empty := read()
	if empty.Total != 0 || empty.Newest != "" || empty.Updated != 0 {
		t.Fatalf("empty version = %+v", empty)
	}

	first := ts.create(t, "ses-version-one", nil)
	_, _, one := read()
	if one.Total != 1 || one.Newest != first.ID {
		t.Fatalf("version after first = %+v, want total 1 newest %s", one, first.ID)
	}
	if one.Updated == 0 {
		t.Fatalf("version updated = 0, want the request's change time")
	}

	second := ts.create(t, "ses-version-two", nil)
	_, body, two := read()
	if two.Total != 2 {
		t.Fatalf("version after second = %+v, body %s", two, body)
	}
	if two.Newest != first.ID && two.Newest != second.ID {
		t.Fatalf("version newest = %q, want one of the filed requests", two.Newest)
	}

	// A state flip on an existing request must move Updated even though the
	// total and newest id stay the same; that is how the inbox watcher
	// notices a queued request starting without a new request arriving.
	before := two.Updated
	st := *ts.store.Status(first.ID)
	st.State = core.StateRunning
	st.Updated = before + 1000
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	_, _, flipped := read()
	if flipped.Total != two.Total || flipped.Newest != two.Newest {
		t.Fatalf("state flip changed total/newest: %+v -> %+v", two, flipped)
	}
	if flipped.Updated <= before {
		t.Fatalf("state flip did not move updated: %d -> %d", before, flipped.Updated)
	}

	res, _ := ts.postForm(t, "/inbox/version", url.Values{})
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /inbox/version = %d", res.StatusCode)
	}
	if allow := res.Header.Get("Allow"); allow != http.MethodGet {
		t.Fatalf("POST /inbox/version Allow = %q", allow)
	}
}

func TestResultPageWatchesInbox(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-result-watch", nil)
	st := *ts.store.Status(created.ID)
	st.State = core.StateSucceeded
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}

	status, html, header := ts.get(t, "/r/"+created.ID)
	if status != http.StatusOK {
		t.Fatalf("GET result page = %d", status)
	}
	for _, want := range []string{
		`id="gh-watch"`,
		`data-version-url="/inbox/version"`,
		`data-newest="` + created.ID + `"`,
		`data-total="1"`,
		`data-seconds="6"`,
		`src="/watch.js"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("result page missing %q:\n%s", want, html)
		}
	}
	if strings.Contains(html, `http-equiv="refresh"`) {
		t.Fatal("result page still has a meta refresh that would reset the watcher")
	}
	csp := header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "connect-src 'self'") {
		t.Fatalf("result page CSP does not allow the watcher: %q", csp)
	}

	status, js, jsHeader := ts.get(t, "/watch.js")
	if status != http.StatusOK {
		t.Fatalf("GET /watch.js = %d", status)
	}
	if ct := jsHeader.Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
		t.Fatalf("watch.js Content-Type = %q", ct)
	}
	if !strings.Contains(js, "gh-watch") {
		t.Fatal("watch.js does not target the result-page watcher element")
	}

	// A new request is what the watcher sees on its next poll.
	ts.create(t, "ses-result-watch-next", nil)
	_, body, _ := ts.get(t, "/inbox/version")
	var version struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal([]byte(body), &version); err != nil {
		t.Fatalf("version JSON: %v", err)
	}
	if version.Total != 2 {
		t.Fatalf("version total after a new request = %d, want 2", version.Total)
	}
}

func TestOpenDetailDoesNotWatchInbox(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-no-watch", nil)

	// An undecided request has no live output and must stay script-free.
	st := *ts.store.Status(created.ID)
	st.State = core.StateNeedsYou
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	status, html, header := ts.get(t, "/r/"+created.ID)
	if status != http.StatusOK {
		t.Fatalf("GET needs_you detail = %d", status)
	}
	if strings.Contains(html, `id="gh-watch"`) || strings.Contains(html, `src="/watch.js"`) {
		t.Fatal("needs_you detail armed the inbox watcher")
	}
	if csp := header.Get("Content-Security-Policy"); strings.Contains(csp, "script-src") {
		t.Fatalf("needs_you detail opted into scripts: %q", csp)
	}

	// Approved and running pages use detail.js for live status but must not
	// arm the result-page inbox watcher.
	for _, state := range []core.State{core.StateApproved, core.StateRunning} {
		st := *ts.store.Status(created.ID)
		st.State = state
		if err := ts.store.SaveStatus(st); err != nil {
			t.Fatal(err)
		}
		status, html, header := ts.get(t, "/r/"+created.ID)
		if status != http.StatusOK {
			t.Fatalf("GET %s detail = %d", state, status)
		}
		if strings.Contains(html, `id="gh-watch"`) || strings.Contains(html, `src="/watch.js"`) {
			t.Fatalf("%s detail armed the inbox watcher", state)
		}
		if !strings.Contains(html, `id="gh-detail"`) || !strings.Contains(html, `src="/detail.js"`) {
			t.Fatalf("%s detail did not arm the live detail script", state)
		}
		if csp := header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
			t.Fatalf("%s detail CSP does not allow the live script: %q", state, csp)
		}
	}
}

func TestInboxDefaultsToNeedsYou(t *testing.T) {
	ts := newTestServer(t)
	waiting := ts.create(t, "ses-waiting", nil)
	finished := ts.create(t, "ses-finished", nil)

	st := *ts.store.Status(finished.ID)
	st.State = core.StateSucceeded
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/", "/m"} {
		_, html, _ := ts.get(t, path)
		if !strings.Contains(html, waiting.ID) {
			t.Fatalf("GET %s hides the needs-you request", path)
		}
		if strings.Contains(html, finished.ID) {
			t.Fatalf("GET %s shows a finished request by default", path)
		}
	}

	status, html, _ := ts.get(t, "/?f=all")
	if status != http.StatusOK || !strings.Contains(html, finished.ID) {
		t.Fatalf("GET /?f=all does not show every request")
	}
}

func TestApproveAgentRetrieval(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-retrieve", map[string]any{
		"steps": []any{map[string]any{
			"name": "ask", "run": []string{"/bin/echo", "hi"}, "timeout": "10s",
			"retrieve_output": true,
		}},
	})
	st := *ts.store.Status(created.ID)
	exit := 0
	st.Steps = []core.StepResult{{Index: 0, State: core.StepOK, Exit: &exit, Tail: "hello from the step"}}
	st.State = core.StateSucceeded
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}

	_, html, _ := ts.get(t, "/r/"+created.ID)
	if !strings.Contains(html, "Approve agent retrieval") {
		t.Fatal("desktop detail has no retrieval button")
	}
	_, mobileHTML, _ := ts.get(t, "/m/r/"+created.ID)
	if !strings.Contains(mobileHTML, "Approve agent retrieval") {
		t.Fatal("mobile detail has no retrieval button")
	}

	token := csrfFrom(t, html)
	res, _ := ts.postForm(t, "/r/"+created.ID+"/retrieve", url.Values{
		"csrf": {token},
		"step": {"0"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("retrieve status = %d", res.StatusCode)
	}

	ps, ok := ts.store.PublicStatus(created.ID, ts.store.IssueToken("ses-retrieve"))
	if !ok || len(ps.Steps) != 1 {
		t.Fatalf("public status = %+v", ps)
	}
	if ps.Steps[0].Tail != "hello from the step" || !ps.Steps[0].RetrieveApproved {
		t.Fatalf("agent did not get the approved tail: %+v", ps.Steps[0])
	}

	_, html, _ = ts.get(t, "/r/"+created.ID)
	if strings.Contains(html, "Approve agent retrieval") {
		t.Fatal("retrieval button still shown after approval")
	}
	if !strings.Contains(html, "agent retrieval approved") {
		t.Fatal("approval state is not shown")
	}
}

func TestOutputAwaitArmsOneWindow(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-output", map[string]any{
		"steps": []any{map[string]any{
			"name": "ask", "run": []string{"/bin/echo", "hi"}, "timeout": "10s",
			"retrieve_output": true,
		}},
	})
	token := ts.store.IssueToken("ses-output")

	// Nothing to wait for while the request is still open.
	reply := ts.rpc(t, map[string]any{"op": "output.await", "id": created.ID, "token": token})
	if _, ok := reply["outputWaitUntil"]; ok {
		t.Fatalf("armed a window before the request was terminal: %v", reply)
	}

	st := *ts.store.Status(created.ID)
	exit := 0
	st.Steps = []core.StepResult{{Index: 0, State: core.StepOK, Exit: &exit, Tail: "hello from the step"}}
	st.State = core.StateSucceeded
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}

	reply = ts.rpc(t, map[string]any{"op": "output.await", "id": created.ID, "token": token})
	until, ok := reply["outputWaitUntil"].(int64)
	if !ok || until <= time.Now().UnixMilli() {
		t.Fatalf("output.await did not arm a window: %v", reply)
	}

	// A second await refreshes presence but never extends the window.
	reply = ts.rpc(t, map[string]any{"op": "output.await", "id": created.ID, "token": token})
	if got, _ := reply["outputWaitUntil"].(int64); got != until {
		t.Fatalf("window extended: %d -> %d", until, got)
	}

	// A plain status poll reports the window so the CLI can keep the presence
	// lease alive, and the detail page renders the countdown with a hashed
	// per-request style rule.
	reply = ts.rpc(t, map[string]any{"op": "status", "id": created.ID, "token": token})
	if got, _ := reply["outputWaitUntil"].(int64); got != until {
		t.Fatalf("status did not report the window: %v", reply)
	}
	_, html, headers := ts.get(t, "/r/"+created.ID)
	if !strings.Contains(html, "gh-countdown") || !strings.Contains(html, "agent is waiting for this approval") {
		t.Fatal("detail page has no retrieval countdown")
	}
	if !strings.Contains(html, ".gh-countdown .gh-countdown-fill{animation:gh-countdown 60s linear forwards;animation-delay:-") {
		t.Fatalf("detail page is missing the per-request animation rule:\n%s", html)
	}
	if csp := headers.Get("Content-Security-Policy"); strings.Count(csp, "sha256-") != 2 {
		t.Fatalf("dynamic style hash is not in the CSP: %q", csp)
	}
	_, mobileHTML, mobileHeaders := ts.get(t, "/m/r/"+created.ID)
	if !strings.Contains(mobileHTML, "gh-countdown") {
		t.Fatal("mobile detail has no retrieval countdown")
	}
	if csp := mobileHeaders.Get("Content-Security-Policy"); strings.Count(csp, "sha256-") != 2 {
		t.Fatalf("mobile dynamic style hash is not in the CSP: %q", csp)
	}

	// Approving retrieval ends the wait.
	if ok, msg := ts.store.ApproveRetrieval(created.ID, 0, "tester"); !ok {
		t.Fatalf("ApproveRetrieval: %s", msg)
	}
	reply = ts.rpc(t, map[string]any{"op": "output.await", "id": created.ID, "token": token})
	if _, ok := reply["outputWaitUntil"]; ok {
		t.Fatalf("window survived the approval: %v", reply)
	}
}

func TestOutputWaitPresenceExpires(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-presence", nil)
	st := *ts.store.Status(created.ID)
	exit := 1
	st.Steps = []core.StepResult{{Index: 0, State: core.StepFailed, Exit: &exit, Tail: "boom"}}
	st.State = core.StateFailed
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	token := ts.store.IssueToken("ses-presence")
	ts.rpc(t, map[string]any{"op": "output.await", "id": created.ID, "token": token})

	// No poll for longer than the presence lease: the countdown is gone.
	ts.srv.outputWaits.mu.Lock()
	ts.srv.outputWaits.entries[created.ID].lastSeen = time.Now().Add(-outputWaitPresence - time.Second)
	ts.srv.outputWaits.mu.Unlock()
	if _, live := ts.srv.outputWaits.window(created.ID); live {
		t.Fatal("window outlived the waiting CLI")
	}
	reply := ts.rpc(t, map[string]any{"op": "status", "id": created.ID, "token": token})
	if _, ok := reply["outputWaitUntil"]; ok {
		t.Fatalf("status revived a stale window: %v", reply)
	}
}

func (ts *testServer) rpc(t *testing.T, msg map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	reply, ok := ts.srv.rpc(raw).(map[string]any)
	if !ok {
		t.Fatalf("rpc %s returned %T", raw, ts.srv.rpc(raw))
	}
	return reply
}

func TestRetrievalButtonFollowsPolicy(t *testing.T) {
	ts := newTestServer(t)
	// Successful step, no runbook request: no button.
	ordinary := ts.create(t, "ses-ordinary", nil)
	st := *ts.store.Status(ordinary.ID)
	exit := 0
	st.Steps = []core.StepResult{{Index: 0, State: core.StepOK, Exit: &exit, Tail: "secret"}}
	st.State = core.StateSucceeded
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	_, html, _ := ts.get(t, "/r/"+ordinary.ID)
	if strings.Contains(html, "Approve agent retrieval") {
		t.Fatal("successful unrequested step offered retrieval")
	}

	// Failed step, no runbook request: the button is available.
	failed := ts.create(t, "ses-failed", nil)
	st = *ts.store.Status(failed.ID)
	exit1 := 1
	st.Steps = []core.StepResult{{Index: 0, State: core.StepFailed, Exit: &exit1, Tail: "boom"}}
	st.State = core.StateFailed
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	_, html, _ = ts.get(t, "/r/"+failed.ID)
	if !strings.Contains(html, "Approve agent retrieval") {
		t.Fatal("failed step did not offer retrieval")
	}
}

func TestReplyFormsCarryCSRF(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-reply", nil)
	_, html, _ := ts.get(t, "/r/"+created.ID)
	token := csrfFrom(t, html)

	res, _ := ts.postForm(t, "/r/"+created.ID+"/decision", url.Values{
		"verb": {"needs-info"},
		"note": {"first question"},
		"csrf": {token},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("needs-info status = %d", res.StatusCode)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsInfo {
		t.Fatalf("state = %s", st.State)
	}

	_, desktop, _ := ts.get(t, "/r/"+created.ID)
	if got := len(csrfPattern.FindAllString(desktop, -1)); got != 2 {
		t.Fatalf("desktop CSRF fields = %d, want 2", got)
	}
	_, reply, _ := ts.get(t, "/m/r/"+created.ID+"/reply")
	if got := csrfFrom(t, reply); got != token {
		t.Fatalf("mobile reply token = %q", got)
	}
}

func nonLoopbackIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			return ip.String()
		}
	}
	return ""
}

func TestDenialCaptureAndGet(t *testing.T) {
	ts := newTestServer(t)
	socket := ts.srv.SocketPath()
	hello := rpcAt(t, socket, map[string]any{"op": "hello", "session": "ses-denial"})
	token, _ := hello["token"].(string)

	captured := rpcAt(t, socket, map[string]any{
		"op":         "denial",
		"token":      token,
		"provenance": provenance(ts.dir, "ses-denial"),
		"denial":     map[string]any{"detail": "blocked by nono"},
	})
	if captured["ok"] != true {
		t.Fatalf("denial: %#v", captured)
	}
	id, _ := captured["id"].(string)
	if !denialPattern.MatchString(id) {
		t.Fatalf("denial id = %q", id)
	}
	path := filepath.Join(ts.store.Paths().Denials, id+".json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("denial file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("denial file mode = %o", info.Mode().Perm())
	}

	got := rpcAt(t, socket, map[string]any{"op": "denial.get", "id": id})
	if got["ok"] != true {
		t.Fatalf("denial.get: %#v", got)
	}
	denial, _ := got["denial"].(map[string]any)
	if denial["detail"] != "blocked by nono" {
		t.Fatalf("denial detail = %#v", got["denial"])
	}

	// The same token is bound to a session; a stranger cannot capture.
	other := rpcAt(t, socket, map[string]any{"op": "hello", "session": "ses-other"})
	refused := rpcAt(t, socket, map[string]any{
		"op":         "denial",
		"token":      other["token"],
		"provenance": provenance(ts.dir, "ses-denial"),
		"denial":     map[string]any{},
	})
	if refused["ok"] != false {
		t.Fatalf("cross-session denial should fail: %#v", refused)
	}
}

func TestRateLimiterPerSession(t *testing.T) {
	s := New(nil, Config{})
	for i := 0; i < 20; i++ {
		if s.rateLimited("ses-a") {
			t.Fatalf("hit %d unexpectedly limited", i+1)
		}
	}
	if !s.rateLimited("ses-a") {
		t.Fatal("21st request should be limited")
	}
	if s.rateLimited("ses-b") {
		t.Fatal("a different session has its own budget")
	}
}

type fakeVerifier struct {
	finishes      int
	registrations int
}

func (f *fakeVerifier) BeginRegistration(origin string, user *passkeyUser) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	return &protocol.CredentialCreation{Response: protocol.PublicKeyCredentialCreationOptions{
		RelyingParty: protocol.RelyingPartyEntity{
			ID:               "localhost",
			CredentialEntity: protocol.CredentialEntity{Name: "gatehouse"},
		},
		User: protocol.UserEntity{
			CredentialEntity: protocol.CredentialEntity{Name: user.name},
			DisplayName:      user.displayName,
			ID:               protocol.URLEncodedBase64(user.id),
		},
		Challenge: protocol.URLEncodedBase64("0123456789abcdef"),
	}}, &webauthn.SessionData{UserID: user.id}, nil
}

func (f *fakeVerifier) FinishRegistration(origin string, user *passkeyUser, session webauthn.SessionData, r *http.Request) (*webauthn.Credential, error) {
	f.registrations++
	return &webauthn.Credential{
		ID:    []byte("test-credential"),
		Flags: webauthn.CredentialFlags{UserPresent: true, UserVerified: true},
	}, nil
}

func (f *fakeVerifier) BeginLogin(origin string, user *passkeyUser) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	return &protocol.CredentialAssertion{Response: protocol.PublicKeyCredentialRequestOptions{
		Challenge:      protocol.URLEncodedBase64("0123456789abcdef"),
		RelyingPartyID: "localhost",
	}}, &webauthn.SessionData{UserID: user.id}, nil
}

func (f *fakeVerifier) FinishLogin(origin string, user *passkeyUser, session webauthn.SessionData, r *http.Request) (*webauthn.Credential, error) {
	f.finishes++
	return &webauthn.Credential{
		ID:    []byte("test-credential"),
		Flags: webauthn.CredentialFlags{UserPresent: true, UserVerified: true},
	}, nil
}

func installTestPasskey(t *testing.T, ts *testServer) {
	t.Helper()
	err := ts.srv.savePasskey(&passkeyRecord{
		UserID:     []byte("gatehouse:tester"),
		Credential: webauthn.Credential{ID: []byte("test-credential")},
	})
	if err != nil {
		t.Fatalf("save passkey: %v", err)
	}
}

var ceremonyPattern = regexp.MustCompile(`data-ceremony="([^"]+)"`)

func startDangerousConfirm(t *testing.T, ts *testServer, id, token string) string {
	t.Helper()
	res, body := ts.postFormHost(t, "/r/"+id+"/confirm", ts.host, url.Values{
		"verb": {"approve-scoped"},
		"csrf": {token},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("dangerous confirm status = %d, want 200\n%s", res.StatusCode, body)
	}
	m := ceremonyPattern.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("confirm page has no ceremony: %s", body)
	}
	return m[1]
}

func TestProductionSafeApprovalWorksRemotely(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-remote-safe", nil)
	session := loginRemoteSession(t, ts, testPassphrase)

	status, detail, _ := remoteGet(t, ts, "/r/"+created.ID, session)
	if status != http.StatusOK {
		t.Fatalf("remote detail = %d", status)
	}
	csrf := csrfFrom(t, detail)

	// Safe sandboxed execution from a remote session uses the passphrase proof
	// page; a plain click (or the session alone) never executes.
	status, page, _ := remotePost(t, ts, "/r/"+created.ID+"/confirm", session, url.Values{
		"verb": {"approve-scoped"}, "csrf": {csrf},
	})
	if status != http.StatusOK {
		t.Fatalf("remote safe confirm = %d\n%s", status, page)
	}
	token := hiddenValue(t, page, "token")
	status, _, _ = remotePost(t, ts, "/r/"+created.ID+"/passphrase", session, url.Values{
		"csrf": {csrf}, "token": {token}, "passphrase": {testPassphrase},
	})
	if status != http.StatusSeeOther {
		t.Fatalf("remote safe proof = %d", status)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateApproved {
		t.Fatalf("remote safe state = %s, want approved", st.State)
	}
}

func TestProductionDangerousConfirmFailsClosed(t *testing.T) {
	ts := newProdTestServer(t)
	created := ts.create(t, "ses-prod", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token := csrfFrom(t, detail)
	form := url.Values{"verb": {"approve-scoped"}, "local_confirm": {"on"}, "csrf": {token}}

	// A non-localhost origin cannot start WebAuthn; it gets a localhost link.
	res, body := ts.postFormHost(t, "/r/"+created.ID+"/confirm", "", form)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Open this on localhost") {
		t.Fatalf("non-localhost confirm status=%d body=%s", res.StatusCode, body)
	}
	if len(decisionFiles(t, ts.store, created.ID)) != 0 {
		t.Fatal("non-localhost confirm wrote a decision")
	}

	// localhost is the right origin, but neither a touch key nor a passkey
	// exists yet; the enumeration instructions are the primary action.
	res, body = ts.postFormHost(t, "/r/"+created.ID+"/confirm", ts.host, form)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "gatehouse-touch&#39; enroll") {
		t.Fatalf("no-key confirm status=%d body=%s", res.StatusCode, body)
	}
	if len(decisionFiles(t, ts.store, created.ID)) != 0 {
		t.Fatal("unproven confirm wrote a decision")
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("state = %s, want needs_you", st.State)
	}
}

func TestPasskeyCeremonyProofFlow(t *testing.T) {
	ts := newProdTestServer(t)
	installTestPasskey(t, ts)
	info, err := os.Stat(ts.store.Paths().Passkey)
	if err != nil {
		t.Fatalf("passkey file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("passkey mode = %o, want 600", info.Mode().Perm())
	}
	fake := &fakeVerifier{}
	ts.srv.verifier = fake

	created := ts.create(t, "ses-proof", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token := csrfFrom(t, detail)
	ceremony := startDangerousConfirm(t, ts, created.ID, token)

	beginPath := "/r/" + created.ID + "/confirm/begin"
	finishPath := "/r/" + created.ID + "/confirm/finish"

	// CSRF is required on both JSON endpoints.
	if status, _ := ts.postJSONHost(t, beginPath, ts.host, "{}", map[string]string{"X-Gatehouse-Ceremony": ceremony}); status != http.StatusForbidden {
		t.Fatalf("begin without CSRF = %d, want 403", status)
	}
	if status, _ := ts.postJSONHost(t, beginPath, ts.host, "{}", map[string]string{
		"X-Gatehouse-CSRF":     token,
		"X-Gatehouse-Ceremony": ceremony,
	}); status != http.StatusOK {
		t.Fatalf("begin with CSRF = %d, want 200", status)
	}
	if status, _ := ts.postJSONHost(t, finishPath, ts.host, `{"id":"fake"}`, map[string]string{
		"X-Gatehouse-Ceremony": ceremony,
	}); status != http.StatusForbidden {
		t.Fatalf("finish without CSRF = %d, want 403", status)
	}

	// WebAuthn itself never runs on a non-localhost origin.
	if status, _ := ts.postJSONHost(t, beginPath, "127.0.0.1", "{}", map[string]string{
		"X-Gatehouse-CSRF":     token,
		"X-Gatehouse-Ceremony": ceremony,
	}); status != http.StatusForbidden {
		t.Fatalf("non-localhost begin = %d, want 403", status)
	}

	status, body := ts.postJSONHost(t, finishPath, ts.host, `{"id":"fake"}`, map[string]string{
		"X-Gatehouse-CSRF":     token,
		"X-Gatehouse-Ceremony": ceremony,
	})
	if status != http.StatusOK || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("finish = %d %s", status, body)
	}
	if fake.finishes != 1 {
		t.Fatalf("verifier finishes = %d, want 1", fake.finishes)
	}
	st := ts.store.Status(created.ID)
	if st.State != core.StateApproved || st.Decision == nil ||
		st.Decision.Ceremony != core.CeremonyTouchID || !st.Decision.ProofVerified {
		t.Fatalf("approved state = %+v decision = %+v", st.State, st.Decision)
	}

	// The ceremony is single-use.
	if status, _ := ts.postJSONHost(t, finishPath, ts.host, `{"id":"fake"}`, map[string]string{
		"X-Gatehouse-CSRF":     token,
		"X-Gatehouse-Ceremony": ceremony,
	}); status != http.StatusBadRequest {
		t.Fatalf("replayed finish = %d, want 400", status)
	}
}

func TestCeremonyExpiryAndBinding(t *testing.T) {
	ts := newProdTestServer(t)
	installTestPasskey(t, ts)
	ts.srv.verifier = &fakeVerifier{}
	created := ts.create(t, "ses-binding", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token := csrfFrom(t, detail)

	// Expired ceremony is refused and removed.
	expired := startDangerousConfirm(t, ts, created.ID, token)
	ts.srv.ceremonyMu.Lock()
	ts.srv.ceremonies[expired].ExpiresAt = time.Now().Add(-time.Second)
	ts.srv.ceremonyMu.Unlock()
	if status, _ := ts.postJSONHost(t, "/r/"+created.ID+"/confirm/begin", ts.host, "{}", map[string]string{
		"X-Gatehouse-CSRF":     token,
		"X-Gatehouse-Ceremony": expired,
	}); status != http.StatusBadRequest {
		t.Fatalf("expired begin = %d, want 400", status)
	}

	// A proof bound to one invocation cannot authorize another.
	tampered := startDangerousConfirm(t, ts, created.ID, token)
	ts.srv.ceremonyMu.Lock()
	ts.srv.ceremonies[tampered].InvocationSha = strings.Repeat("0", 64)
	ts.srv.ceremonyMu.Unlock()
	if status, _ := ts.postJSONHost(t, "/r/"+created.ID+"/confirm/begin", ts.host, "{}", map[string]string{
		"X-Gatehouse-CSRF":     token,
		"X-Gatehouse-Ceremony": tampered,
	}); status != http.StatusOK {
		t.Fatalf("tampered begin = %d, want 200", status)
	}
	if status, _ := ts.postJSONHost(t, "/r/"+created.ID+"/confirm/finish", ts.host, `{"id":"fake"}`, map[string]string{
		"X-Gatehouse-CSRF":     token,
		"X-Gatehouse-Ceremony": tampered,
	}); status != http.StatusConflict {
		t.Fatalf("tampered finish = %d, want 409", status)
	}
	if ts.store.Status(created.ID).State != core.StateNeedsYou {
		t.Fatal("tampered ceremony changed the request")
	}
}

func TestPasskeySetupPageAndCSRF(t *testing.T) {
	ts := newProdTestServer(t)
	wa, err := ts.srv.webauthnFor(ts.srv.localhostOrigin())
	if err != nil {
		t.Fatalf("webauthn config: %v", err)
	}
	if wa.Config.RPID != "localhost" || len(wa.Config.RPOrigins) != 1 || wa.Config.RPOrigins[0] != ts.srv.localhostOrigin() {
		t.Fatalf("WebAuthn config = rpID %q origins %v", wa.Config.RPID, wa.Config.RPOrigins)
	}
	created := ts.create(t, "ses-setup", nil)
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token := csrfFrom(t, detail)

	rawCode, err := os.ReadFile(ts.store.Paths().SetupCode)
	if err != nil {
		t.Fatalf("setup code file: %v", err)
	}
	code := strings.TrimSpace(string(rawCode))
	if !validSetupCode(code) {
		t.Fatalf("setup code = %q", code)
	}

	status, body, _ := ts.getHost(t, "/setup/passkey", ts.host)
	if status != http.StatusOK || !strings.Contains(body, "Register a passkey") {
		t.Fatalf("setup page status=%d body=%s", status, body)
	}
	if !strings.Contains(body, "/setup.js") {
		t.Fatal("setup page does not load /setup.js")
	}
	if strings.Contains(body, code) {
		t.Fatal("setup code was rendered in the setup page")
	}
	if !strings.Contains(body, `id="gatehouse-setup-code"`) {
		t.Fatal("setup page has no setup-code input")
	}

	status, body, _ = ts.getHost(t, "/setup/passkey", "")
	if status != http.StatusOK || !strings.Contains(body, "Open this on localhost") {
		t.Fatalf("non-localhost setup status=%d body=%s", status, body)
	}

	if status, _ := ts.postJSONHost(t, "/setup/passkey/begin", ts.host, "{}", nil); status != http.StatusForbidden {
		t.Fatalf("setup begin without CSRF = %d, want 403", status)
	}
	if status, _ := ts.postJSONHost(t, "/setup/passkey/begin", ts.host, "{}", map[string]string{
		"X-Gatehouse-CSRF": token,
	}); status != http.StatusForbidden {
		t.Fatalf("setup begin without code = %d, want 403", status)
	}
	status, body = ts.postJSONHost(t, "/setup/passkey/begin", ts.host, "{}", map[string]string{
		"X-Gatehouse-CSRF":       token,
		"X-Gatehouse-Setup-Code": code,
	})
	if status != http.StatusOK || !strings.Contains(body, `"publicKey"`) {
		t.Fatalf("setup begin = %d %s", status, body)
	}
	if strings.Contains(body, code) {
		t.Fatal("setup code was returned in the begin JSON")
	}
	if status, _ := ts.postJSONHost(t, "/setup/passkey/finish", ts.host, "{}", nil); status != http.StatusForbidden {
		t.Fatalf("setup finish without CSRF = %d, want 403", status)
	}
}

func TestSetupEnrollmentCodeGate(t *testing.T) {
	ts := newProdTestServer(t)
	fake := &fakeVerifier{}
	ts.srv.verifier = fake

	codePath := ts.store.Paths().SetupCode
	info, err := os.Stat(codePath)
	if err != nil {
		t.Fatalf("setup code file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("setup code mode = %o, want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(codePath)
	if err != nil {
		t.Fatalf("read setup code: %v", err)
	}
	code := strings.TrimSpace(string(raw))
	if !validSetupCode(code) {
		t.Fatalf("setup code = %q", code)
	}

	created := ts.create(t, "ses-enroll", nil)
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)

	if status, _ := ts.postJSONHost(t, "/setup/passkey/begin", ts.host, "{}", map[string]string{
		"X-Gatehouse-CSRF": csrf,
	}); status != http.StatusForbidden {
		t.Fatalf("begin without setup code = %d, want 403", status)
	}
	if status, _ := ts.postJSONHost(t, "/setup/passkey/begin", ts.host, "{}", map[string]string{
		"X-Gatehouse-CSRF":       csrf,
		"X-Gatehouse-Setup-Code": strings.Repeat("0", 32),
	}); status != http.StatusForbidden {
		t.Fatalf("begin with wrong setup code = %d, want 403", status)
	}
	status, body := ts.postJSONHost(t, "/setup/passkey/begin", ts.host, "{}", map[string]string{
		"X-Gatehouse-CSRF":       csrf,
		"X-Gatehouse-Setup-Code": code,
	})
	if status != http.StatusOK {
		t.Fatalf("begin with correct setup code = %d %s", status, body)
	}
	if strings.Contains(body, code) {
		t.Fatal("setup code leaked into begin JSON")
	}
	var begun struct {
		Setup string `json:"setup"`
	}
	if err := json.Unmarshal([]byte(body), &begun); err != nil || begun.Setup == "" {
		t.Fatalf("begin JSON = %s (err %v)", body, err)
	}

	status, body = ts.postJSONHost(t, "/setup/passkey/finish", ts.host, `{"id":"fake"}`, map[string]string{
		"X-Gatehouse-CSRF":     csrf,
		"X-Gatehouse-Ceremony": begun.Setup,
	})
	if status != http.StatusOK {
		t.Fatalf("finish registration = %d %s", status, body)
	}
	if fake.registrations != 1 {
		t.Fatalf("registrations = %d, want 1", fake.registrations)
	}
	if _, err := os.Stat(codePath); !os.IsNotExist(err) {
		t.Fatalf("setup code still exists after registration: %v", err)
	}
	if _, ok := ts.srv.loadPasskey(); !ok {
		t.Fatal("registration did not persist a passkey")
	}

	// An existing passkey must not cause a setup code to be regenerated.
	if _, err := ts.srv.ensureSetupCode(); err != nil {
		t.Fatalf("ensureSetupCode with passkey: %v", err)
	}
	if _, err := os.Stat(codePath); !os.IsNotExist(err) {
		t.Fatalf("existing passkey regenerated a setup code: %v", err)
	}
}

func TestSetupCodeRegeneratesWhenMissing(t *testing.T) {
	ts := newProdTestServer(t)
	path := ts.store.Paths().SetupCode
	oldRaw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("setup code: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove setup code: %v", err)
	}
	var logs bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(oldLog)
	code, err := ts.srv.ensureSetupCode()
	if err != nil {
		t.Fatalf("ensureSetupCode: %v", err)
	}
	if !validSetupCode(code) || code == strings.TrimSpace(string(oldRaw)) {
		t.Fatalf("regenerated code = %q", code)
	}
	if strings.Contains(logs.String(), code) {
		t.Fatal("setup code was written to the log")
	}
	if !strings.Contains(logs.String(), path) {
		t.Fatalf("log did not mention the setup code path: %s", logs.String())
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("regenerated setup code file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("regenerated setup code mode = %o, want 600", info.Mode().Perm())
	}
}

func TestSetupCodeRateLimit(t *testing.T) {
	ts := newProdTestServer(t)
	created := ts.create(t, "ses-rate", nil)
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)

	for i := 0; i < setupCodeAttempts; i++ {
		if status, _ := ts.postJSONHost(t, "/setup/passkey/begin", ts.host, "{}", map[string]string{
			"X-Gatehouse-CSRF":       csrf,
			"X-Gatehouse-Setup-Code": strings.Repeat("0", 32),
		}); status != http.StatusForbidden {
			t.Fatalf("wrong code attempt %d = %d, want 403", i+1, status)
		}
	}
	raw, err := os.ReadFile(ts.store.Paths().SetupCode)
	if err != nil {
		t.Fatalf("setup code: %v", err)
	}
	if status, _ := ts.postJSONHost(t, "/setup/passkey/begin", ts.host, "{}", map[string]string{
		"X-Gatehouse-CSRF":       csrf,
		"X-Gatehouse-Setup-Code": strings.TrimSpace(string(raw)),
	}); status != http.StatusTooManyRequests {
		t.Fatalf("rate-limited begin = %d, want 429", status)
	}
}

func TestProofRequiresLoopbackPeer(t *testing.T) {
	ts := newProdTestServer(t)
	installTestPasskey(t, ts)
	created := ts.create(t, "ses-loopback", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token := csrfFrom(t, detail)

	// A mesh peer can spoof Host: localhost, but the socket peer is still
	// non-loopback, so registration and assertion are refused.
	req := httptest.NewRequest(http.MethodPost, "/setup/passkey/begin", strings.NewReader("{}"))
	req.Host = ts.host
	req.RemoteAddr = "203.0.113.9:4567"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gatehouse-CSRF", token)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ts.srv.newSession()})
	rec := httptest.NewRecorder()
	ts.srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("spoofed setup begin = %d, want 403", rec.Code)
	}

	ceremony := startDangerousConfirm(t, ts, created.ID, token)
	req = httptest.NewRequest(http.MethodPost, "/r/"+created.ID+"/confirm/begin", strings.NewReader("{}"))
	req.Host = ts.host
	req.RemoteAddr = "203.0.113.9:4567"
	req.Header.Set("X-Gatehouse-CSRF", token)
	req.Header.Set("X-Gatehouse-Ceremony", ceremony)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ts.srv.newSession()})
	rec = httptest.NewRecorder()
	ts.srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("spoofed confirm begin = %d, want 403", rec.Code)
	}
}

func TestDevModeBannerAndSetupDisabled(t *testing.T) {
	ts := newDevTestServer(t)
	status, body, _ := ts.get(t, "/")
	if status != http.StatusOK || !strings.Contains(body, "DEV MODE — human-presence proof disabled") {
		t.Fatalf("dev banner missing (status %d)", status)
	}
	status, body, _ = ts.getHost(t, "/setup/passkey", ts.host)
	if status != http.StatusOK || !strings.Contains(body, "disabled in dev mode") {
		t.Fatalf("dev setup status=%d body=%s", status, body)
	}
	if _, err := os.Stat(ts.store.Paths().SetupCode); !os.IsNotExist(err) {
		t.Fatalf("dev mode created a setup code: %v", err)
	}
}

func TestDualBindServesLoopback(t *testing.T) {
	host := nonLoopbackIPv4()
	if host == "" {
		t.Skip("no non-loopback IPv4 interface")
	}
	dir := t.TempDir()
	store, err := core.New(dir, "test")
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	srv := New(store, Config{
		Host:       host,
		Port:       0,
		User:       "tester",
		SocketPath: filepath.Join(dir, "ui.sock"),
		Dev:        true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Run(ctx) }()
	select {
	case <-srv.Ready():
	case err := <-errCh:
		cancel()
		t.Skipf("cannot bind non-loopback host %s here: %v", host, err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Skip("timed out binding non-loopback host")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(5 * time.Second):
			t.Errorf("dual-bind server did not stop")
		}
	})

	_, port, err := net.SplitHostPort(srv.Addr())
	if err != nil {
		t.Fatalf("Addr %q: %v", srv.Addr(), err)
	}
	loop := "http://127.0.0.1:" + port
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	for _, base := range []string{"http://" + srv.Addr(), loop} {
		res, err := noRedirect.Get(base + "/")
		if err != nil {
			if base == loop {
				t.Skipf("loopback listener unavailable: %v", err)
			}
			t.Fatalf("GET %s: %v", base, err)
		}
		_ = res.Body.Close()
		if base == loop {
			if res.StatusCode != http.StatusOK {
				t.Fatalf("GET %s = %d", base, res.StatusCode)
			}
		} else if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
			t.Fatalf("GET %s status=%d location=%q, want login redirect", base, res.StatusCode, res.Header.Get("Location"))
		}
	}

	created, err := store.Create(core.RequestInput{
		Doc:        runbook(map[string]any{"mode": "host"}),
		Provenance: provenance(dir, "ses-dual"),
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// The mesh listener requires remote authentication: an anonymous GET is
	// redirected to the login page. The loopback listener is unauthenticated.
	mesh := "http://" + srv.Addr()
	res, err := noRedirect.Get(mesh + "/r/" + created.ID)
	if err != nil {
		t.Fatalf("mesh GET: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		t.Fatalf("mesh anonymous GET status=%d location=%q, want login redirect", res.StatusCode, res.Header.Get("Location"))
	}

	res, err = http.Get(loop + "/r/" + created.ID)
	if err != nil {
		t.Fatalf("loopback GET: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	csrf := csrfFrom(t, string(body))

	client := noRedirect
	meshForm := url.Values{
		"verb":          {"approve-scoped"},
		"local_confirm": {"on"},
		"csrf":          {csrf},
	}.Encode()
	meshReq, err := http.NewRequest(http.MethodPost, mesh+"/r/"+created.ID+"/decision", strings.NewReader(meshForm))
	if err != nil {
		t.Fatalf("mesh decision request: %v", err)
	}
	meshReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	meshReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: srv.newSession()})
	refused, err := client.Do(meshReq)
	if err != nil {
		t.Fatalf("mesh decision: %v", err)
	}
	_ = refused.Body.Close()
	loc, _ := url.QueryUnescape(refused.Header.Get("Location"))
	if refused.StatusCode != http.StatusSeeOther || !strings.Contains(loc, "refused") {
		t.Fatalf("mesh decision status=%d location=%q", refused.StatusCode, loc)
	}
	if st := store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("mesh decision changed state to %s", st.State)
	}

	approved, err := client.PostForm(loop+"/r/"+created.ID+"/decision", url.Values{
		"verb":          {"approve-scoped"},
		"local_confirm": {"on"},
		"csrf":          {csrf},
	})
	if err != nil {
		t.Fatalf("loopback decision: %v", err)
	}
	_ = approved.Body.Close()
	if st := store.Status(created.ID); st.State != core.StateApproved {
		t.Fatalf("loopback decision state = %s", st.State)
	}
}
