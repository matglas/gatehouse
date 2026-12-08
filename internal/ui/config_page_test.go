package ui

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/matglas/gatehouse/internal/config"
	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/passphrase"
)

const configTestPassphrase = "correct horse battery staple"

// newConfigServer starts a dev test server with a temporary nono profile
// directory so the strict profile dropdown never depends on the developer's
// real ~/.config/nono/profiles.
func newConfigServer(t *testing.T) (*testServer, string) {
	return newConfigServerWithNotifier(t, nil)
}

func newConfigServerWithNotifier(t *testing.T, n Notifier) (*testServer, string) {
	t.Helper()
	profiles := t.TempDir()
	for _, name := range []string{"test.json", "work.yaml"} {
		if err := os.WriteFile(filepath.Join(profiles, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ts := newTestServerWithConfig(t, Config{
		Dev:        true,
		ProfileDir: profiles,
		Notifier:   n,
		ProfileLister: func(context.Context) ([]config.Profile, error) {
			return []config.Profile{
				{Name: "default", Source: "built-in"},
				{Name: "test", Source: "user"},
				{Name: "work", Source: "user"},
			}, nil
		},
	})
	return ts, profiles
}

// fixedProfiles injects a deterministic profile list so tests never depend on
// the developer's nono install.
func fixedProfiles(names ...string) func(context.Context) ([]config.Profile, error) {
	return func(context.Context) ([]config.Profile, error) {
		out := make([]config.Profile, 0, len(names))
		for _, name := range names {
			out = append(out, config.Profile{Name: name, Source: "user"})
		}
		return out, nil
	}
}

// fakeNotifier implements the UI's Notifier interface for config-page tests.
type fakeNotifier struct {
	available bool
	enabled   bool
	running   bool
	detail    string
	setErr    error
	calls     []bool
}

func (f *fakeNotifier) Available() bool { return f.available }
func (f *fakeNotifier) Enabled() bool   { return f.enabled }
func (f *fakeNotifier) Running() bool   { return f.running }
func (f *fakeNotifier) Detail() string {
	if f.detail != "" {
		return f.detail
	}
	return "off · /tmp/gatehouse-notify"
}
func (f *fakeNotifier) SetEnabled(enabled bool) error {
	f.calls = append(f.calls, enabled)
	if enabled && f.setErr != nil {
		return f.setErr
	}
	f.enabled = enabled
	f.running = enabled
	return nil
}

// enrollConfigPassphrase writes a low-iteration verifier so the test does not
// pay the production work factor. The server reads the factor from the record.
func enrollConfigPassphrase(t *testing.T, store *core.Store, pass string) {
	t.Helper()
	raw, err := passphrase.Encode(pass, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.Paths().Passphrase, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (ts *testServer) configPort(t *testing.T) string {
	t.Helper()
	_, port, err := net.SplitHostPort(ts.srv.Addr())
	if err != nil {
		t.Fatalf("split addr %q: %v", ts.srv.Addr(), err)
	}
	return port
}

func (ts *testServer) postConfig(t *testing.T, values url.Values) (*http.Response, string) {
	t.Helper()
	values.Set("csrf", ts.srv.csrf)
	return ts.postForm(t, "/config", values)
}

func TestConfigPageLoopbackOnly(t *testing.T) {
	ts, _ := newConfigServer(t)
	// A remote peer must not even read the form, with or without a session.
	session := ts.srv.newSession()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/config", strings.NewReader("csrf=x"))
		req.RemoteAddr = "203.0.113.9:4567"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
		rec := httptest.NewRecorder()
		ts.srv.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s /config from a remote session = %d, want 403\n%s", method, rec.Code, rec.Body.String())
		}
	}

	// Loopback (the real test client) can read it.
	status, body, _ := ts.get(t, "/config")
	if status != http.StatusOK {
		t.Fatalf("GET /config = %d", status)
	}
	for _, want := range []string{"Configuration", "Serve settings", `value="work"`, "No shared passphrase"} {
		if !strings.Contains(body, want) {
			t.Fatalf("config page is missing %q", want)
		}
	}
}

func TestConfigAutofillLeavesAddressFieldsAlone(t *testing.T) {
	ts, _ := newConfigServer(t)
	enrollConfigPassphrase(t, ts.store, configTestPassphrase)
	status, body, _ := ts.get(t, "/config")
	if status != http.StatusOK {
		t.Fatalf("GET /config = %d", status)
	}

	// A password manager fills the nearest text input before the passphrase with
	// the saved username. Keep it away from the address fields.
	tags := make(map[string]string)
	for _, name := range []string{"host", "port", "passphrase"} {
		attr := `name="` + name + `"`
		at := strings.Index(body, attr)
		if at < 0 {
			t.Fatalf("config page is missing the %s input", name)
		}
		open := strings.LastIndex(body[:at], "<input")
		end := strings.Index(body[at:], ">")
		if open < 0 || end < 0 {
			t.Fatalf("could not isolate the %s input", name)
		}
		tags[name] = body[open : at+end+1]
	}
	for _, name := range []string{"host", "port"} {
		if !strings.Contains(tags[name], "data-1p-ignore") {
			t.Fatalf("%s input lets a password manager fill it: %s", name, tags[name])
		}
	}
	if strings.Contains(tags["passphrase"], "data-1p-ignore") {
		t.Fatalf("passphrase input should stay fillable: %s", tags["passphrase"])
	}
	if !strings.Contains(tags["passphrase"], `autocomplete="current-password"`) {
		t.Fatalf("passphrase input lost its autocomplete hint: %s", tags["passphrase"])
	}
}

func TestConfigCSRF(t *testing.T) {
	ts, _ := newConfigServer(t)
	form := url.Values{"host": {"127.0.0.1"}, "port": {ts.configPort(t)}, "profile": {"test"}}

	res, _ := ts.postForm(t, "/config", form)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF = %d, want 403", res.StatusCode)
	}
	form.Set("csrf", "not-the-real-token")
	res, _ = ts.postForm(t, "/config", form)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("POST with a bad CSRF = %d, want 403", res.StatusCode)
	}
	if _, exists, err := config.Read(ts.store.Paths().Root); err != nil || exists {
		t.Fatalf("refused CSRF wrote config: exists=%t err=%v", exists, err)
	}
}

func TestConfigProfileChangeAppliesWithoutRestart(t *testing.T) {
	ts, _ := newConfigServer(t)
	port := ts.configPort(t)

	res, body := ts.postConfig(t, url.Values{
		"host": {"127.0.0.1"}, "port": {port}, "profile": {"work"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("profile change = %d, want 303\n%s", res.StatusCode, body)
	}
	if got := ts.store.Profile(); got != "work" {
		t.Fatalf("store profile = %q, want work", got)
	}
	saved, exists, err := config.Read(ts.store.Paths().Root)
	if err != nil || !exists || saved.Profile != "work" {
		t.Fatalf("saved config = %+v exists=%t err=%v", saved, exists, err)
	}

	entries := ts.store.JournalEntries()
	if len(entries) == 0 {
		t.Fatal("no journal entries")
	}
	last := entries[len(entries)-1]
	if last.Type != "config.change" {
		t.Fatalf("last journal type = %q", last.Type)
	}
	if last.Payload["profile"] == nil {
		t.Fatalf("journal payload = %+v", last.Payload)
	}

	// The UI keeps serving; a profile change never restarts the component.
	if ts.srv.currentRun() == nil {
		t.Fatal("server stopped after a profile-only change")
	}
	status, body, _ := ts.get(t, "/config?flash=updated")
	if status != http.StatusOK || !strings.Contains(body, "nono profile") {
		t.Fatalf("reloaded config page = %d", status)
	}
}

func TestConfigNotifierToggle(t *testing.T) {
	notify := &fakeNotifier{available: true}
	ts, _ := newConfigServerWithNotifier(t, notify)
	port := ts.configPort(t)

	status, body, _ := ts.get(t, "/config")
	if status != http.StatusOK || !strings.Contains(body, `name="notify"`) || !strings.Contains(body, "Native approval popup") {
		t.Fatalf("config page missing the notifier toggle:\n%s", body)
	}
	if strings.Contains(body, `name="notify" value="1" checked`) {
		t.Fatal("notifier starts checked while disabled")
	}

	res, body := ts.postConfig(t, url.Values{
		"host": {"127.0.0.1"}, "port": {port}, "profile": {"test"}, "notify": {"1"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("enable notifier = %d, want 303\n%s", res.StatusCode, body)
	}
	if loc := res.Header.Get("Location"); !strings.Contains(loc, "native%20notifier%20enabled") {
		t.Fatalf("enable redirect = %q", loc)
	}
	if !notify.enabled || len(notify.calls) != 1 || !notify.calls[0] {
		t.Fatalf("fake notifier = %+v", notify)
	}
	saved, exists, err := config.Read(ts.store.Paths().Root)
	if err != nil || !exists || saved.Notify == nil || !*saved.Notify {
		t.Fatalf("saved notify = %+v exists=%t err=%v", saved, exists, err)
	}
	last := ts.store.JournalEntries()
	if len(last) == 0 || last[len(last)-1].Payload["notify"] == nil {
		t.Fatalf("notify change was not journaled")
	}

	status, body, _ = ts.get(t, "/config")
	if status != http.StatusOK || !strings.Contains(body, `name="notify" value="1" checked`) {
		t.Fatalf("enabled toggle is not checked:\n%s", body)
	}

	// An unchecked box disables it; the saved overlay records an explicit
	// false so it wins over a GATEHOUSE_NOTIFY=1 environment fallback.
	res, body = ts.postConfig(t, url.Values{
		"host": {"127.0.0.1"}, "port": {port}, "profile": {"test"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable notifier = %d, want 303\n%s", res.StatusCode, body)
	}
	if notify.enabled || len(notify.calls) != 2 || notify.calls[1] {
		t.Fatalf("fake notifier after disable = %+v", notify)
	}
	saved, _, err = config.Read(ts.store.Paths().Root)
	if err != nil || saved.Notify == nil || *saved.Notify {
		t.Fatalf("saved notify after disable = %+v err=%v", saved, err)
	}
}

func TestConfigNotifierUnavailable(t *testing.T) {
	notify := &fakeNotifier{available: false, detail: "not installed · gatehouse-notify not found"}
	ts, _ := newConfigServerWithNotifier(t, notify)
	port := ts.configPort(t)

	res, body := ts.postConfig(t, url.Values{
		"host": {"127.0.0.1"}, "port": {port}, "profile": {"test"}, "notify": {"1"},
	})
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "not installed") {
		t.Fatalf("unavailable notifier = %d\n%s", res.StatusCode, body)
	}
	if notify.enabled || len(notify.calls) != 0 {
		t.Fatalf("unavailable notifier was toggled: %+v", notify)
	}
	if _, exists, _ := config.Read(ts.store.Paths().Root); exists {
		t.Fatal("a rejected notifier change was persisted")
	}
}

func TestConfigNotifierStartFailure(t *testing.T) {
	notify := &fakeNotifier{available: true, setErr: errors.New("could not start")}
	ts, _ := newConfigServerWithNotifier(t, notify)
	port := ts.configPort(t)

	res, body := ts.postConfig(t, url.Values{
		"host": {"127.0.0.1"}, "port": {port}, "profile": {"test"}, "notify": {"1"},
	})
	if res.StatusCode != http.StatusInternalServerError || !strings.Contains(body, "did not start") {
		t.Fatalf("start failure = %d\n%s", res.StatusCode, body)
	}
	if _, exists, err := config.Read(ts.store.Paths().Root); err != nil || exists {
		t.Fatalf("failed start wrote config: exists=%t err=%v", exists, err)
	}
}

func TestConfigRejectsUnknownProfile(t *testing.T) {
	ts, _ := newConfigServer(t)
	port := ts.configPort(t)
	res, body := ts.postConfig(t, url.Values{
		"host": {"127.0.0.1"}, "port": {port}, "profile": {"not-installed"},
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown profile = %d, want 400\n%s", res.StatusCode, body)
	}
	if !strings.Contains(body, "not available") {
		t.Fatalf("missing explanation:\n%s", body)
	}
	if got := ts.store.Profile(); got != "test" {
		t.Fatalf("profile changed to %q", got)
	}
	if _, exists, _ := config.Read(ts.store.Paths().Root); exists {
		t.Fatal("unknown profile was persisted")
	}
}

func TestConfigListsAndSelectsBuiltInProfile(t *testing.T) {
	ts, _ := newConfigServer(t)
	status, body, _ := ts.get(t, "/config")
	if status != http.StatusOK {
		t.Fatalf("GET /config = %d", status)
	}
	for _, want := range []string{`<option value="default"`, "default · built-in"} {
		if !strings.Contains(body, want) {
			t.Fatalf("built-in default profile is missing from the dropdown (want %q):\n%s", want, body)
		}
	}

	// A built-in profile has no file under ProfileDir, but it is still usable.
	res, body := ts.postConfig(t, url.Values{
		"host": {"127.0.0.1"}, "port": {ts.configPort(t)}, "profile": {"default"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("selecting the built-in default = %d, want 303\n%s", res.StatusCode, body)
	}
	if got := ts.store.Profile(); got != "default" {
		t.Fatalf("store profile = %q, want default", got)
	}
}

func TestConfigProfileFallbackNote(t *testing.T) {
	ts, _ := newConfigServer(t)
	ts.srv.cfg.ProfileLister = func(context.Context) ([]config.Profile, error) {
		return nil, errors.New("nono unavailable")
	}
	status, body, _ := ts.get(t, "/config")
	if status != http.StatusOK {
		t.Fatalf("GET /config = %d", status)
	}
	if !strings.Contains(body, "Could not list profiles with nono") {
		t.Fatalf("missing fallback note:\n%s", body)
	}
	if !strings.Contains(body, `value="test"`) {
		t.Fatalf("fallback directory profile is missing:\n%s", body)
	}
}

func TestConfigDevRefusesNonLoopbackHost(t *testing.T) {
	ts, _ := newConfigServer(t)
	enrollConfigPassphrase(t, ts.store, configTestPassphrase)
	res, body := ts.postConfig(t, url.Values{
		"host": {"192.0.2.20"}, "port": {ts.configPort(t)}, "profile": {"test"},
		"passphrase": {configTestPassphrase},
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("dev non-loopback = %d, want 400\n%s", res.StatusCode, body)
	}
	if !strings.Contains(body, "non-loopback") {
		t.Fatalf("missing dev explanation:\n%s", body)
	}
}

func TestConfigAddressChangeRequiresPassphrase(t *testing.T) {
	ts, _ := newConfigServer(t)
	newPort := freeConfigPort(t)
	form := url.Values{
		"host": {"127.0.0.1"}, "port": {strconv.Itoa(newPort)}, "profile": {"test"},
	}

	// Not enrolled.
	res, body := ts.postConfig(t, form)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(body, "gatehouse-passphrase set") {
		t.Fatalf("no passphrase = %d, want 403 with guidance\n%s", res.StatusCode, body)
	}
	if _, exists, _ := config.Read(ts.store.Paths().Root); exists {
		t.Fatal("address change without a passphrase was persisted")
	}

	// Enrolled, wrong passphrase.
	enrollConfigPassphrase(t, ts.store, configTestPassphrase)
	form.Set("passphrase", "this is not the passphrase")
	res, body = ts.postConfig(t, form)
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "Passphrase rejected") {
		t.Fatalf("wrong passphrase = %d, want 401\n%s", res.StatusCode, body)
	}
	if _, exists, _ := config.Read(ts.store.Paths().Root); exists {
		t.Fatal("wrong passphrase was persisted")
	}
	if ts.srv.currentRun() == nil {
		t.Fatal("server stopped after a refused change")
	}
}

func TestConfigAddressChangeRestartsUI(t *testing.T) {
	dir := t.TempDir()
	store, err := core.New(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	profiles := t.TempDir()
	if err := os.WriteFile(filepath.Join(profiles, "test.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	enrollConfigPassphrase(t, store, configTestPassphrase)

	srv := New(store, Config{
		Host:          "127.0.0.1",
		Port:          0,
		User:          "tester",
		SocketPath:    filepath.Join(dir, "ui.sock"),
		ProfileDir:    profiles,
		ProfileLister: fixedProfiles("test"),
		Dev:           true,
	})
	newPort := freeConfigPort(t)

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

	cancel1, errCh1 := run()
	oldBase := "http://" + srv.Addr()
	res, body := postConfigURL(t, oldBase+"/config", url.Values{
		"csrf":       {srv.csrf},
		"host":       {"127.0.0.1"},
		"port":       {strconv.Itoa(newPort)},
		"profile":    {"test"},
		"passphrase": {configTestPassphrase},
	})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "restarting") {
		cancel1()
		t.Fatalf("address change = %d, want the restart handoff page\n%s", res.StatusCode, body)
	}

	var runErr error
	select {
	case runErr = <-errCh1:
	case <-time.After(5 * time.Second):
		cancel1()
		t.Fatal("Run did not hand back to the supervisor")
	}
	var marker interface{ RestartRequested() bool }
	if !errors.As(runErr, &marker) || !marker.RestartRequested() {
		t.Fatalf("Run returned %v, want a restart request", runErr)
	}

	saved, exists, err := config.Read(dir)
	if err != nil || !exists || saved.Port == nil || *saved.Port != newPort {
		t.Fatalf("saved config = %+v exists=%t err=%v", saved, exists, err)
	}

	cancel2, errCh2 := run()
	if got := srv.Addr(); !strings.HasSuffix(got, ":"+strconv.Itoa(newPort)) {
		cancel2()
		t.Fatalf("restarted on %q, want port %d", got, newPort)
	}
	res, _ = http.Get("http://" + srv.Addr() + "/config")
	if res.StatusCode != http.StatusOK {
		cancel2()
		t.Fatalf("GET /config after restart = %d", res.StatusCode)
	}
	_ = res.Body.Close()

	cancel2()
	select {
	case err := <-errCh2:
		if err != nil {
			t.Fatalf("second Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second Run did not stop")
	}
}

func TestConfigFallsBackWhenSavedAddressCannotBind(t *testing.T) {
	dir := t.TempDir()
	store, err := core.New(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Write(dir, config.NewFile("192.0.2.99", 47999, "test")); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "ui.sock")
	srv := New(store, Config{
		Host:          "192.0.2.99",
		Port:          47999,
		User:          "tester",
		SocketPath:    socket,
		ProfileDir:    t.TempDir(),
		ProfileLister: fixedProfiles("test"),
	})

	// Simulate a previous good generation so the fallback has somewhere to go.
	srv.listenMu.Lock()
	srv.lastGoodHosts, srv.lastGoodPort = []string{"127.0.0.1"}, 0
	srv.listenMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Run(ctx) }()
	select {
	case <-srv.Ready():
	case err := <-errCh:
		t.Fatalf("Run failed instead of falling back: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Ready")
	}
	host, _ := srv.listenAddr()
	if host != "127.0.0.1" {
		t.Fatalf("running host = %q, want the last-good loopback", host)
	}
	if status, body, _ := getURL(t, "http://"+srv.Addr()+"/config"); status != http.StatusOK ||
		!strings.Contains(body, "could not be bound") {
		t.Fatalf("config page did not explain the fallback (%d):\n%s", status, body)
	}
	cancel()
	<-errCh
}

func TestConfigRejectsWildcardMix(t *testing.T) {
	ts, _ := newConfigServer(t)
	res, body := ts.postConfig(t, url.Values{
		"host": {"0.0.0.0,127.0.0.1"}, "port": {ts.configPort(t)}, "profile": {"test"},
	})
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "wildcard") {
		t.Fatalf("wildcard mix = %d, want 400 with an explanation\n%s", res.StatusCode, body)
	}
	if got := ts.store.Profile(); got != "test" {
		t.Fatalf("profile changed to %q", got)
	}
	if _, exists, _ := config.Read(ts.store.Paths().Root); exists {
		t.Fatal("wildcard mix was persisted")
	}
}

func TestConfigAddressChangeToMultipleHosts(t *testing.T) {
	dir := t.TempDir()
	store, err := core.New(dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	profiles := t.TempDir()
	if err := os.WriteFile(filepath.Join(profiles, "test.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	enrollConfigPassphrase(t, store, configTestPassphrase)

	srv := New(store, Config{
		Hosts:         []string{"127.0.0.1"},
		Port:          0,
		User:          "tester",
		SocketPath:    filepath.Join(dir, "ui.sock"),
		ProfileDir:    profiles,
		ProfileLister: fixedProfiles("test"),
		Dev:           true,
	})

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

	cancel1, errCh1 := run()
	_, portText, err := net.SplitHostPort(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	res, body := postConfigURL(t, "http://"+srv.Addr()+"/config", url.Values{
		"csrf":       {srv.csrf},
		"host":       {"127.0.0.1,::1"},
		"port":       {portText},
		"profile":    {"test"},
		"passphrase": {configTestPassphrase},
	})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "restarting") {
		cancel1()
		t.Fatalf("multi-host change = %d\n%s", res.StatusCode, body)
	}
	select {
	case runErr := <-errCh1:
		var marker interface{ RestartRequested() bool }
		if !errors.As(runErr, &marker) || !marker.RestartRequested() {
			t.Fatalf("Run returned %v, want a restart request", runErr)
		}
	case <-time.After(5 * time.Second):
		cancel1()
		t.Fatal("Run did not hand back to the supervisor")
	}

	cancel2, errCh2 := run()
	addrs := srv.Addrs()
	if len(addrs) != 2 {
		cancel2()
		t.Fatalf("addrs = %v, want two listeners", addrs)
	}
	wantV4 := false
	wantV6 := false
	for _, addr := range addrs {
		wantV4 = wantV4 || strings.HasPrefix(addr, "127.0.0.1:")
		wantV6 = wantV6 || strings.HasPrefix(addr, "[::1]:")
		res, body, _ := getURL(t, "http://"+addr+"/config")
		if res != http.StatusOK || !strings.Contains(body, "Configuration") {
			cancel2()
			t.Fatalf("GET %s/config = %d\n%s", addr, res, body)
		}
	}
	if !wantV4 || !wantV6 {
		cancel2()
		t.Fatalf("addrs = %v, want both 127.0.0.1 and [::1]", addrs)
	}
	cancel2()
	select {
	case err := <-errCh2:
		if err != nil {
			t.Fatalf("second Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second Run did not stop")
	}
}

/* ── helpers ───────────────────────────────────────────── */

func freeConfigPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func postConfigURL(t *testing.T, target string, values url.Values) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", target, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

func getURL(t *testing.T, target string) (int, string, http.Header) {
	t.Helper()
	res, err := http.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res.Header
}
