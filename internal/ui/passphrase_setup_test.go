package ui

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/passphrase"
)

func passphraseSetupCode(t *testing.T, ts *testServer) string {
	t.Helper()
	raw, err := os.ReadFile(ts.store.Paths().PassphraseSetupCode)
	if err != nil {
		t.Fatalf("read passphrase setup code: %v", err)
	}
	code := strings.TrimSpace(string(raw))
	if !validSetupCode(code) {
		t.Fatalf("passphrase setup code = %q", code)
	}
	return code
}

func passphraseSetupCSRF(t *testing.T, ts *testServer) string {
	t.Helper()
	status, body, _ := ts.get(t, "/setup")
	if status != http.StatusOK {
		t.Fatalf("GET /setup = %d: %s", status, body)
	}
	if strings.Contains(body, "Configured") {
		t.Fatalf("GET /setup unexpectedly configured:\n%s", body)
	}
	return csrfFrom(t, body)
}

func remoteSetupRequest(t *testing.T, ts *testServer, method, target string, form url.Values, session bool) *httptest.ResponseRecorder {
	t.Helper()
	var body *strings.Reader
	contentType := ""
	if form != nil {
		body = strings.NewReader(form.Encode())
		contentType = "application/x-www-form-urlencoded"
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, body)
	req.Host = ts.host
	req.RemoteAddr = "203.0.113.9:4567"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if session {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ts.srv.newSession()})
	}
	rec := httptest.NewRecorder()
	ts.srv.handler().ServeHTTP(rec, req)
	return rec
}

func TestPassphraseSetupPageCreatesCode(t *testing.T) {
	ts := newProdTestServer(t)
	path := ts.store.Paths().PassphraseSetupCode
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("passphrase setup code file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("passphrase setup code mode = %o, want 600", info.Mode().Perm())
	}
	code := passphraseSetupCode(t, ts)
	if _, err := os.Stat(ts.store.Paths().Passphrase); !os.IsNotExist(err) {
		t.Fatalf("passphrase.json exists before setup: %v", err)
	}

	status, body, headers := ts.get(t, "/setup")
	if status != http.StatusOK {
		t.Fatalf("GET /setup = %d: %s", status, body)
	}
	for _, want := range []string{`action="/setup"`, `name="setup_code"`, `name="passphrase"`, `name="confirm"`, core.HomeShort(path), "gatehouse 0.1"} {
		if !strings.Contains(body, want) {
			t.Fatalf("setup page missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, code) {
		t.Fatal("setup code was rendered in the setup page")
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatalf("setup page must not use JavaScript:\n%s", body)
	}
	csp := headers.Get("Content-Security-Policy")
	if !strings.Contains(csp, "style-src 'self'") || strings.Contains(csp, "script-src") {
		t.Fatalf("setup page CSP = %q", csp)
	}
}

func TestPassphraseSetupPost(t *testing.T) {
	ts := newProdTestServer(t)
	code := passphraseSetupCode(t, ts)
	csrf := passphraseSetupCSRF(t, ts)

	if res, body := ts.postForm(t, "/setup", url.Values{
		"setup_code": {code},
		"passphrase": {testPassphrase},
		"confirm":    {testPassphrase},
	}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF = %d: %s", res.StatusCode, body)
	}
	if res, body := ts.postForm(t, "/setup", url.Values{
		"csrf":       {csrf},
		"passphrase": {testPassphrase},
		"confirm":    {testPassphrase},
	}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without setup code = %d: %s", res.StatusCode, body)
	}
	if res, body := ts.postForm(t, "/setup", url.Values{
		"csrf":       {csrf},
		"setup_code": {strings.Repeat("0", 32)},
		"passphrase": {testPassphrase},
		"confirm":    {testPassphrase},
	}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("POST with wrong setup code = %d: %s", res.StatusCode, body)
	}
	if _, err := os.Stat(ts.store.Paths().Passphrase); !os.IsNotExist(err) {
		t.Fatalf("wrong setup code wrote passphrase.json: %v", err)
	}

	res, body := ts.postForm(t, "/setup", url.Values{
		"csrf":       {csrf},
		"setup_code": {code},
		"passphrase": {testPassphrase},
		"confirm":    {testPassphrase},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST with valid setup = %d: %s", res.StatusCode, body)
	}
	if loc := res.Header.Get("Location"); loc != "/?flash=shared%20passphrase%20configured" {
		t.Fatalf("redirect = %q", loc)
	}
	rec, err := passphrase.ReadFile(ts.store.Paths().Passphrase)
	if err != nil {
		t.Fatalf("passphrase.json: %v", err)
	}
	if rec.Iterations <= 0 {
		t.Fatalf("passphrase record = %+v", rec)
	}
	if _, err := os.Stat(ts.store.Paths().PassphraseSetupCode); !os.IsNotExist(err) {
		t.Fatalf("setup code still exists after success: %v", err)
	}

	status, configured, _ := ts.get(t, "/setup")
	if status != http.StatusOK || !strings.Contains(configured, "Configured") {
		t.Fatalf("configured page = %d:\n%s", status, configured)
	}
	if strings.Contains(configured, `name="passphrase"`) || strings.Contains(configured, `action="/setup"`) {
		t.Fatalf("configured page still renders the form:\n%s", configured)
	}
	if !strings.Contains(configured, `href="/"`) {
		t.Fatalf("configured page has no inbox link:\n%s", configured)
	}
}

func TestPassphraseSetupRejectsBadPassphrase(t *testing.T) {
	ts := newProdTestServer(t)
	code := passphraseSetupCode(t, ts)
	csrf := passphraseSetupCSRF(t, ts)

	if res, body := ts.postForm(t, "/setup", url.Values{
		"csrf":       {csrf},
		"setup_code": {code},
		"passphrase": {testPassphrase},
		"confirm":    {"something else entirely"},
	}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("mismatched confirmation = %d: %s", res.StatusCode, body)
	}
	if res, body := ts.postForm(t, "/setup", url.Values{
		"csrf":       {csrf},
		"setup_code": {code},
		"passphrase": {"too short"},
		"confirm":    {"too short"},
	}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("short passphrase = %d: %s", res.StatusCode, body)
	}
	if _, err := os.Stat(ts.store.Paths().Passphrase); !os.IsNotExist(err) {
		t.Fatalf("refused passphrase wrote passphrase.json: %v", err)
	}
	if _, err := os.Stat(ts.store.Paths().PassphraseSetupCode); err != nil {
		t.Fatalf("refused passphrase removed the setup code: %v", err)
	}
}

func TestPassphraseSetupRateLimit(t *testing.T) {
	ts := newProdTestServer(t)
	code := passphraseSetupCode(t, ts)
	csrf := passphraseSetupCSRF(t, ts)

	for i := 0; i < passphraseSetupAttempts; i++ {
		res, body := ts.postForm(t, "/setup", url.Values{
			"csrf":       {csrf},
			"setup_code": {strings.Repeat("0", 32)},
			"passphrase": {testPassphrase},
			"confirm":    {testPassphrase},
		})
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("attempt %d = %d: %s", i+1, res.StatusCode, body)
		}
	}
	res, body := ts.postForm(t, "/setup", url.Values{
		"csrf":       {csrf},
		"setup_code": {code},
		"passphrase": {testPassphrase},
		"confirm":    {testPassphrase},
	})
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rate-limited setup = %d: %s", res.StatusCode, body)
	}
	if _, err := os.Stat(ts.store.Paths().Passphrase); !os.IsNotExist(err) {
		t.Fatalf("rate-limited setup wrote passphrase.json: %v", err)
	}
}

func TestPassphraseSetupStaleCodeRemoved(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)

	status, body, _ := ts.get(t, "/setup")
	if status != http.StatusOK || !strings.Contains(body, "Configured") {
		t.Fatalf("configured page = %d:\n%s", status, body)
	}
	if _, err := os.Stat(ts.store.Paths().PassphraseSetupCode); !os.IsNotExist(err) {
		t.Fatalf("stale setup code remains: %v", err)
	}
	if code, err := ts.srv.ensurePassphraseSetupCode(); err != nil || code != "" {
		t.Fatalf("ensure with passphrase = %q, %v", code, err)
	}
	if _, err := os.Stat(ts.store.Paths().PassphraseSetupCode); !os.IsNotExist(err) {
		t.Fatalf("ensure with passphrase recreated the code: %v", err)
	}
}

func TestPassphraseSetupLoopbackOnly(t *testing.T) {
	ts := newProdTestServer(t)
	code := passphraseSetupCode(t, ts)
	csrf := passphraseSetupCSRF(t, ts)

	// An unauthenticated remote request is sent to /login by the auth gate.
	rec := remoteSetupRequest(t, ts, http.MethodGet, "/setup", nil, false)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
		t.Fatalf("remote GET /setup = %d %q, want redirect to /login", rec.Code, rec.Header().Get("Location"))
	}

	// Even with a valid remote session, /setup stays loopback-only.
	rec = remoteSetupRequest(t, ts, http.MethodGet, "/setup", nil, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("authenticated remote GET /setup = %d, want 403", rec.Code)
	}

	rec = remoteSetupRequest(t, ts, http.MethodPost, "/setup", url.Values{
		"csrf":       {csrf},
		"setup_code": {code},
		"passphrase": {testPassphrase},
		"confirm":    {testPassphrase},
	}, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("authenticated remote POST /setup = %d, want 403", rec.Code)
	}
	if _, err := os.Stat(ts.store.Paths().Passphrase); !os.IsNotExist(err) {
		t.Fatalf("remote request wrote passphrase.json: %v", err)
	}
}

func TestPassphraseSetupCodeIsNotLogged(t *testing.T) {
	ts := newProdTestServer(t)
	path := ts.store.Paths().PassphraseSetupCode
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove setup code: %v", err)
	}

	var logs bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(oldLog)
	code, err := ts.srv.ensurePassphraseSetupCode()
	if err != nil {
		t.Fatalf("ensurePassphraseSetupCode: %v", err)
	}
	if !validSetupCode(code) {
		t.Fatalf("regenerated code = %q", code)
	}
	if strings.Contains(logs.String(), code) {
		t.Fatal("setup code was written to the log")
	}
	if !strings.Contains(logs.String(), path) {
		t.Fatalf("log did not mention the code path: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "no shared passphrase") {
		t.Fatalf("log message = %s", logs.String())
	}
}
