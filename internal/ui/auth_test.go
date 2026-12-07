package ui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

const remoteTestAddr = "203.0.113.9:4567"

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func remoteRequest(ts *testServer, method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.Host = "gatehouse.example"
	req.RemoteAddr = remoteTestAddr
	return req
}

func remoteDo(ts *testServer, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	ts.srv.handler().ServeHTTP(rec, req)
	return rec
}

func remoteGet(t *testing.T, ts *testServer, target, session string) (int, string, http.Header) {
	t.Helper()
	req := remoteRequest(ts, http.MethodGet, target, nil)
	if session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
	}
	rec := remoteDo(ts, req)
	return rec.Code, rec.Body.String(), rec.Header()
}

func remotePost(t *testing.T, ts *testServer, target, session string, values url.Values) (int, string, http.Header) {
	t.Helper()
	req := remoteRequest(ts, http.MethodPost, target, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
	}
	rec := remoteDo(ts, req)
	return rec.Code, rec.Body.String(), rec.Header()
}

// loginRemoteSession performs the real remote login flow and returns the
// session cookie value.
func loginRemoteSession(t *testing.T, ts *testServer, password string) string {
	t.Helper()
	get := remoteRequest(ts, http.MethodGet, "/login?next=%2F", nil)
	getRec := remoteDo(ts, get)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d\n%s", getRec.Code, getRec.Body.String())
	}
	body := getRec.Body.String()
	csrf := csrfFrom(t, body)
	csrfCookie := findCookie(getRec.Result().Cookies(), loginCSRFCookieName)
	if csrfCookie == nil {
		t.Fatal("login page did not set a CSRF cookie")
	}
	if !csrfCookie.HttpOnly {
		t.Fatal("login CSRF cookie is not HttpOnly")
	}
	if csrfCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("login CSRF SameSite = %v, want Lax", csrfCookie.SameSite)
	}
	if want := int(sessionTTL.Seconds()); csrfCookie.MaxAge != want {
		t.Fatalf("login CSRF MaxAge = %d, want %d (the login form should outlive a long passphrase hunt)", csrfCookie.MaxAge, want)
	}

	form := url.Values{"csrf": {csrf}, "next": {"/"}, "passphrase": {password}}
	post := remoteRequest(ts, http.MethodPost, "/login", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(csrfCookie)
	rec := remoteDo(ts, post)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login = %d\n%s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/" {
		t.Fatalf("login redirect = %q, want /", loc)
	}
	session := findCookie(rec.Result().Cookies(), sessionCookieName)
	if session == nil || session.Value == "" {
		t.Fatal("login did not set a session cookie")
	}
	if !session.HttpOnly || session.SameSite != http.SameSiteLaxMode || session.Path != "/" {
		t.Fatalf("session cookie flags = %+v", session)
	}
	return session.Value
}

func TestRemoteAuthGate(t *testing.T) {
	ts := newProdTestServer(t)

	// Remote unauthenticated GET goes to the login page with a local next path.
	status, body, header := remoteGet(t, ts, "/?f=needs_you", "")
	if status != http.StatusSeeOther {
		t.Fatalf("remote GET / = %d, want 303", status)
	}
	if loc := header.Get("Location"); !strings.HasPrefix(loc, "/login?next=") || !strings.Contains(loc, "%2F") {
		t.Fatalf("remote GET Location = %q", loc)
	}
	if body != "" {
		t.Fatalf("redirect body = %q", body)
	}

	// Remote unauthenticated POST also goes to login, not a decision.
	status, _, header = remotePost(t, ts, "/r/GH-1001/decision", "", url.Values{"verb": {"deny"}})
	if status != http.StatusSeeOther || !strings.HasPrefix(header.Get("Location"), "/login?next=") {
		t.Fatalf("remote POST = %d %q", status, header.Get("Location"))
	}

	// Static CSS remains reachable without a session.
	status, _, _ = remoteGet(t, ts, "/styles.css", "")
	if status != http.StatusOK {
		t.Fatalf("remote /styles.css = %d", status)
	}
	status, _, _ = remoteGet(t, ts, "/mobile.css", "")
	if status != http.StatusOK {
		t.Fatalf("remote /mobile.css = %d", status)
	}

	// Loopback bypasses auth entirely.
	status, html, _ := ts.get(t, "/")
	if status != http.StatusOK || !strings.Contains(html, "Inbox") {
		t.Fatalf("loopback / = %d", status)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := noRedirect.Get(ts.base + "/login")
	if err != nil {
		t.Fatalf("loopback GET /login: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("loopback /login = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestRemoteLoginDisabledWithoutPassphrase(t *testing.T) {
	ts := newProdTestServer(t)
	status, body, _ := remoteGet(t, ts, "/login", "")
	if status != http.StatusOK {
		t.Fatalf("GET /login = %d", status)
	}
	for _, want := range []string{"Remote access is disabled", "./bin/gatehouse-passphrase set", "passphrase.json"} {
		if !strings.Contains(body, want) {
			t.Fatalf("disabled login page missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, `name="passphrase"`) || strings.Contains(body, `action="/login"`) {
		t.Fatal("disabled login page must not offer a form")
	}
}

func TestRemoteLoginCSRFAndWrongPassphrase(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)

	// Missing CSRF: 403 before verification.
	status, body, _ := remotePost(t, ts, "/login", "", url.Values{"passphrase": {testPassphrase}})
	if status != http.StatusForbidden || !strings.Contains(body, "expired") {
		t.Fatalf("missing CSRF = %d %s", status, body)
	}

	// Valid CSRF, wrong passphrase: 401 with a fresh login page.
	getRec := remoteDo(ts, remoteRequest(ts, http.MethodGet, "/login", nil))
	csrf := csrfFrom(t, getRec.Body.String())
	csrfCookie := findCookie(getRec.Result().Cookies(), loginCSRFCookieName)
	post := remoteRequest(ts, http.MethodPost, "/login", strings.NewReader(url.Values{
		"csrf": {csrf}, "passphrase": {"wrong passphrase value"},
	}.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(csrfCookie)
	rec := remoteDo(ts, post)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "passphrase rejected") {
		t.Fatalf("wrong passphrase = %d %s", rec.Code, rec.Body.String())
	}
	// A failed login never creates a session cookie.
	if c := findCookie(rec.Result().Cookies(), sessionCookieName); c != nil && c.Value != "" {
		t.Fatalf("wrong passphrase set a session cookie: %+v", c)
	}
}

func TestRemoteLoginGrantsAccessAndLogout(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-remote-login", nil)

	session := loginRemoteSession(t, ts, testPassphrase)
	status, body, _ := remoteGet(t, ts, "/", session)
	if status != http.StatusOK || !strings.Contains(body, "Inbox") || !strings.Contains(body, created.ID) {
		t.Fatalf("authenticated remote / = %d", status)
	}
	if !strings.Contains(body, `href="/logout"`) {
		t.Fatal("authenticated remote page has no logout link")
	}

	// No fixation: a second login replaces the session cookie with a new id.
	second := loginRemoteSession(t, ts, testPassphrase)
	if second == session {
		t.Fatal("second login reused the previous session id")
	}

	// Logout invalidates the session and clears the cookie.
	req := remoteRequest(ts, http.MethodGet, "/logout", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
	rec := remoteDo(ts, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("logout = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	status, _, header := remoteGet(t, ts, "/", session)
	if status != http.StatusSeeOther || !strings.HasPrefix(header.Get("Location"), "/login?next=") {
		t.Fatalf("session after logout = %d %q", status, header.Get("Location"))
	}
}

func TestRemoteSessionExpiry(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	session := loginRemoteSession(t, ts, testPassphrase)

	ts.srv.sessionMu.Lock()
	ts.srv.sessions[session] = time.Now().Add(-time.Second)
	ts.srv.sessionMu.Unlock()

	status, _, header := remoteGet(t, ts, "/", session)
	if status != http.StatusSeeOther || !strings.HasPrefix(header.Get("Location"), "/login?next=") {
		t.Fatalf("expired session = %d %q", status, header.Get("Location"))
	}
	if ts.srv.validSession(session) {
		t.Fatal("expired session is still valid")
	}
}

func TestRemoteLoginRateLimit(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)

	getRec := remoteDo(ts, remoteRequest(ts, http.MethodGet, "/login", nil))
	csrf := csrfFrom(t, getRec.Body.String())
	csrfCookie := findCookie(getRec.Result().Cookies(), loginCSRFCookieName)

	postWrong := func() int {
		post := remoteRequest(ts, http.MethodPost, "/login", strings.NewReader(url.Values{
			"csrf": {csrf}, "passphrase": {"wrong passphrase value"},
		}.Encode()))
		post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		post.AddCookie(csrfCookie)
		return remoteDo(ts, post).Code
	}
	for i := 0; i < loginRateHits; i++ {
		if code := postWrong(); code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d rate limited too early", i+1)
		}
	}
	if code := postWrong(); code != http.StatusTooManyRequests {
		t.Fatalf("rate limited login = %d, want 429", code)
	}
}

func TestRemoteSafeExecutionRequiresProof(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-remote-safe", nil)
	session := loginRemoteSession(t, ts, testPassphrase)

	status, detail, _ := remoteGet(t, ts, "/r/"+created.ID, session)
	if status != http.StatusOK {
		t.Fatalf("remote detail = %d", status)
	}
	csrf := csrfFrom(t, detail)
	if !strings.Contains(detail, "re-enter the shared passphrase") {
		t.Fatal("remote detail does not explain execution proof")
	}

	// Safe sandboxed execution is no longer click-to-execute, even remotely.
	status, page, _ := remotePost(t, ts, "/r/"+created.ID+"/confirm", session, url.Values{
		"verb": {"approve-scoped"}, "csrf": {csrf},
	})
	if status != http.StatusOK {
		t.Fatalf("remote confirm = %d\n%s", status, page)
	}
	if !strings.Contains(page, "action=\"/r/"+created.ID+"/passphrase\"") ||
		!strings.Contains(page, `name="passphrase"`) ||
		!strings.Contains(page, `name="token"`) {
		t.Fatalf("remote proof page missing passphrase form:\n%s", page)
	}
	if strings.Contains(page, "gatehouse-touch") || strings.Contains(page, "gatehouse-passphrase confirm") {
		t.Fatalf("remote proof page exposed a local CLI command:\n%s", page)
	}
	if strings.Contains(strings.ToLower(page), "<script") {
		t.Fatalf("remote proof page contains JavaScript:\n%s", page)
	}

	token := hiddenValue(t, page, "token")
	status, _, header := remotePost(t, ts, "/r/"+created.ID+"/passphrase", session, url.Values{
		"csrf": {csrf}, "token": {token}, "passphrase": {testPassphrase},
	})
	if status != http.StatusSeeOther {
		t.Fatalf("remote passphrase proof = %d %q", status, header.Get("Location"))
	}
	st := ts.store.Status(created.ID)
	if st.State != core.StateApproved {
		t.Fatalf("remote safe state = %s, want approved", st.State)
	}
	if st.Decision == nil || st.Decision.Ceremony != core.CeremonyPassphrase || !st.Decision.ProofVerified {
		t.Fatalf("remote safe decision = %+v", st.Decision)
	}
}

func hiddenValue(t *testing.T, body, name string) string {
	t.Helper()
	re := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no hidden %q field in page:\n%s", name, body)
	}
	return m[1]
}

func TestRemoteWrongPassphraseConsumesToken(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-remote-wrong", map[string]any{"mode": "host"})
	session := loginRemoteSession(t, ts, testPassphrase)

	status, detail, _ := remoteGet(t, ts, "/r/"+created.ID, session)
	if status != http.StatusOK {
		t.Fatalf("remote detail = %d", status)
	}
	csrf := csrfFrom(t, detail)
	status, page, _ := remotePost(t, ts, "/r/"+created.ID+"/confirm", session, url.Values{
		"verb": {"approve-scoped"}, "csrf": {csrf},
	})
	if status != http.StatusOK {
		t.Fatalf("remote confirm = %d\n%s", status, page)
	}
	token := hiddenValue(t, page, "token")

	status, _, header := remotePost(t, ts, "/r/"+created.ID+"/passphrase", session, url.Values{
		"csrf": {csrf}, "token": {token}, "passphrase": {"wrong passphrase value"},
	})
	loc, _ := url.QueryUnescape(header.Get("Location"))
	if status != http.StatusSeeOther || !strings.Contains(loc, "passphrase rejected") {
		t.Fatalf("wrong remote passphrase = %d %q", status, loc)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("wrong remote passphrase state = %s", st.State)
	}

	// The token was consumed; the correct passphrase no longer applies.
	status, _, header = remotePost(t, ts, "/r/"+created.ID+"/passphrase", session, url.Values{
		"csrf": {csrf}, "token": {token}, "passphrase": {testPassphrase},
	})
	loc, _ = url.QueryUnescape(header.Get("Location"))
	if status != http.StatusSeeOther || !strings.Contains(loc, "expired") {
		t.Fatalf("replayed remote token = %d %q", status, loc)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("consumed token state = %s", st.State)
	}
}

func TestRemoteSessionAloneCannotExecute(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-remote-session", map[string]any{"mode": "host"})
	session := loginRemoteSession(t, ts, testPassphrase)

	status, detail, _ := remoteGet(t, ts, "/r/"+created.ID, session)
	if status != http.StatusOK {
		t.Fatalf("remote detail = %d", status)
	}
	csrf := csrfFrom(t, detail)

	// The session can start the proof page but cannot approve by itself.
	status, _, _ = remotePost(t, ts, "/r/"+created.ID+"/confirm", session, url.Values{
		"verb": {"approve-scoped"}, "csrf": {csrf},
	})
	if status != http.StatusOK {
		t.Fatalf("remote confirm = %d", status)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("confirm page executed without proof: %s", st.State)
	}

	// A direct confirm POST with no proof metadata still only renders the
	// proof page; no decision is written.
	if files := decisionFiles(t, ts.store, created.ID); len(files) != 0 {
		t.Fatalf("decision written without proof: %v", files)
	}
}

func TestRemoteDangerousPassphraseProofApplies(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-remote-host", map[string]any{"mode": "host"})
	session := loginRemoteSession(t, ts, testPassphrase)

	_, detail, _ := remoteGet(t, ts, "/r/"+created.ID, session)
	csrf := csrfFrom(t, detail)
	status, page, _ := remotePost(t, ts, "/r/"+created.ID+"/confirm", session, url.Values{
		"verb": {"approve-scoped"}, "csrf": {csrf},
	})
	if status != http.StatusOK {
		t.Fatalf("remote dangerous confirm = %d", status)
	}
	token := hiddenValue(t, page, "token")
	status, _, header := remotePost(t, ts, "/r/"+created.ID+"/passphrase", session, url.Values{
		"csrf": {csrf}, "token": {token}, "passphrase": {testPassphrase},
	})
	if status != http.StatusSeeOther {
		t.Fatalf("remote dangerous passphrase = %d %q", status, header.Get("Location"))
	}
	st := ts.store.Status(created.ID)
	if st.State != core.StateApproved || st.Decision == nil ||
		st.Decision.Ceremony != core.CeremonyPassphrase || !st.Decision.ProofVerified {
		t.Fatalf("remote dangerous state = %s decision = %+v", st.State, st.Decision)
	}
}

func TestSharedFooterAndPreviewRemoved(t *testing.T) {
	ts := newProdTestServer(t)
	footerOf := func(body string) string {
		start := strings.Index(body, `<footer class="foot">`)
		if start < 0 {
			t.Fatalf("no shared footer in page:\n%s", body)
		}
		rest := body[start+len(`<footer class="foot">`):]
		end := strings.Index(rest, "</footer>")
		if end < 0 {
			t.Fatalf("unclosed footer in page:\n%s", body)
		}
		return strings.Join(strings.Fields(rest[:end]), " ")
	}

	status, body, _ := ts.get(t, "/")
	if status != http.StatusOK {
		t.Fatalf("GET / = %d", status)
	}
	if got := footerOf(body); got != `<span>gatehouse 0.1</span>` {
		t.Fatalf("shared footer = %q", got)
	}
	if strings.Contains(body, "mobile preview") || strings.Contains(body, "/preview/mobile") {
		t.Fatal("desktop page still links to the removed mobile preview")
	}
	if status, _, _ := ts.get(t, "/preview/mobile"); status != http.StatusNotFound {
		t.Fatalf("GET /preview/mobile = %d, want 404", status)
	}

	_, loginBody, _ := remoteGet(t, ts, "/login", "")
	if got := footerOf(loginBody); got != `<span>gatehouse 0.1</span>` {
		t.Fatalf("login footer = %q", got)
	}
}

func TestLocalExecutionStillShowsCLIProofPage(t *testing.T) {
	ts := newProdTestServer(t)
	installTouchKey(t, ts)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-local-proof", nil)
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)

	res, page := ts.postFormHost(t, "/r/"+created.ID+"/confirm", ts.host, url.Values{
		"verb": {"approve-scoped"}, "csrf": {csrf},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("local safe confirm = %d", res.StatusCode)
	}
	if !strings.Contains(page, "gatehouse-touch&#39; confirm") || !strings.Contains(page, "gatehouse-passphrase&#39; confirm") {
		t.Fatalf("local proof page missing CLI commands:\n%s", page)
	}
	if !strings.Contains(page, `name="passphrase"`) {
		t.Fatal("local proof page missing the in-page passphrase form")
	}
	if strings.Contains(page, "Re-enter the shared passphrase") {
		t.Fatal("local proof page rendered the remote passphrase page")
	}
}
