package ui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

var touchTokenPattern = regexp.MustCompile(`--token ([a-f0-9]{32})`)

func installTouchKey(t *testing.T, ts *testServer) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	point := elliptic.Marshal(elliptic.P256(), key.PublicKey.X, key.PublicKey.Y)
	raw, err := json.MarshalIndent(touchKeyRecord{
		V:         1,
		Alg:       "ES256",
		PublicKey: base64.StdEncoding.EncodeToString(point),
		CreatedAt: time.Now().UnixMilli(),
		Label:     "gatehouse local touch key",
	}, "", "  ")
	if err != nil {
		t.Fatalf("marshal touch.pub: %v", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(ts.store.Paths().TouchKey, raw, 0o600); err != nil {
		t.Fatalf("write touch.pub: %v", err)
	}
	return key
}

func startTouchConfirm(t *testing.T, ts *testServer, id, csrf string) (string, string) {
	t.Helper()
	res, body := ts.postFormHost(t, "/r/"+id+"/confirm", ts.host, url.Values{
		"verb": {"approve-scoped"},
		"csrf": {csrf},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("touch confirm status = %d, want 200\n%s", res.StatusCode, body)
	}
	m := touchTokenPattern.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("touch page has no token command: %s", body)
	}
	return m[1], body
}

func signTouchPayload(t *testing.T, key *ecdsa.PrivateKey, payload string) string {
	t.Helper()
	digest := sha256.Sum256([]byte(payload))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign payload: %v", err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func getTouchContext(t *testing.T, ts *testServer, token string) (int, touchContext, string) {
	t.Helper()
	status, body, _ := ts.get(t, "/touch/context?token="+url.QueryEscape(token))
	var ctx touchContext
	if status == http.StatusOK {
		if err := json.Unmarshal([]byte(body), &ctx); err != nil {
			t.Fatalf("decode touch context: %v\n%s", err, body)
		}
	}
	return status, ctx, body
}

func postTouchProof(t *testing.T, ts *testServer, token, signature string) (int, string) {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"token": token, "signature": signature})
	if err != nil {
		t.Fatalf("marshal proof: %v", err)
	}
	return ts.postJSONHost(t, "/touch/proof", ts.host, string(raw), nil)
}

func TestTouchProofPageSurvivesMetaRefresh(t *testing.T) {
	ts := newProdTestServer(t)
	key := installTouchKey(t, ts)
	created := ts.create(t, "ses-refresh", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, _ := startTouchConfirm(t, ts, created.ID, csrf)

	// The meta refresh is a GET on the confirm URL. While the ceremony is
	// live it must re-render the same page and token, not bounce back to the
	// detail page before the human can read or run the helper.
	status, page, _ := ts.get(t, "/r/"+created.ID+"/confirm")
	if status != http.StatusOK {
		t.Fatalf("GET confirm status = %d", status)
	}
	if !strings.Contains(page, "Confirm locally") || !strings.Contains(page, token) {
		t.Fatalf("refresh lost the proof page/token:\n%s", page)
	}

	// Posting the proof consumes the token; the next poll falls through to
	// the detail page with the applied decision.
	_, ctx, _ := getTouchContext(t, ts, token)
	if status, body := postTouchProof(t, ts, token, signTouchPayload(t, key, ctx.Payload)); status != http.StatusOK {
		t.Fatalf("post proof = %d %s", status, body)
	}
	_, page, _ = ts.get(t, "/r/"+created.ID+"/confirm")
	if strings.Contains(page, "Confirm locally") || strings.Contains(page, token) {
		t.Fatalf("consumed ceremony still rendered the proof page:\n%s", page)
	}
}

func TestProofBrowserTouchIDOption(t *testing.T) {
	ts := newProdTestServer(t)
	installTouchKey(t, ts)
	installTestPasskey(t, ts)
	created := ts.create(t, "ses-browser", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	_, page := startTouchConfirm(t, ts, created.ID, csrf)
	if !strings.Contains(page, "Use a passkey in this browser") ||
		!strings.Contains(page, `value="webauthn"`) {
		t.Fatalf("proof page missing the browser passkey option:\n%s", page)
	}

	res, body := ts.postFormHost(t, "/r/"+created.ID+"/confirm", ts.host, url.Values{
		"verb":   {"approve-scoped"},
		"csrf":   {csrf},
		"method": {"webauthn"},
	})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "data-ceremony=") {
		t.Fatalf("forced webauthn = %d %s", res.StatusCode, body)
	}
	if len(decisionFiles(t, ts.store, created.ID)) != 0 {
		t.Fatal("starting the browser confirm wrote a decision")
	}
}

func TestProofBrowserTouchIDHidden(t *testing.T) {
	ts := newProdTestServer(t)
	installTouchKey(t, ts)
	created := ts.create(t, "ses-no-passkey", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	_, page := startTouchConfirm(t, ts, created.ID, csrf)
	if strings.Contains(page, "Use a passkey in this browser") {
		t.Fatalf("proof page offered the browser passkey without a passkey:\n%s", page)
	}

	res, _ := ts.postFormHost(t, "/r/"+created.ID+"/confirm", ts.host, url.Values{
		"verb":   {"approve-scoped"},
		"csrf":   {csrf},
		"method": {"webauthn"},
	})
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "no%20passkey") {
		t.Fatalf("forced webauthn without passkey = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestTouchProofAppliesDangerousDecision(t *testing.T) {
	ts := newProdTestServer(t)
	key := installTouchKey(t, ts)
	created := ts.create(t, "ses-touch", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, page := startTouchConfirm(t, ts, created.ID, csrf)

	// The proof page carries the exact helper command and opts into the small
	// copy/poll script; it must not use inline JavaScript or meta-refresh
	// (a refresh would clear a half-typed passphrase).
	if !strings.Contains(page, "gatehouse-touch&#39; confirm") ||
		!strings.Contains(page, "--server "+ts.srv.localhostOrigin()) ||
		!strings.Contains(page, token) {
		t.Fatalf("touch page missing command/token:\n%s", page)
	}
	if !strings.Contains(page, `<script src="/touch.js"`) {
		t.Fatalf("touch page missing touch.js:\n%s", page)
	}
	if strings.Contains(page, "<script>") || strings.Contains(page, "onclick=") {
		t.Fatalf("touch page must not use inline JavaScript:\n%s", page)
	}
	if strings.Contains(page, `http-equiv="refresh"`) {
		t.Fatalf("touch page must not meta-refresh:\n%s", page)
	}

	status, ctx, body := getTouchContext(t, ts, token)
	if status != http.StatusOK {
		t.Fatalf("touch context = %d %s", status, body)
	}
	if ctx.Token != token || ctx.ID != created.ID || ctx.Verb != "approve-scoped" || ctx.Mode != "host" {
		t.Fatalf("touch context binding = %+v", ctx)
	}
	if ctx.RunbookSha != created.RunbookSha || ctx.InvocationSha != created.InvocationSha {
		t.Fatalf("touch context hashes = runbook %q invocation %q, want %q/%q",
			ctx.RunbookSha, ctx.InvocationSha, created.RunbookSha, created.InvocationSha)
	}
	if ctx.Summary == "" || len(ctx.Steps) != 1 || len(ctx.Steps[0].Argv) == 0 {
		t.Fatalf("touch context summary/steps = %+v", ctx)
	}
	if !strings.Contains(ctx.Payload, `"token":"`+token+`"`) || !strings.Contains(ctx.Payload, `"v":1`) {
		t.Fatalf("touch payload = %s", ctx.Payload)
	}
	if ctx.ExpiresAt <= time.Now().UnixMilli() {
		t.Fatalf("touch expiry = %d", ctx.ExpiresAt)
	}

	status, proofBody := postTouchProof(t, ts, token, signTouchPayload(t, key, ctx.Payload))
	if status != http.StatusOK || !strings.Contains(proofBody, `"ok":true`) {
		t.Fatalf("touch proof = %d %s", status, proofBody)
	}
	if !strings.Contains(proofBody, `"redirect":"/r/`+created.ID+`"`) {
		t.Fatalf("touch proof redirect = %s", proofBody)
	}

	st := ts.store.Status(created.ID)
	if st.State != core.StateApproved {
		t.Fatalf("state = %s, want approved", st.State)
	}
	if st.Decision == nil || st.Decision.Ceremony != core.CeremonyTouchID || !st.Decision.ProofVerified {
		t.Fatalf("decision = %+v", st.Decision)
	}
	if files := decisionFiles(t, ts.store, created.ID); len(files) != 1 {
		t.Fatalf("decision files = %v", files)
	}

	// Single use: the same token cannot be replayed.
	if status, _ := postTouchProof(t, ts, token, signTouchPayload(t, key, ctx.Payload)); status != http.StatusBadRequest {
		t.Fatalf("replayed proof = %d, want 400", status)
	}
}

func TestTouchProofRefusesTamperedSignature(t *testing.T) {
	ts := newProdTestServer(t)
	key := installTouchKey(t, ts)
	created := ts.create(t, "ses-touch-tamper", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token, _ := startTouchConfirm(t, ts, created.ID, csrfFrom(t, detail))
	_, ctx, _ := getTouchContext(t, ts, token)

	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}
	status, body := postTouchProof(t, ts, token, signTouchPayload(t, wrongKey, ctx.Payload))
	if status != http.StatusForbidden || !strings.Contains(body, "did not verify") {
		t.Fatalf("tampered proof = %d %s", status, body)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("tampered state = %s, want needs_you", st.State)
	}
	if files := decisionFiles(t, ts.store, created.ID); len(files) != 0 {
		t.Fatalf("tampered proof wrote decisions: %v", files)
	}

	// A valid signature over a different payload is also refused.
	status, _ = postTouchProof(t, ts, token, signTouchPayload(t, key, ctx.Payload+" "))
	if status != http.StatusBadRequest {
		t.Fatalf("consumed token proof = %d, want 400", status)
	}
}

func TestTouchProofRefusesExpiredToken(t *testing.T) {
	ts := newProdTestServer(t)
	key := installTouchKey(t, ts)
	created := ts.create(t, "ses-touch-expired", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token, _ := startTouchConfirm(t, ts, created.ID, csrfFrom(t, detail))
	_, ctx, _ := getTouchContext(t, ts, token)

	ts.srv.touchMu.Lock()
	ts.srv.touches[token].ExpiresAt = time.Now().Add(-time.Second)
	ts.srv.touchMu.Unlock()

	if status, _, _ := getTouchContext(t, ts, token); status != http.StatusNotFound {
		t.Fatalf("expired context = %d, want 404", status)
	}
	status, body := postTouchProof(t, ts, token, signTouchPayload(t, key, ctx.Payload))
	if status != http.StatusBadRequest || !strings.Contains(body, "expired") {
		t.Fatalf("expired proof = %d %s", status, body)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("expired state = %s", st.State)
	}
}

func TestTouchProofRefusesChangedBinding(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*touchCeremony)
	}{
		{"invocation", func(cer *touchCeremony) { cer.InvocationSha = strings.Repeat("0", 64) }},
		{"runbook", func(cer *touchCeremony) { cer.RunbookSha = strings.Repeat("1", 64) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := newProdTestServer(t)
			key := installTouchKey(t, ts)
			created := ts.create(t, "ses-touch-"+tc.name, map[string]any{"mode": "host"})
			_, detail, _ := ts.get(t, "/r/"+created.ID)
			token, _ := startTouchConfirm(t, ts, created.ID, csrfFrom(t, detail))
			status, ctx, body := getTouchContext(t, ts, token)
			if status != http.StatusOK {
				t.Fatalf("context = %d %s", status, body)
			}

			ts.srv.touchMu.Lock()
			tc.mutate(ts.srv.touches[token])
			ts.srv.touchMu.Unlock()

			status, body = postTouchProof(t, ts, token, signTouchPayload(t, key, ctx.Payload))
			if status != http.StatusConflict || !strings.Contains(body, "changed") {
				t.Fatalf("changed binding proof = %d %s", status, body)
			}
			if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
				t.Fatalf("changed binding state = %s", st.State)
			}
		})
	}
}

func TestTouchEndpointsRefuseNonLoopback(t *testing.T) {
	ts := newProdTestServer(t)
	key := installTouchKey(t, ts)
	created := ts.create(t, "ses-touch-remote", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token, _ := startTouchConfirm(t, ts, created.ID, csrfFrom(t, detail))
	_, ctx, _ := getTouchContext(t, ts, token)

	body, _ := json.Marshal(map[string]string{
		"token":     token,
		"signature": signTouchPayload(t, key, ctx.Payload),
	})

	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/touch/context?token="+token, nil),
		httptest.NewRequest(http.MethodPost, "/touch/proof", strings.NewReader(string(body))),
	} {
		req.RemoteAddr = "203.0.113.9:4567"
		req.Host = "gatehouse.example"
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ts.srv.newSession()})
		rec := httptest.NewRecorder()
		ts.srv.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s from non-loopback = %d, want 403", req.URL.Path, rec.Code)
		}
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("remote touch state = %s", st.State)
	}
}

func TestHelperCommandsUseConfiguredDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "helper dir", "it's")
	ts := newTestServerWithConfig(t, Config{HelperDir: dir})
	touchPath := shellQuote(filepath.Join(dir, "gatehouse-touch"))
	passphrasePath := shellQuote(filepath.Join(dir, "gatehouse-passphrase"))
	touchHTML := html.EscapeString(touchPath)
	passphraseHTML := html.EscapeString(passphrasePath)

	// With nothing enrolled, the setup page offers the installed enroll/set
	// commands, not the source checkout's ./bin path.
	created := ts.create(t, "ses-helper-dir-setup", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	res, body := ts.postFormHost(t, "/r/"+created.ID+"/confirm", ts.host, url.Values{
		"verb": {"approve-scoped"},
		"csrf": {csrfFrom(t, detail)},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("setup page status = %d", res.StatusCode)
	}
	if !strings.Contains(body, touchHTML+" enroll") || !strings.Contains(body, passphraseHTML+" set") {
		t.Fatalf("setup page missing resolved helper commands %q/%q:\n%s", touchPath, passphrasePath, body)
	}

	// The proof page carries the same resolved confirm commands.
	key := installTouchKey(t, ts)
	installPassphrase(t, ts, testPassphrase)
	created = ts.create(t, "ses-helper-dir-proof", map[string]any{"mode": "host"})
	_, detail, _ = ts.get(t, "/r/"+created.ID)
	_, page := startProofConfirm(t, ts, created.ID, csrfFrom(t, detail))
	if !strings.Contains(page, touchHTML+" confirm") || !strings.Contains(page, passphraseHTML+" confirm") {
		t.Fatalf("proof page missing resolved helper commands %q/%q:\n%s", touchPath, passphrasePath, page)
	}

	// Handler errors name the same installed helper.
	created = ts.create(t, "ses-helper-dir-error", map[string]any{"mode": "host"})
	_, detail, _ = ts.get(t, "/r/"+created.ID)
	token, _ := startTouchConfirm(t, ts, created.ID, csrfFrom(t, detail))
	_, ctx, _ := getTouchContext(t, ts, token)
	if err := os.Remove(ts.store.Paths().TouchKey); err != nil {
		t.Fatalf("remove touch.pub: %v", err)
	}
	status, errBody := postTouchProof(t, ts, token, signTouchPayload(t, key, ctx.Payload))
	var errResp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(errBody), &errResp); err != nil {
		t.Fatalf("decode error body %q: %v", errBody, err)
	}
	if status != http.StatusConflict || !strings.Contains(errResp.Error, touchPath+" enroll") {
		t.Fatalf("proof without key = %d %s", status, errBody)
	}
}

func TestShellQuote(t *testing.T) {
	got := shellQuote("/tmp/it's here/gatehouse-touch")
	want := `'/tmp/it'\''s here/gatehouse-touch'`
	if got != want {
		t.Fatalf("shellQuote = %q, want %q", got, want)
	}
}

func TestHelperDirFromEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GATEHOUSE_HELPER_DIR", dir)
	s := New(nil, Config{})
	if got, want := s.helperPath("gatehouse-touch"), filepath.Join(dir, "gatehouse-touch"); got != want {
		t.Fatalf("helperPath from environment = %q, want %q", got, want)
	}
}

func TestTouchProofWithoutKey(t *testing.T) {
	ts := newProdTestServer(t)
	key := installTouchKey(t, ts)
	created := ts.create(t, "ses-touch-nokey", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token, _ := startTouchConfirm(t, ts, created.ID, csrfFrom(t, detail))
	_, ctx, _ := getTouchContext(t, ts, token)

	if err := os.Remove(ts.store.Paths().TouchKey); err != nil {
		t.Fatalf("remove touch.pub: %v", err)
	}
	if _, err := ts.srv.loadTouchKey(); err == nil {
		t.Fatal("loadTouchKey succeeded without touch.pub")
	}
	status, body := postTouchProof(t, ts, token, signTouchPayload(t, key, ctx.Payload))
	if status != http.StatusConflict || !strings.Contains(body, "gatehouse-touch' enroll") {
		t.Fatalf("proof without key = %d %s", status, body)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("no-key state = %s", st.State)
	}
}
