package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/passphrase"
)

const testPassphrase = "correct horse battery staple"

func installPassphrase(t *testing.T, ts *testServer, password string) {
	t.Helper()
	raw, err := passphrase.Encode(password, 1000)
	if err != nil {
		t.Fatalf("encode passphrase: %v", err)
	}
	if err := os.WriteFile(ts.store.Paths().Passphrase, raw, 0o600); err != nil {
		t.Fatalf("write passphrase.json: %v", err)
	}
}

func startProofConfirm(t *testing.T, ts *testServer, id, csrf string) (string, string) {
	t.Helper()
	res, body := ts.postFormHost(t, "/r/"+id+"/confirm", ts.host, url.Values{
		"verb": {"approve-scoped"},
		"csrf": {csrf},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("confirm status = %d, want 200\n%s", res.StatusCode, body)
	}
	m := touchTokenPattern.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("confirm page has no helper token: %s", body)
	}
	return m[1], body
}

func postPassphraseProof(t *testing.T, ts *testServer, token, password string) (int, string) {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"token": token, "passphrase": password})
	if err != nil {
		t.Fatalf("marshal proof: %v", err)
	}
	return ts.postJSONHost(t, "/passphrase/proof", ts.host, string(raw), nil)
}

func TestPassphraseRedirectShowsApproved(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-redirect", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, _ := startProofConfirm(t, ts, created.ID, csrf)

	res, _ := ts.postFormHost(t, "/r/"+created.ID+"/passphrase", ts.host, url.Values{
		"csrf":       {csrf},
		"token":      {token},
		"passphrase": {testPassphrase},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("passphrase form status = %d", res.StatusCode)
	}
	loc := res.Header.Get("Location")
	if !strings.HasPrefix(loc, "/r/"+created.ID) || !strings.Contains(loc, "flash=approved") {
		t.Fatalf("passphrase redirect = %q", loc)
	}

	status, body, hdr := ts.get(t, loc)
	if status != http.StatusOK {
		t.Fatalf("detail after approval = %d", status)
	}
	if !strings.Contains(body, "approved") || strings.Contains(body, "Your call") {
		t.Fatalf("detail did not reflect the approval immediately:\n%s", body)
	}
	if !strings.Contains(body, `http-equiv="refresh" content="2"`) {
		t.Fatalf("approved detail does not refresh while queued:\n%s", body)
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("detail Cache-Control = %q, want no-store", got)
	}
}

func TestLocalPassphraseFormOnProofPageApproves(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-form", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, _ := startProofConfirm(t, ts, created.ID, csrf)

	res, body := ts.postFormHost(t, "/r/"+created.ID+"/passphrase", ts.host, url.Values{
		"csrf":       {csrf},
		"token":      {token},
		"passphrase": {testPassphrase},
		"back":       {"/m/r/" + created.ID},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("local passphrase form = %d %s", res.StatusCode, body)
	}
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, "/m/r/"+created.ID) {
		t.Fatalf("passphrase redirect = %q, want the mobile detail", loc)
	}
	st := ts.store.Status(created.ID)
	if st.State != core.StateApproved || st.Decision == nil || st.Decision.Ceremony != core.CeremonyPassphrase {
		t.Fatalf("state/decision = %+v", st)
	}
}

func TestPassphraseProofAppliesDangerousDecision(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-pass", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token, page := startProofConfirm(t, ts, created.ID, csrfFrom(t, detail))

	if !strings.Contains(page, "gatehouse-passphrase&#39; confirm") {
		t.Fatalf("passphrase-only page missing helper command:\n%s", page)
	}
	if strings.Contains(page, "gatehouse-touch") {
		t.Fatalf("passphrase-only page offered Touch ID:\n%s", page)
	}
	if !strings.Contains(page, `<script src="/touch.js"`) {
		t.Fatalf("proof page missing touch.js:\n%s", page)
	}
	if strings.Contains(page, "<script>") || strings.Contains(page, "onclick=") {
		t.Fatalf("proof page must not use inline JavaScript:\n%s", page)
	}
	if strings.Contains(page, `http-equiv="refresh"`) {
		t.Fatalf("proof page must not meta-refresh:\n%s", page)
	}
	if !strings.Contains(page, `action="/r/`+created.ID+`/passphrase"`) ||
		!strings.Contains(page, `name="passphrase"`) {
		t.Fatalf("proof page missing the in-page passphrase form:\n%s", page)
	}

	// The context endpoint is generic and works without a touch key.
	status, ctx, body := getTouchContext(t, ts, token)
	if status != http.StatusOK {
		t.Fatalf("context without touch key = %d %s", status, body)
	}
	if ctx.Token != token || ctx.ID != created.ID || ctx.Verb != "approve-scoped" || ctx.Mode != "host" {
		t.Fatalf("context binding = %+v", ctx)
	}
	if ctx.RunbookSha != created.RunbookSha || ctx.InvocationSha != created.InvocationSha {
		t.Fatalf("context hashes = %q/%q, want %q/%q", ctx.RunbookSha, ctx.InvocationSha, created.RunbookSha, created.InvocationSha)
	}

	status, proofBody := postPassphraseProof(t, ts, token, testPassphrase)
	if status != http.StatusOK || !strings.Contains(proofBody, `"ok":true`) {
		t.Fatalf("passphrase proof = %d %s", status, proofBody)
	}
	if !strings.Contains(proofBody, `"redirect":"/r/`+created.ID+`"`) {
		t.Fatalf("passphrase proof redirect = %s", proofBody)
	}

	st := ts.store.Status(created.ID)
	if st.State != core.StateApproved {
		t.Fatalf("state = %s, want approved", st.State)
	}
	if st.Decision == nil || st.Decision.Ceremony != core.CeremonyPassphrase || !st.Decision.ProofVerified {
		t.Fatalf("decision = %+v", st.Decision)
	}
	if files := decisionFiles(t, ts.store, created.ID); len(files) != 1 {
		t.Fatalf("decision files = %v", files)
	}

	// Single use: the token is gone even though the passphrase was correct.
	if status, _ := postPassphraseProof(t, ts, token, testPassphrase); status != http.StatusBadRequest {
		t.Fatalf("replayed proof = %d, want 400", status)
	}
}

func TestPassProofWrongConsumesToken(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-pass-wrong", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token, _ := startProofConfirm(t, ts, created.ID, csrfFrom(t, detail))

	status, body := postPassphraseProof(t, ts, token, "wrong passphrase value")
	if status != http.StatusForbidden || !strings.Contains(body, "passphrase rejected") {
		t.Fatalf("wrong passphrase = %d %s", status, body)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("wrong passphrase state = %s, want needs_you", st.State)
	}
	if files := decisionFiles(t, ts.store, created.ID); len(files) != 0 {
		t.Fatalf("wrong passphrase wrote decisions: %v", files)
	}

	// The failed attempt still consumed the ceremony token.
	if status, _ := postPassphraseProof(t, ts, token, testPassphrase); status != http.StatusBadRequest {
		t.Fatalf("correct passphrase after wrong attempt = %d, want 400", status)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("state after consumed token = %s, want needs_you", st.State)
	}
}

func TestPassProofBadRecord(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		ts := newProdTestServer(t)
		installPassphrase(t, ts, testPassphrase)
		created := ts.create(t, "ses-pass-missing", map[string]any{"mode": "host"})
		_, detail, _ := ts.get(t, "/r/"+created.ID)
		token, _ := startProofConfirm(t, ts, created.ID, csrfFrom(t, detail))
		if err := os.Remove(ts.store.Paths().Passphrase); err != nil {
			t.Fatalf("remove passphrase.json: %v", err)
		}

		status, body := postPassphraseProof(t, ts, token, testPassphrase)
		if status != http.StatusConflict || !strings.Contains(body, "gatehouse-passphrase' set") {
			t.Fatalf("missing record = %d %s", status, body)
		}
		if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
			t.Fatalf("missing record state = %s", st.State)
		}
	})

	t.Run("malformed", func(t *testing.T) {
		ts := newProdTestServer(t)
		installPassphrase(t, ts, testPassphrase)
		created := ts.create(t, "ses-pass-malformed", map[string]any{"mode": "host"})
		_, detail, _ := ts.get(t, "/r/"+created.ID)
		token, _ := startProofConfirm(t, ts, created.ID, csrfFrom(t, detail))
		if err := os.WriteFile(ts.store.Paths().Passphrase, []byte(`{"v":1`), 0o600); err != nil {
			t.Fatalf("corrupt passphrase.json: %v", err)
		}

		status, body := postPassphraseProof(t, ts, token, testPassphrase)
		if status != http.StatusConflict || !strings.Contains(body, "passphrase") {
			t.Fatalf("malformed record = %d %s", status, body)
		}
	})
}

func TestPassphraseProofRateLimited(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-pass-rate", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token, _ := startProofConfirm(t, ts, created.ID, csrfFrom(t, detail))

	for i := 0; i < passphraseRateHits; i++ {
		status, body := postPassphraseProof(t, ts, token, "wrong passphrase value")
		if status == http.StatusTooManyRequests {
			t.Fatalf("attempt %d rate limited too early: %s", i+1, body)
		}
	}
	status, body := postPassphraseProof(t, ts, token, "wrong passphrase value")
	if status != http.StatusTooManyRequests || !strings.Contains(body, "too many passphrase attempts") {
		t.Fatalf("rate limit = %d %s", status, body)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("rate limited state = %s", st.State)
	}
}

func TestPassphraseProofRefusesNonLoopback(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	created := ts.create(t, "ses-pass-remote", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	token, _ := startProofConfirm(t, ts, created.ID, csrfFrom(t, detail))

	raw, _ := json.Marshal(map[string]string{"token": token, "passphrase": testPassphrase})
	req := httptest.NewRequest(http.MethodPost, "/passphrase/proof", bytes.NewReader(raw))
	req.RemoteAddr = "203.0.113.9:4567"
	req.Host = "gatehouse.example"
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ts.srv.newSession()})
	rec := httptest.NewRecorder()
	ts.srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("remote passphrase proof = %d, want 403", rec.Code)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("remote state = %s", st.State)
	}
}

func TestProofPageOptions(t *testing.T) {
	t.Run("both", func(t *testing.T) {
		ts := newProdTestServer(t)
		installTouchKey(t, ts)
		installPassphrase(t, ts, testPassphrase)
		created := ts.create(t, "ses-b", map[string]any{"mode": "host"})
		_, detail, _ := ts.get(t, "/r/"+created.ID)
		_, page := startProofConfirm(t, ts, created.ID, csrfFrom(t, detail))

		matches := touchTokenPattern.FindAllStringSubmatch(page, -1)
		if len(matches) != 2 {
			t.Fatalf("page has %d helper tokens, want 2:\n%s", len(matches), page)
		}
		if matches[0][1] != matches[1][1] {
			t.Fatalf("helpers got different tokens: %q vs %q", matches[0][1], matches[1][1])
		}
		if !strings.Contains(page, "gatehouse-touch&#39; confirm") || !strings.Contains(page, "gatehouse-passphrase&#39; confirm") {
			t.Fatalf("both-enrolled page missing an option:\n%s", page)
		}
	})

	t.Run("passphrase only", func(t *testing.T) {
		ts := newProdTestServer(t)
		installPassphrase(t, ts, testPassphrase)
		created := ts.create(t, "ses-po", map[string]any{"mode": "host"})
		_, detail, _ := ts.get(t, "/r/"+created.ID)
		_, page := startProofConfirm(t, ts, created.ID, csrfFrom(t, detail))
		if !strings.Contains(page, "gatehouse-passphrase&#39; confirm") || strings.Contains(page, "gatehouse-touch") {
			t.Fatalf("passphrase-only page options wrong:\n%s", page)
		}
	})

	t.Run("touch only", func(t *testing.T) {
		ts := newProdTestServer(t)
		installTouchKey(t, ts)
		created := ts.create(t, "ses-to", map[string]any{"mode": "host"})
		_, detail, _ := ts.get(t, "/r/"+created.ID)
		_, page := startProofConfirm(t, ts, created.ID, csrfFrom(t, detail))
		if !strings.Contains(page, "gatehouse-touch&#39; confirm") || strings.Contains(page, "gatehouse-passphrase") {
			t.Fatalf("touch-only page options wrong:\n%s", page)
		}
	})
}

func TestSetupRequiredOffersBothEnrollments(t *testing.T) {
	ts := newProdTestServer(t)
	created := ts.create(t, "ses-setup", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	res, body := ts.postFormHost(t, "/r/"+created.ID+"/confirm", ts.host, url.Values{
		"verb": {"approve-scoped"},
		"csrf": {csrfFrom(t, detail)},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("setup page status = %d", res.StatusCode)
	}
	for _, want := range []string{"gatehouse-touch&#39; enroll", "gatehouse-passphrase&#39; set", "iCloud"} {
		if !strings.Contains(body, want) {
			t.Fatalf("setup page missing %q:\n%s", want, body)
		}
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("state = %s, want needs_you", st.State)
	}
}

func TestDecisionAliasCannotBypassProof(t *testing.T) {
	ts := newProdTestServer(t)
	created := ts.create(t, "ses-alias", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	res, body := ts.postFormHost(t, "/r/"+created.ID+"/decision", ts.host, url.Values{
		"verb": {"approve-scoped"},
		"csrf": {csrfFrom(t, detail)},
	})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "gatehouse-touch&#39; enroll") {
		t.Fatalf("decision alias = %d %s", res.StatusCode, body)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("decision alias state = %s, want needs_you", st.State)
	}
	if files := decisionFiles(t, ts.store, created.ID); len(files) != 0 {
		t.Fatalf("decision alias wrote decisions: %v", files)
	}
}
