package ui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

const uiVaultPass = "ui-vault-passphrase-1234"

type localBrowser struct {
	t      *testing.T
	client *http.Client
	base   string
}

func newLocalBrowser(t *testing.T, base string) *localBrowser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &localBrowser{
		t: t, base: base,
		client: &http.Client{
			Jar: jar,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (b *localBrowser) do(method, path string, values url.Values) (int, string, http.Header) {
	b.t.Helper()
	var body io.Reader
	if values != nil {
		body = strings.NewReader(values.Encode())
	}
	req, err := http.NewRequest(method, b.base+path, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if values != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(raw), res.Header
}

func (b *localBrowser) get(path string) (int, string, http.Header) {
	return b.do(http.MethodGet, path, nil)
}

func (b *localBrowser) post(path string, values url.Values) (int, string, http.Header) {
	return b.do(http.MethodPost, path, values)
}

func (b *localBrowser) csrf(path string) string {
	b.t.Helper()
	status, body, _ := b.get(path)
	if status != http.StatusOK {
		b.t.Fatalf("GET %s = %d\n%s", path, status, body)
	}
	return csrfFrom(b.t, body)
}

func setupUIVaultLocal(t *testing.T, ts *testServer, b *localBrowser) {
	t.Helper()
	ts.store.Vault().SetKDFParams(16384, 8, 1)
	csrf := b.csrf("/vault")
	status, body, header := b.post("/vault/setup", url.Values{
		"csrf": {csrf}, "passphrase": {uiVaultPass}, "confirm": {uiVaultPass},
	})
	if status != http.StatusSeeOther {
		t.Fatalf("vault setup = %d\n%s", status, body)
	}
	if !strings.Contains(header.Get("Location"), "vault") {
		t.Fatalf("vault setup Location = %q", header.Get("Location"))
	}
	if !ts.store.VaultInitialized() || ts.store.VaultLocked() {
		t.Fatal("vault not initialized/unlocked after setup")
	}
}

func scanForValue(t *testing.T, root, needle string) []string {
	t.Helper()
	var hits []string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr == nil && strings.Contains(string(raw), needle) {
			hits = append(hits, path)
		}
		return nil
	})
	return hits
}

func TestUISecretWriteOnly(t *testing.T) {
	ts := newTestServer(t)
	b := newLocalBrowser(t, ts.base)
	setupUIVaultLocal(t, ts, b)

	const sentinel = "UI-SENTINEL-SECRET-VALUE-12345"
	csrf := b.csrf("/secrets")
	status, body, header := b.post("/secrets", url.Values{
		"csrf": {csrf}, "label": {"db password"}, "note": {"primary"},
		"value": {sentinel}, "expires_in": {"15m"},
	})
	if status != http.StatusSeeOther {
		t.Fatalf("create secret = %d\n%s", status, body)
	}
	if strings.Contains(body, sentinel) || strings.Contains(header.Get("Location"), sentinel) {
		t.Fatal("secret value appeared in create response")
	}
	list, err := ts.store.ListSecrets()
	if err != nil || len(list) != 1 {
		t.Fatalf("ListSecrets = %+v, %v", list, err)
	}
	meta := list[0]

	// Every page and API returns metadata only, never the value; no reveal or
	// single-secret route exists.
	for _, path := range []string{
		"/secrets", "/vault", "/secrets/" + meta.ID, "/secrets/" + meta.ID + "/value",
	} {
		status, page, _ := b.get(path)
		if strings.Contains(page, sentinel) {
			t.Fatalf("GET %s leaked secret value", path)
		}
		if path == "/secrets" && (status != http.StatusOK || !strings.Contains(page, meta.ID) || !strings.Contains(page, "db password")) {
			t.Fatalf("GET /secrets metadata missing: status=%d\n%s", status, page)
		}
		if strings.HasPrefix(path, "/secrets/") && status != http.StatusNotFound && status != http.StatusMethodNotAllowed && status != http.StatusSeeOther {
			t.Fatalf("GET %s status = %d; no read path should exist", path, status)
		}
	}
	// The value is encrypted at rest.
	if hits := scanForValue(t, ts.dir, sentinel); len(hits) != 0 {
		t.Fatalf("plaintext sentinel persisted in %v", hits)
	}
	// Public agent status/API never lists secrets and has no secret operations.
	if reply := ts.srv.rpc([]byte(`{"op":"secret.list"}`)); reply.(map[string]any)["ok"] != false {
		t.Fatalf("agent RPC accepted secret.list: %#v", reply)
	}
	if reply := ts.srv.rpc([]byte(`{"op":"secret.create","label":"x","value":"` + sentinel + `"}`)); reply.(map[string]any)["ok"] != false {
		t.Fatalf("agent RPC accepted secret.create: %#v", reply)
	}

	// Pending delete destroys the value immediately.
	csrf = b.csrf("/secrets")
	status, _, _ = b.post("/secrets/"+meta.ID+"/delete", url.Values{"csrf": {csrf}})
	if status != http.StatusSeeOther {
		t.Fatalf("delete pending = %d", status)
	}
	if _, ok := ts.store.Vault().Get(meta.ID); ok {
		t.Fatal("deleted pending secret survived")
	}
	// Expiry is required and a past/zero expiry is refused.
	csrf = b.csrf("/secrets")
	status, _, _ = b.post("/secrets", url.Values{
		"csrf": {csrf}, "label": {"no expiry"}, "value": {"v"}, "expires_in": {""},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("missing expiry status = %d, want 400", status)
	}
	status, _, _ = b.post("/secrets", url.Values{
		"csrf": {csrf}, "label": {"bad expiry"}, "value": {"v"}, "expires_in": {"0s"},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("zero expiry status = %d, want 400", status)
	}
	// Clock-driven pending expiry through the store destroys entry and key.
	soon, err := ts.store.CreateSecret("soon", "", []byte("v"), time.Now().Add(20*time.Millisecond).UnixMilli(), "m")
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.store.ExpireSecretsAt(soon.ExpiresAt + 1); err != nil {
		t.Fatal(err)
	}
	if _, ok := ts.store.Vault().Get(soon.ID); ok {
		t.Fatal("expired pending secret survived")
	}
}

func TestUIVaultAuth(t *testing.T) {
	ts := newTestServer(t)
	b := newLocalBrowser(t, ts.base)
	setupUIVaultLocal(t, ts, b)

	// A browser without the vault session cookie (for example a local agent
	// probing loopback) cannot list/create/delete secrets even with a CSRF
	// token scraped from /vault.
	agent := newLocalBrowser(t, ts.base)
	csrftok := agent.csrf("/vault")
	for _, target := range []string{"/secrets"} {
		status, body, header := agent.get(target)
		if status != http.StatusSeeOther || !strings.HasPrefix(header.Get("Location"), "/vault") {
			t.Fatalf("sesssionless GET %s = %d %q body=%s", target, status, header.Get("Location"), body)
		}
	}
	before, _ := ts.store.ListSecrets()
	status, _, header := agent.post("/secrets", url.Values{
		"csrf": {csrftok}, "label": {"agent"}, "value": {"nope"}, "expires_in": {"15m"},
	})
	if status != http.StatusSeeOther || !strings.HasPrefix(header.Get("Location"), "/vault") {
		t.Fatalf("sessionless create = %d %q", status, header.Get("Location"))
	}
	after, _ := ts.store.ListSecrets()
	if len(after) != len(before) {
		t.Fatal("sessionless create persisted a secret")
	}
	// Missing or bad CSRF is refused even with a vault session.
	status, _, _ = b.post("/secrets", url.Values{"label": {"x"}, "value": {"v"}, "expires_in": {"15m"}})
	if status != http.StatusForbidden {
		t.Fatalf("missing CSRF create = %d, want 403", status)
	}

	// Locking zeroes the key and invalidates vault sessions; /secrets then
	// redirects back to unlock.
	csrf := b.csrf("/vault")
	status, _, _ = b.post("/vault/lock", url.Values{"csrf": {csrf}})
	if status != http.StatusSeeOther {
		t.Fatalf("lock = %d", status)
	}
	if !ts.store.VaultLocked() {
		t.Fatal("vault not locked")
	}
	status, _, header = b.get("/secrets")
	if status != http.StatusSeeOther || !strings.HasPrefix(header.Get("Location"), "/vault") {
		t.Fatalf("GET /secrets after lock = %d %q", status, header.Get("Location"))
	}
	// Wrong unlock secret fails closed.
	csrf = b.csrf("/vault")
	status, body, _ := b.post("/vault/unlock", url.Values{"csrf": {csrf}, "passphrase": {"wrong-unlock-secret-123"}})
	if status != http.StatusForbidden {
		t.Fatalf("wrong unlock = %d\n%s", status, body)
	}
	if !ts.store.VaultLocked() || strings.Contains(body, "wrong-unlock-secret-123") {
		t.Fatal("wrong unlock leaked or unlocked")
	}
	// Correct unlock secret unlocks for this human session.
	status, body, _ = b.post("/vault/unlock", url.Values{"csrf": {csrf}, "passphrase": {uiVaultPass}})
	if status != http.StatusSeeOther {
		t.Fatalf("unlock = %d\n%s", status, body)
	}
	if ts.store.VaultLocked() {
		t.Fatal("vault still locked after unlock")
	}
	if status, _, _ := b.get("/secrets"); status != http.StatusOK {
		t.Fatalf("GET /secrets after unlock = %d", status)
	}
}

func TestUIRemoteSecrets(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	ts.store.Vault().SetKDFParams(16384, 8, 1)
	local := newLocalBrowser(t, ts.base)
	setupUIVaultLocal(t, ts, local)

	// Remote without login is sent to login, not the secret surface.
	status, _, header := remoteGet(t, ts, "/secrets", "")
	if status != http.StatusSeeOther || !strings.HasPrefix(header.Get("Location"), "/login") {
		t.Fatalf("remote anonymous /secrets = %d %q", status, header.Get("Location"))
	}
	session := loginRemoteSession(t, ts, testPassphrase)

	// Logged-in remote session alone is not a vault unlock.
	status, body, header := remoteGet(t, ts, "/secrets", session)
	if status != http.StatusSeeOther || !strings.HasPrefix(header.Get("Location"), "/vault") {
		t.Fatalf("remote logged-in /secrets = %d %q body=%s", status, header.Get("Location"), body)
	}

	// Unlock the vault as the remote human with the vault unlock secret.
	status, body, _ = remoteGet(t, ts, "/vault", session)
	if status != http.StatusOK || !strings.Contains(body, "Vault locked") {
		t.Fatalf("remote GET /vault = %d\n%s", status, body)
	}
	csrf := csrfFrom(t, body)
	form := url.Values{"csrf": {csrf}, "passphrase": {uiVaultPass}}
	req := remoteRequest(ts, http.MethodPost, "/vault/unlock", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
	rec := remoteDo(ts, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("remote unlock = %d\n%s", rec.Code, rec.Body.String())
	}
	vaultCookie := findCookie(rec.Result().Cookies(), vaultSessionCookieName)
	if vaultCookie == nil || !vaultCookie.HttpOnly || vaultCookie.Value == "" {
		t.Fatalf("vault cookie = %+v", vaultCookie)
	}

	remoteWithBoth := func(method, target string, values url.Values) (int, string, http.Header) {
		var body io.Reader
		if values != nil {
			body = strings.NewReader(values.Encode())
		}
		req := remoteRequest(ts, method, target, body)
		if values != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
		req.AddCookie(&http.Cookie{Name: vaultSessionCookieName, Value: vaultCookie.Value})
		rec := remoteDo(ts, req)
		return rec.Code, rec.Body.String(), rec.Header()
	}
	status, body, _ = remoteWithBoth(http.MethodGet, "/secrets", nil)
	if status != http.StatusOK {
		t.Fatalf("remote /secrets = %d\n%s", status, body)
	}
	const sentinel = "REMOTE-SECRET-WRITE-ONLY-77"
	csrf = csrfFrom(t, body)
	status, body, header = remoteWithBoth(http.MethodPost, "/secrets", url.Values{
		"csrf": {csrf}, "label": {"remote db"}, "value": {sentinel}, "expires_in": {"10m"},
	})
	if status != http.StatusSeeOther {
		t.Fatalf("remote create = %d\n%s", status, body)
	}
	if strings.Contains(body, sentinel) || strings.Contains(header.Get("Location"), sentinel) {
		t.Fatal("remote create leaked value")
	}
	list, _ := ts.store.ListSecrets()
	if len(list) != 1 {
		t.Fatalf("remote created list = %+v", list)
	}
	// Remote list shows metadata only.
	csrf = csrfFrom(t, mustRemoteGet(t, remoteWithBoth, "/secrets"))
	status, _, _ = remoteWithBoth(http.MethodGet, "/secrets", nil)
	if status != http.StatusOK {
		t.Fatalf("remote GET /secrets = %d", status)
	}
	// Remote delete works on pending entries.
	status, _, _ = remoteWithBoth(http.MethodPost, "/secrets/"+list[0].ID+"/delete", url.Values{"csrf": {csrf}})
	if status != http.StatusSeeOther {
		t.Fatalf("remote delete = %d", status)
	}
	if _, ok := ts.store.Vault().Get(list[0].ID); ok {
		t.Fatal("remote delete did not destroy pending secret")
	}
	// Remote setup is refused even with login (vault setup is loopback only).
	req = remoteRequest(ts, http.MethodPost, "/vault/setup", strings.NewReader(url.Values{
		"csrf": {csrf}, "passphrase": {"another-pass-1234"}, "confirm": {"another-pass-1234"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
	rec = remoteDo(ts, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("remote setup = %d, want 403", rec.Code)
	}
}

func mustRemoteGet(t *testing.T, get func(string, string, url.Values) (int, string, http.Header), path string) string {
	t.Helper()
	status, body, _ := get(http.MethodGet, path, nil)
	if status != http.StatusOK {
		t.Fatalf("GET %s = %d\n%s", path, status, body)
	}
	return body
}

func TestUIApprovalInputs(t *testing.T) {
	ts := newTestServer(t)
	b := newLocalBrowser(t, ts.base)
	setupUIVaultLocal(t, ts, b)
	const sentinel = "UI-APPROVAL-SECRET-SENTINEL-909"
	first, err := ts.store.CreateSecret("db first", "", []byte(sentinel), time.Now().Add(15*time.Minute).UnixMilli(), "m")
	if err != nil {
		t.Fatal(err)
	}
	second, err := ts.store.CreateSecret("db second", "", []byte("other-secret"), time.Now().Add(15*time.Minute).UnixMilli(), "m")
	if err != nil {
		t.Fatal(err)
	}
	doc := runbook(map[string]any{
		"inputs": map[string]any{
			"who": map[string]any{"type": "string", "min_length": 2, "max_length": 12},
			"n":   map[string]any{"type": "int", "min": 1, "max": 3},
			"pw":  map[string]any{"type": "password", "label": "Database password"},
		},
		"steps": []any{map[string]any{
			"name": "use", "run": []any{"/bin/cat"},
			"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
		}},
	})
	created, err := ts.store.Create(core.RequestInput{Doc: doc, Provenance: provenance(ts.dir, "ses-ui-inputs")})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	status, page, _ := b.get("/r/" + created.ID)
	if status != http.StatusOK {
		t.Fatalf("GET detail = %d\n%s", status, page)
	}
	if !strings.Contains(page, `name="input_who"`) || !strings.Contains(page, `name="input_n"`) ||
		!strings.Contains(page, `name="secret_pw"`) || !strings.Contains(page, "db first") {
		t.Fatalf("detail page missing typed input controls:\n%s", page)
	}
	if strings.Contains(page, sentinel) {
		t.Fatal("detail page leaked secret value")
	}
	csrf := csrfFrom(t, page)

	// Invalid input is refused without echoing the submitted value.
	const badValue = "BADVALUETOOLONG"
	status, body, header := b.post("/r/"+created.ID+"/confirm", url.Values{
		"csrf": {csrf}, "verb": {"approve-scoped"}, "local_confirm": {"on"},
		"input_who": {badValue}, "input_n": {"2"}, "secret_pw": {first.ID},
	})
	if status != http.StatusSeeOther {
		t.Fatalf("invalid confirm = %d\n%s", status, body)
	}
	loc := header.Get("Location")
	if !strings.Contains(loc, "refused") || strings.Contains(loc, badValue) {
		t.Fatalf("invalid flash leaked or accepted: %q", loc)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateNeedsYou {
		t.Fatalf("invalid input changed state to %s", st.State)
	}

	// Valid values and a human-selected secret approve in dev mode and reserve
	// the entry exclusively to this request.
	csrf = b.csrf("/r/" + created.ID)
	status, body, header = b.post("/r/"+created.ID+"/confirm", url.Values{
		"csrf": {csrf}, "verb": {"approve-scoped"}, "local_confirm": {"on"},
		"input_who": {"alice"}, "input_n": {"2"}, "secret_pw": {first.ID},
	})
	if status != http.StatusSeeOther {
		t.Fatalf("valid confirm = %d\n%s", status, body)
	}
	if strings.Contains(header.Get("Location"), "refused") {
		t.Fatalf("valid confirm refused: %q", header.Get("Location"))
	}
	if got := ts.store.Status(created.ID); got.State != core.StateApproved {
		t.Fatalf("state = %s, decision=%+v", got.State, got.Decision)
	}
	if reserved, rerr := ts.store.Vault().ReservedFor(created.ID); rerr != nil || len(reserved) != 1 || reserved[0].ID != first.ID {
		t.Fatalf("reserved = %+v", reserved)
	}
	decision := ts.store.PendingDecision(created.ID)
	if decision == nil || decision.InputValues["who"] != "alice" || decision.SecretBindings["pw"] != first.ID {
		t.Fatalf("decision = %+v", decision)
	}
	status, page, _ = b.get("/r/" + created.ID)
	if status != http.StatusOK || strings.Contains(page, sentinel) {
		t.Fatalf("detail after approval status=%d leaked=%v", status, strings.Contains(page, sentinel))
	}

	// Changing the selected secret through the approval form invalidates the
	// decision and destroys the old reserved entry; reapproval binds the new
	// pending entry.
	csrf = b.csrf("/secrets")
	status, _, header = b.post("/r/"+created.ID+"/confirm", url.Values{
		"csrf": {csrf}, "verb": {"approve-scoped"}, "local_confirm": {"on"},
		"input_who": {"alice"}, "input_n": {"2"}, "secret_pw": {second.ID},
	})
	if status != http.StatusSeeOther || strings.Contains(header.Get("Location"), "refused") {
		t.Fatalf("selection change = %d %q", status, header.Get("Location"))
	}
	if got := ts.store.Status(created.ID); got.State != core.StateApproved {
		t.Fatalf("state after selection change = %s", got.State)
	}
	if _, ok := ts.store.Vault().Get(first.ID); ok {
		t.Fatal("old reserved secret was not destroyed on selection change")
	}
	reserved, rerr := ts.store.Vault().ReservedFor(created.ID)
	if rerr != nil || len(reserved) != 1 || reserved[0].ID != second.ID {
		t.Fatalf("reserved after selection change = %+v", reserved)
	}
	newDecision := ts.store.PendingDecision(created.ID)
	if newDecision == nil || newDecision.Nonce == decision.Nonce || newDecision.InvocationSha == decision.InvocationSha {
		t.Fatalf("selection change did not create a new decision revision: old=%+v new=%+v", decision, newDecision)
	}

	// Reserved entry cannot be deleted from the secret page.
	if _, ok := ts.store.Vault().Get(first.ID); ok {
		t.Fatal("first should be destroyed")
	}
	csrf = b.csrf("/secrets")
	status, _, header = b.post("/secrets/"+second.ID+"/delete", url.Values{"csrf": {csrf}})
	if status != http.StatusSeeOther || !strings.Contains(header.Get("Location"), "refused") {
		t.Fatalf("delete reserved = %d %q", status, header.Get("Location"))
	}
	if _, ok := ts.store.Vault().Get(second.ID); !ok {
		t.Fatal("reserved secret was deleted")
	}
	// The sentinel appears nowhere in durable state.
	if hits := scanForValue(t, ts.dir, sentinel); len(hits) != 0 {
		t.Fatalf("plaintext sentinel persisted in %v", hits)
	}
}

func TestUIProdProofInputs(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	// The human browser is on the localhost proof origin and holds a vault
	// session, as required to select a password secret for approval.
	b := newLocalBrowser(t, "http://"+ts.host)
	setupUIVaultLocal(t, ts, b)
	const sentinel = "PROD-PROOF-SECRET-SENTINEL-11"
	meta, err := ts.store.CreateSecret("prod db", "", []byte(sentinel), time.Now().Add(15*time.Minute).UnixMilli(), "m")
	if err != nil {
		t.Fatal(err)
	}
	doc := runbook(map[string]any{
		"mode": "host",
		"inputs": map[string]any{
			"who": map[string]any{"type": "string", "min_length": 2},
			"pw":  map[string]any{"type": "password", "label": "DB password"},
		},
		"steps": []any{map[string]any{
			"name": "use", "run": []any{"/bin/cat"},
			"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
		}},
	})
	created, err := ts.store.Create(core.RequestInput{Doc: doc, Provenance: provenance(ts.dir, "ses-prod-inputs")})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	detailCSRF := func(browser *localBrowser) string {
		status, body, _ := browser.get("/r/" + created.ID)
		if status != http.StatusOK {
			t.Fatalf("GET detail = %d\n%s", status, body)
		}
		return csrfFrom(t, body)
	}
	csrf := detailCSRF(b)
	// Submitting the confirm form with typed inputs starts the proof ceremony
	// but does NOT mutate the request or vault before the proof completes.
	status, body, header := b.post("/r/"+created.ID+"/confirm", url.Values{
		"csrf": {csrf}, "verb": {"approve-scoped"},
		"input_who": {"alice"}, "secret_pw": {meta.ID},
	})
	if status != http.StatusOK {
		t.Fatalf("confirm = %d %q\n%s", status, header.Get("Location"), body)
	}
	if strings.Contains(body, sentinel) || strings.Contains(body, meta.ID) {
		t.Fatal("proof page disclosed secret value or entry id")
	}
	m := touchTokenPattern.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("proof page has no helper token:\n%s", body)
	}
	token := m[1]
	// Nothing changed before the human proof: the typed revision is not yet
	// stored and the secret is still pending, not reserved.
	rec := ts.store.Request(created.ID)
	if rec.InputRevision != 0 || rec.InputValues["who"] != "" || rec.SecretBindings["pw"] != "" {
		t.Fatalf("inputs mutated before proof: revision=%d values=%+v bindings=%+v", rec.InputRevision, rec.InputValues, rec.SecretBindings)
	}
	if got, _ := ts.store.Vault().Get(meta.ID); got.State != "pending" {
		t.Fatalf("secret state before proof = %+v", got)
	}
	if ts.store.PendingDecision(created.ID) != nil {
		t.Fatal("decision created before proof")
	}

	// A proof fails closed if the revision changes after the ceremony began.
	if res := ts.store.SetInputs(created.ID, map[string]string{"who": "bob"}, nil, "m"); !res.OK {
		t.Fatalf("tamper SetInputs: %+v", res)
	}
	status, proofBody := postPassphraseProof(t, ts, token, testPassphrase)
	if status != http.StatusConflict || !strings.Contains(proofBody, "changed") {
		t.Fatalf("proof after revision change = %d %s", status, proofBody)
	}
	if ts.store.Status(created.ID).State == core.StateApproved {
		t.Fatal("proof approved after the invocation revision changed")
	}
	if got, _ := ts.store.Vault().Get(meta.ID); got.State != "pending" {
		t.Fatalf("secret reserved despite rejected proof: %+v", got)
	}

	// A fresh confirmation against the current revision approves and reserves
	// the secret exclusively to this request only after the proof passes.
	csrf = detailCSRF(b)
	status, body, _ = b.post("/r/"+created.ID+"/confirm", url.Values{
		"csrf": {csrf}, "verb": {"approve-scoped"},
		"input_who": {"bob"}, "secret_pw": {meta.ID},
	})
	if status != http.StatusOK {
		t.Fatalf("fresh confirm = %d\n%s", status, body)
	}
	m = touchTokenPattern.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("fresh proof page has no token:\n%s", body)
	}
	if got, _ := ts.store.Vault().Get(meta.ID); got.State != "pending" {
		t.Fatalf("secret state before fresh proof = %+v", got)
	}
	if rec := ts.store.Request(created.ID); rec.SecretBindings["pw"] == meta.ID {
		t.Fatal("secret binding stored before fresh proof")
	}
	status, proofBody = postPassphraseProof(t, ts, m[1], testPassphrase)
	if status != http.StatusOK || !strings.Contains(proofBody, `"ok":true`) {
		t.Fatalf("proof = %d %s", status, proofBody)
	}
	st := ts.store.Status(created.ID)
	if st.State != core.StateApproved || st.Decision == nil {
		t.Fatalf("state after proof = %+v", st)
	}
	decision := ts.store.PendingDecision(created.ID)
	if decision == nil || decision.InputValues["who"] != "bob" || decision.SecretBindings["pw"] != meta.ID {
		t.Fatalf("decision = %+v", decision)
	}
	if got, rerr := ts.store.Vault().ReservedFor(created.ID); rerr != nil || len(got) != 1 || got[0].ID != meta.ID {
		t.Fatalf("reserved = %+v, %v", got, rerr)
	}
	if hits := scanForValue(t, ts.dir, sentinel); len(hits) != 0 {
		t.Fatalf("plaintext sentinel persisted in %v", hits)
	}
}

func TestMobileLiveRedaction(t *testing.T) {
	ts := newTestServer(t)
	const sentinel = "MOBILE-LIVE-SECRET-SENTINEL-404"
	doc := runbook(map[string]any{
		"inputs": map[string]any{
			"pw": map[string]any{"type": "password", "label": "DB password"},
		},
		"steps": []any{map[string]any{
			"name": "use", "run": []any{"/bin/cat"},
			"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
		}},
	})
	created, err := ts.store.Create(core.RequestInput{
		Doc: doc, Provenance: provenance(ts.dir, "ses-mobile-live"),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	st := *ts.store.Status(created.ID)
	st.State = core.StateRunning
	st.Updated = time.Now().UnixMilli()
	st.Steps = []core.StepResult{{Index: 0, State: core.StepRunning}}
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	ts.store.SetTransientLive(created.ID, 0, sentinel)

	// Without a vault session no render path may expose the secret-bearing
	// live tail: desktop detail, mobile detail, and the JSON live endpoint.
	paths := []string{
		"/r/" + created.ID,
		"/m/r/" + created.ID,
		"/r/" + created.ID + "/live",
	}
	for _, path := range paths {
		status, body, _ := ts.get(t, path)
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d", path, status)
		}
		if strings.Contains(body, sentinel) {
			t.Fatalf("GET %s leaked secret-bearing live output without a vault session:\n%s", path, body)
		}
	}

	// With a live vault session the human still sees the bounded memory-only
	// live tail on both desktop/mobile detail and the live endpoint.
	b := newLocalBrowser(t, ts.base)
	setupUIVaultLocal(t, ts, b)
	for _, path := range []string{"/r/" + created.ID, "/m/r/" + created.ID, "/r/" + created.ID + "/live"} {
		status, body, _ := b.get(path)
		if status != http.StatusOK {
			t.Fatalf("vault GET %s = %d", path, status)
		}
		if !strings.Contains(body, sentinel) {
			t.Fatalf("vault GET %s missing live output:\n%s", path, body)
		}
	}
}

func TestRPCStatusIncludesInputMetadataOnly(t *testing.T) {
	ts := newTestServer(t)
	const sentinel = "RPC-INPUT-SECRET-SENTINEL-707"
	doc := runbook(map[string]any{
		"inputs": map[string]any{
			"who": map[string]any{"type": "string", "label": "Name"},
			"n":   map[string]any{"type": "int", "label": "Count"},
			"pw":  map[string]any{"type": "password", "label": "Database password"},
		},
		"steps": []any{map[string]any{
			"name": "use", "run": []any{"/bin/cat"},
			"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
		}},
	})
	created, err := ts.store.Create(core.RequestInput{
		Doc: doc, Provenance: provenance(ts.dir, "ses-rpc-inputs"),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	id := created.ID
	token := ts.store.IssueToken("ses-rpc-inputs")

	type wireInput struct {
		Name   string `json:"name"`
		Type   string `json:"type"`
		Label  string `json:"label"`
		Status string `json:"status"`
	}
	inputStatuses := func() (map[string]wireInput, string) {
		t.Helper()
		reply := ts.rpc(t, map[string]any{"op": "status", "id": id, "token": token})
		if reply["ok"] != true {
			t.Fatalf("status reply = %#v", reply)
		}
		raw, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Inputs []wireInput `json:"inputs"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatalf("status JSON: %v\n%s", err, raw)
		}
		if len(wire.Inputs) != 3 {
			t.Fatalf("status inputs = %+v, want 3", wire.Inputs)
		}
		out := make(map[string]wireInput, len(wire.Inputs))
		for _, in := range wire.Inputs {
			if in.Name == "" || in.Type == "" || in.Label == "" || in.Status == "" {
				t.Fatalf("input metadata incomplete: %+v", in)
			}
			out[in.Name] = in
		}
		return out, string(raw)
	}

	// Missing: nothing supplied or selected yet.
	inputs, raw := inputStatuses()
	if inputs["who"].Status != "missing" || inputs["n"].Status != "missing" || inputs["pw"].Status != "missing" {
		t.Fatalf("initial input statuses = %+v", inputs)
	}
	if inputs["pw"].Type != "password" || inputs["pw"].Label != "Database password" || inputs["who"].Label != "Name" {
		t.Fatalf("input type/label metadata = %+v", inputs)
	}

	if res := ts.store.SetInputs(id, map[string]string{"who": "alice", "n": "2"}, nil, "m"); !res.OK {
		t.Fatalf("SetInputs values: %+v", res)
	}
	inputs, raw = inputStatuses()
	if inputs["who"].Status != "set" || inputs["n"].Status != "set" || inputs["pw"].Status != "missing" {
		t.Fatalf("input statuses after values = %+v", inputs)
	}

	// Unavailable: a bound secret cannot be checked while the vault is locked.
	ts.store.Vault().SetKDFParams(16384, 8, 1)
	if err := ts.store.InitializeVault(uiVaultPass, "m"); err != nil {
		t.Fatalf("InitializeVault: %v", err)
	}
	meta, err := ts.store.CreateSecret("db", "", []byte(sentinel), time.Now().Add(15*time.Minute).UnixMilli(), "m")
	if err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	if res := ts.store.SetInputs(id, nil, map[string]string{"pw": meta.ID}, "m"); !res.OK {
		t.Fatalf("SetInputs binding: %+v", res)
	}
	ts.store.LockVault("m")
	inputs, raw = inputStatuses()
	if inputs["pw"].Status != "unavailable" {
		t.Fatalf("locked pw status = %q, want unavailable", inputs["pw"].Status)
	}
	if strings.Contains(raw, sentinel) || strings.Contains(raw, meta.ID) || strings.Contains(raw, "alice") {
		t.Fatalf("RPC status leaked value, entry id, or non-secret input value: %s", raw)
	}

	// Pending then reserved: once unlocked the bound entry reports pending,
	// and after human approval it reports reserved. Neither leaks its value
	// or entry id.
	if err := ts.store.UnlockVault(uiVaultPass, "m"); err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	inputs, raw = inputStatuses()
	if inputs["pw"].Status != "pending" {
		t.Fatalf("pending pw status = %q, want pending", inputs["pw"].Status)
	}
	approved := ts.store.Decide(id, core.DecideInput{
		Verb: "approve-scoped", Actor: "m",
		Ceremony: core.CeremonyLocalConfirm, AllowLocalConfirm: true,
	})
	if !approved.OK {
		t.Fatalf("Decide: %+v", approved)
	}
	inputs, raw = inputStatuses()
	if inputs["pw"].Status != "reserved" {
		t.Fatalf("reserved pw status = %q, want reserved", inputs["pw"].Status)
	}
	if strings.Contains(raw, sentinel) || strings.Contains(raw, meta.ID) || strings.Contains(raw, "alice") {
		t.Fatalf("reserved RPC status leaked value, entry id, or non-secret input value: %s", raw)
	}
}

func TestConfirmSessionlessNoSelectionChange(t *testing.T) {
	ts := newTestServer(t) // dev loopback approval mode
	b := newLocalBrowser(t, ts.base)
	setupUIVaultLocal(t, ts, b)
	first, err := ts.store.CreateSecret("db first", "", []byte("first-secret"), time.Now().Add(15*time.Minute).UnixMilli(), "m")
	if err != nil {
		t.Fatal(err)
	}
	second, err := ts.store.CreateSecret("db second", "", []byte("second-secret"), time.Now().Add(15*time.Minute).UnixMilli(), "m")
	if err != nil {
		t.Fatal(err)
	}
	doc := runbook(map[string]any{
		"inputs": map[string]any{
			"who": map[string]any{"type": "string", "min_length": 2},
			"pw":  map[string]any{"type": "password", "label": "DB password"},
		},
		"steps": []any{map[string]any{
			"name": "use", "run": []any{"/bin/cat"},
			"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
		}},
	})
	created, err := ts.store.Create(core.RequestInput{Doc: doc, Provenance: provenance(ts.dir, "ses-sessionless")})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// The human with a vault session approves once, reserving the first entry.
	csrf := b.csrf("/r/" + created.ID)
	status, body, _ := b.post("/r/"+created.ID+"/confirm", url.Values{
		"csrf": {csrf}, "verb": {"approve-scoped"}, "local_confirm": {"on"},
		"input_who": {"alice"}, "secret_pw": {first.ID},
	})
	if status != http.StatusSeeOther || strings.Contains(body, "refused") {
		t.Fatalf("initial approve = %d\n%s", status, body)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateApproved {
		t.Fatalf("state = %s, want approved", st.State)
	}
	if got, rerr := ts.store.Vault().ReservedFor(created.ID); rerr != nil || len(got) != 1 || got[0].ID != first.ID {
		t.Fatalf("reserved = %+v, %v", got, rerr)
	}
	rev := ts.store.Request(created.ID).InputRevision
	oldDecision := ts.store.PendingDecision(created.ID)
	if oldDecision == nil {
		t.Fatal("missing initial decision")
	}
	// A sessionless loopback browser (no vault cookie, no unlock secret) tries
	// to switch the approved selection and destroy the old reserved entry.
	agent := newLocalBrowser(t, ts.base)
	agentCSRF := csrf
	status, _, header := agent.post("/r/"+created.ID+"/confirm", url.Values{
		"csrf": {agentCSRF}, "verb": {"approve-scoped"}, "local_confirm": {"on"},
		"input_who": {"bob"}, "secret_pw": {second.ID},
	})
	if status != http.StatusSeeOther || !strings.HasPrefix(header.Get("Location"), "/vault") {
		t.Fatalf("sessionless selection change = %d %q, want redirect to /vault", status, header.Get("Location"))
	}
	rec := ts.store.Request(created.ID)
	if rec.InputRevision != rev || rec.InputValues["who"] != "alice" || rec.SecretBindings["pw"] != first.ID {
		t.Fatalf("sessionless confirm mutated inputs: rev=%d values=%+v bindings=%+v", rec.InputRevision, rec.InputValues, rec.SecretBindings)
	}
	if got := ts.store.PendingDecision(created.ID); got == nil || got.Nonce != oldDecision.Nonce {
		t.Fatalf("sessionless confirm altered decision: %+v", got)
	}
	if got, ok := ts.store.Vault().Get(first.ID); !ok || got.State != "reserved" || got.ReservedFor != created.ID {
		t.Fatalf("old reserved secret changed: %+v ok=%t", got, ok)
	}
	if got, ok := ts.store.Vault().Get(second.ID); !ok || got.State != "pending" {
		t.Fatalf("new secret changed: %+v ok=%t", got, ok)
	}
	for _, e := range ts.store.JournalEntries() {
		if e.Type == "secret.destroyed" && e.Subject == first.ID {
			t.Fatal("sessionless confirm destroyed the old reserved secret")
		}
	}
	if st := ts.store.Status(created.ID); st.Error != "" {
		t.Fatalf("sessionless attempt recorded unexpected error: %q", st.Error)
	}
}

func TestConfirmInputRequiresProof(t *testing.T) {
	ts := newProdTestServer(t)
	installPassphrase(t, ts, testPassphrase)
	doc := runbook(map[string]any{
		"mode": "host",
		"inputs": map[string]any{
			"who": map[string]any{"type": "string", "min_length": 2},
		},
		"steps": []any{map[string]any{
			"name": "echo", "run": []any{"/bin/echo", map[string]any{"input": "who"}},
		}},
	})
	created, err := ts.store.Create(core.RequestInput{Doc: doc, Provenance: provenance(ts.dir, "ses-sessionless-typed")})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// A sessionless loopback browser without proof can request the ceremony,
	// but no typed input is stored until the human proof completes.
	agent := newLocalBrowser(t, "http://"+ts.host)
	_, page, _ := agent.get("/r/" + created.ID)
	csrf := csrfFrom(t, page)
	status, body, _ := agent.post("/r/"+created.ID+"/confirm", url.Values{
		"csrf": {csrf}, "verb": {"approve-scoped"}, "input_who": {"bob"},
	})
	if status != http.StatusOK {
		t.Fatalf("pre-proof confirm = %d\n%s", status, body)
	}
	m := touchTokenPattern.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("proof page has no token:\n%s", body)
	}
	if rec := ts.store.Request(created.ID); rec.InputRevision != 0 || rec.InputValues["who"] != "" {
		t.Fatalf("non-secret input mutated before proof: rev=%d values=%+v", rec.InputRevision, rec.InputValues)
	}
	status, proofBody := postPassphraseProof(t, ts, m[1], testPassphrase)
	if status != http.StatusOK || !strings.Contains(proofBody, `"ok":true`) {
		t.Fatalf("proof = %d %s", status, proofBody)
	}
	rec := ts.store.Request(created.ID)
	if rec.InputRevision != 1 || rec.InputValues["who"] != "bob" {
		t.Fatalf("inputs not applied after proof: rev=%d values=%+v", rec.InputRevision, rec.InputValues)
	}
	if st := ts.store.Status(created.ID); st.State != core.StateApproved {
		t.Fatalf("state after proof = %s", st.State)
	}
}
