package ui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// newLaunchTestServer is a production server with an executable stand-in for
// gatehouse-touch. No test ever runs the real helper or opens a biometric
// prompt; launchTouch is replaced per test.
func newLaunchTestServer(t *testing.T) (*testServer, string) {
	t.Helper()
	dir := t.TempDir()
	helper := filepath.Join(dir, "gatehouse-touch")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake helper: %v", err)
	}
	ts := newTestServerWithConfig(t, Config{HelperDir: dir})
	installTouchKey(t, ts)
	return ts, helper
}

func postTouchLaunch(t *testing.T, ts *testServer, id, csrf, token, host string, acceptJSON bool) (*http.Response, string) {
	t.Helper()
	values := url.Values{"csrf": {csrf}, "token": {token}}
	req, err := http.NewRequest(http.MethodPost, ts.base+"/r/"+id+"/touch", strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatalf("new launch POST: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if acceptJSON {
		req.Header.Set("Accept", "application/json")
	}
	if host != "" {
		req.Host = host
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("launch POST: %v", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

func directTouchLaunch(t *testing.T, ts *testServer, id, csrf, token, remote, host string) *httptest.ResponseRecorder {
	t.Helper()
	values := url.Values{"csrf": {csrf}, "token": {token}}
	req := httptest.NewRequest(http.MethodPost, "/r/"+id+"/touch", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.RemoteAddr = remote
	req.Host = host
	rec := httptest.NewRecorder()
	ts.srv.handleTouchLaunch(rec, req, id)
	return rec
}

func TestTouchLaunchRunsHelperWithFixedArgv(t *testing.T) {
	ts, helper := newLaunchTestServer(t)
	created := ts.create(t, "ses-launch-argv", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, page := startTouchConfirm(t, ts, created.ID, csrf)

	if !strings.Contains(page, "Use Touch ID on this Mac") ||
		!strings.Contains(page, `action="/r/`+created.ID+`/touch"`) ||
		!strings.Contains(page, token) {
		t.Fatalf("proof page missing the click-to-prompt form:\n%s", page)
	}

	var gotPath string
	var gotArgs []string
	ts.srv.launchTouch = func(ctx context.Context, path string, args ...string) (string, error) {
		gotPath = path
		gotArgs = append([]string(nil), args...)
		return "gatehouse touch approval\n", nil
	}

	res, body := postTouchLaunch(t, ts, created.ID, csrf, token, ts.host, true)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("launch = %d %s", res.StatusCode, body)
	}
	var out struct {
		OK       bool   `json:"ok"`
		Redirect string `json:"redirect"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode launch response %q: %v", body, err)
	}
	if !out.OK || out.Redirect != "/r/"+created.ID {
		t.Fatalf("launch response = %+v", out)
	}
	if gotPath != helper {
		t.Fatalf("helper path = %q, want %q", gotPath, helper)
	}
	wantArgs := []string{"confirm", "--token", token, "--server", ts.srv.localhostOrigin()}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("helper argv = %q, want %q", gotArgs, wantArgs)
	}
}

func TestTouchLaunchRequiresLoopbackAndLocalhost(t *testing.T) {
	ts, _ := newLaunchTestServer(t)
	created := ts.create(t, "ses-launch-origin", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, _ := startTouchConfirm(t, ts, created.ID, csrf)

	cases := []struct {
		name   string
		remote string
		host   string
	}{
		{"remote peer", "203.0.113.9:1234", ts.host},
		{"foreign host", "127.0.0.1:1234", "gatehouse.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			ts.srv.launchTouch = func(context.Context, string, ...string) (string, error) {
				called = true
				return "", nil
			}
			rec := directTouchLaunch(t, ts, created.ID, csrf, token, tc.remote, tc.host)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s = %d %s", tc.name, rec.Code, rec.Body.String())
			}
			if called {
				t.Fatal("a non-local request started the helper")
			}
		})
	}
}

func TestTouchLaunchRequiresCSRFAndLiveCeremony(t *testing.T) {
	ts, _ := newLaunchTestServer(t)
	created := ts.create(t, "ses-launch-csrf", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, _ := startTouchConfirm(t, ts, created.ID, csrf)

	called := false
	ts.srv.launchTouch = func(context.Context, string, ...string) (string, error) {
		called = true
		return "", nil
	}

	rec := directTouchLaunch(t, ts, created.ID, "", token, "127.0.0.1:1234", ts.host)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF = %d", rec.Code)
	}
	if called {
		t.Fatal("missing CSRF started the helper")
	}

	rec = directTouchLaunch(t, ts, created.ID, csrf, "deadbeefdeadbeefdeadbeefdeadbeef", "127.0.0.1:1234", ts.host)
	if rec.Code != http.StatusConflict {
		t.Fatalf("unknown token = %d %s", rec.Code, rec.Body.String())
	}
	if called {
		t.Fatal("an unknown token started the helper")
	}

	// A live ceremony belongs to one request only.
	other := ts.create(t, "ses-launch-other", map[string]any{"mode": "host"})
	rec = directTouchLaunch(t, ts, other.ID, csrf, token, "127.0.0.1:1234", ts.host)
	if rec.Code != http.StatusConflict {
		t.Fatalf("foreign token = %d %s", rec.Code, rec.Body.String())
	}
	if called {
		t.Fatal("a foreign token started the helper")
	}
}

func TestTouchLaunchSingleFlight(t *testing.T) {
	ts, _ := newLaunchTestServer(t)
	created := ts.create(t, "ses-launch-single", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, _ := startTouchConfirm(t, ts, created.ID, csrf)

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	ts.srv.launchTouch = func(context.Context, string, ...string) (string, error) {
		once.Do(func() { close(started) })
		<-release
		return "", nil
	}

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- directTouchLaunch(t, ts, created.ID, csrf, token, "127.0.0.1:1234", ts.host)
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("helper did not start")
	}

	rec := directTouchLaunch(t, ts, created.ID, csrf, token, "127.0.0.1:1234", ts.host)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already open") {
		t.Fatalf("second launch = %d %s", rec.Code, rec.Body.String())
	}

	close(release)
	select {
	case first := <-done:
		if first.Code != http.StatusOK {
			t.Fatalf("first launch = %d %s", first.Code, first.Body.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first launch did not finish")
	}
}

func TestTouchLaunchReportsHelperFailure(t *testing.T) {
	ts, _ := newLaunchTestServer(t)
	created := ts.create(t, "ses-launch-fail", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, _ := startTouchConfirm(t, ts, created.ID, csrf)

	ts.srv.launchTouch = func(context.Context, string, ...string) (string, error) {
		return "gatehouse touch approval\n\ngatehouse-touch: Touch ID was not approved: canceled\n",
			errors.New("exit status 1")
	}

	res, body := postTouchLaunch(t, ts, created.ID, csrf, token, ts.host, true)
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("failed launch = %d %s", res.StatusCode, body)
	}
	if !strings.Contains(body, "Touch ID was not approved: canceled") {
		t.Fatalf("failure body lost the helper message: %s", body)
	}
	if _, ok := ts.srv.peekTouchCeremony(token); !ok {
		t.Fatal("a failed prompt consumed the ceremony")
	}
}

func TestTouchLaunchNoScriptRedirects(t *testing.T) {
	ts, _ := newLaunchTestServer(t)
	created := ts.create(t, "ses-launch-noscript", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, _ := startTouchConfirm(t, ts, created.ID, csrf)

	ts.srv.launchTouch = func(context.Context, string, ...string) (string, error) {
		return "", nil
	}
	res, body := postTouchLaunch(t, ts, created.ID, csrf, token, ts.host, false)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("no-script launch = %d %s", res.StatusCode, body)
	}
	if got := res.Header.Get("Location"); got != "/r/"+created.ID {
		t.Fatalf("no-script redirect = %q", got)
	}
}

func TestTouchLaunchButtonHiddenWithoutHelper(t *testing.T) {
	ts, helper := newLaunchTestServer(t)
	created := ts.create(t, "ses-launch-hidden", map[string]any{"mode": "host"})
	_, detail, _ := ts.get(t, "/r/"+created.ID)
	csrf := csrfFrom(t, detail)
	token, page := startTouchConfirm(t, ts, created.ID, csrf)
	if !strings.Contains(page, "Use Touch ID on this Mac") {
		t.Fatalf("click-to-prompt button missing with a helper installed:\n%s", page)
	}

	if err := os.Remove(helper); err != nil {
		t.Fatalf("remove fake helper: %v", err)
	}
	_, page, _ = ts.get(t, "/r/"+created.ID+"/confirm")
	if strings.Contains(page, "Use Touch ID on this Mac") {
		t.Fatalf("click-to-prompt button rendered without a helper:\n%s", page)
	}
	if !strings.Contains(page, token) || !strings.Contains(page, "gatehouse-touch") {
		t.Fatalf("Terminal fallback disappeared without the helper:\n%s", page)
	}
}
