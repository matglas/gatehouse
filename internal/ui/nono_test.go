package ui

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const nonoTestID = "3f4f8f2a-5d0e-4b5c-9a0f-2b9d8c7e6a11"

func nonoNetworkBody(id string) string {
	return `{"backend":"gatehouse","request":{"capability_type":"network","request_id":"` + id + `","session_id":"gatehouse-GH-1042-1","host":"api.example.com","port":443,"protocol":"tcp","resolved_ips":["192.0.2.10"],"child_pid":0}}`
}

type nonoResult struct {
	status int
	body   string
	err    error
}

// postNono sends one unsigned webhook request to the approval Unix socket.
func postNono(t *testing.T, ts *testServer, body, timeout string) <-chan nonoResult {
	t.Helper()
	out := make(chan nonoResult, 1)
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", ts.srv.ApprovalSocketPath())
		},
	}}
	req, err := http.NewRequest(http.MethodPost, "http://unix/", strings.NewReader(body))
	if err != nil {
		t.Fatalf("new nono POST: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if timeout != "" {
		req.Header.Set("X-Nono-Timeout-Secs", timeout)
	}
	go func() {
		res, err := client.Do(req)
		if err != nil {
			out <- nonoResult{err: err}
			return
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		out <- nonoResult{status: res.StatusCode, body: string(raw)}
	}()
	return out
}

func waitForNonoPending(t *testing.T, ts *testServer, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ts.srv.approvals.Count() == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("pending count never reached %d (got %d)", want, ts.srv.approvals.Count())
}

func decisionOf(t *testing.T, r nonoResult) string {
	t.Helper()
	if r.err != nil {
		t.Fatalf("webhook request: %v", r.err)
	}
	if r.status != http.StatusOK {
		t.Fatalf("webhook status = %d, body %q", r.status, r.body)
	}
	var got struct {
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal([]byte(r.body), &got); err != nil {
		t.Fatalf("webhook body %q: %v", r.body, err)
	}
	return got.Decision
}

func TestNonoHostApprovalAllowOnce(t *testing.T) {
	ts := newTestServer(t)
	result := postNono(t, ts, nonoNetworkBody(nonoTestID), "5")
	waitForNonoPending(t, ts, 1)

	code, page, _ := ts.get(t, "/nono")
	if code != http.StatusOK || !strings.Contains(page, "api.example.com:443") {
		t.Fatalf("GET /nono = %d, page missing target", code)
	}
	for _, want := range []string{`value="once"`, `value="session"`, `value="deny"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("GET /nono missing %s", want)
		}
	}

	res, _ := ts.postForm(t, "/nono/"+nonoTestID, url.Values{
		"csrf":   {ts.srv.csrf},
		"action": {"once"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("decision status = %d", res.StatusCode)
	}
	if d := decisionOf(t, <-result); d != "granted" {
		t.Fatalf("decision = %q", d)
	}
	if got := ts.srv.approvals.Count(); got != 0 {
		t.Fatalf("pending after decision = %d", got)
	}

	_, page, _ = ts.get(t, "/nono")
	if strings.Contains(page, "api.example.com:443") {
		t.Fatal("decided approval still rendered")
	}

	var requested, decided bool
	for _, e := range ts.store.JournalEntries() {
		switch e.Type {
		case "nono.approval.requested":
			requested = true
		case "nono.approval.decided":
			decided = true
			if e.Payload["decision"] != "granted" || e.Payload["ceremony"] != "click" {
				t.Fatalf("decided payload = %+v", e.Payload)
			}
		}
	}
	if !requested || !decided {
		t.Fatalf("journal requested=%v decided=%v", requested, decided)
	}
}

func TestNonoHostApprovalAllowSession(t *testing.T) {
	ts := newTestServer(t)
	result := postNono(t, ts, nonoNetworkBody(nonoTestID), "5")
	waitForNonoPending(t, ts, 1)

	res, _ := ts.postForm(t, "/nono/"+nonoTestID, url.Values{
		"csrf":   {ts.srv.csrf},
		"action": {"session"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("decision status = %d", res.StatusCode)
	}
	if d := decisionOf(t, <-result); d != "grant_session" {
		t.Fatalf("decision = %q", d)
	}
}

func TestNonoHostApprovalDeny(t *testing.T) {
	ts := newTestServer(t)
	result := postNono(t, ts, nonoNetworkBody(nonoTestID), "5")
	waitForNonoPending(t, ts, 1)

	res, _ := ts.postForm(t, "/nono/"+nonoTestID, url.Values{
		"csrf":   {ts.srv.csrf},
		"action": {"deny"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("decision status = %d", res.StatusCode)
	}
	if d := decisionOf(t, <-result); d != "denied" {
		t.Fatalf("decision = %q", d)
	}
}

func TestNonoHostApprovalTimeout(t *testing.T) {
	ts := newTestServer(t)
	result := postNono(t, ts, nonoNetworkBody(nonoTestID), "2")
	if d := decisionOf(t, <-result); d != "timeout" {
		t.Fatalf("decision = %q", d)
	}
	if got := ts.srv.approvals.Count(); got != 0 {
		t.Fatalf("pending after timeout = %d", got)
	}
}

func TestNonoHostApprovalRejectsOtherCapabilities(t *testing.T) {
	ts := newTestServer(t)
	body := `{"backend":"gatehouse","request":{"capability_type":"capability","request_id":"x","path":"/etc/passwd","access":"Read"}}`
	result := postNono(t, ts, body, "5")
	if d := decisionOf(t, <-result); d != "denied" {
		t.Fatalf("decision = %q", d)
	}
	if got := ts.srv.approvals.Count(); got != 0 {
		t.Fatalf("pending = %d", got)
	}
	var refused bool
	for _, e := range ts.store.JournalEntries() {
		if e.Type == "nono.approval.refused" {
			refused = true
		}
	}
	if !refused {
		t.Fatal("unsupported capability was not journaled")
	}
}

func TestNonoHostApprovalRefusesRemoteDecision(t *testing.T) {
	ts := newTestServer(t)
	result := postNono(t, ts, nonoNetworkBody(nonoTestID), "5")
	waitForNonoPending(t, ts, 1)

	// A remote peer is refused even after a valid login session; the page
	// never renders a decision form.
	ts.srv.sessionMu.Lock()
	ts.srv.sessions["remote-session"] = time.Now().Add(time.Hour)
	ts.srv.sessionMu.Unlock()

	get := httptest.NewRequest(http.MethodGet, "/nono", nil)
	get.RemoteAddr = "192.0.2.5:1234"
	get.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "remote-session"})
	rr := httptest.NewRecorder()
	ts.srv.handler().ServeHTTP(rr, get)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Open this on localhost") {
		t.Fatalf("remote GET /nono = %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), `name="action"`) {
		t.Fatal("remote page rendered a decision form")
	}

	post := httptest.NewRequest(http.MethodPost, "/nono/"+nonoTestID, strings.NewReader("csrf="+ts.srv.csrf+"&action=once"))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.RemoteAddr = "192.0.2.5:1234"
	post.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "remote-session"})
	rr = httptest.NewRecorder()
	ts.srv.handler().ServeHTTP(rr, post)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Open this on localhost") {
		t.Fatalf("remote POST /nono = %d", rr.Code)
	}
	if got := ts.srv.approvals.Count(); got != 1 {
		t.Fatalf("remote decision changed pending count: %d", got)
	}

	ts.srv.approvals.CancelAll()
	if d := decisionOf(t, <-result); d != "timeout" {
		t.Fatalf("decision = %q", d)
	}
}

func TestNonoHostApprovalInNotifySnapshot(t *testing.T) {
	ts := newTestServer(t)
	result := postNono(t, ts, nonoNetworkBody(nonoTestID), "5")
	waitForNonoPending(t, ts, 1)

	code, body, _ := ts.get(t, "/inbox/notify")
	if code != http.StatusOK {
		t.Fatalf("GET /inbox/notify = %d", code)
	}
	var snapshot struct {
		Waiting  int `json:"waiting"`
		Requests []struct {
			ID      string `json:"id"`
			Kind    string `json:"kind"`
			Summary string `json:"summary"`
			Path    string `json:"path"`
			Steps   int    `json:"steps"`
		} `json:"requests"`
	}
	if err := json.Unmarshal([]byte(body), &snapshot); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snapshot.Waiting != 1 || len(snapshot.Requests) != 1 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	got := snapshot.Requests[0]
	if got.Kind != "nono" || got.Path != "/nono" || got.Steps != 0 || !strings.Contains(got.Summary, "api.example.com:443") {
		t.Fatalf("nono notify item = %+v", got)
	}

	ts.srv.approvals.CancelAll()
	<-result
}
