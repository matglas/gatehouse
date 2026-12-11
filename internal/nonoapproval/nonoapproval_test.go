package nonoapproval

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseRequestNetwork(t *testing.T) {
	body := `{
		"backend": "gatehouse",
		"request": {
			"capability_type": "network",
			"request_id": "3f4f8f2a-5d0e-4b5c-9a0f-2b9d8c7e6a11",
			"session_id": "gatehouse-GH-1042-1",
			"host": "api.example.com",
			"port": 443,
			"protocol": "tcp",
			"resolved_ips": ["192.0.2.10"],
			"reason": "not on the allowlist",
			"child_pid": 0
		}
	}`
	req, err := ParseRequest([]byte(body), time.Unix(100, 0))
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	if req.Backend != "gatehouse" || req.RequestID != "3f4f8f2a-5d0e-4b5c-9a0f-2b9d8c7e6a11" {
		t.Fatalf("wrong envelope: %+v", req)
	}
	if req.SessionID != "gatehouse-GH-1042-1" || req.Host != "api.example.com" || req.Port != 443 {
		t.Fatalf("wrong target: %+v", req)
	}
	if req.Protocol != "tcp" || len(req.ResolvedIPs) != 1 || req.ResolvedIPs[0] != "192.0.2.10" {
		t.Fatalf("wrong network fields: %+v", req)
	}
	if req.Reason != "not on the allowlist" {
		t.Fatalf("wrong reason: %q", req.Reason)
	}
	if req.TargetURL() != "api.example.com:443" {
		t.Fatalf("TargetURL = %q", req.TargetURL())
	}
}

func TestParseRequestRejectsOtherCapabilities(t *testing.T) {
	for name, body := range map[string]string{
		"capability": `{"backend":"b","request":{"capability_type":"capability","request_id":"r","path":"/etc/passwd","access":"Read"}}`,
		"endpoint":   `{"backend":"b","request":{"capability_type":"endpoint","request_id":"r","route_id":"x"}}`,
		"command":    `{"backend":"b","request":{"capability_type":"command","request_id":"r","command":"rm"}}`,
		"missing":    `{"backend":"b"}`,
		"null":       `{"backend":"b","request":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRequest([]byte(body), time.Now()); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestParseRequestValidatesTarget(t *testing.T) {
	for name, body := range map[string]string{
		"no id":    `{"request":{"capability_type":"network","host":"a","port":443}}`,
		"no host":  `{"request":{"capability_type":"network","request_id":"r","port":443}}`,
		"port 0":   `{"request":{"capability_type":"network","request_id":"r","host":"a"}}`,
		"port big": `{"request":{"capability_type":"network","request_id":"r","host":"a","port":70000}}`,
		"bad id":   `{"request":{"capability_type":"network","request_id":"a/b","host":"a","port":443}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRequest([]byte(body), time.Now()); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestDecisionBody(t *testing.T) {
	for _, d := range []Decision{Granted, GrantedSession, Denied, DeniedSession, Timeout} {
		var got map[string]string
		if err := json.Unmarshal(DecisionBody(d, ""), &got); err != nil {
			t.Fatalf("%s: %v", d, err)
		}
		if got["decision"] != string(d) {
			t.Fatalf("%s: body decision = %q", d, got["decision"])
		}
	}
	if !strings.Contains(string(DecisionBody(Denied, "not here")), "not here") {
		t.Fatal("reason missing from denial body")
	}
}

func TestBudgetAndHold(t *testing.T) {
	if got := BudgetFromHeader(""); got != 60*time.Second {
		t.Fatalf("empty budget = %v", got)
	}
	if got := BudgetFromHeader("120"); got != 120*time.Second {
		t.Fatalf("120 budget = %v", got)
	}
	if got := BudgetFromHeader("nope"); got != 60*time.Second {
		t.Fatalf("malformed budget = %v", got)
	}
	if got := BudgetFromHeader("100000"); got != time.Hour {
		t.Fatalf("oversized budget = %v", got)
	}
	if got := Hold(60 * time.Second); got != 60*time.Second-holdMargin {
		t.Fatalf("hold = %v", got)
	}
	if got := Hold(500 * time.Millisecond); got != 250*time.Millisecond {
		t.Fatalf("small hold = %v", got)
	}
}

func TestManagerDecideOnce(t *testing.T) {
	m := New()
	req := Request{RequestID: "r1", Host: "example.com", Port: 443, Received: time.Now()}
	ticket := m.Submit(req)
	if got := m.Count(); got != 1 {
		t.Fatalf("Count = %d", got)
	}
	got, ok := m.Decide("r1", Granted)
	if !ok || got.RequestID != "r1" {
		t.Fatalf("Decide = %+v, %v", got, ok)
	}
	if d := m.Wait(context.Background(), ticket, time.Second); d != Granted {
		t.Fatalf("Wait = %v", d)
	}
	if got := m.Count(); got != 0 {
		t.Fatalf("Count after decide = %d", got)
	}
	if _, ok := m.Decide("r1", Granted); ok {
		t.Fatal("second Decide succeeded")
	}
}

func TestManagerSessionDecision(t *testing.T) {
	m := New()
	ticket := m.Submit(Request{RequestID: "r1", Host: "example.com", Port: 443, Received: time.Now()})
	if _, ok := m.Decide("r1", GrantedSession); !ok {
		t.Fatal("Decide failed")
	}
	if d := m.Wait(context.Background(), ticket, time.Second); d != GrantedSession {
		t.Fatalf("Wait = %v", d)
	}
}

func TestManagerTimeoutIsSticky(t *testing.T) {
	m := New()
	req := Request{RequestID: "r1", Host: "example.com", Port: 443, Received: time.Now()}
	ticket := m.Submit(req)
	if d := m.Wait(context.Background(), ticket, 20*time.Millisecond); d != Timeout {
		t.Fatalf("Wait = %v", d)
	}
	if got := m.Count(); got != 0 {
		t.Fatalf("Count = %d", got)
	}
	retry := m.Submit(req)
	if retry.Decided == nil || *retry.Decided != Timeout {
		t.Fatalf("retry = %+v", retry)
	}
	if _, ok := m.Decide("r1", Granted); ok {
		t.Fatal("Decide after timeout succeeded")
	}
}

func TestManagerCancelAll(t *testing.T) {
	m := New()
	a := m.Submit(Request{RequestID: "a", Host: "a.example", Port: 443, Received: time.Now()})
	b := m.Submit(Request{RequestID: "b", Host: "b.example", Port: 443, Received: time.Now()})
	if got := m.CancelAll(); got != 2 {
		t.Fatalf("CancelAll = %d", got)
	}
	if d := m.Wait(context.Background(), a, time.Second); d != Timeout {
		t.Fatalf("a = %v", d)
	}
	if d := m.Wait(context.Background(), b, time.Second); d != Timeout {
		t.Fatalf("b = %v", d)
	}
	if got := m.Count(); got != 0 {
		t.Fatalf("Count = %d", got)
	}
}

func TestManagerPendingOldestFirst(t *testing.T) {
	m := New()
	now := time.Now()
	m.Submit(Request{RequestID: "new", Host: "new.example", Port: 443, Received: now.Add(time.Second)})
	m.Submit(Request{RequestID: "old", Host: "old.example", Port: 443, Received: now})
	pending := m.Pending()
	if len(pending) != 2 || pending[0].RequestID != "old" || pending[1].RequestID != "new" {
		t.Fatalf("pending order = %+v", pending)
	}
}

func TestManagerWaitCancelled(t *testing.T) {
	m := New()
	ticket := m.Submit(Request{RequestID: "r", Host: "example.com", Port: 443, Received: time.Now()})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d := m.Wait(ctx, ticket, time.Minute); d != Timeout {
		t.Fatalf("Wait = %v", d)
	}
	if got := m.Count(); got != 0 {
		t.Fatalf("Count = %d", got)
	}
}
