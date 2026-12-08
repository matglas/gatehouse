package ui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

func readNotify(t *testing.T, ts *testServer) notifySnapshot {
	t.Helper()
	status, body, header := ts.get(t, "/inbox/notify")
	if status != http.StatusOK {
		t.Fatalf("GET /inbox/notify = %d", status)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("notify Content-Type = %q", ct)
	}
	if cc := header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("notify Cache-Control = %q", cc)
	}
	var snapshot notifySnapshot
	if err := json.Unmarshal([]byte(body), &snapshot); err != nil {
		t.Fatalf("notify JSON: %v\n%s", err, body)
	}
	return snapshot
}

func TestInboxNotifyReportsWaitingRequests(t *testing.T) {
	ts := newTestServer(t)

	empty := readNotify(t, ts)
	if empty.Waiting != 0 || empty.Newest != "" || len(empty.Requests) != 0 {
		t.Fatalf("empty notify = %+v", empty)
	}

	first := ts.create(t, "ses-notify-one", nil)
	// Created is millisecond-resolution; keep the newest-first assertion stable.
	time.Sleep(2 * time.Millisecond)
	second := ts.create(t, "ses-notify-two", map[string]any{"summary": "second summary"})

	snapshot := readNotify(t, ts)
	if snapshot.Waiting != 2 {
		t.Fatalf("waiting = %d, want 2", snapshot.Waiting)
	}
	if len(snapshot.Requests) != 2 {
		t.Fatalf("requests = %+v, want 2", snapshot.Requests)
	}
	// Views are newest first, so the second create leads.
	if snapshot.Newest != second.ID {
		t.Fatalf("newest = %q, want %q", snapshot.Newest, second.ID)
	}
	got := snapshot.Requests[0]
	if got.ID != second.ID || got.Summary != "second summary" || got.State != core.StateNeedsYou {
		t.Fatalf("first request = %+v", got)
	}
	if got.Path != "/r/"+second.ID {
		t.Fatalf("path = %q", got.Path)
	}
	if got.Agent != "test" || got.Pane != "pane-test" || got.Steps != 1 {
		t.Fatalf("request provenance = %+v", got)
	}

	// A request that leaves the human-blocked set no longer raises a card.
	status := *ts.store.Status(first.ID)
	status.State = core.StateSucceeded
	if err := ts.store.SaveStatus(status); err != nil {
		t.Fatal(err)
	}
	snapshot = readNotify(t, ts)
	if snapshot.Waiting != 1 || len(snapshot.Requests) != 1 || snapshot.Requests[0].ID != second.ID {
		t.Fatalf("after success notify = %+v", snapshot)
	}
	if snapshot.Newest != second.ID {
		t.Fatalf("newest after success = %q, want %q", snapshot.Newest, second.ID)
	}
}

func TestInboxNotifyCapsRequestsButCountsAll(t *testing.T) {
	ts := newTestServer(t)
	for i := 0; i < notifyLimit+3; i++ {
		ts.create(t, fmt.Sprintf("ses-notify-cap-%d", i), nil)
	}

	snapshot := readNotify(t, ts)
	if snapshot.Waiting != notifyLimit+3 {
		t.Fatalf("waiting = %d, want %d", snapshot.Waiting, notifyLimit+3)
	}
	if len(snapshot.Requests) != notifyLimit {
		t.Fatalf("requests = %d, want cap %d", len(snapshot.Requests), notifyLimit)
	}
}

func TestInboxNotifyRejectsPost(t *testing.T) {
	ts := newTestServer(t)
	res, _ := ts.postForm(t, "/inbox/notify", url.Values{})
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /inbox/notify = %d", res.StatusCode)
	}
	if allow := res.Header.Get("Allow"); allow != http.MethodGet {
		t.Fatalf("POST /inbox/notify Allow = %q", allow)
	}
}
