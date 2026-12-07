package ui

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

func twoStepRunbook() map[string]any {
	return map[string]any{
		"steps": []any{
			map[string]any{"name": "first", "run": []string{"/bin/echo", "one"}, "timeout": "10s"},
			map[string]any{"name": "second", "run": []string{"/bin/echo", "two"}, "timeout": "10s"},
		},
	}
}

func TestLiveDetailProgress(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-live-detail", twoStepRunbook())

	exit := 0
	ms := int64(12)
	st := *ts.store.Status(created.ID)
	st.State = core.StateRunning
	st.NonoSession = "nono-test-1"
	st.Updated = time.Now().UnixMilli()
	st.Steps = []core.StepResult{
		{Index: 0, State: core.StepOK, Exit: &exit, Ms: &ms, Tail: "first done"},
		{Index: 1, State: core.StepRunning, Tail: "live line one\nlive line two"},
	}
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}

	status, body, _ := ts.get(t, "/r/"+created.ID)
	if status != 200 {
		t.Fatalf("GET running detail = %d", status)
	}
	for _, want := range []string{
		`class="progress-sticky"`,
		`class="seg s-ok"`,
		`class="seg s-running"`,
		`id="step-1"`,
		`data-live-step="1"`,
		`live line one`,
		`step 2 of 2`,
		`id="gh-detail"`,
		`data-live-url="/r/` + created.ID + `/live"`,
		`data-focus="step-1"`,
		`src="/detail.js"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("running detail missing %q:\n%s", want, body)
		}
	}

	status, js, jsHeader := ts.get(t, "/detail.js")
	if status != 200 {
		t.Fatalf("GET /detail.js = %d", status)
	}
	if ct := jsHeader.Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
		t.Fatalf("detail.js Content-Type = %q", ct)
	}
	if !strings.Contains(js, "gh-detail") || !strings.Contains(js, "data-live-step") {
		t.Fatal("detail.js does not target the live detail page")
	}
}

func TestLiveEndpoint(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-live-endpoint", nil)

	st := *ts.store.Status(created.ID)
	st.State = core.StateRunning
	st.Updated = time.Now().UnixMilli()
	st.Steps = []core.StepResult{{Index: 0, State: core.StepRunning, Tail: "live secret"}}
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}

	status, body, header := ts.get(t, "/r/"+created.ID+"/live")
	if status != 200 {
		t.Fatalf("GET live = %d %s", status, body)
	}
	if got := header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("live Cache-Control = %q", got)
	}
	var snap liveRequestSnapshot
	if err := json.Unmarshal([]byte(body), &snap); err != nil {
		t.Fatalf("live JSON: %v", err)
	}
	if snap.State != core.StateRunning || len(snap.Steps) != 1 {
		t.Fatalf("live snapshot = %+v", snap)
	}
	if snap.Steps[0].State != core.StepRunning || snap.Steps[0].Live != "live secret" {
		t.Fatalf("live step = %+v", snap.Steps[0])
	}

	// The same rolling tail must not reach the agent before retrieval approval.
	token := ts.store.IssueToken("ses-live-endpoint")
	ps, ok := ts.store.PublicStatus(created.ID, token)
	if !ok {
		t.Fatal("agent status not found")
	}
	if ps.Steps[0].Tail != "" {
		t.Fatalf("agent saw a running tail before approval: %q", ps.Steps[0].Tail)
	}
}

func TestProgressStepNamesTheStepToLookAt(t *testing.T) {
	mk := func(state core.State, states ...core.StepState) core.Request {
		r := core.Request{State: state}
		for i, s := range states {
			r.Steps = append(r.Steps, core.StepView{Index: i, State: s})
		}
		return r
	}
	cases := []struct {
		name string
		req  core.Request
		want int
	}{
		{"needs you first pending", mk(core.StateNeedsYou, core.StepPending, core.StepPending), 1},
		{"running step", mk(core.StateRunning, core.StepOK, core.StepRunning), 2},
		{"succeeded last step", mk(core.StateSucceeded, core.StepOK, core.StepOK), 2},
		{"failed step", mk(core.StateFailed, core.StepFailed, core.StepPending), 1},
		{"denied none ran", mk(core.StateDenied, core.StepSkipped, core.StepSkipped), 0},
		{"paused next step", mk(core.StatePaused, core.StepOK, core.StepPending), 2},
	}
	for _, tc := range cases {
		if got := progressStep(tc.req); got != tc.want {
			t.Errorf("%s: progressStep = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestFinishedFocus(t *testing.T) {
	ts := newTestServer(t)
	created := ts.create(t, "ses-finished-focus", nil)

	exit := 0
	ms := int64(9)
	st := *ts.store.Status(created.ID)
	st.State = core.StateSucceeded
	st.Updated = time.Now().UnixMilli()
	st.Steps = []core.StepResult{{Index: 0, State: core.StepOK, Exit: &exit, Ms: &ms, Tail: "done"}}
	if err := ts.store.SaveStatus(st); err != nil {
		t.Fatal(err)
	}

	status, body, _ := ts.get(t, "/r/"+created.ID)
	if status != 200 {
		t.Fatalf("GET finished detail = %d", status)
	}
	if !strings.Contains(body, `data-focus="step-0"`) {
		t.Fatalf("finished detail did not focus the output step:\n%s", body)
	}
	if !strings.Contains(body, `output · step 01 · exit 0 · 9ms`) {
		t.Fatalf("finished detail missing the output header:\n%s", body)
	}
}
