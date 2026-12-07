package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

func testProvenance(cwd string) core.Provenance {
	return core.Provenance{
		Agent:     "test",
		Pane:      "pane-1",
		Workspace: "ws-1",
		Session:   "ses-test",
		Host:      "localhost",
		Cwd:       cwd,
		CapSha:    "attested",
		UID:       os.Getuid(),
	}
}

func hostDoc(steps []map[string]any) string {
	doc := map[string]any{
		"gatehouse": 1,
		"summary":   "executor hardening",
		"rationale": "test",
		"mode":      "host",
		"steps":     steps,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func newStore(t *testing.T) *core.Store {
	t.Helper()
	store, err := core.New(t.TempDir(), "test")
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	return store
}

// approve files and approves a host-mode runbook, then claims the decision.
func approve(t *testing.T, store *core.Store, doc, cwd string) (string, core.DecisionRecord) {
	t.Helper()
	created, err := store.Create(core.RequestInput{Doc: doc, Provenance: testProvenance(cwd)})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	res := store.Decide(created.ID, core.DecideInput{
		Verb:              "approve-scoped",
		Actor:             "m",
		Ceremony:          core.CeremonyLocalConfirm,
		AllowLocalConfirm: true,
	})
	if !res.OK {
		t.Fatalf("Decide: %s (%d)", res.Message, res.Status)
	}
	decision := store.PendingDecision(created.ID)
	if decision == nil {
		t.Fatal("no pending decision after approval")
	}
	if !store.Claim(*decision) {
		t.Fatal("could not claim approved decision")
	}
	return created.ID, *decision
}

func countJournal(store *core.Store, eventType, subject string) int {
	n := 0
	for _, entry := range store.JournalEntries() {
		if entry.Type == eventType && entry.Subject == subject {
			n++
		}
	}
	return n
}

func TestTimeoutKillsChildAndDescendants(t *testing.T) {
	cwd := t.TempDir()
	store := newStore(t)

	script := "trap '' TERM; (sleep 2; echo GRANDCHILD-SURVIVED >&2) & sleep 5"
	id, decision := approve(t, store, hostDoc([]map[string]any{{
		"name":    "hang",
		"run":     []string{"/bin/sh", "-c", script},
		"timeout": "1s",
	}}), cwd)

	exec := New(store, Config{})
	state, err := exec.RunDecision(context.Background(), decision)
	if err != nil {
		t.Fatalf("RunDecision: %v", err)
	}
	if state != core.StateFailed {
		t.Fatalf("state = %s, want failed", state)
	}

	status := store.Status(id)
	if status == nil || status.State != core.StateFailed {
		t.Fatalf("status = %+v, want failed", status)
	}
	if len(status.Steps) != 1 || status.Steps[0].Exit == nil {
		t.Fatalf("step result = %+v", status.Steps)
	}
	if got := *status.Steps[0].Exit; got != 124 {
		t.Fatalf("exit = %d, want 124", got)
	}
	if !strings.Contains(status.Error, "timed out") {
		t.Fatalf("error = %q, want timeout message", status.Error)
	}
	if strings.Contains(status.Steps[0].Tail, "GRANDCHILD-SURVIVED") {
		t.Fatalf("descendant survived the timeout: tail=%q", status.Steps[0].Tail)
	}
}

func TestOutputCapAndTail(t *testing.T) {
	cwd := t.TempDir()
	store := newStore(t)

	script := "yes A | head -c 300000; yes B | head -c 300000 1>&2"
	id, decision := approve(t, store, hostDoc([]map[string]any{{
		"name":    "big",
		"run":     []string{"/bin/sh", "-c", script},
		"timeout": "10s",
	}}), cwd)

	state, err := New(store, Config{}).RunDecision(context.Background(), decision)
	if err != nil {
		t.Fatalf("RunDecision: %v", err)
	}
	if state != core.StateSucceeded {
		t.Fatalf("state = %s, want succeeded", state)
	}

	status := store.Status(id)
	if status == nil || len(status.Steps) != 1 || status.Steps[0].Output == "" {
		t.Fatalf("missing output step: %+v", status)
	}
	output, err := os.ReadFile(status.Steps[0].Output)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	text := string(output)
	wantHeader := " (truncated to the first 262144 bytes)"
	if !strings.Contains(text, "# stdout 300000 bytes"+wantHeader) {
		t.Fatalf("stdout header missing:\n%s", firstLine(text, 6))
	}
	if !strings.Contains(text, "# stderr 300000 bytes"+wantHeader) {
		t.Fatalf("stderr header missing:\n%s", firstLine(text, 6))
	}
	if len(output) > outputCap*2+2048 {
		t.Fatalf("output file is %d bytes, too large", len(output))
	}

	tail := status.Steps[0].Tail
	if len(tail) > tailCap {
		t.Fatalf("tail is %d bytes, want <= %d", len(tail), tailCap)
	}
	if !strings.Contains(tail, "B") {
		t.Fatalf("tail does not contain the stderr tail: %q", tail)
	}

	entry := findJournal(store, "execution.step.ok", id)
	if entry == nil {
		t.Fatal("no execution.step.ok journal entry")
	}
	if got := entry.Payload["stdout_bytes"]; got != float64(300000) {
		t.Fatalf("stdout_bytes = %v, want 300000", got)
	}
	if got := entry.Payload["stderr_bytes"]; got != float64(300000) {
		t.Fatalf("stderr_bytes = %v, want 300000", got)
	}
	if got := entry.Payload["stdout_truncated"]; got != true {
		t.Fatalf("stdout_truncated = %v, want true", got)
	}
	if got := entry.Payload["stderr_truncated"]; got != true {
		t.Fatalf("stderr_truncated = %v, want true", got)
	}
}

func TestTwoStoresClaimExactlyOnce(t *testing.T) {
	dir := t.TempDir()
	a, err := core.New(dir, "test")
	if err != nil {
		t.Fatalf("core.New a: %v", err)
	}
	b, err := core.New(dir, "test")
	if err != nil {
		t.Fatalf("core.New b: %v", err)
	}
	cwd := t.TempDir()
	created, err := a.Create(core.RequestInput{
		Doc:        hostDoc([]map[string]any{{"name": "x", "run": []string{"/usr/bin/true"}}}),
		Provenance: testProvenance(cwd),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	res := a.Decide(created.ID, core.DecideInput{
		Verb:              "approve-scoped",
		Actor:             "m",
		Ceremony:          core.CeremonyLocalConfirm,
		AllowLocalConfirm: true,
	})
	if !res.OK {
		t.Fatalf("Decide: %s", res.Message)
	}
	decision := a.PendingDecision(created.ID)
	if decision == nil {
		t.Fatal("no pending decision")
	}

	wins := 0
	if a.Claim(*decision) {
		wins++
	}
	if b.Claim(*decision) {
		wins++
	}
	if wins != 1 {
		t.Fatalf("claims = %d, want exactly 1", wins)
	}
	if b.Claim(*decision) {
		t.Fatal("a consumed decision was claimed again")
	}

	decisions := a.Decisions(created.ID)
	if len(decisions) != 1 || decisions[0].ConsumedAt == nil {
		t.Fatalf("decision was not marked consumed: %+v", decisions)
	}
}

func TestRecoverMarksDeadLeaseIndeterminateAndDoesNotRetry(t *testing.T) {
	store := newStore(t)
	cwd := t.TempDir()
	id, decision := approve(t, store, hostDoc([]map[string]any{{
		"name": "x",
		"run":  []string{"/usr/bin/true"},
	}}), cwd)

	status := store.Status(id)
	status.State = core.StateRunning
	status.Updated = time.Now().UnixMilli()
	if err := store.SaveStatus(*status); err != nil {
		t.Fatalf("SaveStatus: %v", err)
	}

	lease := filepath.Join(store.Paths().Leases, decision.Nonce+".json")
	if err := os.WriteFile(lease, []byte(`{"pid":999999,"at":1,"request":"`+id+`"}`), 0o600); err != nil {
		t.Fatalf("write lease: %v", err)
	}

	Recover(store)

	if got := store.Status(id).State; got != core.StateIndeterminate {
		t.Fatalf("state = %s, want indeterminate", got)
	}
	if _, err := os.Stat(lease); !os.IsNotExist(err) {
		t.Fatalf("stale lease still exists: %v", err)
	}
	if countJournal(store, "execution.indeterminate", id) == 0 {
		t.Fatal("missing execution.indeterminate journal entry")
	}

	before := countJournal(store, "execution.step.start", id)
	exec := New(store, Config{Once: true})
	if err := exec.Run(context.Background()); err != nil {
		t.Fatalf("Run once: %v", err)
	}
	if got := store.Status(id).State; got != core.StateIndeterminate {
		t.Fatalf("after once state = %s, want indeterminate", got)
	}
	if after := countJournal(store, "execution.step.start", id); after != before {
		t.Fatalf("executor retried the indeterminate request: %d -> %d", before, after)
	}
}

func TestRecoverLeavesLiveLeaseAlone(t *testing.T) {
	store := newStore(t)
	cwd := t.TempDir()
	id, decision := approve(t, store, hostDoc([]map[string]any{{
		"name": "x",
		"run":  []string{"/usr/bin/true"},
	}}), cwd)

	status := store.Status(id)
	status.State = core.StateRunning
	status.Updated = time.Now().UnixMilli()
	if err := store.SaveStatus(*status); err != nil {
		t.Fatalf("SaveStatus: %v", err)
	}

	lease := filepath.Join(store.Paths().Leases, decision.Nonce+".json")
	payload := []byte(`{"pid":` + itoa(os.Getpid()) + `,"at":1,"request":"` + id + `"}`)
	if err := os.WriteFile(lease, payload, 0o600); err != nil {
		t.Fatalf("write lease: %v", err)
	}

	Recover(store)

	if got := store.Status(id).State; got != core.StateRunning {
		t.Fatalf("state = %s, want running", got)
	}
	if _, err := os.Stat(lease); err != nil {
		t.Fatalf("live lease was removed: %v", err)
	}
}

func TestPreconditionDriftRefusesBeforeExecuting(t *testing.T) {
	cwd := t.TempDir()
	input := filepath.Join(cwd, "input.txt")
	if err := os.WriteFile(input, []byte("one"), 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}

	store := newStore(t)
	id, decision := approve(t, store, hostDoc([]map[string]any{{
		"name":   "x",
		"run":    []string{"/usr/bin/true"},
		"inputs": []string{input},
	}}), cwd)

	if err := os.WriteFile(input, []byte("two"), 0o600); err != nil {
		t.Fatalf("modify input: %v", err)
	}

	state, err := New(store, Config{}).RunDecision(context.Background(), decision)
	if err != nil {
		t.Fatalf("RunDecision: %v", err)
	}
	if state != core.StateDrifted {
		t.Fatalf("state = %s, want drifted", state)
	}
	status := store.Status(id)
	if status == nil || status.State != core.StateDrifted {
		t.Fatalf("status = %+v, want drifted", status)
	}
	if status.Drift == nil || status.Error == "" {
		t.Fatalf("missing drift/error: drift=%+v error=%q", status.Drift, status.Error)
	}
	if countJournal(store, "execution.step.start", id) != 0 {
		t.Fatal("a drifted decision still executed a step")
	}
	if countJournal(store, "execution.drifted", id) == 0 {
		t.Fatal("missing execution.drifted journal entry")
	}
	lease := filepath.Join(store.Paths().Leases, decision.Nonce+".json")
	if _, err := os.Stat(lease); !os.IsNotExist(err) {
		t.Fatalf("lease was not released on drift: %v", err)
	}
}

func TestCheckpointPausesAndReleasesLease(t *testing.T) {
	store := newStore(t)
	cwd := t.TempDir()
	id, decision := approve(t, store, hostDoc([]map[string]any{
		{"name": "one", "run": []string{"/usr/bin/true"}, "checkpoint": true},
		{"name": "two", "run": []string{"/usr/bin/true"}},
	}), cwd)

	state, err := New(store, Config{}).RunDecision(context.Background(), decision)
	if err != nil {
		t.Fatalf("RunDecision: %v", err)
	}
	if state != core.StatePaused {
		st := store.Status(id)
		t.Fatalf("state = %s, want paused (status=%+v)", state, st)
	}
	status := store.Status(id)
	if status == nil || status.State != core.StatePaused {
		t.Fatalf("status = %+v, want paused", status)
	}
	if status.PausedFrom == nil || *status.PausedFrom != 0 {
		t.Fatalf("pausedFrom = %v, want 0", status.PausedFrom)
	}
	if len(status.Steps) != 2 || status.Steps[0].State != core.StepOK || status.Steps[1].State != core.StepPending {
		t.Fatalf("steps = %+v", status.Steps)
	}
	if countJournal(store, "execution.checkpoint", id) == 0 {
		t.Fatal("missing execution.checkpoint journal entry")
	}
	lease := filepath.Join(store.Paths().Leases, decision.Nonce+".json")
	if _, err := os.Stat(lease); !os.IsNotExist(err) {
		t.Fatalf("lease was not released on pause: %v", err)
	}
}

func TestStepEnvOverridesProcessEnv(t *testing.T) {
	const key = "GATEHOUSE_EXECUTOR_ENV_TEST"
	t.Setenv(key, "process")

	store := newStore(t)
	cwd := t.TempDir()
	script := `printf '%s' "$GATEHOUSE_EXECUTOR_ENV_TEST"`
	id, decision := approve(t, store, hostDoc([]map[string]any{{
		"name":    "env",
		"run":     []string{"/bin/sh", "-c", script},
		"env":     map[string]string{key: "override"},
		"timeout": "10s",
	}}), cwd)

	state, err := New(store, Config{}).RunDecision(context.Background(), decision)
	if err != nil {
		t.Fatalf("RunDecision: %v", err)
	}
	if state != core.StateSucceeded {
		st := store.Status(id)
		t.Fatalf("state = %s, want succeeded (status=%+v)", state, st)
	}

	status := store.Status(id)
	if status == nil || len(status.Steps) != 1 || status.Steps[0].Output == "" {
		t.Fatalf("missing output step: %+v", status)
	}
	output, err := os.ReadFile(status.Steps[0].Output)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if text := string(output); !strings.Contains(text, "## stdout\noverride\n## stderr\n") {
		t.Fatalf("step env did not override the process env:\n%s", text)
	}
}

func findJournal(store *core.Store, eventType, subject string) *core.JournalEntry {
	entries := store.JournalEntries()
	for i := range entries {
		if entries[i].Type == eventType && entries[i].Subject == subject {
			return &entries[i]
		}
	}
	return nil
}

func firstLine(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
