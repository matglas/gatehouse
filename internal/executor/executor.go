// Package executor claims approved decisions, verifies their bindings and
// preconditions, and runs host or nono-sandboxed steps as separate processes.
// It is a faithful port of the TypeScript executor in src/executor.ts.
package executor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

// Config controls the executor loop.
type Config struct {
	// Interval is the poll delay when no decision was run. Zero means 1s.
	Interval time.Duration
	// Once runs a single pass and returns.
	Once bool
	// Logf receives human-readable progress lines. Nil discards them.
	Logf func(format string, args ...any)
}

// Executor runs approved decisions. It implements the supervisor Component
// interface.
type Executor struct {
	store *core.Store
	cfg   Config

	mu      sync.Mutex
	cancel  context.CancelFunc
	done    chan struct{}
	running bool
}

// New builds an executor over store.
func New(store *core.Store, cfg Config) *Executor {
	return &Executor{store: store, cfg: cfg}
}

// Name identifies the component to the supervisor.
func (e *Executor) Name() string { return "executor" }

func (e *Executor) interval() time.Duration {
	if e.cfg.Interval > 0 {
		return e.cfg.Interval
	}
	return time.Second
}

func (e *Executor) logf(format string, args ...any) {
	if e.cfg.Logf != nil {
		e.cfg.Logf(format, args...)
	}
}

// Run recovers stale leases, then polls until the context is cancelled. With
// Config.Once it performs exactly one pass and returns.
func (e *Executor) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	e.mu.Lock()
	e.cancel = cancel
	e.done = done
	e.running = true
	e.mu.Unlock()

	defer func() {
		cancel()
		e.mu.Lock()
		e.running = false
		close(done)
		e.mu.Unlock()
	}()

	return e.loop(ctx)
}

// Shutdown cancels the loop and waits for it to stop, bounded by ctx.
func (e *Executor) Shutdown(ctx context.Context) error {
	e.mu.Lock()
	cancel, done, running := e.cancel, e.done, e.running
	e.mu.Unlock()

	if !running {
		return nil
	}
	if cancel != nil {
		cancel()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Executor) loop(ctx context.Context) error {
	Recover(e.store)

	for {
		if ctx.Err() != nil {
			return nil
		}

		_ = e.store.ExpireOverdue()
		_ = e.store.ExpireSecrets()

		ran := false
		for _, decision := range e.pendingDecisions() {
			if ctx.Err() != nil {
				return nil
			}
			// Fail closed while the vault is locked: never claim a decision
			// that needs a password, so the human can unlock and the request
			// stays intact rather than being destroyed by a failed delivery.
			if len(decision.SecretBindings) > 0 && e.store.VaultLocked() {
				continue
			}
			if !e.store.Claim(decision) {
				continue
			}
			status := e.store.Status(decision.ID)
			if status != nil && status.State != core.StateApproved {
				e.store.Release(decision)
				continue
			}
			e.logf("claimed %s (%s) nonce %s", decision.ID, decision.Verb, shortNonce(decision.Nonce))
			state, _ := e.RunDecision(ctx, decision)
			e.logf("%s → %s", decision.ID, state)
			ran = true
			break
		}

		if e.cfg.Once {
			return nil
		}
		if !ran {
			timer := time.NewTimer(e.interval())
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
	}
}

// pendingDecisions gathers unconsumed, unexpired decisions oldest first. The
// caller claims; this only reads.
func (e *Executor) pendingDecisions() []core.DecisionRecord {
	now := nowMs()
	out := make([]core.DecisionRecord, 0)
	for _, record := range e.store.AllRequests() {
		for _, d := range e.store.Decisions(record.ID) {
			if d.ConsumedAt == nil && d.ExpiresAt > now {
				out = append(out, d)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

type verifiedPlan struct {
	steps   []core.StepSpec
	total   int
	mode    core.ExecMode
	profile string
}

func sameStringMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// verifyInvocation re-reads the frozen runbook bytes, re-normalizes them, and
// checks the approval's invocation hash. A non-empty string is the refusal
// reason.
func verifyInvocation(store *core.Store, decision core.DecisionRecord, record *core.RequestRecord) (*verifiedPlan, string) {
	file := filepath.Join(store.Paths().Runbooks, decision.RunbookSha+".txt")
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Sprintf("frozen runbook %s is missing", core.ShortSha(decision.RunbookSha))
	}
	if core.Sha256Bytes(raw) != decision.RunbookSha {
		return nil, "frozen runbook bytes do not match the approved hash"
	}

	doc, err := core.ParseDoc(string(raw))
	if err != nil {
		return nil, fmt.Sprintf("frozen runbook cannot be parsed: %v", err)
	}
	norm, err := core.Normalize(doc, record.Requester.Cwd, record.Profile)
	if err != nil {
		return nil, fmt.Sprintf("frozen runbook cannot be normalized: %v", err)
	}
	if decision.FromStep < 0 || decision.FromStep > len(norm.Steps) {
		return nil, "runbook step count changed after approval"
	}

	// Typed inputs and secret bindings are part of the approved revision. A
	// change to either invalidates the decision; fail closed.
	if decision.InputRevision != record.InputRevision ||
		!sameStringMap(decision.InputValues, record.InputValues) ||
		!sameStringMap(decision.SecretBindings, record.SecretBindings) {
		return nil, "typed inputs changed after approval"
	}
	values, missing, err := core.ValidateInputValues(norm.InputSpecs, decision.InputValues)
	if err != nil {
		return nil, "typed inputs are no longer valid"
	}
	if len(missing) > 0 {
		return nil, "a required typed input has no approved value"
	}
	if err := core.ValidateSecretBindings(norm.InputSpecs, decision.SecretBindings); err != nil {
		return nil, "password input bindings are no longer valid"
	}
	materialized := core.MaterializeSteps(norm.Steps, values)
	remaining := materialized[decision.FromStep:]

	expected := 0
	if decision.FromStep >= 0 && decision.FromStep <= len(record.Steps) {
		expected = len(record.Steps) - decision.FromStep
	}
	if len(remaining) != expected {
		return nil, "runbook step count changed after approval"
	}

	got := core.ApprovalInvocationHash(record.ID, remaining, norm.Mode, norm.Profile, decision.Narrowed,
		decision.InputRevision, values, decision.SecretBindings)
	if got != decision.InvocationSha {
		return nil, fmt.Sprintf(
			"rendered invocation does not match the approved hash (%s vs %s)",
			core.ShortSha(got), core.ShortSha(decision.InvocationSha),
		)
	}

	return &verifiedPlan{
		steps:   remaining,
		total:   len(materialized),
		mode:    norm.Mode,
		profile: norm.Profile,
	}, ""
}

// RunDecision verifies and executes one claimed decision. It returns the
// resulting state; a nil error means the state is authoritative.
func (e *Executor) RunDecision(ctx context.Context, decision core.DecisionRecord) (core.State, error) {
	record := e.store.Request(decision.ID)
	status := e.store.Status(decision.ID)
	if record == nil || status == nil {
		return core.StateExpired, nil
	}
	if len(decision.SecretBindings) > 0 && e.store.VaultLocked() {
		return status.State, fmt.Errorf("vault is locked; unlock it to deliver secret inputs")
	}

	if decision.ExpiresAt <= nowMs() {
		status.State = core.StateExpired
		status.Updated = nowMs()
		_ = e.store.SaveStatus(*status)
		return core.StateExpired, nil
	}

	verified, reason := verifyInvocation(e.store, decision, record)
	if verified == nil {
		status.State = core.StateIndeterminate
		status.Updated = nowMs()
		status.Error = reason
		_ = e.store.SaveStatus(*status)
		_, _ = e.store.Journal(core.JournalEntry{
			Type:    "execution.refused",
			Actor:   "executor",
			Subject: decision.ID,
			Mode:    decision.Mode,
			Payload: map[string]any{"nonce": decision.Nonce, "reason": reason},
		})
		return core.StateIndeterminate, nil
	}

	steps := verified.steps
	total := verified.total
	mode := verified.mode
	profile := verified.profile

	inputs := make([]string, 0, len(decision.Snapshot.Files))
	for _, f := range decision.Snapshot.Files {
		inputs = append(inputs, f.Path)
	}
	check := func() core.PreconditionSnapshot {
		return core.Snapshot(record.Requester.Cwd, inputs, profile)
	}

	current := check()
	if summary := core.ComparePreconditions(decision.Snapshot, current); summary != "" {
		e.setDrift(record.ID, status, decision, summary, current)
		e.store.Release(decision)
		return core.StateDrifted, nil
	}

	fromStep := decision.FromStep
	status.State = core.StateRunning
	status.Updated = nowMs()
	status.CurrentStep = &fromStep
	status.Drift = nil
	status.Error = ""
	_ = e.store.SaveStatus(*status)

	_, _ = e.store.Journal(core.JournalEntry{
		Type:        "execution.start",
		Actor:       "executor",
		Subject:     record.ID,
		Mode:        mode,
		NonoSession: sessionName(mode, record.ID, decision.FromStep),
		Payload: map[string]any{
			"nonce":             decision.Nonce,
			"from_step":         decision.FromStep,
			"invocation_sha256": decision.InvocationSha,
			"narrowed":          decision.Narrowed,
			"steps":             len(steps),
			"runbook_sha256":    decision.RunbookSha,
		},
	})

	stopHeartbeat := e.startHeartbeat(decision, record.ID)
	defer stopHeartbeat()

	finish := func(state core.State, errText string) {
		stopHeartbeat()
		status.State = state
		status.Updated = nowMs()
		status.Error = errText
		_ = e.store.SaveStatus(*status)
		e.store.ClearTransientLive(record.ID)

		index := 0
		if status.CurrentStep != nil {
			index = *status.CurrentStep
		}
		_, _ = e.store.Journal(core.JournalEntry{
			Type:        "execution." + string(state),
			Actor:       "executor",
			Subject:     record.ID,
			Mode:        mode,
			NonoSession: sessionName(mode, record.ID, index),
			Payload: map[string]any{
				"nonce":             decision.Nonce,
				"invocation_sha256": decision.InvocationSha,
				"error":             nilIfEmpty(errText),
				"steps":             status.Steps,
			},
		})
		e.store.Release(decision)
	}

	for _, step := range steps {
		observed := check()
		if summary := core.ComparePreconditions(decision.Snapshot, observed); summary != "" {
			stopHeartbeat()
			e.setDrift(record.ID, status, decision, summary, observed)
			e.store.Release(decision)
			return core.StateDrifted, nil
		}

		index := step.Index
		secretBearing := step.SecretBearing()
		status.CurrentStep = &index
		status.NonoSession = sessionName(mode, record.ID, index)
		setStep(status, core.StepResult{Index: index, State: core.StepRunning})
		status.Updated = nowMs()
		_ = e.store.SaveStatus(*status)

		argv := core.RenderStep(step, mode, profile, decision.Narrowed, core.ExecutionName(record.ID, index))
		_, _ = e.store.Journal(core.JournalEntry{
			Type:        "execution.step.start",
			Actor:       "executor",
			Subject:     record.ID,
			Mode:        mode,
			NonoSession: status.NonoSession,
			Payload: map[string]any{
				"step":           index,
				"name":           step.Name,
				"argv":           argv,
				"argv_sha256":    core.Sha256(core.Canonical(argv)),
				"cwd":            step.Cwd,
				"secret_bearing": secretBearing,
			},
		})

		// Decrypt password inputs immediately before delivery into locked
		// memory buffers. The buffers are zeroed and unlocked as soon as the
		// child has finished using its channel.
		delivery, lockedBufs, err := e.prepareSecretDelivery(record, decision, step)
		if err != nil {
			exit := 127
			ms := int64(0)
			setStep(status, core.StepResult{Index: index, State: core.StepFailed, Exit: &exit, Ms: &ms})
			status.Updated = nowMs()
			_, _ = e.store.Journal(core.JournalEntry{
				Type:    "execution.secret_unavailable",
				Actor:   "executor",
				Subject: record.ID,
				Mode:    mode,
				Payload: map[string]any{"step": index, "error": "secret input unavailable"},
			})
			finish(core.StateFailed, fmt.Sprintf("step %d could not receive its secret input: unavailable or vault locked", index+1))
			return core.StateFailed, nil
		}

		cwd := step.Cwd
		if cwd == "" {
			cwd = record.Requester.Cwd
		}
		lastLive := ""
		live := func(live string) {
			if live == "" || live == lastLive {
				return
			}
			lastLive = live
			if secretBearing {
				// Memory-only transient display for the human; never persisted.
				e.store.SetTransientLive(record.ID, index, live)
				return
			}
			setStep(status, core.StepResult{Index: index, State: core.StepRunning, Tail: live})
			// Keep the step-start Updated: the page renders it as "started".
			_ = e.store.SaveStatus(*status)
		}
		outcome := runStepWithDelivery(ctx, argv, cwd, step.Env, step.TimeoutS, live, delivery, secretBearing)
		for _, b := range lockedBufs {
			b.Destroy()
		}
		lockedBufs = nil
		if secretBearing {
			e.store.ClearTransientLive(record.ID)
			if outcome.started {
				for _, bind := range step.SecretBindings {
					entryID := decision.SecretBindings[bind.Input]
					_, _ = e.store.Journal(core.JournalEntry{
						Type:    "secret.delivered",
						Actor:   "executor",
						Subject: entryID,
						Mode:    mode,
						Payload: map[string]any{
							"request": record.ID,
							"step":    index,
							"channel": bind.ChannelText(),
							"action":  "deliver",
						},
					})
				}
			}
		}

		output := ""
		if !secretBearing {
			output = writeOutput(e.store, record.ID, index, outcome)
		}

		expectedExit := 0
		if step.Expect.Exit != nil {
			expectedExit = *step.Expect.Exit
		}
		want := ""
		wantSet := step.Expect.StdoutContains != nil
		if !secretBearing && wantSet {
			want = *step.Expect.StdoutContains
		}
		// Match the retained head or the true tail separately; never join them,
		// so a dropped middle cannot fake a match.
		sawWant := !wantSet || strings.Contains(outcome.stdout, want) || strings.Contains(outcome.stdoutTail, want)
		ok := outcome.exit == expectedExit && sawWant

		exit := outcome.exit
		ms := outcome.ms
		stepState := core.StepFailed
		if ok {
			stepState = core.StepOK
		}
		resultView := core.StepResult{Index: index, State: stepState, Exit: &exit, Ms: &ms}
		if !secretBearing {
			resultView.Tail = outcomeTail(outcome)
			resultView.Output = output
		}
		setStep(status, resultView)
		status.Updated = nowMs()
		_ = e.store.SaveStatus(*status)

		eventType := "execution.step.failed"
		if ok {
			eventType = "execution.step.ok"
		}
		payload := map[string]any{
			"step":          index,
			"exit":          outcome.exit,
			"expected_exit": expectedExit,
			"ms":            outcome.ms,
			"timed_out":     outcome.timedOut,
		}
		if secretBearing {
			// Exit status and timing only: no output, tail, length, or digest.
			payload["secret_bearing"] = true
		} else {
			payload["output_ref"] = output
			payload["stdout_sha256"] = core.Sha256(outcome.stdout)
			payload["stderr_sha256"] = core.Sha256(outcome.stderr)
			payload["stdout_bytes"] = outcome.stdoutBytes
			payload["stderr_bytes"] = outcome.stderrBytes
			payload["stdout_truncated"] = outcome.stdoutTruncated
			payload["stderr_truncated"] = outcome.stderrTruncated
		}
		_, _ = e.store.Journal(core.JournalEntry{
			Type:        eventType,
			Actor:       "executor",
			Subject:     record.ID,
			Mode:        mode,
			NonoSession: status.NonoSession,
			Payload:     payload,
		})

		if !ok {
			reason := fmt.Sprintf("step %d exited %d, expected %d", index+1, outcome.exit, expectedExit)
			if outcome.timedOut {
				reason = fmt.Sprintf("step %d timed out after %ds", index+1, step.TimeoutS)
			} else if wantSet {
				reason += fmt.Sprintf(" and stdout containing %q", want)
			}
			finish(core.StateFailed, reason)
			return core.StateFailed, nil
		}

		more := index < total-1
		if step.Checkpoint && more {
			status.State = core.StatePaused
			status.PausedFrom = &index
			status.Updated = nowMs()
			_ = e.store.SaveStatus(*status)
			_, _ = e.store.Journal(core.JournalEntry{
				Type:    "execution.checkpoint",
				Actor:   "executor",
				Subject: record.ID,
				Mode:    mode,
				Payload: map[string]any{
					"step":      index,
					"remaining": len(steps) - index - 1,
					"nonce":     decision.Nonce,
				},
			})
			stopHeartbeat()
			e.store.Release(decision)
			return core.StatePaused, nil
		}
	}

	finish(core.StateSucceeded, "")
	return core.StateSucceeded, nil
}

// setDrift records a precondition mismatch and journals execution.drifted.
func (e *Executor) setDrift(id string, status *core.StatusRecord, decision core.DecisionRecord, summary string, observed core.PreconditionSnapshot) {
	status.State = core.StateDrifted
	status.Updated = nowMs()
	drift := core.DriftFrom(summary, headOr(decision.Snapshot.Head), headOr(observed.Head))
	status.Drift = &drift
	status.Error = summary
	_ = e.store.SaveStatus(*status)
	_, _ = e.store.Journal(core.JournalEntry{
		Type:    "execution.drifted",
		Actor:   "executor",
		Subject: id,
		Mode:    decision.Mode,
		Payload: map[string]any{
			"nonce":    decision.Nonce,
			"reason":   summary,
			"approved": decision.Snapshot,
			"observed": observed,
		},
	})
}

// startHeartbeat refreshes the lease file every 10s until the returned stop
// function is called (idempotent).
func (e *Executor) startHeartbeat(decision core.DecisionRecord, requestID string) func() {
	lease := filepath.Join(e.store.Paths().Leases, decision.Nonce+".json")
	stop := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once
	go func() {
		defer close(done)
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if _, err := os.Stat(lease); err != nil {
					continue
				}
				data := fmt.Sprintf(`{"pid":%d,"at":%d,"request":%q}`, os.Getpid(), nowMs(), requestID)
				_ = os.WriteFile(lease, []byte(data), 0o600)
			}
		}
	}()
	return func() {
		once.Do(func() {
			close(stop)
			<-done
		})
	}
}

/* ── small helpers ─────────────────────────────────────── */

func nowMs() int64 { return time.Now().UnixMilli() }

func shortNonce(nonce string) string {
	if len(nonce) <= 8 {
		return nonce
	}
	return nonce[:8]
}

func sessionName(mode core.ExecMode, requestID string, step int) string {
	if mode != core.ModeSandboxed {
		return ""
	}
	return core.ExecutionName(requestID, step)
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func headOr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func setStep(status *core.StatusRecord, next core.StepResult) {
	for i := range status.Steps {
		if status.Steps[i].Index == next.Index {
			status.Steps[i] = next
			return
		}
	}
	status.Steps = append(status.Steps, next)
}
