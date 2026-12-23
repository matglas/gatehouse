package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/vault"
)

const execVaultPass = "exec-vault-passphrase-1234"

func execDoc(pwInputs []string, steps []map[string]any, extra map[string]any) string {
	inputs := map[string]any{}
	for _, name := range pwInputs {
		inputs[name] = map[string]any{"type": "password", "label": name}
	}
	doc := map[string]any{
		"gatehouse": 1,
		"summary":   "secret delivery",
		"rationale": "test",
		"mode":      "host",
		"inputs":    inputs,
		"steps":     steps,
	}
	for k, v := range extra {
		doc[k] = v
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func setupExecVault(t *testing.T, store *core.Store) {
	t.Helper()
	store.Vault().SetKDFParams(vault.MinScryptN, vault.MinScryptR, vault.MinScryptP)
	if err := store.InitializeVault(execVaultPass, "m"); err != nil {
		t.Fatalf("InitializeVault: %v", err)
	}
}

func createSecretFor(t *testing.T, store *core.Store, label, value string) vault.Meta {
	t.Helper()
	meta, err := store.CreateSecret(label, "", []byte(value), time.Now().Add(15*time.Minute).UnixMilli(), "m")
	if err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	return meta
}

func approveWithInputs(t *testing.T, store *core.Store, doc, cwd string, values, bindings map[string]string) (string, core.DecisionRecord) {
	t.Helper()
	created, err := store.Create(core.RequestInput{Doc: doc, Provenance: testProvenance(cwd)})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if res := store.SetInputs(created.ID, values, bindings, "m"); !res.OK {
		t.Fatalf("SetInputs: %+v", res)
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
		t.Fatal("no pending decision")
	}
	if !store.Claim(*decision) {
		t.Fatal("could not claim decision")
	}
	return created.ID, *decision
}

func scanDirFor(t *testing.T, root, needle string) []string {
	t.Helper()
	var hits []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		if strings.Contains(string(raw), needle) {
			hits = append(hits, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

func TestSecretDeliveryStdinAndMultipleFDsAcrossSteps(t *testing.T) {
	const sentinel = "SENTINEL-STDIN-FD-DELIVERY-98765"
	store := newStore(t)
	setupExecVault(t, store)
	meta := createSecretFor(t, store, "db", sentinel)

	work := t.TempDir()
	cwd := t.TempDir()
	files := map[string]string{
		"stdin": filepath.Join(work, "stdin.out"),
		"fd3":   filepath.Join(work, "fd3.out"),
		"fd5":   filepath.Join(work, "fd5.out"),
		"env":   filepath.Join(work, "env.txt"),
		"argv":  filepath.Join(work, "argv.txt"),
	}
	steps := []map[string]any{
		{
			"name": "stdin-step",
			"run":  []any{"/bin/sh", "-c", `cat > "$OUTFILE"; cat "$OUTFILE"; env > "$ENVFILE"; printf '%s\n' "$0" "$@" > "$ARGVFILE"`},
			"env":  map[string]any{"OUTFILE": files["stdin"], "ENVFILE": files["env"], "ARGVFILE": files["argv"]},
			"secrets": []any{map[string]any{
				"input": "pw", "channel": "stdin",
			}},
		},
		{
			"name": "fd3-step",
			"run":  []any{"/bin/sh", "-c", `cat <&3 > "$OUTFILE"`},
			"env":  map[string]any{"OUTFILE": files["fd3"]},
			"secrets": []any{map[string]any{
				"input": "pw", "fd": 3,
			}},
		},
		{
			"name": "fd5-step",
			"run":  []any{"/bin/sh", "-c", `cat <&5 > "$OUTFILE"`},
			"env":  map[string]any{"OUTFILE": files["fd5"]},
			"secrets": []any{map[string]any{
				"input": "pw", "channel": "fd", "fd": 5,
			}},
		},
	}
	doc := execDoc([]string{"pw"}, steps, map[string]any{"ttl": "10m"})
	id, decision := approveWithInputs(t, store, doc, cwd, nil, map[string]string{"pw": meta.ID})

	// The secret value is never in the frozen argv/env or decision record.
	rec := store.Request(id)
	for _, st := range rec.Steps {
		for _, arg := range st.Argv {
			if strings.Contains(arg, sentinel) {
				t.Fatal("secret leaked into step argv")
			}
		}
		for k, v := range st.Env {
			if strings.Contains(v, sentinel) {
				t.Fatalf("secret leaked into env %s", k)
			}
		}
	}
	rawDecision, _ := os.ReadFile(filepath.Join(store.Paths().Decisions, id+"-"+decision.Nonce+".json"))
	if strings.Contains(string(rawDecision), sentinel) {
		t.Fatal("secret leaked into decision file")
	}

	state, err := New(store, Config{}).RunDecision(context.Background(), decision)
	if err != nil {
		t.Fatalf("RunDecision: %v", err)
	}
	if state != core.StateSucceeded {
		t.Fatalf("state = %s, status=%+v", state, store.Status(id))
	}
	for name, path := range map[string]string{
		"stdin": files["stdin"], "fd3": files["fd3"], "fd5": files["fd5"],
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s helper output: %v", name, err)
		}
		if string(raw) != sentinel {
			t.Fatalf("%s received %q, want sentinel", name, raw)
		}
	}
	envRaw, _ := os.ReadFile(files["env"])
	if strings.Contains(string(envRaw), sentinel) {
		t.Fatal("secret appeared in child environment")
	}
	argvRaw, _ := os.ReadFile(files["argv"])
	if strings.Contains(string(argvRaw), sentinel) {
		t.Fatal("secret appeared in child argv")
	}

	// Output of secret-bearing steps is not persisted and not agent-retrievable.
	status := store.Status(id)
	if status == nil || len(status.Steps) != 3 {
		t.Fatalf("status = %+v", status)
	}
	for i, st := range status.Steps {
		if st.State != core.StepOK || st.Tail != "" || st.Output != "" || st.Retrieval != nil {
			t.Fatalf("step %d result = %+v", i, st)
		}
	}
	if _, err := os.Stat(filepath.Join(store.Paths().Outputs, id)); !os.IsNotExist(err) {
		t.Fatalf("secret-bearing step persisted an output directory: %v", err)
	}
	// No state file or journal contains the plaintext sentinel.
	root := filepath.Dir(store.Paths().Journal)
	if hits := scanDirFor(t, root, sentinel); len(hits) != 0 {
		t.Fatalf("plaintext sentinel persisted in %v", hits)
	}
	// Journal contains access metadata but no output hashes/lengths for the
	// secret-bearing steps.
	for _, e := range store.JournalEntries() {
		if e.Type == "execution.step.ok" && e.Subject == id {
			if e.Payload["secret_bearing"] != true {
				t.Fatalf("secret step journal missing marker: %+v", e.Payload)
			}
			for _, forbidden := range []string{"stdout_sha256", "stderr_sha256", "stdout_bytes", "stderr_bytes", "output_ref"} {
				if _, ok := e.Payload[forbidden]; ok {
					t.Fatalf("secret step journal has %s: %+v", forbidden, e.Payload)
				}
			}
		}
	}
	// Reserved entry is destroyed when the request succeeds.
	if _, ok := store.Vault().Get(meta.ID); ok {
		t.Fatal("reserved secret survived terminal success")
	}
	// Public status exposes no secret value and no secret entry id.
	token := store.IssueToken(rec.Requester.Session)
	pub, ok := store.PublicStatus(id, token)
	if !ok {
		t.Fatal("PublicStatus missing")
	}
	pubJSON, _ := json.Marshal(pub)
	if strings.Contains(string(pubJSON), sentinel) || strings.Contains(string(pubJSON), meta.ID) {
		t.Fatalf("public status disclosed secret: %s", pubJSON)
	}
}

func TestSecretStepFailureDestroysReservedEntry(t *testing.T) {
	store := newStore(t)
	setupExecVault(t, store)
	meta := createSecretFor(t, store, "db", "secret-value")
	cwd := t.TempDir()
	steps := []map[string]any{{
		"name": "read",
		"run":  []any{"/bin/sh", "-c", "cat <&3"},
		"secrets": []any{map[string]any{
			"input": "pw", "fd": 3,
		}},
	}}
	doc := execDoc([]string{"pw"}, steps, nil)
	id, decision := approveWithInputs(t, store, doc, cwd, nil, map[string]string{"pw": meta.ID})

	// Destroy the reserved entry out from under the decision. Delivery fails
	// closed, the request reaches terminal failure, and no output is saved.
	if ok, err := store.Vault().Destroy(meta.ID); err != nil || !ok {
		t.Fatalf("destroy: %v %v", ok, err)
	}
	state, err := New(store, Config{}).RunDecision(context.Background(), decision)
	if err != nil {
		t.Fatalf("RunDecision: %v", err)
	}
	if state != core.StateFailed {
		t.Fatalf("state = %s, want failed", state)
	}
	status := store.Status(id)
	if status == nil || status.State != core.StateFailed || len(status.Steps) != 1 || status.Steps[0].State != core.StepFailed {
		t.Fatalf("status = %+v", status)
	}
	if status.Steps[0].Tail != "" || status.Steps[0].Output != "" {
		t.Fatalf("failed secret step retained output: %+v", status.Steps[0])
	}
}

func TestLockedVaultSkipsClaimAndRestartCheckpointResumes(t *testing.T) {
	const sentinel = "SENTINEL-CHECKPOINT-RESTART-555"
	store := newStore(t)
	setupExecVault(t, store)
	meta := createSecretFor(t, store, "db", sentinel)

	work := t.TempDir()
	cwd := t.TempDir()
	out1 := filepath.Join(work, "one.out")
	out2 := filepath.Join(work, "two.out")
	steps := []map[string]any{
		{
			"name": "one", "checkpoint": true,
			"run":     []any{"/bin/sh", "-c", `cat > "$OUTFILE"`},
			"env":     map[string]any{"OUTFILE": out1},
			"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
		},
		{
			"name":    "two",
			"run":     []any{"/bin/sh", "-c", `cat <&3 > "$OUTFILE"`},
			"env":     map[string]any{"OUTFILE": out2},
			"secrets": []any{map[string]any{"input": "pw", "fd": 3}},
		},
	}
	doc := execDoc([]string{"pw"}, steps, map[string]any{"ttl": "10m"})
	id, decision := approveWithInputs(t, store, doc, cwd, nil, map[string]string{"pw": meta.ID})

	state, err := New(store, Config{}).RunDecision(context.Background(), decision)
	if err != nil || state != core.StatePaused {
		t.Fatalf("first run state=%s err=%v status=%+v", state, err, store.Status(id))
	}
	if raw, err := os.ReadFile(out1); err != nil || string(raw) != sentinel {
		t.Fatalf("step one got %q err=%v", raw, err)
	}
	if got := store.Status(id).State; got != core.StatePaused {
		t.Fatalf("state = %s, want paused", got)
	}
	// Reserved entry survives the pause and restart.
	if got, rerr := store.Vault().ReservedFor(id); rerr != nil || len(got) != 1 || got[0].ID != meta.ID {
		t.Fatalf("reserved after pause = %+v", got)
	}

	// Restart: a new store over the same root starts locked.
	root := filepath.Dir(store.Paths().Journal)
	restarted, err := core.New(root, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.VaultLocked() {
		t.Fatal("restarted vault is not locked")
	}
	// An already-approved queued decision must not be claimed/destroyed while
	// the vault is locked; the executor waits for the human unlock.
	var ff strings.Builder
	execLocked := New(restarted, Config{Once: true, Logf: func(format string, args ...any) {
		ff.WriteString(format)
	}})
	if err := execLocked.Run(context.Background()); err != nil {
		t.Fatalf("locked Run: %v", err)
	}
	if got := restarted.Status(id).State; got != core.StatePaused {
		t.Fatalf("locked run changed state to %s", got)
	}
	if _, err := os.Stat(out2); !os.IsNotExist(err) {
		t.Fatalf("locked vault executed secret step: %v", err)
	}

	if err := restarted.UnlockVault(execVaultPass, "m"); err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	res := restarted.Decide(id, core.DecideInput{
		Verb: "resume", Actor: "m",
		Ceremony: core.CeremonyLocalConfirm, AllowLocalConfirm: true,
	})
	if !res.OK {
		t.Fatalf("resume Decide: %+v", res)
	}
	resume := restarted.PendingDecision(id)
	if resume == nil || !restarted.Claim(*resume) {
		t.Fatal("could not claim resume decision")
	}
	state, err = New(restarted, Config{}).RunDecision(context.Background(), *resume)
	if err != nil || state != core.StateSucceeded {
		t.Fatalf("resume run state=%s err=%v status=%+v", state, err, restarted.Status(id))
	}
	if raw, err := os.ReadFile(out2); err != nil || string(raw) != sentinel {
		t.Fatalf("step two got %q err=%v", raw, err)
	}
	if _, ok := restarted.Vault().Get(meta.ID); ok {
		t.Fatal("secret survived terminal success after resume")
	}
}

func TestQueuedDecisionWaitsForVaultUnlockAcrossRestart(t *testing.T) {
	store := newStore(t)
	setupExecVault(t, store)
	meta := createSecretFor(t, store, "db", "queued-secret-value")
	work := t.TempDir()
	out := filepath.Join(work, "queued.out")
	cwd := t.TempDir()
	steps := []map[string]any{{
		"name":    "queued",
		"run":     []any{"/bin/sh", "-c", `cat > "$OUTFILE"`},
		"env":     map[string]any{"OUTFILE": out},
		"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
	}}
	doc := execDoc([]string{"pw"}, steps, map[string]any{"ttl": "10m"})
	created, err := store.Create(core.RequestInput{Doc: doc, Provenance: testProvenance(cwd)})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	id := created.ID
	if res := store.SetInputs(id, nil, map[string]string{"pw": meta.ID}, "m"); !res.OK {
		t.Fatalf("SetInputs: %+v", res)
	}
	if res := store.Decide(id, core.DecideInput{
		Verb: "approve-scoped", Actor: "m",
		Ceremony: core.CeremonyLocalConfirm, AllowLocalConfirm: true,
	}); !res.OK {
		t.Fatalf("Decide: %+v", res)
	}

	root := filepath.Dir(store.Paths().Journal)
	restarted, err := core.New(root, "test")
	if err != nil {
		t.Fatal(err)
	}
	// Run once while locked: nothing is claimed.
	if err := New(restarted, Config{Once: true}).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := restarted.Status(id); st.State != core.StateApproved {
		t.Fatalf("locked queued state = %s", st.State)
	}
	decision := restarted.PendingDecision(id)
	if decision == nil || decision.ConsumedAt != nil {
		t.Fatalf("decision was consumed while locked: %+v", decision)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("locked queued secret step executed")
	}
	if err := restarted.UnlockVault(execVaultPass, "m"); err != nil {
		t.Fatal(err)
	}
	if err := New(restarted, Config{Once: true}).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := restarted.Status(id); st.State != core.StateSucceeded {
		t.Fatalf("unlocked queued state = %s, status=%+v", st.State, st)
	}
	if raw, err := os.ReadFile(out); err != nil || string(raw) != "queued-secret-value" {
		t.Fatalf("queued step got %q err=%v", raw, err)
	}
}

func TestChangedTypedInputRefusesDecisionAndDestroysSecret(t *testing.T) {
	store := newStore(t)
	setupExecVault(t, store)
	meta := createSecretFor(t, store, "db", "secret-tamper-value")
	work := t.TempDir()
	out := filepath.Join(work, "should-not-run")
	cwd := t.TempDir()
	steps := []map[string]any{{
		"name":    "use",
		"run":     []any{"/bin/sh", "-c", `cat > "$OUTFILE"`},
		"env":     map[string]any{"OUTFILE": out},
		"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
	}}
	doc := execDoc([]string{"pw"}, steps, map[string]any{"ttl": "10m"})
	// Add a non-secret string input too.
	docMap, _ := core.ParseDoc(doc)
	docMap["inputs"].(map[string]any)["who"] = map[string]any{"type": "string", "label": "who"}
	rawDoc, _ := json.Marshal(docMap)
	doc = string(rawDoc)
	id, decision := approveWithInputs(t, store, doc, cwd, map[string]string{"who": "alice"}, map[string]string{"pw": meta.ID})

	// Tamper the persisted input revision after approval.
	rec := store.Request(id)
	rec.InputValues["who"] = "mallory"
	rawRec, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(filepath.Join(store.Paths().Requests, id+".json"), rawRec, 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := New(store, Config{}).RunDecision(context.Background(), decision)
	if err != nil {
		t.Fatalf("RunDecision: %v", err)
	}
	if state != core.StateIndeterminate {
		t.Fatalf("state = %s, want indeterminate", state)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("tampered decision executed")
	}
	if _, ok := store.Vault().Get(meta.ID); ok {
		t.Fatal("refused decision retained reserved secret")
	}
}
