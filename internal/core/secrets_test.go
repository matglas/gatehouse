package core

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/matglas/gatehouse/internal/vault"
)

const testVaultPass = "vault-test-passphrase-1234"

func setupVault(t *testing.T, s *Store) {
	t.Helper()
	s.Vault().SetKDFParams(vault.MinScryptN, vault.MinScryptR, vault.MinScryptP)
	if err := s.InitializeVault(testVaultPass, "operator"); err != nil {
		t.Fatalf("InitializeVault: %v", err)
	}
}

func inputsDoc(t *testing.T, inputs map[string]any, steps []any, extra map[string]any) string {
	t.Helper()
	doc := map[string]any{
		"gatehouse": 1,
		"summary":   "typed inputs",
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
		t.Fatal(err)
	}
	return string(raw)
}

func standardInputs() map[string]any {
	return map[string]any{
		"who":     map[string]any{"type": "string", "label": "Name", "min_length": 2, "max_length": 16},
		"retries": map[string]any{"type": "int", "min": 1, "max": 3},
		"force":   map[string]any{"type": "bool", "default": false},
		"pw":      map[string]any{"type": "password", "label": "Database password", "description": "primary db"},
	}
}

func standardSteps() []any {
	return []any{
		map[string]any{
			"name": "echo", "run": []any{"/bin/echo", map[string]any{"input": "who"}},
			"env": map[string]any{"RETRIES": map[string]any{"input": "retries"}},
		},
		map[string]any{
			"name": "use", "run": []any{"/bin/cat"},
			"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
		},
	}
}

func TestTypedInputsValidationMaterializationAndRevision(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	res := createOK(t, s, cwd, inputsDoc(t, standardInputs(), standardSteps(), nil))
	id := res.ID
	rec := s.Request(id)
	if rec == nil || len(rec.Inputs) != 4 {
		t.Fatalf("record inputs = %+v", rec)
	}
	if got := rec.InputValues["force"]; got != "false" {
		t.Fatalf("bool default = %q, want false", got)
	}
	// References are typed placeholders before human values are materialized.
	if got := rec.Steps[0].Argv[1]; got != InputPlaceholder("who") {
		t.Fatalf("argv placeholder = %q", got)
	}
	if got := rec.Steps[0].Env["RETRIES"]; got != InputPlaceholder("retries") {
		t.Fatalf("env placeholder = %q", got)
	}

	// Invalid values are rejected without echoing the supplied text.
	for _, tc := range []struct {
		name   string
		values map[string]string
		want   string
	}{
		{"string too short", map[string]string{"who": "X", "retries": "2", "force": "false"}, `input "who"`},
		{"string pattern length", map[string]string{"who": "TOPSECRET-TOO-LONG-VALUE", "retries": "2", "force": "false"}, `input "who"`},
		{"int not integer", map[string]string{"who": "alice", "retries": "SECRETNOTINT", "force": "false"}, `input "retries"`},
		{"int out of range", map[string]string{"who": "alice", "retries": "999", "force": "false"}, `input "retries"`},
		{"bool invalid", map[string]string{"who": "alice", "retries": "2", "force": "SECRETBOOL"}, `input "force"`},
		{"password value", map[string]string{"who": "alice", "retries": "2", "force": "false", "pw": "SECRETPW"}, `password input "pw"`},
		{"unknown input", map[string]string{"nope": "SECRETUNKNOWN"}, `input "nope"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := s.SetInputs(id, tc.values, nil, "m")
			if out.OK {
				t.Fatalf("invalid input accepted: %+v", out)
			}
			if !strings.Contains(out.Message, tc.want) {
				t.Fatalf("message = %q, want %q", out.Message, tc.want)
			}
			for _, v := range tc.values {
				if strings.Contains(v, "SECRET") && strings.Contains(out.Message, v) {
					t.Fatalf("error echoed supplied value %q: %q", v, out.Message)
				}
			}
		})
	}

	valid := map[string]string{"who": "alice", "retries": "2", "force": "false"}
	out := s.SetInputs(id, valid, nil, "m")
	if !out.OK || !out.Changed || out.Revision != 1 {
		t.Fatalf("SetInputs = %+v", out)
	}
	rec = s.Request(id)
	if rec.Steps[0].Argv[1] != "alice" {
		t.Fatalf("materialized argv = %v", rec.Steps[0].Argv)
	}
	if rec.Steps[0].Env["RETRIES"] != "2" {
		t.Fatalf("materialized env = %v", rec.Steps[0].Env)
	}
	if _, ok := rec.InputValues["pw"]; ok {
		t.Fatal("password value entered InputValues")
	}

	// Same values are idempotent.
	again := s.SetInputs(id, valid, nil, "m")
	if !again.OK || again.Changed || again.Revision != 1 {
		t.Fatalf("idempotent SetInputs = %+v", again)
	}

	// Approval needs a pending secret selected for the password input.
	setupVault(t, s)
	meta, err := s.CreateSecret("db", "", []byte("pw-value-1"), nowMs()+600000, "m")
	if err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	refused := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})
	if refused.OK || refused.Status != 409 || !strings.Contains(refused.Message, `password input "pw" needs a pending secret`) {
		t.Fatalf("approval without secret = %+v", refused)
	}

	sel := s.SetInputs(id, nil, map[string]string{"pw": meta.ID}, "m")
	if !sel.OK || !sel.Changed || sel.Revision != 2 {
		t.Fatalf("select secret = %+v", sel)
	}
	approved := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})
	if !approved.OK {
		t.Fatalf("approve = %+v", approved)
	}
	decision := s.PendingDecision(id)
	if decision == nil {
		t.Fatal("no pending decision")
	}
	if decision.InputRevision != 2 || decision.InputValues["who"] != "alice" ||
		decision.SecretBindings["pw"] != meta.ID {
		t.Fatalf("decision input binding = %+v", decision)
	}
	if got, rerr := s.Vault().ReservedFor(id); rerr != nil || len(got) != 1 || got[0].ID != meta.ID {
		t.Fatalf("reserved entries = %+v", got)
	}
	// Changing a non-secret value invalidates the pending approval and needs a
	// new decision hash/reapproval.
	change := s.SetInputs(id, map[string]string{"who": "bob", "retries": "3", "force": "true"}, nil, "m")
	if !change.OK || !change.Changed || change.Revision != 3 {
		t.Fatalf("change inputs = %+v", change)
	}
	if got := s.Status(id); got.State != StateNeedsYou || got.Decision != nil {
		t.Fatalf("status after change = %+v", got)
	}
	if s.PendingDecision(id) != nil || s.Claim(*decision) {
		t.Fatal("old approval was not invalidated")
	}
	// The still-selected secret stays reserved to this request (not pending).
	if got, rerr := s.Vault().ReservedFor(id); rerr != nil || len(got) != 1 || got[0].ID != meta.ID {
		t.Fatalf("reserved after value change = %+v", got)
	}
	reapproved := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})
	if !reapproved.OK || reapproved.Binding == approved.Binding {
		t.Fatalf("reapproval = %+v (old binding %s)", reapproved, approved.Binding)
	}
	if got := s.Request(id).Steps[0].Argv[1]; got != "bob" {
		t.Fatalf("reapproved argv = %q", got)
	}

	// Changing the selected secret destroys the old reserved entry and creates
	// a new revision; the new entry is not reserved until approval.
	meta2, err := s.CreateSecret("db2", "", []byte("pw-value-2"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	changeSel := s.SetInputs(id, nil, map[string]string{"pw": meta2.ID}, "m")
	if !changeSel.OK || !changeSel.Changed {
		t.Fatalf("change selection = %+v", changeSel)
	}
	if got := s.Status(id); got.State != StateNeedsYou {
		t.Fatalf("state after selection change = %s", got.State)
	}
	if _, ok := s.Vault().Get(meta.ID); ok {
		t.Fatal("deselected reserved secret was not destroyed")
	}
	if got, ok := s.Vault().Get(meta2.ID); !ok || got.State != vault.StatePending {
		t.Fatalf("new selection state = %+v ok=%t", got, ok)
	}
	if a := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true, Remote: true}); a.OK {
		t.Fatal("remote approval without passphrase proof succeeded")
	}
	final := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})
	if !final.OK {
		t.Fatalf("final approve = %+v", final)
	}
	if got, rerr := s.Vault().ReservedFor(id); rerr != nil || len(got) != 1 || got[0].ID != meta2.ID {
		t.Fatalf("final reserved = %+v", got)
	}
}

func TestRunbookRejectsPasswordValuesAndForbiddenBindings(t *testing.T) {
	baseInputs := func() map[string]any {
		return map[string]any{
			"who": map[string]any{"type": "string"},
			"pw":  map[string]any{"type": "password", "label": "pw"},
		}
	}
	step := func(over map[string]any) []any {
		m := map[string]any{"name": "s", "run": []any{"/bin/true"}}
		for k, v := range over {
			m[k] = v
		}
		return []any{m}
	}
	cases := []struct {
		name   string
		doc    string
		substr string
	}{
		{"password default", inputsDoc(t, map[string]any{"pw": map[string]any{"type": "password", "default": "SECRET"}}, step(nil), nil), "unsupported field"},
		{"password value field", inputsDoc(t, map[string]any{"pw": map[string]any{"type": "password", "value": "SECRET"}}, step(nil), nil), "unsupported field"},
		{"password entry field", inputsDoc(t, map[string]any{"pw": map[string]any{"type": "password", "secret": "sec-000000000000000000000000"}}, step(nil), nil), "unsupported field"},
		{"password in argv ref", inputsDoc(t, baseInputs(), step(map[string]any{"run": []any{"/bin/echo", map[string]any{"input": "pw"}}}), nil), "password input"},
		{"password in shell source", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${input:pw}", "shell": true}), nil), "shell source"},
		{"password in shell braces", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo {{input:pw}}", "shell": true}), nil), "shell source"},
		{"password in shell bare var", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo $pw", "shell": true}), nil), "shell source"},
		{"password in shell brace var", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${pw}", "shell": true}), nil), "shell source"},
		{"password in shell error expansion", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${pw:?required}", "shell": true}), nil), "shell source"},
		{"password in shell quoted operator", inputsDoc(t, baseInputs(), step(map[string]any{"run": `echo "${pw@Q}"`, "shell": true}), nil), "shell source"},
		{"password in shell default expansion", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${pw:-fallback}", "shell": true}), nil), "shell source"},
		{"password in shell prefix trim", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${pw#pre}", "shell": true}), nil), "shell source"},
		{"password in shell suffix trim", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${pw%%suf}", "shell": true}), nil), "shell source"},
		{"password in shell replace", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${pw/a/b}", "shell": true}), nil), "shell source"},
		{"password in shell slice", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${pw:1:2}", "shell": true}), nil), "shell source"},
		{"password in shell case expansion", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${pw^^}", "shell": true}), nil), "shell source"},
		{"password in shell length", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${#pw}", "shell": true}), nil), "shell source"},
		{"password in shell indirect", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${!pw}", "shell": true}), nil), "shell source"},
		{"password in shell index", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${pw[0]}", "shell": true}), nil), "shell source"},
		{"password in nested expansion", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${pw:-${input:who}}", "shell": true}), nil), "shell source"},
		{"non-password shell interpolation", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${input:who}", "shell": true}), nil), "typed argv binding"},
		{"non-password shell error expansion", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${who:?required}", "shell": true}), nil), "typed argv binding"},
		{"non-password shell quoted operator", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${who@Q}", "shell": true}), nil), "typed argv binding"},
		{"non-password shell prefix trim", inputsDoc(t, baseInputs(), step(map[string]any{"run": "echo ${who#x}", "shell": true}), nil), "typed argv binding"},
		{"password in env ref", inputsDoc(t, baseInputs(), step(map[string]any{"env": map[string]any{"PW": map[string]any{"input": "pw"}}}), nil), "password input"},
		{"password in env literal interpolation", inputsDoc(t, baseInputs(), step(map[string]any{"env": map[string]any{"PW": "{{input:pw}}"}}), nil), "shell source"},
		{"secret channel env", inputsDoc(t, baseInputs(), step(map[string]any{"secrets": []any{map[string]any{"input": "pw", "channel": "env"}}}), nil), "channel must be"},
		{"secret fd low", inputsDoc(t, baseInputs(), step(map[string]any{"secrets": []any{map[string]any{"input": "pw", "fd": 2}}}), nil), "fd must be"},
		{"sandboxed secret fd", inputsDoc(t, baseInputs(), step(map[string]any{"secrets": []any{map[string]any{"input": "pw", "fd": 3}}}), map[string]any{"mode": "sandboxed"}), "sandboxed steps only support stdin"},
		{"sandboxed secret fd channel", inputsDoc(t, baseInputs(), step(map[string]any{"secrets": []any{map[string]any{"input": "pw", "channel": "fd", "fd": 3}}}), map[string]any{"mode": "sandboxed"}), "sandboxed steps only support stdin"},
		{"secret non password", inputsDoc(t, baseInputs(), step(map[string]any{"secrets": []any{map[string]any{"input": "who", "channel": "stdin"}}}), nil), "not a password input"},
		{"secret duplicate input", inputsDoc(t, baseInputs(), step(map[string]any{"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}, map[string]any{"input": "pw", "channel": "stdin"}}}), nil), "bound twice"},
		{"unknown ref", inputsDoc(t, baseInputs(), step(map[string]any{"run": []any{"/bin/echo", map[string]any{"input": "nope"}}}), nil), "not declared"},
		{"authority cwd ref", inputsDoc(t, baseInputs(), []any{map[string]any{"name": "s", "run": []any{"/bin/true"}, "cwd": map[string]any{"input": "who"}}}, nil), "cwd must be a string"},
		{"authority grant ref", inputsDoc(t, baseInputs(), []any{map[string]any{"name": "s", "run": []any{"/bin/true"}, "grant": map[string]any{"read": []any{map[string]any{"input": "who"}}}}}, nil), "list of strings"},
		{"invalid int default", inputsDoc(t, map[string]any{"n": map[string]any{"type": "int", "default": "SECRET"}}, step(nil), nil), "default must be an integer"},
		{"invalid pattern default", inputsDoc(t, map[string]any{"s": map[string]any{"type": "string", "pattern": "^a$", "default": "SECRET"}}, step(nil), nil), "must match"},
		{"password secrets expect", inputsDoc(t, baseInputs(), step(map[string]any{"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}}, "expect": map[string]any{"stdout_contains": "x"}}), nil), "cannot require stdout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := ParseDoc(tc.doc)
			if err != nil {
				t.Fatalf("ParseDoc: %v", err)
			}
			_, err = Normalize(doc, "/tmp", "p")
			if err == nil || !IsInvalid(err) {
				t.Fatalf("Normalize err = %v, want Invalid", err)
			}
			if !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("error = %q, want %q", err.Error(), tc.substr)
			}
			if strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("error echoed runbook secret value: %q", err.Error())
			}
		})
	}
}

func TestSecretTerminalPathsDestroyReservedEntry(t *testing.T) {
	steps := []any{map[string]any{
		"name": "use", "run": []any{"/bin/cat"},
		"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
	}}
	inputs := map[string]any{"pw": map[string]any{"type": "password", "label": "pw"}}

	setup := func(t *testing.T, s *Store, cwd string) (string, string, vault.Meta) {
		t.Helper()
		if !s.VaultInitialized() {
			setupVault(t, s)
		}
		id := createOK(t, s, cwd, inputsDoc(t, inputs, steps, nil)).ID
		meta, err := s.CreateSecret("pw", "", []byte("secret-"+id), nowMs()+600000, "m")
		if err != nil {
			t.Fatal(err)
		}
		if res := s.SetInputs(id, nil, map[string]string{"pw": meta.ID}, "m"); !res.OK {
			t.Fatalf("SetInputs: %+v", res)
		}
		if res := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true}); !res.OK {
			t.Fatalf("Decide: %+v", res)
		}
		if got, rerr := s.Vault().ReservedFor(id); rerr != nil || len(got) != 1 {
			t.Fatalf("not reserved: %+v", got)
		}
		return id, meta.ID, meta
	}

	t.Run("deny after pause", func(t *testing.T) {
		s := newStore(t)
		cwd := t.TempDir()
		id, entry, _ := setup(t, s, cwd)
		st := s.Status(id)
		st.State = StatePaused
		if err := s.SaveStatus(*st); err != nil {
			t.Fatal(err)
		}
		res := s.Decide(id, DecideInput{Verb: "deny", Actor: "m"})
		if !res.OK || s.Status(id).State != StateDenied {
			t.Fatalf("deny = %+v", res)
		}
		if _, ok := s.Vault().Get(entry); ok {
			t.Fatal("denied request retained reserved secret")
		}
	})

	t.Run("cancel", func(t *testing.T) {
		s := newStore(t)
		cwd := t.TempDir()
		id, entry, _ := setup(t, s, cwd)
		token := s.IssueToken(testProv(cwd).Session)
		if !s.Cancel(id, token) {
			t.Fatal("cancel failed")
		}
		if s.Status(id).State != StateCancelled {
			t.Fatalf("state = %s", s.Status(id).State)
		}
		if _, ok := s.Vault().Get(entry); ok {
			t.Fatal("cancelled request retained reserved secret")
		}
	})

	t.Run("approval expiry", func(t *testing.T) {
		s := newStore(t)
		cwd := t.TempDir()
		id, entry, _ := setup(t, s, cwd)
		decision := s.PendingDecision(id)
		if decision == nil {
			t.Fatal("no decision")
		}
		decision.ExpiresAt = nowMs() - 1000
		if err := writeJSONAtomic(filepath.Join(s.Paths().Decisions, id+"-"+decision.Nonce+".json"), *decision); err != nil {
			t.Fatal(err)
		}
		if err := s.ExpireOverdue(); err != nil {
			t.Fatal(err)
		}
		if got := s.Status(id).State; got != StateExpired {
			t.Fatalf("state = %s, want expired", got)
		}
		if _, ok := s.Vault().Get(entry); ok {
			t.Fatal("expired request retained reserved secret")
		}
	})

	t.Run("info-only terminal", func(t *testing.T) {
		s := newStore(t)
		cwd := t.TempDir()
		id, entry, _ := setup(t, s, cwd)
		st := s.Status(id)
		st.State = StatePaused
		if err := s.SaveStatus(*st); err != nil {
			t.Fatal(err)
		}
		res := s.Decide(id, DecideInput{Verb: "info", Actor: "m"})
		if !res.OK || s.Status(id).State != StateSucceeded {
			t.Fatalf("info = %+v", res)
		}
		if _, ok := s.Vault().Get(entry); ok {
			t.Fatal("info-only request retained reserved secret")
		}
	})
}

func TestSecretPendingExpiryDeleteAndExclusiveApproval(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	setupVault(t, s)

	pending, err := s.CreateSecret("pending", "", []byte("value-p"), nowMs()+50, "m")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ExpireSecretsAt(pending.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Vault().Get(pending.ID); ok {
		t.Fatal("expired pending secret survived")
	}

	del, err := s.CreateSecret("delete", "", []byte("value-d"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := s.DeleteSecret(del.ID, "m")
	if err != nil || !ok {
		t.Fatalf("DeleteSecret = %v, %v", ok, err)
	}
	if _, ok := s.Vault().Get(del.ID); ok {
		t.Fatal("deleted pending secret survived")
	}

	// Two requests cannot reserve the same pending entry.
	inputs := map[string]any{"pw": map[string]any{"type": "password", "label": "pw"}}
	steps := []any{map[string]any{"name": "use", "run": []any{"/bin/cat"}, "secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}}}}
	doc := inputsDoc(t, inputs, steps, nil)
	a := createOK(t, s, cwd, doc).ID
	b := createOK(t, s, cwd, doc).ID
	contested, err := s.CreateSecret("contested", "", []byte("one-use"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a, b} {
		if res := s.SetInputs(id, nil, map[string]string{"pw": contested.ID}, "m"); !res.OK {
			t.Fatalf("SetInputs %s: %+v", id, res)
		}
	}
	var wg sync.WaitGroup
	results := make([]DecideResult, 2)
	for i, id := range []string{a, b} {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			results[i] = s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})
		}(i, id)
	}
	wg.Wait()
	wins := 0
	winner := ""
	for i, res := range results {
		if res.OK {
			wins++
			winner = []string{a, b}[i]
		} else if res.Status != 409 {
			t.Fatalf("loser result = %+v", res)
		}
	}
	if wins != 1 {
		t.Fatalf("approval wins = %d, want 1 (%+v)", wins, results)
	}
	if got, rerr := s.Vault().ReservedFor(winner); rerr != nil || len(got) != 1 || got[0].ID != contested.ID {
		t.Fatalf("reservation = %+v, winner %s", got, winner)
	}
	loser := a
	if winner == a {
		loser = b
	}
	if st := s.Status(loser); st.State != StateNeedsYou {
		t.Fatalf("loser state = %s", st.State)
	}
	// Reserved entry cannot be deleted.
	if _, err := s.DeleteSecret(contested.ID, "m"); !errors.Is(err, vault.ErrNotPending) {
		t.Fatalf("DeleteSecret reserved err = %v", err)
	}
}

func TestVaultUnlockRestartAndEncryptionAtRest(t *testing.T) {
	s := newStore(t)
	setupVault(t, s)
	const sentinel = "SENTINEL-CORE-VAULT-VALUE-42"
	meta, err := s.CreateSecret("db", "note", []byte(sentinel), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	// Every durable state file except the encrypted vault entry contains no
	// plaintext sentinel.
	root := filepath.Dir(s.Paths().Journal)
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		if strings.Contains(string(raw), sentinel) {
			t.Fatalf("plaintext sentinel persisted in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// A fresh store over the same root starts locked; decrypting fails closed.
	locked, err := New(root, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !locked.VaultLocked() {
		t.Fatal("reopened vault is not locked")
	}
	// Reserve metadata works, but decryption needs unlock.
	if _, err := locked.Vault().Reserve([]string{meta.ID}, "GH-1", nowMs()); err != nil {
		t.Fatal(err)
	}
	if _, err := locked.OpenSecretForRequest(meta.ID, "GH-1"); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("locked open err = %v", err)
	}
	if err := locked.UnlockVault("wrong-passphrase-123456", "m"); !errors.Is(err, vault.ErrWrongPassphrase) {
		t.Fatalf("wrong unlock err = %v", err)
	}
	if !locked.VaultLocked() {
		t.Fatal("wrong unlock unlocked the vault")
	}
	if err := locked.UnlockVault(testVaultPass, "m"); err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	buf, err := locked.OpenSecretForRequest(meta.ID, "GH-1")
	if err != nil {
		t.Fatalf("OpenSecretForRequest: %v", err)
	}
	if got := string(buf.Bytes()); got != sentinel {
		t.Fatalf("decrypted = %q", got)
	}
	backing := buf.Bytes()
	buf.Destroy()
	for _, b := range backing {
		if b != 0 {
			t.Fatal("plaintext buffer not zeroed after Destroy")
		}
	}
	locked.LockVault("m")
	if !locked.VaultLocked() {
		t.Fatal("LockVault did not lock")
	}
}

func TestDestructionErrorReportedAndKeyScrubbed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can unlink inside a 0500 directory")
	}
	s := newStore(t)
	cwd := t.TempDir()
	setupVault(t, s)
	inputs := map[string]any{"pw": map[string]any{"type": "password", "label": "pw"}}
	steps := []any{map[string]any{"name": "use", "run": []any{"/bin/cat"}, "secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}}}}
	id := createOK(t, s, cwd, inputsDoc(t, inputs, steps, nil)).ID
	meta, err := s.CreateSecret("pw", "", []byte("scrub-me"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	if res := s.SetInputs(id, nil, map[string]string{"pw": meta.ID}, "m"); !res.OK {
		t.Fatalf("SetInputs: %+v", res)
	}
	if res := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true}); !res.OK {
		t.Fatalf("Decide: %+v", res)
	}
	entriesDir := s.Vault().EntriesDir()
	if err := os.Chmod(entriesDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(entriesDir, 0o700)
	if err := os.Chmod(filepath.Join(entriesDir, "keys"), 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(entriesDir, "keys"), 0o700)
	token := s.IssueToken(testProv(cwd).Session)
	if !s.Cancel(id, token) {
		t.Fatal("cancel failed")
	}
	st := s.Status(id)
	if st.State != StateCancelled || !strings.Contains(st.Error, "secret destruction incomplete") {
		t.Fatalf("status = %+v, want cancelled with reported destruction error", st)
	}
	// The key file was scrubbed in place: no wrapped key remains even though
	// unlinking failed.
	keyFile := filepath.Join(entriesDir, "keys", meta.ID+".key")
	if raw, err := os.ReadFile(keyFile); err == nil {
		if strings.Contains(string(raw), "wrappedKey") {
			t.Fatalf("key file still contains wrapped key: %s", raw)
		}
	}
	if _, ok := s.Vault().Get(meta.ID); ok {
		t.Fatal("scrubbed entry still reports metadata")
	}
	failed := false
	for _, e := range s.JournalEntries() {
		if e.Type == "secret.destroy_failed" && inspectSubject(e) == id {
			failed = true
		}
	}
	if !failed {
		t.Fatal("missing secret.destroy_failed journal entry")
	}
}

func inspectSubject(e JournalEntry) string { return e.Subject }

func TestJournalRecordsSecretActionsWithoutValuesOrLength(t *testing.T) {
	s := newStore(t)
	setupVault(t, s)
	const sentinel = "SENTINEL-JOURNAL-VALUE"
	meta, err := s.CreateSecret("db", "note", []byte(sentinel), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteSecret(meta.ID, "m"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.Paths().Journal)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, sentinel) {
		t.Fatal("journal contains secret value")
	}
	if strings.Contains(text, `"length"`) || strings.Contains(text, `"value"`) {
		t.Fatalf("journal contains secret length/value field:\n%s", text)
	}
	if !strings.Contains(text, "secret.created") || !strings.Contains(text, "secret.deleted") {
		t.Fatalf("missing secret audit entries: %s", text)
	}
}

func TestSupersedeDestroysReservedSecret(t *testing.T) {
	inputs := map[string]any{"pw": map[string]any{"type": "password", "label": "pw"}}
	steps := []any{map[string]any{
		"name": "use", "run": []any{"/bin/cat"},
		"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
	}}
	s := newStore(t)
	cwd := t.TempDir()
	setupVault(t, s)
	parent := createOK(t, s, cwd, inputsDoc(t, inputs, steps, nil)).ID
	entry, err := s.CreateSecret("pw", "", []byte("supersede-secret"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	if res := s.SetInputs(parent, nil, map[string]string{"pw": entry.ID}, "m"); !res.OK {
		t.Fatalf("SetInputs: %+v", res)
	}
	if res := s.Decide(parent, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true}); !res.OK {
		t.Fatalf("Decide: %+v", res)
	}
	if got, rerr := s.Vault().ReservedFor(parent); rerr != nil || len(got) != 1 || got[0].ID != entry.ID {
		t.Fatalf("reserved = %+v", got)
	}
	child, err := s.Create(RequestInput{
		Doc:        inputsDoc(t, nil, []any{map[string]any{"name": "noop", "run": []any{"/bin/true"}}}, map[string]any{"summary": "replacement"}),
		Provenance: testProv(cwd),
		Parent:     parent,
	})
	if err != nil {
		t.Fatalf("replacement Create: %v", err)
	}
	if child.ID == "" {
		t.Fatal("replacement has no id")
	}
	st := s.Status(parent)
	if st.State != StateSuperseded {
		t.Fatalf("parent state = %s, want superseded", st.State)
	}
	if _, ok := s.Vault().Get(entry.ID); ok {
		t.Fatal("superseded request retained its reserved secret")
	}
	found := false
	for _, e := range s.JournalEntries() {
		if e.Type == "secret.destroyed" && inspectSubject(e) == entry.ID && e.Payload["reason"] == "superseded" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing secret.destroyed journal entry for supersede")
	}
}

func TestSupersedeReportsDestructionFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can unlink inside a 0500 directory")
	}
	inputs := map[string]any{"pw": map[string]any{"type": "password", "label": "pw"}}
	steps := []any{map[string]any{
		"name": "use", "run": []any{"/bin/cat"},
		"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
	}}
	s := newStore(t)
	cwd := t.TempDir()
	setupVault(t, s)
	parent := createOK(t, s, cwd, inputsDoc(t, inputs, steps, nil)).ID
	entry, err := s.CreateSecret("pw", "", []byte("supersede-fail-secret"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	if res := s.SetInputs(parent, nil, map[string]string{"pw": entry.ID}, "m"); !res.OK {
		t.Fatalf("SetInputs: %+v", res)
	}
	if res := s.Decide(parent, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true}); !res.OK {
		t.Fatalf("Decide: %+v", res)
	}
	entriesDir := s.Vault().EntriesDir()
	keysDir := filepath.Join(entriesDir, "keys")
	if err := os.Chmod(entriesDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(entriesDir, 0o700)
	if err := os.Chmod(keysDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(keysDir, 0o700)
	if _, err := s.Create(RequestInput{
		Doc:        inputsDoc(t, nil, []any{map[string]any{"name": "noop", "run": []any{"/bin/true"}}}, map[string]any{"summary": "replacement"}),
		Provenance: testProv(cwd),
		Parent:     parent,
	}); err != nil {
		t.Fatalf("replacement Create: %v", err)
	}
	st := s.Status(parent)
	if st.State != StateSuperseded {
		t.Fatalf("parent state = %s, want superseded", st.State)
	}
	if !strings.Contains(st.Error, "secret destruction incomplete") {
		t.Fatalf("parent status error = %q, want destruction failure", st.Error)
	}
	if _, ok := s.Vault().Get(entry.ID); ok {
		t.Fatal("scrubbed entry still reports metadata")
	}
	keyFile := filepath.Join(keysDir, entry.ID+".key")
	if raw, err := os.ReadFile(keyFile); err == nil && strings.Contains(string(raw), "wrappedKey") {
		t.Fatalf("key file still contains wrapped key: %s", raw)
	}
	failed := false
	superseded := false
	for _, e := range s.JournalEntries() {
		if e.Type == "secret.destroy_failed" && inspectSubject(e) == parent {
			failed = true
		}
		if e.Type == "request.superseded" && inspectSubject(e) == parent && e.Payload["secret_destruction_error"] != nil {
			superseded = true
		}
	}
	if !failed {
		t.Fatal("missing secret.destroy_failed journal entry")
	}
	if !superseded {
		t.Fatal("request.superseded journal omitted destruction error")
	}
}

func TestDeselectDestructionFailureReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can unlink inside a 0500 directory")
	}
	inputs := map[string]any{"pw": map[string]any{"type": "password", "label": "pw"}}
	steps := []any{map[string]any{
		"name": "use", "run": []any{"/bin/cat"},
		"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
	}}
	s := newStore(t)
	cwd := t.TempDir()
	setupVault(t, s)
	id := createOK(t, s, cwd, inputsDoc(t, inputs, steps, nil)).ID
	first, err := s.CreateSecret("pw1", "", []byte("first-secret"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.CreateSecret("pw2", "", []byte("second-secret"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	if res := s.SetInputs(id, nil, map[string]string{"pw": first.ID}, "m"); !res.OK {
		t.Fatalf("SetInputs: %+v", res)
	}
	if res := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true}); !res.OK {
		t.Fatalf("Decide: %+v", res)
	}
	entriesDir := s.Vault().EntriesDir()
	keysDir := filepath.Join(entriesDir, "keys")
	if err := os.Chmod(entriesDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(entriesDir, 0o700)
	if err := os.Chmod(keysDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(keysDir, 0o700)
	out := s.SetInputs(id, nil, map[string]string{"pw": second.ID}, "m")
	if out.OK {
		t.Fatalf("selection change with failed destruction reported success: %+v", out)
	}
	if out.Status != 409 || out.Message == "" {
		t.Fatalf("selection change result = %+v, want 409 with error", out)
	}
	st := s.Status(id)
	if !strings.Contains(st.Error, "secret destruction incomplete") {
		t.Fatalf("status error = %q, want destruction failure", st.Error)
	}
	if _, ok := s.Vault().Get(first.ID); ok {
		t.Fatal("scrubbed deselected entry still reports metadata")
	}
	keyFile := filepath.Join(keysDir, first.ID+".key")
	if raw, err := os.ReadFile(keyFile); err == nil && strings.Contains(string(raw), "wrappedKey") {
		t.Fatalf("deselected key file still contains wrapped key: %s", raw)
	}
	failed := false
	for _, e := range s.JournalEntries() {
		if e.Type == "secret.destroy_failed" && inspectSubject(e) == first.ID {
			failed = true
		}
	}
	if !failed {
		t.Fatal("missing secret.destroy_failed journal entry for deselection")
	}
}

func secretEntryPath(s *Store, id string) string {
	return filepath.Join(s.Vault().EntriesDir(), id+".json")
}

func secretKeyPath(s *Store, id string) string {
	return filepath.Join(s.Vault().EntriesDir(), "keys", id+".key")
}

func TestDecideDoesNotApplyInputsBeforeProof(t *testing.T) {
	inputs := map[string]any{
		"who": map[string]any{"type": "string", "min_length": 2},
		"pw":  map[string]any{"type": "password", "label": "pw"},
	}
	steps := []any{map[string]any{
		"name": "use", "run": []any{"/bin/cat"},
		"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
	}}
	s := newStore(t)
	cwd := t.TempDir()
	setupVault(t, s)
	id := createOK(t, s, cwd, inputsDoc(t, inputs, steps, nil)).ID
	first, err := s.CreateSecret("pw1", "", []byte("first-secret"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.CreateSecret("pw2", "", []byte("second-secret"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	if res := s.SetInputs(id, map[string]string{"who": "alice"}, map[string]string{"pw": first.ID}, "m"); !res.OK {
		t.Fatalf("SetInputs: %+v", res)
	}
	if res := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true}); !res.OK {
		t.Fatalf("approve: %+v", res)
	}
	rev := s.Request(id).InputRevision
	oldDecision := s.PendingDecision(id)
	if oldDecision == nil {
		t.Fatal("missing pending decision")
	}
	// A proof-less attempt to change values and selection must be refused
	// before any mutation, invalidation, or destruction.
	refused := s.Decide(id, DecideInput{
		Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyClick,
		InputValues: map[string]string{"who": "bob"}, SecretBindings: map[string]string{"pw": second.ID},
	})
	if refused.OK || refused.Status != 403 {
		t.Fatalf("proof-less decision = %+v, want 403", refused)
	}
	rec := s.Request(id)
	if rec.InputRevision != rev || rec.InputValues["who"] != "alice" || rec.SecretBindings["pw"] != first.ID {
		t.Fatalf("inputs mutated before proof: %+v / %+v rev=%d", rec.InputValues, rec.SecretBindings, rec.InputRevision)
	}
	if got, ok := s.Vault().Get(first.ID); !ok || got.State != vault.StateReserved || got.ReservedFor != id {
		t.Fatalf("old reserved entry changed before proof: %+v ok=%t", got, ok)
	}
	if got, ok := s.Vault().Get(second.ID); !ok || got.State != vault.StatePending {
		t.Fatalf("new entry changed before proof: %+v ok=%t", got, ok)
	}
	if got := s.PendingDecision(id); got == nil || got.Nonce != oldDecision.Nonce {
		t.Fatalf("pending decision changed before proof: %+v", got)
	}
}

func TestDeselectEnumerationFailureDoesNotCommit(t *testing.T) {
	inputs := map[string]any{"pw": map[string]any{"type": "password", "label": "pw"}}
	steps := []any{map[string]any{
		"name": "use", "run": []any{"/bin/cat"},
		"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
	}}
	s := newStore(t)
	cwd := t.TempDir()
	setupVault(t, s)
	id := createOK(t, s, cwd, inputsDoc(t, inputs, steps, nil)).ID
	first, err := s.CreateSecret("pw1", "", []byte("first-secret"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.CreateSecret("pw2", "", []byte("second-secret"), nowMs()+600000, "m")
	if err != nil {
		t.Fatal(err)
	}
	if res := s.SetInputs(id, nil, map[string]string{"pw": first.ID}, "m"); !res.OK {
		t.Fatalf("SetInputs: %+v", res)
	}
	if res := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true}); !res.OK {
		t.Fatalf("approve: %+v", res)
	}
	rev := s.Request(id).InputRevision
	oldDecision := s.PendingDecision(id)
	if err := os.WriteFile(secretEntryPath(s, first.ID), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := s.SetInputs(id, nil, map[string]string{"pw": second.ID}, "m")
	if out.OK {
		t.Fatalf("selection change with unreadable reserved entry reported success: %+v", out)
	}
	if out.Status != 409 || !strings.Contains(out.Message, "secret destruction incomplete") {
		t.Fatalf("selection change result = %+v, want 409 destruction error", out)
	}
	rec := s.Request(id)
	if rec.InputRevision != rev || rec.SecretBindings["pw"] != first.ID {
		t.Fatalf("selection committed despite enumeration failure: rev=%d bindings=%+v", rec.InputRevision, rec.SecretBindings)
	}
	if got := s.PendingDecision(id); got == nil || got.Nonce != oldDecision.Nonce {
		t.Fatalf("decision invalidated despite failed selection change: %+v", got)
	}
	st := s.Status(id)
	if st.State != StateApproved || !strings.Contains(st.Error, "secret destruction incomplete") {
		t.Fatalf("status = %+v, want approved with destruction error", st)
	}
	if got, ok := s.Vault().Get(second.ID); !ok || got.State != vault.StatePending {
		t.Fatalf("deselected entry not pending: %+v ok=%t", got, ok)
	}
	if _, err := os.Stat(secretEntryPath(s, first.ID)); err != nil {
		t.Fatalf("old reserved entry file disappeared: %v", err)
	}
	if _, err := os.Stat(secretKeyPath(s, first.ID)); err != nil {
		t.Fatalf("old reserved key disappeared: %v", err)
	}
	failed := false
	for _, e := range s.JournalEntries() {
		if e.Type == "secret.destroy_failed" && inspectSubject(e) == id && e.Payload["error"] != nil {
			failed = true
		}
	}
	if !failed {
		t.Fatal("missing secret.destroy_failed journal entry for enumeration failure")
	}
}

func TestUnreadableReservedEntryTerminalFailureReported(t *testing.T) {
	inputs := map[string]any{"pw": map[string]any{"type": "password", "label": "pw"}}
	steps := []any{map[string]any{
		"name": "use", "run": []any{"/bin/cat"},
		"secrets": []any{map[string]any{"input": "pw", "channel": "stdin"}},
	}}
	setup := func(t *testing.T) (*Store, string, vault.Meta) {
		t.Helper()
		s := newStore(t)
		cwd := t.TempDir()
		setupVault(t, s)
		id := createOK(t, s, cwd, inputsDoc(t, inputs, steps, nil)).ID
		meta, err := s.CreateSecret("pw", "", []byte("secret-value"), nowMs()+600000, "m")
		if err != nil {
			t.Fatal(err)
		}
		if res := s.SetInputs(id, nil, map[string]string{"pw": meta.ID}, "m"); !res.OK {
			t.Fatalf("SetInputs: %+v", res)
		}
		if res := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true}); !res.OK {
			t.Fatalf("Decide: %+v", res)
		}
		if err := os.WriteFile(secretEntryPath(s, meta.ID), []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		return s, id, meta
	}

	t.Run("deny", func(t *testing.T) {
		s, id, meta := setup(t)
		st0 := s.Status(id)
		st0.State = StatePaused
		if err := s.SaveStatus(*st0); err != nil {
			t.Fatal(err)
		}
		res := s.Decide(id, DecideInput{Verb: "deny", Actor: "m"})
		if !res.OK || s.Status(id).State != StateDenied {
			t.Fatalf("deny = %+v", res)
		}
		if !strings.Contains(res.Message, "secret destruction incomplete") {
			t.Fatalf("deny response claimed clean destruction: %q", res.Message)
		}
		st := s.Status(id)
		if !strings.Contains(st.Error, "secret destruction incomplete") {
			t.Fatalf("status error = %q, want destruction failure", st.Error)
		}
		if _, err := os.Stat(secretEntryPath(s, meta.ID)); err != nil {
			t.Fatalf("unreadable entry file disappeared: %v", err)
		}
		if _, err := os.Stat(secretKeyPath(s, meta.ID)); err != nil {
			t.Fatalf("unreadable entry key disappeared: %v", err)
		}
		failed := false
		for _, e := range s.JournalEntries() {
			if e.Type == "secret.destroy_failed" && inspectSubject(e) == id {
				failed = true
			}
		}
		if !failed {
			t.Fatal("missing secret.destroy_failed journal entry")
		}
	})

	t.Run("cancel", func(t *testing.T) {
		s, id, meta := setup(t)
		cwd := s.Request(id).Requester.Cwd
		token := s.IssueToken(testProv(cwd).Session)
		ok, err := s.CancelWithError(id, token)
		if !ok || err == nil {
			t.Fatalf("CancelWithError = %v, %v; want cancelled with destruction error", ok, err)
		}
		st := s.Status(id)
		if st.State != StateCancelled || !strings.Contains(st.Error, "secret destruction incomplete") {
			t.Fatalf("status = %+v, want cancelled with destruction error", st)
		}
		if _, err := os.Stat(secretEntryPath(s, meta.ID)); err != nil {
			t.Fatalf("unreadable entry file disappeared: %v", err)
		}
		if _, err := os.Stat(secretKeyPath(s, meta.ID)); err != nil {
			t.Fatalf("unreadable entry key disappeared: %v", err)
		}
		failed := false
		cancelled := false
		for _, e := range s.JournalEntries() {
			if e.Type == "secret.destroy_failed" && inspectSubject(e) == id {
				failed = true
			}
			if e.Type == "request.cancelled" && inspectSubject(e) == id && e.Payload["secret_destruction_error"] != nil {
				cancelled = true
			}
		}
		if !failed {
			t.Fatal("missing secret.destroy_failed journal entry for cancel")
		}
		if !cancelled {
			t.Fatal("request.cancelled journal omitted destruction error")
		}
	})
}

func TestExpirePendingUnreadableEntryFailureReported(t *testing.T) {
	s := newStore(t)
	setupVault(t, s)
	healthy, err := s.CreateSecret("healthy", "", []byte("value-h"), nowMs()+50, "m")
	if err != nil {
		t.Fatal(err)
	}
	corrupt, err := s.CreateSecret("corrupt", "", []byte("value-c"), nowMs()+50, "m")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretEntryPath(s, corrupt.ID), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.ExpireSecretsAt(healthy.ExpiresAt + 1); err == nil {
		t.Fatal("ExpireSecretsAt reported success with an unreadable expired entry")
	}
	if _, ok := s.Vault().Get(healthy.ID); ok {
		t.Fatal("healthy expired pending secret survived")
	}
	if _, err := os.Stat(secretEntryPath(s, corrupt.ID)); err != nil {
		t.Fatalf("unreadable expired entry file disappeared: %v", err)
	}
	if _, err := os.Stat(secretKeyPath(s, corrupt.ID)); err != nil {
		t.Fatalf("unreadable expired entry key disappeared: %v", err)
	}
	failed := false
	for _, e := range s.JournalEntries() {
		if e.Type == "secret.destroy_failed" && inspectSubject(e) == "expire" && e.Payload["error"] != nil {
			failed = true
		}
	}
	if !failed {
		t.Fatal("missing secret.destroy_failed journal entry for pending expiry")
	}
}
