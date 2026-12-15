package core

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testProv(cwd string) Provenance {
	return Provenance{
		Agent:     "test",
		Pane:      "pane-1",
		Workspace: "ws-1",
		Session:   "ses-test",
		Host:      "localhost",
		Cwd:       cwd,
		CapSha:    "attested",
		UID:       501,
	}
}

func createOK(t *testing.T, s *Store, cwd, text string) CreateResult {
	t.Helper()
	res, err := s.Create(RequestInput{Doc: text, Provenance: testProv(cwd)})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return res
}

func TestCreateFreezesRunbookAndSnapshots(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	text := jsonDoc(t, nil)

	res := createOK(t, s, cwd, text)
	if res.ID != "GH-1001" {
		t.Fatalf("id = %s, want GH-1001", res.ID)
	}
	if res.RunbookSha != Sha256(text) {
		t.Fatalf("runbook sha = %s, want %s", res.RunbookSha, Sha256(text))
	}

	rawPath := filepath.Join(s.Paths().Runbooks, res.RunbookSha+".txt")
	raw, err := os.ReadFile(rawPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != text {
		t.Fatal("frozen runbook bytes differ")
	}
	info, err := os.Stat(rawPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("runbook mode = %o, want 600", info.Mode().Perm())
	}

	record := s.Request(res.ID)
	if record == nil {
		t.Fatal("request missing")
	}
	if record.Summary != "say hello" || record.Rationale != "test" {
		t.Fatalf("record summary/rationale = %q/%q", record.Summary, record.Rationale)
	}
	if record.Trigger.Kind != "explicit" || record.Trigger.Detail == "" {
		t.Fatalf("trigger = %+v", record.Trigger)
	}
	if record.Requester != testProv(cwd) {
		t.Fatalf("requester = %+v", record.Requester)
	}
	if len(record.Thread) != 0 {
		t.Fatalf("thread = %v", record.Thread)
	}

	status := s.Status(res.ID)
	if status == nil || status.State != StateNeedsYou {
		t.Fatalf("status = %+v", status)
	}
	if len(status.Steps) != 1 || status.Steps[0].State != StepPending {
		t.Fatalf("steps = %+v", status.Steps)
	}
	wantInv := InvocationHash(res.ID, record.Steps, record.Mode, record.Profile, true)
	if status.InvocationSha != wantInv || res.InvocationSha != wantInv {
		t.Fatalf("invocation sha mismatch: %s / %s / %s", status.InvocationSha, res.InvocationSha, wantInv)
	}

	second := createOK(t, s, cwd, jsonDoc(t, map[string]any{"summary": "again"}))
	if second.ID != "GH-1002" {
		t.Fatalf("second id = %s, want GH-1002", second.ID)
	}

	for _, dir := range []string{s.Paths().Requests, s.Paths().Runbooks, s.Paths().Status} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode = %o, want 700", dir, info.Mode().Perm())
		}
	}
}

func TestProfileChangeKeepsFrozenRequests(t *testing.T) {
	s := newStore(t)
	if got := s.Profile(); got != "test" {
		t.Fatalf("initial profile = %q", got)
	}
	cwd := t.TempDir()
	created := createOK(t, s, cwd, jsonDoc(t, nil))
	record := s.Request(created.ID)
	if record == nil || record.Profile != "test" {
		t.Fatalf("record = %+v", record)
	}
	before, ok := s.Frozen(*record)
	if !ok || before.Profile != "test" {
		t.Fatalf("frozen before change = %+v ok=%t", before, ok)
	}

	s.SetProfile("other")
	if got := s.Profile(); got != "other" {
		t.Fatalf("profile after SetProfile = %q", got)
	}

	// A pending request keeps the profile it was frozen with, so its
	// invocation hash and approved argv do not change underneath the human.
	after, ok := s.Frozen(*record)
	if !ok {
		t.Fatal("frozen request became unreadable after a profile change")
	}
	if after.Profile != "test" {
		t.Fatalf("frozen profile after change = %q, want test", after.Profile)
	}
	if got, want := InvocationHash(created.ID, after.Steps, after.Mode, after.Profile, true),
		InvocationHash(created.ID, before.Steps, before.Mode, before.Profile, true); got != want {
		t.Fatalf("invocation hash changed: %s != %s", got, want)
	}

	// New requests use the new default.
	second := createOK(t, s, cwd, jsonDoc(t, nil))
	if got := s.Request(second.ID).Profile; got != "other" {
		t.Fatalf("new request profile = %q, want other", got)
	}
}

func TestApprovalIsSingleUse(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	id := createOK(t, s, cwd, jsonDoc(t, nil)).ID

	res := s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "operator", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})
	if !res.OK || res.Status != 303 || res.Binding == "" {
		t.Fatalf("decide = %+v", res)
	}
	if got := s.Status(id); got == nil || got.State != StateApproved {
		t.Fatalf("status = %+v", got)
	}

	decision := s.PendingDecision(id)
	if decision == nil {
		t.Fatal("pending decision missing")
	}
	if !s.Claim(*decision) {
		t.Fatal("first claim failed")
	}
	if s.Claim(*decision) {
		t.Fatal("second claim succeeded")
	}
	decisions := s.Decisions(id)
	if len(decisions) != 1 || decisions[0].ConsumedAt == nil {
		t.Fatalf("decisions = %+v", decisions)
	}
}

func TestExpiredApprovalCannotBeClaimed(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	id := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})

	decision := s.PendingDecision(id)
	if decision == nil {
		t.Fatal("pending decision missing")
	}
	decision.ExpiresAt = nowMs() - 1000
	file := filepath.Join(s.Paths().Decisions, id+"-"+decision.Nonce+".json")
	if err := writeJSONAtomic(file, *decision); err != nil {
		t.Fatal(err)
	}
	if s.PendingDecision(id) != nil {
		t.Fatal("expired decision is still pending")
	}
	if s.Claim(*decision) {
		t.Fatal("expired decision was claimed")
	}
}

func TestDangerousApprovalRequiresProof(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()

	// Remote dangerous approvals require the shared passphrase proof; Touch ID
	// and a plain click stay refused.
	remoteID := createOK(t, s, cwd, jsonDoc(t, map[string]any{"mode": "host"})).ID
	refused := s.Decide(remoteID, DecideInput{
		Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyTouchID, ProofVerified: true, Remote: true,
	})
	if refused.OK || refused.Status != 403 {
		t.Fatalf("host remote touch decide = %+v", refused)
	}
	refused = s.Decide(remoteID, DecideInput{
		Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyClick, Remote: true,
	})
	if refused.OK || refused.Status != 403 {
		t.Fatalf("host remote click decide = %+v", refused)
	}
	remotePass := createOK(t, s, cwd, jsonDoc(t, map[string]any{"mode": "host"})).ID
	accepted := s.Decide(remotePass, DecideInput{
		Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyPassphrase, ProofVerified: true, Remote: true,
	})
	if !accepted.OK {
		t.Fatalf("host remote passphrase decide = %+v", accepted)
	}
	if got := s.Status(remotePass); got.Decision == nil || got.Decision.Ceremony != CeremonyPassphrase {
		t.Fatalf("remote passphrase decision = %+v", got.Decision)
	}

	// A checkbox alone is not a proof.
	checkboxID := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	clicked := s.Decide(checkboxID, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyClick})
	if clicked.OK || clicked.Status != 403 {
		t.Fatalf("dangerous local click = %+v", clicked)
	}
	checkbox := s.Decide(checkboxID, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm})
	if checkbox.OK || checkbox.Status != 403 {
		t.Fatalf("dangerous production checkbox = %+v", checkbox)
	}
	// The touch-id label without a verified proof is still refused.
	unverified := s.Decide(checkboxID, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyTouchID})
	if unverified.OK || unverified.Status != 403 {
		t.Fatalf("dangerous unverified touch-id = %+v", unverified)
	}
	verified := s.Decide(checkboxID, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyTouchID, ProofVerified: true})
	if !verified.OK {
		t.Fatalf("dangerous verified touch-id = %+v", verified)
	}
	if got := s.Status(checkboxID); got.Decision == nil || !got.Decision.ProofVerified || got.Decision.Ceremony != CeremonyTouchID {
		t.Fatalf("decision did not record the proof: %+v", got.Decision)
	}

	// The passphrase ceremony is the second accepted local proof.
	passID := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	unverifiedPass := s.Decide(passID, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyPassphrase})
	if unverifiedPass.OK || unverifiedPass.Status != 403 {
		t.Fatalf("dangerous unverified passphrase = %+v", unverifiedPass)
	}
	verifiedPass := s.Decide(passID, DecideInput{
		Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyPassphrase, ProofVerified: true,
	})
	if !verifiedPass.OK {
		t.Fatalf("dangerous verified passphrase = %+v", verifiedPass)
	}
	if got := s.Status(passID); got.Decision == nil || !got.Decision.ProofVerified || got.Decision.Ceremony != CeremonyPassphrase {
		t.Fatalf("passphrase decision did not record the proof: %+v", got.Decision)
	}

	// Explicit dev mode accepts the checkbox.
	devID := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	dev := s.Decide(devID, DecideInput{
		Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true,
	})
	if !dev.OK {
		t.Fatalf("dev local confirm = %+v", dev)
	}
	devNoCheckbox := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	if res := s.Decide(devNoCheckbox, DecideInput{
		Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyClick, AllowLocalConfirm: true,
	}); res.OK || res.Status != 403 {
		t.Fatalf("dev click without checkbox = %+v", res)
	}

	// Credentials/shell classification is unchanged and still needs proof.
	shellID := createOK(t, s, cwd, jsonDoc(t, map[string]any{
		"mode":  "sandboxed",
		"steps": []any{map[string]any{"name": "x", "run": []any{"/bin/sh", "-c", "echo hi"}}},
	})).ID
	shellRefused := s.Decide(shellID, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyClick, Remote: true})
	if shellRefused.OK || shellRefused.Status != 403 {
		t.Fatalf("shell remote decide = %+v", shellRefused)
	}
	shellProof := s.Decide(shellID, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyTouchID, ProofVerified: true})
	if !shellProof.OK {
		t.Fatalf("shell local proof = %+v", shellProof)
	}

	// Safe sandboxed execution is also no longer click-only.
	cleanDoc := map[string]any{
		"mode":  "sandboxed",
		"steps": []any{map[string]any{"name": "x", "run": []any{"/bin/echo", "hi"}}},
	}
	cleanID := createOK(t, s, cwd, jsonDoc(t, cleanDoc)).ID
	if res := s.Decide(cleanID, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyClick}); res.OK || res.Status != 403 {
		t.Fatalf("clean local click decide = %+v", res)
	}
	cleanRemoteID := createOK(t, s, cwd, jsonDoc(t, cleanDoc)).ID
	if res := s.Decide(cleanRemoteID, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyClick, Remote: true}); res.OK || res.Status != 403 {
		t.Fatalf("clean remote click decide = %+v", res)
	}
	cleanRemotePass := createOK(t, s, cwd, jsonDoc(t, cleanDoc)).ID
	if res := s.Decide(cleanRemotePass, DecideInput{
		Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyPassphrase, ProofVerified: true, Remote: true,
	}); !res.OK {
		t.Fatalf("clean remote passphrase decide = %+v", res)
	}
	cleanLocalPass := createOK(t, s, cwd, jsonDoc(t, cleanDoc)).ID
	if res := s.Decide(cleanLocalPass, DecideInput{
		Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyPassphrase, ProofVerified: true,
	}); !res.OK {
		t.Fatalf("clean local passphrase decide = %+v", res)
	}
}

func TestFullRerunRequiresProof(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	doc := jsonDoc(t, map[string]any{
		"mode":  "sandboxed",
		"steps": []any{map[string]any{"name": "x", "run": []any{"/bin/echo", "hi"}}},
	})

	no := createOK(t, s, cwd, doc).ID
	if res := s.Decide(no, DecideInput{Verb: "full", Actor: "m", Ceremony: CeremonyClick}); res.OK || res.Status != 403 {
		t.Fatalf("full click decide = %+v", res)
	}
	// Profile-only (`full`) is still an execution response and needs proof.
	if res := s.Decide(no, DecideInput{Verb: "full", Actor: "m", Ceremony: CeremonyLocalConfirm}); res.OK || res.Status != 403 {
		t.Fatalf("full checkbox decide = %+v", res)
	}
	yes := createOK(t, s, cwd, doc).ID
	if res := s.Decide(yes, DecideInput{Verb: "full", Actor: "m", Ceremony: CeremonyTouchID, ProofVerified: true}); !res.OK {
		t.Fatalf("full touch proof decide = %+v", res)
	}
	pass := createOK(t, s, cwd, doc).ID
	if res := s.Decide(pass, DecideInput{Verb: "full", Actor: "m", Ceremony: CeremonyPassphrase, ProofVerified: true}); !res.OK {
		t.Fatalf("full passphrase proof decide = %+v", res)
	}
	remoteTouch := createOK(t, s, cwd, doc).ID
	if res := s.Decide(remoteTouch, DecideInput{
		Verb: "full", Actor: "m", Ceremony: CeremonyTouchID, ProofVerified: true, Remote: true,
	}); res.OK || res.Status != 403 {
		t.Fatalf("full remote touch decide = %+v", res)
	}
	remotePass := createOK(t, s, cwd, doc).ID
	if res := s.Decide(remotePass, DecideInput{
		Verb: "full", Actor: "m", Ceremony: CeremonyPassphrase, ProofVerified: true, Remote: true,
	}); !res.OK {
		t.Fatalf("full remote passphrase decide = %+v", res)
	}
	unprovenPass := createOK(t, s, cwd, doc).ID
	if res := s.Decide(unprovenPass, DecideInput{Verb: "full", Actor: "m", Ceremony: CeremonyPassphrase}); res.OK || res.Status != 403 {
		t.Fatalf("full unverified passphrase decide = %+v", res)
	}
	dev := createOK(t, s, cwd, doc).ID
	if res := s.Decide(dev, DecideInput{Verb: "full", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true}); !res.OK {
		t.Fatalf("full dev decide = %+v", res)
	}
}

func TestDecideNeedsInfoDenyInfoProfile(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()

	infoID := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	res := s.Decide(infoID, DecideInput{Verb: "needs-info", Note: "  more context please  ", Actor: "m", Ceremony: CeremonyClick})
	if !res.OK || res.State != StateNeedsInfo {
		t.Fatalf("needs-info = %+v", res)
	}
	thread := s.Request(infoID).Thread
	if len(thread) != 1 || thread[0].Text != "more context please" || thread[0].Who != "you" {
		t.Fatalf("thread = %+v", thread)
	}

	denyID := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	res = s.Decide(denyID, DecideInput{Verb: "deny", Note: "no", Actor: "m", Ceremony: CeremonyClick})
	if !res.OK || res.State != StateDenied {
		t.Fatalf("deny = %+v", res)
	}
	if got := s.Status(denyID); got.Steps[0].State != StepSkipped || got.Decision == nil || got.Decision.Verb != "deny" {
		t.Fatalf("deny status = %+v", got)
	}

	infoOnlyID := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	res = s.Decide(infoOnlyID, DecideInput{Verb: "info", Actor: "m", Ceremony: CeremonyClick})
	if !res.OK || res.State != StateSucceeded {
		t.Fatalf("info = %+v", res)
	}

	profileID := createOK(t, s, cwd, jsonDoc(t, map[string]any{
		"mode": "sandboxed",
		"steps": []any{map[string]any{
			"name": "x", "run": []any{"/bin/true"},
			"grant": map[string]any{"read": []any{"/tmp"}},
		}},
	})).ID
	res = s.Decide(profileID, DecideInput{Verb: "profile", Actor: "m", Ceremony: CeremonyClick})
	if !res.OK || res.State != StateSucceeded {
		t.Fatalf("profile = %+v", res)
	}
	draft, err := os.ReadFile(filepath.Join(s.Paths().Drafts, profileID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(draft, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["request"] != profileID {
		t.Fatalf("draft = %s", draft)
	}

	unknown := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	res = s.Decide(unknown, DecideInput{Verb: "wat", Actor: "m", Ceremony: CeremonyClick})
	if res.OK || res.Status != 400 {
		t.Fatalf("unknown verb = %+v", res)
	}
}

func TestResumeUsesPausedFrom(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	text := jsonDoc(t, map[string]any{
		"steps": []any{
			map[string]any{"name": "one", "run": []any{"/bin/echo", "one"}, "checkpoint": true},
			map[string]any{"name": "two", "run": []any{"/bin/echo", "two"}},
		},
	})
	id := createOK(t, s, cwd, text).ID
	s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})
	first := s.PendingDecision(id)
	if first == nil || !s.Claim(*first) {
		t.Fatal("initial claim failed")
	}

	status := s.Status(id)
	status.State = StatePaused
	paused := 0
	status.PausedFrom = &paused
	status.Steps[0].State = StepOK
	if err := s.SaveStatus(*status); err != nil {
		t.Fatal(err)
	}

	res := s.Decide(id, DecideInput{Verb: "resume", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})
	if !res.OK {
		t.Fatalf("resume = %+v", res)
	}
	second := s.PendingDecision(id)
	if second == nil || second.FromStep != 1 {
		t.Fatalf("resume decision = %+v", second)
	}
	got := s.Status(id)
	if got.Steps[0].State != StepOK || got.Steps[1].State != StepPending {
		t.Fatalf("resume steps = %+v", got.Steps)
	}
}

func TestResumeRequiresProofInProduction(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	text := jsonDoc(t, map[string]any{
		"steps": []any{
			map[string]any{"name": "one", "run": []any{"/bin/echo", "one"}, "checkpoint": true},
			map[string]any{"name": "two", "run": []any{"/bin/echo", "two"}},
		},
	})

	pause := func(id string) {
		status := s.Status(id)
		status.State = StatePaused
		paused := 0
		status.PausedFrom = &paused
		status.Steps[0].State = StepOK
		if err := s.SaveStatus(*status); err != nil {
			t.Fatal(err)
		}
	}

	// A click never resumes remaining steps in production.
	clickID := createOK(t, s, cwd, text).ID
	pause(clickID)
	if res := s.Decide(clickID, DecideInput{Verb: "resume", Actor: "m", Ceremony: CeremonyClick}); res.OK || res.Status != 403 {
		t.Fatalf("resume click = %+v", res)
	}

	// A verified local proof does.
	proofID := createOK(t, s, cwd, text).ID
	pause(proofID)
	if res := s.Decide(proofID, DecideInput{
		Verb: "resume", Actor: "m", Ceremony: CeremonyTouchID, ProofVerified: true,
	}); !res.OK {
		t.Fatalf("resume touch proof = %+v", res)
	}
	remoteTouchID := createOK(t, s, cwd, text).ID
	pause(remoteTouchID)
	if res := s.Decide(remoteTouchID, DecideInput{
		Verb: "resume", Actor: "m", Ceremony: CeremonyTouchID, ProofVerified: true, Remote: true,
	}); res.OK || res.Status != 403 {
		t.Fatalf("resume remote touch proof = %+v", res)
	}
	remoteProofID := createOK(t, s, cwd, text).ID
	pause(remoteProofID)
	if res := s.Decide(remoteProofID, DecideInput{
		Verb: "resume", Actor: "m", Ceremony: CeremonyPassphrase, ProofVerified: true, Remote: true,
	}); !res.OK {
		t.Fatalf("resume remote passphrase proof = %+v", res)
	}
}

func TestFrozenBytesTamperIsRejected(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	res := createOK(t, s, cwd, jsonDoc(t, nil))

	file := filepath.Join(s.Paths().Runbooks, res.RunbookSha+".txt")
	if err := os.WriteFile(file, []byte(jsonDoc(t, map[string]any{"summary": "evil"})), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Frozen(*s.Request(res.ID)); ok {
		t.Fatal("tampered runbook verified")
	}
	decided := s.Decide(res.ID, DecideInput{Verb: "deny", Actor: "m", Ceremony: CeremonyClick})
	if decided.OK || decided.Status != 409 || !strings.Contains(decided.Message, "frozen runbook") {
		t.Fatalf("decide on tampered runbook = %+v", decided)
	}
}

func TestExpireOverdue(t *testing.T) {
	// Unconsumed approval past its TTL becomes expired.
	s := newStore(t)
	cwd := t.TempDir()
	id := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	s.Decide(id, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})
	d := s.PendingDecision(id)
	d.ExpiresAt = nowMs() - 1
	if err := writeJSONAtomic(filepath.Join(s.Paths().Decisions, id+"-"+d.Nonce+".json"), *d); err != nil {
		t.Fatal(err)
	}
	if err := s.ExpireOverdue(); err != nil {
		t.Fatal(err)
	}
	if got := s.Status(id); got.State != StateExpired {
		t.Fatalf("state = %s, want expired", got.State)
	}

	// Consumed but never started becomes indeterminate.
	s2 := newStore(t)
	id2 := createOK(t, s2, cwd, jsonDoc(t, nil)).ID
	s2.Decide(id2, DecideInput{Verb: "approve-scoped", Actor: "m", Ceremony: CeremonyLocalConfirm, AllowLocalConfirm: true})
	if !s2.Claim(*s2.PendingDecision(id2)) {
		t.Fatal("claim failed")
	}
	if err := s2.ExpireOverdue(); err != nil {
		t.Fatal(err)
	}
	got := s2.Status(id2)
	if got.State != StateIndeterminate || !strings.Contains(got.Error, "not retried") {
		t.Fatalf("state/error = %s/%q", got.State, got.Error)
	}
}

func TestComparePreconditions(t *testing.T) {
	headA, headB := "aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"
	branchA, branchB := "main", "feature"
	dirty := true
	a := PreconditionSnapshot{Head: &headA, Branch: &branchA, Dirty: &dirty, Files: []PreconditionFile{{Path: "/x", Sha: "1"}}}
	if got := ComparePreconditions(a, a); got != "" {
		t.Fatalf("same snapshots differ: %s", got)
	}

	changedHead := a
	changedHead.Head = &headB
	want := "git HEAD moved: " + ShortSha(headA) + " → " + ShortSha(headB)
	if got := ComparePreconditions(a, changedHead); got != want {
		t.Fatalf("head diff = %q, want %q", got, want)
	}

	changedBranch := a
	changedBranch.Branch = &branchB
	if got := ComparePreconditions(a, changedBranch); got != "branch changed: main → feature" {
		t.Fatalf("branch diff = %q", got)
	}

	changedFile := a
	changedFile.Files = []PreconditionFile{{Path: "/x", Sha: "2"}}
	if got := ComparePreconditions(a, changedFile); got != "input changed: /x" {
		t.Fatalf("file diff = %q", got)
	}

	d := DriftFrom("moved", headA, headB)
	if d.HeadWas != headA || d.HeadNow != headB || d.Summary != "moved" {
		t.Fatalf("drift = %+v", d)
	}
	if empty := DriftFrom("none", "", ""); empty.HeadWas != "—" || empty.HeadNow != "—" {
		t.Fatalf("empty drift = %+v", empty)
	}
}

func TestSnapshotGitDrift(t *testing.T) {
	dir := initRepo(t)
	first := Snapshot(dir, nil, "no-such-profile")
	if first.Head == nil || first.Branch == nil || first.Dirty == nil {
		t.Fatalf("snapshot = %+v", first)
	}
	if *first.Dirty {
		t.Fatal("fresh repo should be clean")
	}

	if err := os.WriteFile(filepath.Join(dir, "new.txt"), []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirty := Snapshot(dir, nil, "no-such-profile")
	if dirty.Dirty == nil || !*dirty.Dirty {
		t.Fatalf("dirty snapshot = %+v", dirty)
	}

	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-qm", "two")
	second := Snapshot(dir, nil, "no-such-profile")
	if ComparePreconditions(first, second) == "" {
		t.Fatal("HEAD movement was not detected")
	}

	input := filepath.Join(dir, "input.txt")
	if err := os.WriteFile(input, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withInput := Snapshot(dir, []string{input}, "no-such-profile")
	if err := os.WriteFile(input, []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed := Snapshot(dir, []string{input}, "no-such-profile")
	if got := ComparePreconditions(withInput, changed); got != "input changed: "+input {
		t.Fatalf("input diff = %q", got)
	}
}

func TestCreateDeclaredGitMismatch(t *testing.T) {
	dir := initRepo(t)
	s := newStore(t)
	text := jsonDoc(t, map[string]any{
		"cwd":           dir,
		"preconditions": map[string]any{"git": map[string]any{"head": "deadbeef"}},
	})
	_, err := s.Create(RequestInput{Doc: text, Provenance: testProv(dir)})
	if err == nil || !IsInvalid(err) {
		t.Fatalf("expected Invalid, got %v", err)
	}
}

func TestPublicStatusWithholdsTailUntilApproved(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	requested := jsonDoc(t, map[string]any{"steps": []any{map[string]any{
		"name": "asked", "run": []any{"/bin/echo", "hi"}, "retrieve_output": true,
	}}})
	id := createOK(t, s, cwd, requested).ID
	token := s.IssueToken("ses-test")

	st := *s.Status(id)
	exit := 0
	st.Steps = []StepResult{{Index: 0, State: StepOK, Exit: &exit, Tail: "hello\nworld"}}
	st.State = StateSucceeded
	if err := s.SaveStatus(st); err != nil {
		t.Fatal(err)
	}

	ps, ok := s.PublicStatus(id, token)
	if !ok {
		t.Fatal("no public status")
	}
	if ps.Steps[0].Tail != "" {
		t.Fatalf("tail leaked before approval: %+v", ps.Steps[0])
	}
	if !ps.Steps[0].RetrieveRequested || ps.Steps[0].RetrieveApproved {
		t.Fatalf("retrieval flags = %+v", ps.Steps[0])
	}

	if ok, msg := s.ApproveRetrieval(id, 0, "matthias"); !ok {
		t.Fatalf("ApproveRetrieval: %s", msg)
	}
	ps, _ = s.PublicStatus(id, token)
	if !ps.Steps[0].RetrieveApproved || ps.Steps[0].Tail != "hello\nworld" {
		t.Fatalf("approved step = %+v", ps.Steps[0])
	}
	if ps.Steps[0].Exit == nil || *ps.Steps[0].Exit != 0 {
		t.Fatalf("public exit = %v", ps.Steps[0].Exit)
	}
	if ok, _ := s.ApproveRetrieval(id, 0, "matthias"); !ok {
		t.Fatal("repeating the approval should be a no-op success")
	}
}

func TestPublicStatusRetrieveEligible(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	token := s.IssueToken("ses-test")
	exit := 0

	requested := createOK(t, s, cwd, jsonDoc(t, map[string]any{"steps": []any{map[string]any{
		"name": "asked", "run": []any{"/bin/echo", "hi"}, "retrieve_output": true,
	}}}))
	st := *s.Status(requested.ID)
	st.Steps = []StepResult{{Index: 0, State: StepOK, Exit: &exit, Tail: "out"}}
	st.State = StateSucceeded
	if err := s.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	ps, _ := s.PublicStatus(requested.ID, token)
	if !ps.Steps[0].RetrieveEligible {
		t.Fatalf("requested successful step is not eligible: %+v", ps.Steps[0])
	}
	if ok, msg := s.ApproveRetrieval(requested.ID, 0, "matthias"); !ok {
		t.Fatalf("ApproveRetrieval: %s", msg)
	}
	ps, _ = s.PublicStatus(requested.ID, token)
	if ps.Steps[0].RetrieveEligible {
		t.Fatalf("approved step still eligible: %+v", ps.Steps[0])
	}

	plain := createOK(t, s, cwd, jsonDoc(t, nil))
	st = *s.Status(plain.ID)
	st.Steps = []StepResult{{Index: 0, State: StepOK, Exit: &exit, Tail: "secret"}}
	st.State = StateSucceeded
	if err := s.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	ps, _ = s.PublicStatus(plain.ID, token)
	if ps.Steps[0].RetrieveEligible {
		t.Fatalf("unrequested successful step is eligible: %+v", ps.Steps[0])
	}
}

func TestRetrievalPolicyForFailuresAndUnrequestedSuccess(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	exit := 0

	// A successful step that did not request retrieval can never be shared.
	plain := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	st := *s.Status(plain)
	st.Steps = []StepResult{{Index: 0, State: StepOK, Exit: &exit, Tail: "secret"}}
	st.State = StateSucceeded
	if err := s.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	if ok, msg := s.ApproveRetrieval(plain, 0, "matthias"); ok || msg == "" {
		t.Fatalf("unrequested success was shareable: %v %q", ok, msg)
	}

	// A failed step is always eligible, even without a runbook request.
	failed := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	st = *s.Status(failed)
	exit1 := 1
	st.Steps = []StepResult{{Index: 0, State: StepFailed, Exit: &exit1, Tail: "boom"}}
	st.State = StateFailed
	if err := s.SaveStatus(st); err != nil {
		t.Fatal(err)
	}
	if ok, msg := s.ApproveRetrieval(failed, 0, "matthias"); !ok {
		t.Fatalf("failed step not eligible: %s", msg)
	}
	ps, _ := s.PublicStatus(failed, s.IssueToken("ses-test"))
	if ps.Steps[0].Tail != "boom" || !ps.Steps[0].RetrieveApproved {
		t.Fatalf("failed step after approval = %+v", ps.Steps[0])
	}

	// A step with no finished result has nothing to approve yet.
	pending := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	if ok, _ := s.ApproveRetrieval(pending, 0, "matthias"); ok {
		t.Fatal("pending step was shareable")
	}
}

func TestTokensMessagesAndCancel(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	id := createOK(t, s, cwd, jsonDoc(t, nil)).ID

	token := s.IssueToken("ses-test")
	other := s.IssueToken("someone-else")
	if ps, ok := s.PublicStatus(id, token); !ok || ps.ID != id || ps.State != StateNeedsYou {
		t.Fatalf("public status = %+v, %v", ps, ok)
	}
	if _, ok := s.PublicStatus(id, other); ok {
		t.Fatal("other session saw the request")
	}
	if _, ok := s.PublicStatus(id, ""); ok {
		t.Fatal("empty token saw the request")
	}
	if _, ok := s.PublicStatus(id, "not-a-token"); ok {
		t.Fatal("malformed token saw the request")
	}

	if s.AddAgentMessage(id, other, "nope") {
		t.Fatal("wrong session added a message")
	}
	if !s.AddAgentMessage(id, token, "  hello  ") {
		t.Fatal("agent message rejected")
	}
	thread := s.Request(id).Thread
	if len(thread) != 1 || thread[0].Text != "hello" || thread[0].Who != "agent" {
		t.Fatalf("thread = %+v", thread)
	}
	if s.AddAgentMessage(id, token, strings.Repeat("x", 4001)) {
		t.Fatal("oversize message accepted")
	}

	if s.Cancel(id, other) {
		t.Fatal("wrong session cancelled")
	}
	if !s.Cancel(id, token) {
		t.Fatal("cancel failed")
	}
	if got := s.Status(id); got.State != StateCancelled || got.Steps[0].State != StepSkipped {
		t.Fatalf("cancel status = %+v", got)
	}
	if s.Cancel(id, token) {
		t.Fatal("cancelled request cancelled again")
	}
}

func TestViewsAndSupersede(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	parent := createOK(t, s, cwd, jsonDoc(t, map[string]any{"summary": "parent"})).ID
	child := createOK(t, s, cwd, jsonDoc(t, map[string]any{"summary": "child", "mode": "sandboxed"}))

	res, err := s.Create(RequestInput{
		Doc:        jsonDoc(t, map[string]any{"summary": "replacement"}),
		Provenance: testProv(cwd),
		Parent:     parent,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = child

	if got := s.Status(parent); got.State != StateSuperseded {
		t.Fatalf("parent state = %s, want superseded", got.State)
	}
	views := s.Views()
	if len(views) != 2 {
		t.Fatalf("views = %d, want 2", len(views))
	}
	found := false
	for _, v := range views {
		if v.ID == parent {
			t.Fatal("superseded parent is visible")
		}
		if v.ID == res.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("replacement request missing from views")
	}

	view := s.View(*s.Request(res.ID))
	if view.State != StateNeedsYou || view.Summary != "replacement" || len(view.Steps) != 1 {
		t.Fatalf("view = %+v", view)
	}
	if view.Steps[0].Title != "hello" || view.Steps[0].Timeout != 10 {
		t.Fatalf("step view = %+v", view.Steps[0])
	}
	if view.Trigger.Kind != "explicit" {
		t.Fatalf("trigger = %+v", view.Trigger)
	}
	if view.Created == 0 || view.Updated == 0 {
		t.Fatalf("timestamps = %d/%d", view.Created, view.Updated)
	}
}

func TestStoreJournal(t *testing.T) {
	s := newStore(t)
	cwd := t.TempDir()
	id := createOK(t, s, cwd, jsonDoc(t, nil)).ID
	res := s.Decide(id, DecideInput{Verb: "deny", Actor: "m", Ceremony: CeremonyClick, Note: "no"})
	if !res.OK {
		t.Fatalf("deny = %+v", res)
	}

	entries := s.JournalEntries()
	if len(entries) < 2 {
		t.Fatalf("entries = %d", len(entries))
	}
	for i := 1; i < len(entries); i++ {
		if entries[i].Seq <= entries[i-1].Seq {
			t.Fatalf("seq not increasing at %d: %d then %d", i, entries[i-1].Seq, entries[i].Seq)
		}
	}
	raw, err := os.ReadFile(s.Paths().Journal)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != len(entries) {
		t.Fatalf("lines = %d, entries = %d", len(lines), len(entries))
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("first line is not JSON: %v", err)
	}
	if first["type"] != "request.created" {
		t.Fatalf("first type = %v", first["type"])
	}
}

func TestTerminalAndExitCodes(t *testing.T) {
	if !Terminal(StateSucceeded) || !Terminal(StateCancelled) || Terminal(StateApproved) {
		t.Fatal("Terminal is wrong")
	}
	cases := map[State]int{
		StateSucceeded:     ExitOK,
		StateDenied:        ExitDenied,
		StateCancelled:     ExitDenied,
		StateExpired:       ExitExpired,
		StateNeedsInfo:     ExitNeedsInfo,
		StateDrifted:       ExitDrifted,
		StateFailed:        ExitFailed,
		StateIndeterminate: ExitIndeterminate,
		StateApproved:      ExitPending,
		StateRunning:       ExitPending,
	}
	for state, want := range cases {
		if got := ExitFor(state); got != want {
			t.Errorf("ExitFor(%s) = %d, want %d", state, got, want)
		}
	}
}

func TestViewsCacheInvalidatesOnDiskChange(t *testing.T) {
	s := newStore(t)
	if err := s.AppendSyntheticRequest(
		RequestRecord{ID: "GH-1", Created: nowMs()},
		StatusRecord{ID: "GH-1", State: StateApproved, Updated: nowMs()},
	); err != nil {
		t.Fatal(err)
	}
	views := s.Views()
	if len(views) != 1 || views[0].State != StateApproved {
		t.Fatalf("initial views = %+v", views)
	}
	// Mutating a returned view must not corrupt the cache.
	views[0].Thread = append(views[0].Thread, Message{Who: "agent", Text: "mutated"})
	if again := s.Views(); len(again) != 1 || len(again[0].Thread) != 0 {
		t.Fatalf("cached view was mutated through a returned copy: %+v", again)
	}

	if err := s.SaveStatus(StatusRecord{ID: "GH-1", State: StateDenied, Updated: nowMs() + 1}); err != nil {
		t.Fatal(err)
	}
	if views = s.Views(); len(views) != 1 || views[0].State != StateDenied {
		t.Fatalf("views after SaveStatus = %+v", views)
	}

	// An external atomic rewrite (as another process would do) must also
	// invalidate the cache.
	path := filepath.Join(s.Paths().Status, "GH-1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), `"denied"`, `"cancelled"`, 1))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	if views = s.Views(); len(views) != 1 || views[0].State != StateCancelled {
		t.Fatalf("views after external rewrite = %+v", views)
	}
}

func TestViewsProceedDuringJournalWrite(t *testing.T) {
	s := newStore(t)
	if err := s.AppendSyntheticRequest(
		RequestRecord{ID: "GH-1", Created: nowMs()},
		StatusRecord{ID: "GH-1", State: StateApproved, Updated: nowMs()},
	); err != nil {
		t.Fatal(err)
	}

	// Hold the journal lock so the next append blocks in journalMu after the
	// status write. Views() must still return while that writer is parked.
	journalMu.Lock()
	locked := true
	defer func() {
		if locked {
			journalMu.Unlock()
		}
	}()
	done := make(chan error, 1)
	go func() { done <- s.ExpireOverdue() }()

	deadline := time.Now().Add(time.Second)
	for {
		raw, err := os.ReadFile(filepath.Join(s.Paths().Status, "GH-1.json"))
		if err == nil && strings.Contains(string(raw), `"state": "expired"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("writer never wrote the expired status")
		}
		time.Sleep(2 * time.Millisecond)
	}

	viewsDone := make(chan int, 1)
	go func() { viewsDone <- len(s.Views()) }()
	select {
	case n := <-viewsDone:
		if n != 1 {
			t.Fatalf("views = %d, want 1", n)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Views blocked behind the journal write")
	}

	journalMu.Unlock()
	locked = false
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expire: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("expire did not finish after releasing the journal lock")
	}
}

/* ── git test helpers ──────────────────────────────────── */

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func initRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	gitRun(t, dir, "config", "user.email", "t@example.com")
	gitRun(t, dir, "config", "user.name", "T")
	if err := os.WriteFile(filepath.Join(dir, "input.txt"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-qm", "one")
	return dir
}
