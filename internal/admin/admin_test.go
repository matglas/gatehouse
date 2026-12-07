package admin

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matglas/gatehouse/internal/core"
)

func doc(summary string) string {
	raw, _ := json.Marshal(map[string]any{
		"gatehouse": 1,
		"summary":   summary,
		"rationale": "test",
		"mode":      "host",
		"steps": []any{
			map[string]any{"name": "echo", "run": []any{"/bin/echo", summary}},
		},
	})
	return string(raw)
}

func provenance(cwd string) core.Provenance {
	return core.Provenance{
		Agent:   "test",
		Pane:    "pane",
		Session: "ses",
		Host:    "localhost",
		Cwd:     cwd,
		CapSha:  "attested",
	}
}

func TestDropRemovesIncidentStateAndKeepsJournal(t *testing.T) {
	root := t.TempDir()
	store, err := core.New(root, "test")
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	paths := store.Paths()
	cwd := t.TempDir()

	first, err := store.Create(core.RequestInput{Doc: doc("incident"), Provenance: provenance(cwd)})
	if err != nil {
		t.Fatalf("create first: %v", err)
	}
	second, err := store.Create(core.RequestInput{Doc: doc("keep"), Provenance: provenance(cwd)})
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	if res := store.Decide(first.ID, core.DecideInput{
		Verb: "approve-scoped", Actor: "m", Ceremony: core.CeremonyTouchID, ProofVerified: true,
	}); !res.OK {
		t.Fatalf("decide: %+v", res)
	}
	decision := store.PendingDecision(first.ID)
	if decision == nil || !store.Claim(*decision) {
		t.Fatal("claim failed")
	}

	if err := os.MkdirAll(filepath.Join(paths.Outputs, first.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.Outputs, first.ID, "00.log"), []byte("incident output\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.Drafts, first.ID+".json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	journalBefore := store.JournalEntries()
	journalBytes, err := os.ReadFile(paths.Journal)
	if err != nil {
		t.Fatal(err)
	}
	incidentLines := 0
	for _, entry := range journalBefore {
		if entry.Subject == first.ID {
			incidentLines++
		}
	}
	if incidentLines < 2 {
		t.Fatalf("incident journal lines = %d, want at least 2", incidentLines)
	}

	var out bytes.Buffer
	plan, err := Drop(paths, []string{first.ID}, false, &out)
	if err != nil {
		t.Fatalf("plan drop: %v", err)
	}
	if plan.Requests != 1 || plan.Statuses != 1 || plan.Decisions != 1 || plan.Leases != 1 {
		t.Fatalf("plan counts = %+v", plan)
	}
	if !strings.Contains(out.String(), "no changes") && !strings.Contains(out.String(), "runbooks and journal entries are preserved") {
		t.Fatalf("plan output = %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(paths.Requests, first.ID+".json")); err != nil {
		t.Fatal("dry run removed the request")
	}

	out.Reset()
	if _, err := Drop(paths, []string{first.ID}, true, &out); err != nil {
		t.Fatalf("apply drop: %v", err)
	}

	for _, file := range []string{
		filepath.Join(paths.Requests, first.ID+".json"),
		filepath.Join(paths.Status, first.ID+".json"),
		filepath.Join(paths.Decisions, first.ID+"-"+decision.Nonce+".json"),
		filepath.Join(paths.Leases, decision.Nonce+".json"),
		filepath.Join(paths.Drafts, first.ID+".json"),
	} {
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatalf("%s still exists", file)
		}
	}
	if _, err := os.Stat(filepath.Join(paths.Outputs, first.ID)); !os.IsNotExist(err) {
		t.Fatal("output directory still exists")
	}

	if _, err := os.Stat(filepath.Join(paths.Runbooks, first.RunbookSha+".txt")); err != nil {
		t.Fatalf("runbook was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths.Requests, second.ID+".json")); err != nil {
		t.Fatalf("unrelated request was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths.Status, second.ID+".json")); err != nil {
		t.Fatalf("unrelated status was removed: %v", err)
	}

	after := store.JournalEntries()
	seenIncident := false
	foundSecond := false
	for _, entry := range after {
		if entry.Subject == first.ID {
			seenIncident = true
		}
		if entry.Subject == second.ID {
			foundSecond = true
		}
	}
	if !seenIncident {
		t.Fatal("drop removed journal entries; the journal must be folded, not rewritten")
	}
	if !foundSecond {
		t.Fatal("unrelated journal entry was removed")
	}
	if afterBytes, err := os.ReadFile(paths.Journal); err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(afterBytes, journalBytes) {
		t.Fatal("admin drop rewrote the journal; the bytes must stay identical")
	}

	report := core.VerifyJournal(paths.Journal, core.VerifyOptions{})
	if !report.OK {
		t.Fatalf("journal does not verify after a drop: %+v", report.Problems)
	}
	if _, err := os.Stat(filepath.Join(paths.Root, "journal.redactions.jsonl")); !os.IsNotExist(err) {
		t.Fatal("drop still wrote a redaction ledger")
	}
}

func TestDropRejectsInvalidIDs(t *testing.T) {
	root := t.TempDir()
	store, err := core.New(root, "test")
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if _, err := Drop(store.Paths(), []string{"../../etc/passwd"}, true, &bytes.Buffer{}); err == nil {
		t.Fatal("path traversal id was accepted")
	}
}
