package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func appendTest(t *testing.T, file string, entry JournalEntry, policy JournalPolicy) JournalEntry {
	t.Helper()
	written, err := AppendJournalWithPolicy(entry, file, policy)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	return written
}

func TestVerifyFreshJournal(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	for i := 0; i < 5; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Subject: "GH-1"}, JournalPolicy{})
	}

	report := VerifyJournal(file, VerifyOptions{})
	if !report.OK {
		t.Fatalf("verify failed: %+v", report.Problems)
	}
	if report.Entries != 5 || report.Chained != 5 || report.Legacy != 0 {
		t.Fatalf("counts = %+v", report)
	}
	if !report.HeadChecked {
		t.Fatal("head was not checked")
	}
	if report.Head == nil || report.Head.Seq != 5 {
		t.Fatalf("head = %+v", report.Head)
	}
}

func TestVerifyJournalAppendedMatchesFull(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	policy := JournalPolicy{CheckpointEvery: 100, FoldAfter: MinJournalFoldAfter, Dev: true}
	for i := 0; i < 3; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Subject: "GH-1"}, policy)
	}
	oldInfo, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	prev := VerifyJournal(file, VerifyOptions{Policy: policy})
	if !prev.OK {
		t.Fatalf("initial verify: %+v", prev.Problems)
	}
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Subject: "GH-1"}, policy)

	inc, size, ok := VerifyJournalAppended(prev, file, oldInfo.Size(), VerifyOptions{Policy: policy})
	if !ok {
		t.Fatal("incremental verification refused a plain append")
	}
	newInfo, err := os.Stat(file)
	if err != nil || size != newInfo.Size() {
		t.Fatalf("incremental size = %d, want %d (%v)", size, newInfo.Size(), err)
	}
	full := VerifyJournal(file, VerifyOptions{Policy: policy})
	if inc.OK != full.OK || inc.Entries != full.Entries || inc.LastSeq != full.LastSeq ||
		inc.Checkpoints != full.Checkpoints || inc.Head == nil || full.Head == nil ||
		inc.Head.Seq != full.Head.Seq || inc.Head.Hash != full.Head.Hash {
		t.Fatalf("incremental = %+v, full = %+v", inc, full)
	}
}

func TestVerifyJournalAppendedDetectsTamper(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	policy := JournalPolicy{CheckpointEvery: 100, FoldAfter: MinJournalFoldAfter, Dev: true}
	for i := 0; i < 3; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester"}, policy)
	}
	oldInfo, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	prev := VerifyJournal(file, VerifyOptions{Policy: policy})
	raw := mustRead(t, file)
	lines := splitJournalLines(string(raw))
	if err := os.WriteFile(file, append(raw, []byte(lines[0]+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	report, _, ok := VerifyJournalAppended(prev, file, oldInfo.Size(), VerifyOptions{Policy: policy})
	if !ok {
		t.Fatal("incremental verifier did not inspect the appended tamper")
	}
	if report.OK || !containsProblem(report, "duplicate seq") {
		t.Fatalf("appended duplicate verified: %+v", report)
	}
}

func TestVerifyDetectsEditedLine(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Subject: "GH-1", Payload: map[string]any{"n": "one"}}, JournalPolicy{})
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Subject: "GH-1", Payload: map[string]any{"n": "two"}}, JournalPolicy{})

	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"one"`, `"ONE"`, 1)
	if tampered == string(raw) {
		t.Fatal("test payload not found")
	}
	if err := os.WriteFile(file, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	report := VerifyJournal(file, VerifyOptions{})
	if report.OK {
		t.Fatal("edited entry verified")
	}
	if !containsProblem(report, "hash mismatch") {
		t.Fatalf("problems = %+v", report.Problems)
	}
}

func TestVerifyDetectsDeletedMiddleEntry(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	for i := 0; i < 4; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Subject: "GH-1"}, JournalPolicy{})
	}
	lines := splitJournalLines(string(mustRead(t, file)))
	body := strings.Join(append(append([]string{}, lines[:1]...), lines[2:]...), "\n") + "\n"
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	report := VerifyJournal(file, VerifyOptions{})
	if report.OK {
		t.Fatal("deleted entry verified")
	}
	if !containsProblem(report, "does not follow") && !containsProblem(report, "missing") {
		t.Fatalf("problems = %+v", report.Problems)
	}
}

func TestVerifyDetectsTruncatedTail(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "journal.jsonl")
	for i := 0; i < 3; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester"}, JournalPolicy{})
	}
	lines := splitJournalLines(string(mustRead(t, file)))
	if err := os.WriteFile(file, []byte(strings.Join(lines[:2], "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	report := VerifyJournal(file, VerifyOptions{})
	if report.OK {
		t.Fatal("truncated journal verified")
	}
	if !containsProblem(report, "truncated") {
		t.Fatalf("problems = %+v", report.Problems)
	}
}

func TestVerifyToleratesTornFinalLine(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester"}, JournalPolicy{})

	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":2,"type":"torn"`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	report := VerifyJournal(file, VerifyOptions{})
	if !report.OK {
		t.Fatalf("torn final line failed verification: %+v", report.Problems)
	}
	if len(report.Warnings) == 0 {
		t.Fatal("torn final line produced no warning")
	}
}

func TestVerifyLegacyJournalMigration(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	legacy := `{"seq":1,"ts":"2026-12-01T00:00:00.000Z","type":"request.created","actor":"agent:a","subject":"GH-1","payload":{}}` + "\n" +
		`{"seq":2,"ts":"2026-12-01T00:01:00.000Z","type":"decision.deny","actor":"human:h","subject":"GH-1","payload":{}}` + "\n"
	if err := os.WriteFile(file, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	written := appendTest(t, file, JournalEntry{Type: "test", Actor: "tester"}, JournalPolicy{})
	if written.Seq != 4 {
		t.Fatalf("seq = %d, want 4 (two legacy, one genesis, one event)", written.Seq)
	}

	report := VerifyJournal(file, VerifyOptions{})
	if !report.OK {
		t.Fatalf("legacy journal failed verification: %+v", report.Problems)
	}
	if report.Legacy != 2 || report.Chained != 2 {
		t.Fatalf("counts = %+v", report)
	}

	// Flipping a legacy byte must break the genesis binding.
	raw := string(mustRead(t, file))
	tampered := strings.Replace(raw, `"agent:a"`, `"agent:b"`, 1)
	if err := os.WriteFile(file, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	report = VerifyJournal(file, VerifyOptions{})
	if report.OK {
		t.Fatal("tampered legacy prefix verified")
	}
	if !containsProblem(report, "legacy") {
		t.Fatalf("problems = %+v", report.Problems)
	}
}

func TestCheckpointAndTamperDetection(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	policy := JournalPolicy{CheckpointEvery: 3, FoldAfter: MinJournalFoldAfter}

	for i := 0; i < 5; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Subject: "GH-1"}, policy)
	}

	records := parseJournalRecords(readJournalLines(file))
	if len(records) != 6 {
		t.Fatalf("records = %d, want 6 (five entries and one checkpoint)", len(records))
	}
	if records[3].Entry.Type != JournalCheckpointType {
		t.Fatalf("record 4 is %q, want a checkpoint", records[3].Entry.Type)
	}

	report := VerifyJournal(file, VerifyOptions{})
	if !report.OK {
		t.Fatalf("checkpointed journal failed verification: %+v", report.Problems)
	}
	if report.Checkpoints != 1 {
		t.Fatalf("checkpoints = %d, want 1", report.Checkpoints)
	}

	// Editing a covered entry breaks both its chain hash and the root.
	raw := string(mustRead(t, file))
	tampered := strings.Replace(raw, `"GH-1"`, `"GH-2"`, 1)
	if err := os.WriteFile(file, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	report = VerifyJournal(file, VerifyOptions{})
	if report.OK {
		t.Fatal("tampered journal verified")
	}
	if !containsProblem(report, "checkpoint") {
		t.Fatalf("problems = %+v", report.Problems)
	}
}

func TestFoldKeepsCheckpointAndProofs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "journal.jsonl")
	policy := JournalPolicy{CheckpointEvery: 3, FoldAfter: MinJournalFoldAfter, Dev: true}
	old := isoTimestamp(time.Now().Add(-72 * time.Hour))

	for i := 0; i < 3; i++ {
		eventType := "test"
		if i == 1 {
			// A decision entry must keep an inclusion proof after folding.
			eventType = "decision.deny"
		}
		appendTest(t, file, JournalEntry{
			Type: eventType, Actor: "tester", Subject: "GH-1", Ts: old,
			Payload: map[string]any{"note": "no"},
		}, policy)
	}
	// This append checkpoints the first three entries; the run is old enough
	// to fold immediately.
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Subject: "GH-1", Ts: old}, policy)

	// Folding may already have happened during the append; either way it must
	// drop exactly the checkpointed run and be idempotent.
	if _, err := FoldJournal(file, policy); err != nil {
		t.Fatalf("fold: %v", err)
	}

	kept := parseJournalRecords(readJournalLines(file))
	for _, record := range kept {
		if record.Entry.Seq >= 1 && record.Entry.Seq <= 3 {
			t.Fatalf("folded entry seq %d is still present", record.Entry.Seq)
		}
	}

	report := VerifyJournal(file, VerifyOptions{Deep: true})
	if !report.OK {
		t.Fatalf("folded journal failed verification: %+v", report.Problems)
	}
	if report.Folds != 1 || len(report.Folded) != 1 {
		t.Fatalf("folds = %d, folded = %+v", report.Folds, report.Folded)
	}
	if report.Folded[0].FromSeq != 1 || report.Folded[0].ToSeq != 3 {
		t.Fatalf("folded range = %+v", report.Folded[0])
	}
	// The decision entry was in the sealed segment and is now proven, not kept.
	if report.Proofs == 0 {
		t.Fatal("no proofs were kept")
	}
	if report.Entries >= 6 {
		t.Fatalf("entries = %d, folded entries are still present", report.Entries)
	}

	// Folding again must be a no-op, not a second fold record.
	if _, err := FoldJournal(file, policy); err != nil {
		t.Fatal(err)
	}
	if again := VerifyJournal(file, VerifyOptions{}); again.Folds != 1 {
		t.Fatalf("second fold wrote %d fold records", again.Folds)
	}
}

func TestFoldTickerSkipsWhenNothingDue(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	policy := JournalPolicy{CheckpointEvery: 2, FoldAfter: MinJournalFoldAfter, Dev: true}
	for i := 0; i < 2; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Ts: isoTimestamp(time.Now())}, policy)
	}
	head, ok := readJournalHead(file)
	if !ok || !head.HasFoldCandidate {
		t.Fatalf("head = %+v (ok %v), want a recent fold candidate", head, ok)
	}
	time.Sleep(2 * time.Millisecond)

	folded, err := FoldJournal(file, policy)
	if err != nil || folded != 0 {
		t.Fatalf("fold = %d, %v", folded, err)
	}
	after, ok := readJournalHead(file)
	if !ok {
		t.Fatal("head disappeared")
	}
	if after.Updated != head.Updated {
		t.Fatalf("no-op fold rewrote the head: %q -> %q", head.Updated, after.Updated)
	}
}

func TestFoldPersistsMetadataAfterScan(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	policy := JournalPolicy{CheckpointEvery: 2, FoldAfter: MinJournalFoldAfter, Dev: true}
	for i := 0; i < 2; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Ts: isoTimestamp(time.Now())}, policy)
	}
	// Simulate an older head without fold metadata.
	head, ok := readJournalHead(file)
	if !ok {
		t.Fatal("missing head")
	}
	legacyHead := JournalHead{Seq: head.Seq, Hash: head.Hash, Ts: head.Ts, Updated: head.Updated}
	if err := writeJSONAtomic(headPath(file), legacyHead); err != nil {
		t.Fatal(err)
	}

	if _, err := FoldJournal(file, policy); err != nil {
		t.Fatalf("fold: %v", err)
	}
	after, ok := readJournalHead(file)
	if !ok || after.MetaVersion < journalMetaVersion || !after.HasFoldCandidate {
		t.Fatalf("head metadata was not repaired: %+v (ok %v)", after, ok)
	}
}

func TestFoldClearsCandidateMetadata(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	policy := JournalPolicy{CheckpointEvery: 2, FoldAfter: MinJournalFoldAfter, Dev: true}
	old := isoTimestamp(time.Now().Add(-72 * time.Hour))
	for i := 0; i < 2; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Ts: old}, policy)
	}
	if _, err := FoldJournal(file, policy); err != nil {
		t.Fatalf("fold: %v", err)
	}
	head, ok := readJournalHead(file)
	if !ok {
		t.Fatal("missing head")
	}
	if head.HasFoldCandidate {
		t.Fatalf("head still records a fold candidate after folding: %+v", head)
	}
	time.Sleep(2 * time.Millisecond)
	if _, err := FoldJournal(file, policy); err != nil {
		t.Fatalf("second fold: %v", err)
	}
	again, _ := readJournalHead(file)
	if again.Updated != head.Updated {
		t.Fatalf("fully folded journal was scanned and rewritten: %q -> %q", head.Updated, again.Updated)
	}
}

func TestFoldRespectsRetentionFloor(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "journal.jsonl")
	policy := JournalPolicy{CheckpointEvery: 2, FoldAfter: time.Minute}

	now := isoTimestamp(time.Now())
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Ts: now}, policy)
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Ts: now}, policy)
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Ts: now}, policy)

	folded, err := FoldJournal(file, policy)
	if err != nil {
		t.Fatal(err)
	}
	if folded != 0 {
		t.Fatalf("folded %d segment(s) despite the 48h floor", folded)
	}
	report := VerifyJournal(file, VerifyOptions{})
	if !report.OK {
		t.Fatalf("journal failed verification: %+v", report.Problems)
	}
	if report.Entries != 4 || report.Checkpoints != 1 {
		t.Fatalf("journal changed despite the floor: %+v", report)
	}
}

func TestFoldCrashRecovery(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	appendPolicy := JournalPolicy{CheckpointEvery: 3, FoldAfter: time.Hour, Dev: true}
	for i := 0; i < 3; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Subject: "GH-1"}, appendPolicy)
	}
	before := splitJournalLines(string(mustRead(t, file)))
	if len(before) != 4 {
		t.Fatalf("records before fold = %d, want 3 entries and a checkpoint", len(before))
	}

	time.Sleep(2 * time.Millisecond)
	foldPolicy := JournalPolicy{CheckpointEvery: 3, FoldAfter: time.Nanosecond, Dev: true}
	if _, err := FoldJournal(file, foldPolicy); err != nil {
		t.Fatalf("fold: %v", err)
	}
	foldLine := ""
	for _, line := range splitJournalLines(string(mustRead(t, file))) {
		var entry JournalEntry
		if json.Unmarshal([]byte(line), &entry) == nil && entry.Type == JournalFoldType {
			foldLine = line
		}
	}
	if foldLine == "" {
		t.Fatal("fold did not record a journal.fold entry")
	}

	// Simulate a crash after the fold record was appended but before the rewrite:
	// the entries are still present, so a later pass must finish the removal
	// without writing a second fold record.
	crashed := strings.Join(append(append([]string{}, before...), foldLine), "\n") + "\n"
	if err := os.WriteFile(file, []byte(crashed), 0o600); err != nil {
		t.Fatal(err)
	}
	report := VerifyJournal(file, VerifyOptions{Deep: true, Policy: foldPolicy})
	if !report.OK {
		t.Fatalf("crash state failed verification: %+v", report.Problems)
	}
	if report.Head == nil || report.Head.Seq != 5 {
		t.Fatalf("head = %+v, want the fold record at seq 5", report.Head)
	}

	folded, err := FoldJournal(file, foldPolicy)
	if err != nil {
		t.Fatalf("recovery fold: %v", err)
	}
	if folded != 3 {
		t.Fatalf("recovery folded %d entries, want 3", folded)
	}

	records := parseJournalRecords(readJournalLines(file))
	folds := 0
	for _, record := range records {
		if record.Entry.Type == JournalFoldType {
			folds++
		}
		if record.Entry.Seq >= 1 && record.Entry.Seq <= 3 {
			t.Fatalf("seq %d survived the recovery fold", record.Entry.Seq)
		}
	}
	if folds != 1 {
		t.Fatalf("fold records = %d, want 1 (recovery must not write another)", folds)
	}
	report = VerifyJournal(file, VerifyOptions{Deep: true, Policy: foldPolicy})
	if !report.OK {
		t.Fatalf("recovered journal failed verification: %+v", report.Problems)
	}
}

func TestFoldRemovesEarlierFoldRecord(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	policy := JournalPolicy{CheckpointEvery: 3, FoldAfter: MinJournalFoldAfter, Dev: true}
	old := isoTimestamp(time.Now().Add(-72 * time.Hour))

	// First run: sealed and folded immediately because its entries are old.
	for i := 0; i < 3; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Ts: old}, policy)
	}
	// Two more entries make a second checkpoint whose run includes the first
	// journal.fold record.
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Ts: old}, policy)
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Ts: old}, policy)
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester", Ts: old}, policy)

	// The second checkpoint seals a run that contains the first fold record; its
	// Merkle root only matches when the fold record is part of the run.
	if report := VerifyJournal(file, VerifyOptions{Policy: policy}); !report.OK {
		t.Fatalf("checkpoint over a fold record failed verification: %+v", report.Problems)
	}

	time.Sleep(2 * time.Millisecond)
	// The second run contains a fresh fold record, so relax the floor to fold it;
	// verification must still accept the first gap from its checkpoint's spine.
	foldPolicy := JournalPolicy{CheckpointEvery: 3, FoldAfter: time.Nanosecond, Dev: true}
	if _, err := FoldJournal(file, foldPolicy); err != nil {
		t.Fatalf("fold: %v", err)
	}

	records := parseJournalRecords(readJournalLines(file))
	foldTargets := make(map[int64]bool)
	for _, record := range records {
		if record.Entry.Seq >= 5 && record.Entry.Seq <= 7 {
			t.Fatalf("seq %d from the second run survived", record.Entry.Seq)
		}
		if record.Entry.Type == JournalFoldType {
			if seq, ok := payloadInt64(record.Entry.Payload, "checkpoint_seq"); ok {
				foldTargets[seq] = true
			}
		}
	}
	if foldTargets[4] {
		t.Fatal("the earlier fold record for checkpoint 4 survived")
	}
	if !foldTargets[8] {
		t.Fatalf("fold targets = %v, want checkpoint 8", foldTargets)
	}

	report := VerifyJournal(file, VerifyOptions{Deep: true})
	if !report.OK {
		t.Fatalf("journal failed verification: %+v", report.Problems)
	}
	if report.Folds != 1 {
		t.Fatalf("fold records = %d, want 1", report.Folds)
	}
	if len(report.Folded) != 2 {
		t.Fatalf("folded = %+v, want two folded runs", report.Folded)
	}
}

func TestDeepVerifyDecisionFolded(t *testing.T) {
	t.Setenv("GATEHOUSE_DEV", "1")
	t.Setenv("GATEHOUSE_JOURNAL_CHECKPOINT_EVERY", "2")
	t.Setenv("GATEHOUSE_JOURNAL_FOLD_AFTER", "1ns")

	store, err := New(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	doc, _ := json.Marshal(map[string]any{
		"gatehouse": 1,
		"summary":   "folded decision",
		"rationale": "test",
		"mode":      "host",
		"steps":     []any{map[string]any{"name": "echo", "run": []any{"/bin/echo", "ok"}}},
	})
	created, err := store.Create(RequestInput{Doc: string(doc), Provenance: Provenance{
		Agent: "test", Pane: "p", Session: "s", Host: "localhost", Cwd: cwd, CapSha: "attested",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res := store.Decide(created.ID, DecideInput{
		Verb: "approve-scoped", Actor: "t", Ceremony: CeremonyTouchID, ProofVerified: true,
	}); !res.OK {
		t.Fatalf("decide: %+v", res)
	}

	time.Sleep(2 * time.Millisecond)
	if _, err := FoldJournal(store.Paths().Journal, DefaultJournalPolicy()); err != nil {
		t.Fatalf("fold: %v", err)
	}

	decisions, err := filepath.Glob(filepath.Join(store.Paths().Decisions, "*.json"))
	if err != nil || len(decisions) != 1 {
		t.Fatalf("decisions = %v (%v)", decisions, err)
	}
	var record DecisionRecord
	if err := json.Unmarshal(mustRead(t, decisions[0]), &record); err != nil {
		t.Fatal(err)
	}
	if record.JournalSeq == 0 || record.JournalHash == "" {
		t.Fatalf("decision has no journal anchor: %+v", record)
	}
	for _, entry := range store.JournalEntries() {
		if entry.Seq == record.JournalSeq+1 {
			t.Fatalf("decision journal entry seq %d was not folded", entry.Seq)
		}
	}

	report := VerifyJournal(store.Paths().Journal, VerifyOptions{Deep: true, Policy: DefaultJournalPolicy()})
	if !report.OK {
		t.Fatalf("folded decision failed verification: %+v", report.Problems)
	}
	if report.Proofs == 0 {
		t.Fatal("no folded-run proof was kept")
	}
	if report.Decisions != 1 {
		t.Fatalf("decision anchors = %d, want 1", report.Decisions)
	}

	raw := mustRead(t, decisions[0])
	tampered := strings.Replace(string(raw), `"journalHash": "`, `"journalHash": "0`, 1)
	if tampered == string(raw) {
		t.Fatal("decision journalHash not found")
	}
	if err := os.WriteFile(decisions[0], []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	report = VerifyJournal(store.Paths().Journal, VerifyOptions{Deep: true, Policy: DefaultJournalPolicy()})
	if report.OK {
		t.Fatal("tampered folded-decision anchor verified")
	}
}

func TestVerifyMissingJournal(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	report := VerifyJournal(file, VerifyOptions{})
	if !report.OK {
		t.Fatalf("missing journal failed: %+v", report.Problems)
	}
	if report.Entries != 0 || report.HeadChecked || report.FirstSeq != 0 || report.LastSeq != 0 {
		t.Fatalf("report = %+v", report)
	}
}

func TestAppendRepairsTornTail(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	appendTest(t, file, JournalEntry{Type: "test", Actor: "tester"}, JournalPolicy{})

	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":2,"type":"torn"`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	written := appendTest(t, file, JournalEntry{Type: "test", Actor: "tester"}, JournalPolicy{})
	if written.Seq != 2 {
		t.Fatalf("seq = %d, want 2", written.Seq)
	}
	report := VerifyJournal(file, VerifyOptions{})
	if !report.OK {
		t.Fatalf("append after a torn tail left the journal invalid: %+v", report.Problems)
	}
	if len(report.Warnings) != 0 {
		t.Fatalf("warnings = %+v, want the torn tail repaired", report.Warnings)
	}
}

func TestVerifyHeadOnCheckpoint(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	policy := JournalPolicy{CheckpointEvery: 2, FoldAfter: MinJournalFoldAfter}
	for i := 0; i < 2; i++ {
		appendTest(t, file, JournalEntry{Type: "test", Actor: "tester"}, policy)
	}

	recordCount := len(parseJournalRecords(readJournalLines(file)))
	report := VerifyJournal(file, VerifyOptions{Policy: policy})
	if !report.OK {
		t.Fatalf("journal failed verification: %+v", report.Problems)
	}
	if report.Head == nil || report.Head.Seq != int64(recordCount) {
		t.Fatalf("head = %+v, want the checkpoint at seq %d", report.Head, recordCount)
	}
}

func TestVerifyLegacyTornFinalLine(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	body := `{"seq":1,"ts":"2026-12-01T00:00:00.000Z","type":"request.created","actor":"agent:a","subject":"GH-1","payload":{}}` + "\n" +
		`{"seq":2,"ts":"2026-12-01T00:01:00.000Z","type":"decision.deny","actor":"human:h"`
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	report := VerifyJournal(file, VerifyOptions{})
	if !report.OK {
		t.Fatalf("legacy journal with a torn tail failed verification: %+v", report.Problems)
	}
	if report.Legacy != 1 || !containsProblem(report, "torn final line") {
		t.Fatalf("report = %+v", report)
	}

	// Appending repairs the partial line and binds the surviving legacy prefix.
	written := appendTest(t, file, JournalEntry{Type: "test", Actor: "tester"}, JournalPolicy{})
	if written.Seq != 3 {
		t.Fatalf("seq = %d, want 3 (legacy, genesis, event)", written.Seq)
	}
	report = VerifyJournal(file, VerifyOptions{})
	if !report.OK || report.Legacy != 1 || report.Chained != 2 {
		t.Fatalf("migrated journal = %+v", report)
	}
}

func TestMerkleProofs(t *testing.T) {
	for size := 1; size <= 17; size++ {
		leaves := make([]string, 0, size)
		for i := 0; i < size; i++ {
			leaves = append(leaves, journalFingerprint(map[string]any{"i": i}))
		}
		root := merkleRoot(leaves)
		for i := range leaves {
			proof := merkleProof(leaves, i)
			if !VerifyMerkleProof(leaves[i], proof, root) {
				t.Fatalf("size %d leaf %d: proof does not verify", size, i)
			}
		}
		if size > 1 {
			if VerifyMerkleProof(leaves[0], merkleProof(leaves, 1), root) {
				t.Fatalf("size %d: proof for the wrong leaf verified", size)
			}
		}
	}
}

func containsProblem(report VerifyReport, fragment string) bool {
	for _, problem := range report.Problems {
		if strings.Contains(problem, fragment) {
			return true
		}
	}
	for _, warning := range report.Warnings {
		if strings.Contains(warning, fragment) {
			return true
		}
	}
	return false
}

func mustRead(t *testing.T, file string) []byte {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDecisionAnchorBindsJournal(t *testing.T) {
	root := t.TempDir()
	store, err := New(root, "test")
	if err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	doc, _ := json.Marshal(map[string]any{
		"gatehouse": 1,
		"summary":   "anchor",
		"rationale": "test",
		"mode":      "host",
		"steps":     []any{map[string]any{"name": "echo", "run": []any{"/bin/echo", "ok"}}},
	})
	created, err := store.Create(RequestInput{Doc: string(doc), Provenance: Provenance{
		Agent: "test", Pane: "p", Session: "s", Host: "localhost", Cwd: cwd, CapSha: "attested",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res := store.Decide(created.ID, DecideInput{
		Verb: "approve-scoped", Actor: "t", Ceremony: CeremonyTouchID, ProofVerified: true,
	}); !res.OK {
		t.Fatalf("decide: %+v", res)
	}

	report := VerifyJournal(store.Paths().Journal, VerifyOptions{Deep: true})
	if !report.OK {
		t.Fatalf("verify: %+v", report.Problems)
	}
	if report.Decisions != 1 {
		t.Fatalf("decision anchors = %d, want 1", report.Decisions)
	}

	// Rewriting the decision's anchor must be caught.
	decisions, err := filepath.Glob(filepath.Join(store.Paths().Decisions, "*.json"))
	if err != nil || len(decisions) != 1 {
		t.Fatalf("decisions = %v (%v)", decisions, err)
	}
	raw := mustRead(t, decisions[0])
	tampered := strings.Replace(string(raw), `"journalHash": "`, `"journalHash": "0`, 1)
	if err := os.WriteFile(decisions[0], []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	report = VerifyJournal(store.Paths().Journal, VerifyOptions{Deep: true})
	if report.OK {
		t.Fatal("tampered decision anchor verified")
	}
}
