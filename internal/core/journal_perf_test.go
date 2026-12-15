package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// journalPerfSeed is large enough to distinguish tail reading from a full
// parse while keeping setup fast on a laptop.
const journalPerfSeed = 10000

// seedLargeJournal writes a valid chained journal in one pass. Appending
// through AppendJournalWithPolicy would fsync both the journal and the head on
// every line, which makes a 10k-line fixture take far too long; the append
// benchmarks still exercise the real gated append path.
func seedLargeJournal(tb testing.TB, dir string, count int) (string, JournalPolicy) {
	tb.Helper()
	file := filepath.Join(dir, "journal.jsonl")
	var body bytes.Buffer
	st := &journalState{lastHash: ZeroHash}
	ts := isoTimestamp(time.Now())
	for i := 0; i < count; i++ {
		entry := JournalEntry{
			Seq:     int64(i + 1),
			Ts:      ts,
			Type:    "test",
			Actor:   "tester",
			Subject: "GH-1",
			Payload: map[string]any{"n": i},
			V:       JournalVersion,
			Prev:    st.lastHash,
		}
		hash, err := journalEntryHash(entry)
		if err != nil {
			tb.Fatalf("seed hash %d: %v", i, err)
		}
		entry.Hash = hash
		line, err := marshalJSON(entry)
		if err != nil {
			tb.Fatalf("seed marshal %d: %v", i, err)
		}
		body.Write(line)
		body.WriteByte('\n')
		st.lastSeq = entry.Seq
		st.lastHash = entry.Hash
		st.lastTs = entry.Ts
		st.sinceCheckpoint++
	}
	if err := os.WriteFile(file, body.Bytes(), 0o600); err != nil {
		tb.Fatalf("write seeded journal: %v", err)
	}
	if err := st.writeHead(file); err != nil {
		tb.Fatalf("write seeded head: %v", err)
	}
	return file, JournalPolicy{CheckpointEvery: count * 2, FoldAfter: MinJournalFoldAfter}
}

func TestAppendLargeJournalHeadMetadata(t *testing.T) {
	dir := t.TempDir()
	file, policy := seedLargeJournal(t, dir, journalPerfSeed)

	st, err := journalStateOf(file)
	if err != nil {
		t.Fatalf("journalStateOf: %v", err)
	}
	if st.lastSeq != journalPerfSeed || st.sinceCheckpoint != journalPerfSeed || st.checkpoints != 0 || st.legacy {
		t.Fatalf("seeded state = %+v", st)
	}

	head, ok := readJournalHead(file)
	if !ok {
		t.Fatal("missing head after seeding")
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if head.MetaVersion < journalMetaVersion || head.Seq != journalPerfSeed ||
		head.SinceCheckpoint != journalPerfSeed || head.Checkpoints != 0 ||
		head.JournalSize != info.Size() {
		t.Fatalf("seeded head = %+v (size %d)", head, info.Size())
	}

	written, err := AppendJournalWithPolicy(JournalEntry{
		Type:    "test",
		Actor:   "tester",
		Subject: "GH-1",
		Payload: map[string]any{"after": "seed"},
	}, file, policy)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if written.Seq != journalPerfSeed+1 {
		t.Fatalf("appended seq = %d, want %d", written.Seq, journalPerfSeed+1)
	}

	head, ok = readJournalHead(file)
	if !ok {
		t.Fatal("missing head after append")
	}
	info, err = os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if head.Seq != written.Seq || head.Hash != written.Hash ||
		head.SinceCheckpoint != journalPerfSeed+1 || head.Checkpoints != 0 ||
		head.JournalSize != info.Size() {
		t.Fatalf("head after append = %+v (size %d, written %+v)", head, info.Size(), written)
	}

	report := VerifyJournal(file, VerifyOptions{Policy: policy})
	if !report.OK {
		t.Fatalf("verify failed: %+v", report.Problems)
	}
	if report.Entries != journalPerfSeed+1 || report.Checkpoints != 0 || !report.HeadChecked {
		t.Fatalf("verify report = %+v", report)
	}
}

func TestAppendLargeJournalRecoversWithoutHead(t *testing.T) {
	dir := t.TempDir()
	file, policy := seedLargeJournal(t, dir, journalPerfSeed)
	wantSeq := int64(journalPerfSeed)

	// Removing the head must fall back to a full metadata scan.
	if err := os.Remove(headPath(file)); err != nil {
		t.Fatalf("remove head: %v", err)
	}
	st, err := journalStateOf(file)
	if err != nil {
		t.Fatalf("journalStateOf without head: %v", err)
	}
	if st.lastSeq != wantSeq || st.sinceCheckpoint != int(wantSeq) || st.checkpoints != 0 || st.legacy {
		t.Fatalf("recovered state = %+v", st)
	}
	written, err := AppendJournalWithPolicy(JournalEntry{Type: "test", Actor: "tester"}, file, policy)
	if err != nil {
		t.Fatalf("append without head: %v", err)
	}
	wantSeq++
	if written.Seq != wantSeq {
		t.Fatalf("seq after head removal = %d, want %d", written.Seq, wantSeq)
	}
	head, ok := readJournalHead(file)
	if !ok || head.Seq != wantSeq || head.SinceCheckpoint != int(wantSeq) || head.Checkpoints != 0 {
		t.Fatalf("head not rebuilt: %+v (ok %v)", head, ok)
	}

	// A corrupted head must also fall back rather than trusting bad metadata.
	if err := os.WriteFile(headPath(file), []byte("{not json"), 0o600); err != nil {
		t.Fatalf("corrupt head: %v", err)
	}
	st, err = journalStateOf(file)
	if err != nil {
		t.Fatalf("journalStateOf with corrupt head: %v", err)
	}
	if st.lastSeq != wantSeq || st.sinceCheckpoint != int(wantSeq) || st.checkpoints != 0 {
		t.Fatalf("state with corrupt head = %+v", st)
	}
	written, err = AppendJournalWithPolicy(JournalEntry{Type: "test", Actor: "tester"}, file, policy)
	if err != nil {
		t.Fatalf("append with corrupt head: %v", err)
	}
	wantSeq++
	if written.Seq != wantSeq {
		t.Fatalf("seq after corrupt head = %d, want %d", written.Seq, wantSeq)
	}
	head, ok = readJournalHead(file)
	if !ok || head.Seq != wantSeq || head.SinceCheckpoint != int(wantSeq) || head.Checkpoints != 0 {
		t.Fatalf("head not repaired: %+v (ok %v)", head, ok)
	}

	// A stale size in the head (journal moved ahead) must trigger the scan too.
	head, ok = readJournalHead(file)
	if !ok {
		t.Fatal("missing head before stale check")
	}
	head.JournalSize++
	if err := writeJSONAtomic(headPath(file), head); err != nil {
		t.Fatalf("write stale head: %v", err)
	}
	st, err = journalStateOf(file)
	if err != nil {
		t.Fatalf("journalStateOf with stale head: %v", err)
	}
	if st.lastSeq != wantSeq || st.sinceCheckpoint != int(wantSeq) || st.checkpoints != 0 {
		t.Fatalf("state with stale head = %+v", st)
	}

	report := VerifyJournal(file, VerifyOptions{Policy: policy})
	if !report.OK {
		t.Fatalf("verify failed after recovery: %+v", report.Problems)
	}
	if report.Entries != int(wantSeq) {
		t.Fatalf("verify entries = %d, want %d", report.Entries, wantSeq)
	}
}

func BenchmarkAppendJournalLarge(b *testing.B) {
	dir := b.TempDir()
	file, policy := seedLargeJournal(b, dir, journalPerfSeed)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := AppendJournalWithPolicy(JournalEntry{
			Type:    "bench",
			Actor:   "tester",
			Subject: "GH-1",
			Payload: map[string]any{"i": i},
		}, file, policy); err != nil {
			b.Fatalf("append: %v", err)
		}
	}
}

func BenchmarkVerifyJournalLarge(b *testing.B) {
	dir := b.TempDir()
	file, policy := seedLargeJournal(b, dir, journalPerfSeed)
	opts := VerifyOptions{Policy: policy}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		report := VerifyJournal(file, opts)
		if !report.OK {
			b.Fatalf("verify failed: %+v", report.Problems)
		}
	}
}
