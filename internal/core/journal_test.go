package core

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestJournalSeqAndTornFinalLine(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")

	for i := 0; i < 3; i++ {
		entry, err := AppendJournal(JournalEntry{
			Type:    "test",
			Actor:   "tester",
			Subject: "GH-1",
			Payload: map[string]any{"n": i},
		}, file)
		if err != nil {
			t.Fatal(err)
		}
		if entry.Seq != int64(i+1) {
			t.Fatalf("seq = %d, want %d", entry.Seq, i+1)
		}
		if entry.Ts == "" {
			t.Fatal("timestamp not set")
		}
	}

	// Simulate a crash mid-append.
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":4,"type":"torn"`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	entries := ReadJournal(file)
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(entries))
	}
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			t.Errorf("entry %d seq = %d", i, e.Seq)
		}
	}
}

func TestJournalReadMissing(t *testing.T) {
	if got := ReadJournal(filepath.Join(t.TempDir(), "nope.jsonl")); len(got) != 0 {
		t.Fatalf("entries = %d, want 0", len(got))
	}
}

// TestJournalWriterHelper is re-executed as a child process by
// TestJournalConcurrentWriters; it exits immediately in normal test runs.
func TestJournalWriterHelper(t *testing.T) {
	file := os.Getenv("GATEHOUSE_TEST_JOURNAL")
	if file == "" {
		t.Skip("helper process only")
	}
	for i := 0; i < 50; i++ {
		if _, err := AppendJournal(JournalEntry{
			Type:    "concurrent",
			Actor:   "writer",
			Subject: "GH-1",
			Payload: map[string]any{"n": i},
		}, file); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	os.Exit(0)
}

func TestJournalConcurrentWriters(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	const writers = 4
	const each = 50

	procs := make([]*exec.Cmd, 0, writers)
	for i := 0; i < writers; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestJournalWriterHelper$")
		cmd.Env = append(os.Environ(), "GATEHOUSE_TEST_JOURNAL="+file)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		procs = append(procs, cmd)
	}
	for _, cmd := range procs {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("writer failed: %v", err)
		}
	}

	entries := ReadJournal(file)
	if len(entries) != writers*each {
		t.Fatalf("entries = %d, want %d", len(entries), writers*each)
	}
	seen := make(map[int64]bool, len(entries))
	min, max := int64(1<<62), int64(0)
	for _, e := range entries {
		if seen[e.Seq] {
			t.Fatalf("duplicate seq %d", e.Seq)
		}
		seen[e.Seq] = true
		if e.Seq < min {
			min = e.Seq
		}
		if e.Seq > max {
			max = e.Seq
		}
	}
	if min != 1 || max != int64(writers*each) {
		t.Fatalf("seq range = %d..%d, want 1..%d", min, max, writers*each)
	}
}
