package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matglas/gatehouse/internal/core"
)

// isolateStateRoot points the process-wide state root at a temp dir so open
// does not read the developer's real config.json.
func isolateStateRoot(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := core.Root
	core.Root = dir
	t.Cleanup(func() { core.Root = old })
	return dir
}

func TestOpenCommandDefaultPort(t *testing.T) {
	isolateStateRoot(t)
	t.Setenv("PORT", "")
	var stdout, stderr bytes.Buffer
	var opened string
	code := openCommandWith(nil, &stdout, &stderr, func(_ string, args ...string) error {
		opened = args[0]
		return nil
	})
	if code != 0 {
		t.Fatalf("open exit = %d: %s", code, stderr.String())
	}
	if want := "http://localhost:4137\n"; stdout.String() != want {
		t.Fatalf("stdout = %q, want %q", stdout.String(), want)
	}
	if opened != "http://localhost:4137" {
		t.Fatalf("opened = %q", opened)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestOpenCommandCustomPort(t *testing.T) {
	isolateStateRoot(t)
	t.Setenv("PORT", "4199")
	var stdout, stderr bytes.Buffer
	var opened string
	code := openCommandWith(nil, &stdout, &stderr, func(_ string, args ...string) error {
		opened = args[0]
		return nil
	})
	if code != 0 {
		t.Fatalf("open exit = %d: %s", code, stderr.String())
	}
	if opened != "http://localhost:4199" {
		t.Fatalf("opened = %q", opened)
	}
}

func TestOpenCommandPortZero(t *testing.T) {
	isolateStateRoot(t)
	t.Setenv("PORT", "0")
	var stdout, stderr bytes.Buffer
	called := false
	code := openCommandWith(nil, &stdout, &stderr, func(string, ...string) error {
		called = true
		return nil
	})
	if code == 0 {
		t.Fatal("PORT=0 succeeded, want nonzero exit")
	}
	if called {
		t.Fatal("PORT=0 invoked the opener")
	}
	if !strings.Contains(stderr.String(), "PORT=0") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestOpenCommandInvalidPort(t *testing.T) {
	isolateStateRoot(t)
	t.Setenv("PORT", "nope")
	var stdout, stderr bytes.Buffer
	code := openCommandWith(nil, &stdout, &stderr, func(string, ...string) error { return nil })
	if code == 0 || !strings.Contains(stderr.String(), "invalid PORT") {
		t.Fatalf("invalid PORT exit=%d stderr=%q", code, stderr.String())
	}
}

func TestOpenCommandOpenerFailureStillPrintsURL(t *testing.T) {
	isolateStateRoot(t)
	t.Setenv("PORT", "4137")
	var stdout, stderr bytes.Buffer
	code := openCommandWith(nil, &stdout, &stderr, func(string, ...string) error {
		return errors.New("no browser")
	})
	if code == 0 {
		t.Fatal("opener failure succeeded")
	}
	if !strings.Contains(stdout.String(), "http://localhost:4137") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "could not open http://localhost:4137") || !strings.Contains(stderr.String(), "no browser") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestOpenCommandRejectsArguments(t *testing.T) {
	isolateStateRoot(t)
	t.Setenv("PORT", "")
	var stdout, stderr bytes.Buffer
	if code := openCommandWith([]string{"extra"}, &stdout, &stderr, func(string, ...string) error { return nil }); code == 0 {
		t.Fatal("extra argument succeeded")
	}
	if code := openCommandWith([]string{"--help"}, &stdout, &stderr, func(string, ...string) error { return nil }); code != 0 {
		t.Fatal("open --help failed")
	}
}

// TestJournalVerifyJSONHelper is re-executed as a child process by
// TestJournalVerifyJSON; it exits immediately in normal test runs.
func TestNotifierOriginPrefersExplicitLoopback(t *testing.T) {
	cases := []struct {
		addrs []string
		want  string
	}{
		{[]string{"0.0.0.0:4137", "127.0.0.1:4137"}, "http://127.0.0.1:4137"},
		{[]string{"[::]:4137", "[::1]:4137"}, "http://[::1]:4137"},
		{[]string{"192.0.2.5:4137"}, ""},
		{[]string{"127.0.0.1:0"}, ""},
		{[]string{"127.0.0.1"}, ""},
	}
	for _, tc := range cases {
		if got := notifierOrigin(tc.addrs); got != tc.want {
			t.Errorf("notifierOrigin(%v) = %q, want %q", tc.addrs, got, tc.want)
		}
	}
}

func TestJournalVerifyJSONHelper(t *testing.T) {
	if os.Getenv("GATEHOUSE_TEST_JOURNAL_STATE") == "" {
		t.Skip("helper process only")
	}
	os.Exit(journalVerify([]string{"--json"}))
}

func TestJournalVerifyJSON(t *testing.T) {
	state := t.TempDir()
	journal := filepath.Join(state, "journal.jsonl")
	if _, err := core.AppendJournal(core.JournalEntry{
		Type: "test", Actor: "tester", Subject: "GH-1",
	}, journal); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestJournalVerifyJSONHelper$")
	env := make([]string, 0, len(os.Environ())+3)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GATEHOUSE_") {
			continue
		}
		env = append(env, kv)
	}
	cmd.Env = append(env,
		"GATEHOUSE_STATE="+state,
		"GATEHOUSE_DEV=1",
		"GATEHOUSE_TEST_JOURNAL_STATE=1",
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("journal verify --json: %v\n%s", err, stderr.String())
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(out, &fields); err != nil {
		t.Fatalf("output is not a JSON object: %v\n%s", err, out)
	}
	for _, key := range []string{
		"ok", "path", "entries", "legacy_entries", "chained_entries",
		"first_seq", "last_seq", "checkpoints", "fold_records", "head_checked",
	} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("JSON report is missing %q: %s", key, out)
		}
	}
	var report core.VerifyReport
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if !report.OK || report.Entries != 1 {
		t.Fatalf("report = %+v", report)
	}
	if report.Path != journal {
		t.Fatalf("path = %q, want %q", report.Path, journal)
	}
	if !report.HeadChecked {
		t.Fatal("head was not checked")
	}
}
