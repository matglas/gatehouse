package notifier

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeBinary writes an executable shell script that records its arguments and
// then sleeps until it is terminated.
func fakeBinary(t *testing.T, argsPath string) string {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "gatehouse-notify")
	quoted := "'" + strings.ReplaceAll(argsPath, "'", `'\''`) + "'"
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + quoted + "\nexec sleep 30\n"
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func waitFor(t *testing.T, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestSetEnabledStartsAndStopsTheChild(t *testing.T) {
	argsPath := filepath.Join(t.TempDir(), "args")
	bin := fakeBinary(t, argsPath)
	n := New(Config{
		Bin:  bin,
		URL:  func() string { return "http://127.0.0.1:4199" },
		Logf: t.Logf,
	})
	if !n.Available() {
		t.Fatal("fake binary is not available")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- n.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not stop")
		}
	}()

	if err := n.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the child to write its args", func() bool {
		raw, err := os.ReadFile(argsPath)
		return err == nil && len(raw) > 0
	})
	raw, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	args := string(raw)
	for _, want := range []string{"--url", "http://127.0.0.1:4199", "--notify-existing"} {
		if !strings.Contains(args, want) {
			t.Fatalf("child args = %q, missing %q", args, want)
		}
	}
	waitFor(t, "the child to be marked running", n.Running)
	if !strings.Contains(n.Detail(), "running") {
		t.Fatalf("Detail = %q", n.Detail())
	}

	if err := n.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the child to stop", func() bool { return !n.Running() })
	if strings.Contains(n.Detail(), "running") {
		t.Fatalf("Detail after disable = %q", n.Detail())
	}
}

func TestSetEnabledRefusesAMissingBinary(t *testing.T) {
	n := New(Config{Bin: filepath.Join(t.TempDir(), "missing")})
	if n.Available() {
		t.Fatal("missing binary reported available")
	}
	if err := n.SetEnabled(true); err == nil {
		t.Fatal("SetEnabled(true) accepted a missing binary")
	}
	if n.Enabled() {
		t.Fatal("failed enable left the notifier enabled")
	}
	if !strings.Contains(n.Detail(), "not installed") {
		t.Fatalf("Detail = %q", n.Detail())
	}
}

func TestRunRestartsWithANewURL(t *testing.T) {
	argsPath := filepath.Join(t.TempDir(), "args")
	bin := fakeBinary(t, argsPath)
	url := "http://127.0.0.1:4199"
	n := New(Config{
		Bin:  bin,
		URL:  func() string { return url },
		Logf: t.Logf,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- n.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not stop")
		}
	}()

	if err := n.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first child", func() bool {
		raw, err := os.ReadFile(argsPath)
		return err == nil && strings.Contains(string(raw), "4199")
	})

	url = "http://127.0.0.1:4200"
	waitFor(t, "the child to restart on the new URL", func() bool {
		raw, err := os.ReadFile(argsPath)
		return err == nil && strings.Contains(string(raw), "4200")
	})
}
