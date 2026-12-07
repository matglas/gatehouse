package executor

import (
	"context"
	"strings"
	"sync"
	"testing"
)

func TestRunStepEmitsLiveTail(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	outcome := runStep(
		context.Background(),
		[]string{"/bin/sh", "-c", "echo first; sleep 1.6; echo second"},
		t.TempDir(),
		nil,
		5,
		func(live string) {
			mu.Lock()
			seen = append(seen, live)
			mu.Unlock()
		},
	)

	if outcome.exit != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", outcome.exit, outcome.stderr)
	}
	mu.Lock()
	got := append([]string(nil), seen...)
	mu.Unlock()
	if len(got) == 0 {
		t.Fatal("live callback never fired during a 1.6s step")
	}
	if !strings.Contains(got[len(got)-1], "first") {
		t.Fatalf("last live tail = %q, want the early output", got[len(got)-1])
	}
	final := outcomeTail(outcome)
	if !strings.Contains(final, "first") || !strings.Contains(final, "second") {
		t.Fatalf("final tail = %q, want both lines", final)
	}
}
