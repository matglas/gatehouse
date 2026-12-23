package executor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/matglas/gatehouse/internal/core"
)

// TestSandboxedFDSecretDelivery checks that a password delivered on fd 3
// reaches the inner process through `nono run`. It is opt-in because nono
// cannot nest inside the nono sandbox used by agent sessions, and CI runners
// may not have nono installed. Run it outside nono with:
//
//	GATEHOUSE_TEST_NONO=1 go test -mod=vendor ./internal/executor -run TestSandboxedFDSecretDelivery -v
func TestSandboxedFDSecretDelivery(t *testing.T) {
	if os.Getenv("GATEHOUSE_TEST_NONO") == "" {
		t.Skip("set GATEHOUSE_TEST_NONO=1 and run outside nono to test sandboxed fd delivery")
	}
	if _, err := exec.LookPath("nono"); err != nil {
		t.Fatalf("GATEHOUSE_TEST_NONO=1 needs nono on PATH: %v", err)
	}

	const sentinel = "SANDBOXED-FD-SECRET-98765"
	store := newStore(t)
	setupExecVault(t, store)
	meta := createSecretFor(t, store, "db", sentinel)

	outDir := t.TempDir()
	outFile := filepath.Join(outDir, "received")
	steps := []map[string]any{{
		"name":  "read fd3 through nono",
		"run":   []any{"/bin/sh", "-c", `cat <&3 > "$OUTFILE"`},
		"env":   map[string]any{"OUTFILE": outFile},
		"grant": map[string]any{"write": []any{outDir}},
		"secrets": []any{map[string]any{
			"input": "pw", "fd": 3,
		}},
	}}
	doc := execDoc([]string{"pw"}, steps, map[string]any{
		"mode": "sandboxed",
		"ttl":  "10m",
	})
	id, decision := approveWithInputs(t, store, doc, outDir, nil, map[string]string{"pw": meta.ID})

	state, err := New(store, Config{}).RunDecision(context.Background(), decision)
	if err != nil {
		t.Fatalf("RunDecision: %v", err)
	}
	if state != core.StateSucceeded {
		t.Fatalf("state = %s, status = %+v", state, store.Status(id))
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	if string(raw) != sentinel {
		t.Fatalf("fd 3 delivered %q, want sentinel", raw)
	}
}
