package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDirsForTouchKey(t *testing.T) {
	root := t.TempDir()
	p := DirsFor(root)
	if want := filepath.Join(root, "touch.pub"); p.TouchKey != want {
		t.Fatalf("TouchKey = %q, want %q", p.TouchKey, want)
	}
	if want := filepath.Join(root, "passphrase.setup-code"); p.PassphraseSetupCode != want {
		t.Fatalf("PassphraseSetupCode = %q, want %q", p.PassphraseSetupCode, want)
	}
	if p.PassphraseSetupCode == p.SetupCode {
		t.Fatalf("passphrase setup code shares the passkey setup code path %q", p.SetupCode)
	}
}

func TestMkdirsCreatesAgentTokens(t *testing.T) {
	p := DirsFor(t.TempDir())
	if err := Mkdirs(p); err != nil {
		t.Fatalf("Mkdirs: %v", err)
	}
	info, err := os.Stat(p.AgentTokens)
	if err != nil {
		t.Fatalf("agent-tokens: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("agent-tokens is not a directory")
	}
	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Fatalf("agent-tokens mode = %o, want 700", mode)
	}
}
