package core

import (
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
