package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const testPass = "vault-test-passphrase-1234"

func newTestVault(t *testing.T) *Store {
	t.Helper()
	v := New(t.TempDir())
	v.SetKDFParams(MinScryptN, MinScryptR, MinScryptP)
	if err := v.Initialize(testPass); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	return v
}

func TestCryptoRoundTripAndMetadataOnly(t *testing.T) {
	v := newTestVault(t)
	const secret = "sentinel-value-Ünicode-123"
	meta, err := v.Create("db password", "primary", []byte(secret), 1000, 2000)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !strings.HasPrefix(meta.ID, "sec-") || meta.Label != "db password" || meta.State != StatePending {
		t.Fatalf("meta = %+v", meta)
	}
	if meta.ExpiresAt != 2000 || meta.CreatedAt != 1000 {
		t.Fatalf("times = %+v", meta)
	}
	// Metadata must never carry the value.
	rawMeta, _ := json.Marshal(meta)
	if strings.Contains(string(rawMeta), secret) || strings.Contains(string(rawMeta), "password") && strings.Contains(string(rawMeta), secret) {
		t.Fatalf("meta leaked value: %s", rawMeta)
	}

	// On-disk entry is ciphertext only and contains no plaintext value.
	file := filepath.Join(v.EntriesDir(), meta.ID+".json")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read entry: %v", err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("plaintext persisted on disk: %s", raw)
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
		t.Fatalf("entry mode = %o, want 600", info.Mode().Perm())
	}
	if info, _ := os.Stat(v.MetaPath()); info.Mode().Perm() != 0o600 {
		t.Fatalf("vault meta mode = %o, want 600", info.Mode().Perm())
	}

	// Reserved for one request; another request cannot open it.
	if _, err := v.Reserve([]string{meta.ID}, "GH-1", 1500); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if _, err := v.Open(meta.ID, "GH-2"); !errors.Is(err, ErrNotReserved) {
		t.Fatalf("Open wrong request err = %v", err)
	}
	lb, err := v.Open(meta.ID, "GH-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got := string(lb.Bytes()); got != secret {
		t.Fatalf("decrypted = %q, want %q", got, secret)
	}
	// Destroying the locked buffer zeros its backing bytes.
	backing := lb.Bytes()
	lb.Destroy()
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("byte %d not zeroed after Destroy", i)
		}
	}
	lb.Destroy() // idempotent
}

func TestWrongPassphraseAndLockedFailClosed(t *testing.T) {
	v := newTestVault(t)
	meta, err := v.Create("x", "", []byte("secret-value"), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	v.Lock()
	if !v.Locked() {
		t.Fatal("vault should be locked")
	}
	if _, err := v.Create("y", "", []byte("v"), 1000, 5000); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked Create err = %v", err)
	}
	if _, err := v.Reserve([]string{meta.ID}, "GH-1", 1500); err != nil {
		t.Fatalf("Reserve metadata should not need unlock: %v", err)
	}
	if _, err := v.Open(meta.ID, "GH-1"); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked Open err = %v", err)
	}
	if err := v.Unlock("wrong-passphrase-123456"); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong unlock err = %v", err)
	}
	if !v.Locked() {
		t.Fatal("wrong unlock must leave vault locked")
	}
	// A fresh store over the same directory starts locked and unlocks only
	// with the human-held secret.
	reopened := New(filepath.Dir(v.MetaPath()))
	reopened.SetKDFParams(MinScryptN, MinScryptR, MinScryptP)
	if !reopened.Locked() {
		t.Fatal("reopened vault must start locked")
	}
	if err := reopened.Unlock(testPass); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	lb, err := reopened.Open(meta.ID, "GH-1")
	if err != nil {
		t.Fatalf("Open after reopen: %v", err)
	}
	if string(lb.Bytes()) != "secret-value" {
		t.Fatalf("decrypted mismatch")
	}
	lb.Destroy()
}

func TestLifecycleExclusivityAndDestruction(t *testing.T) {
	v := newTestVault(t)
	now := int64(1000)
	a, err := v.Create("a", "", []byte("value-a"), now, now+60_000)
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.Create("b", "", []byte("value-b"), now, now+60_000)
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent reservations of the same entry: exactly one request wins.
	var wg sync.WaitGroup
	wins := make(chan string, 2)
	for _, req := range []string{"GH-1", "GH-2"} {
		wg.Add(1)
		go func(request string) {
			defer wg.Done()
			if _, err := v.Reserve([]string{a.ID}, request, now+1); err == nil {
				wins <- request
			}
		}(req)
	}
	wg.Wait()
	close(wins)
	if len(wins) != 1 {
		t.Fatalf("reservation wins = %d, want 1", len(wins))
	}
	winner := <-wins

	// Reserved entry cannot be deleted or returned to pending.
	if _, err := v.DeletePending(a.ID, now+2); !errors.Is(err, ErrNotPending) {
		t.Fatalf("DeletePending reserved err = %v", err)
	}
	// Same request may re-reserve idempotently; another cannot.
	if _, err := v.Reserve([]string{a.ID}, winner, now+3); err != nil {
		t.Fatalf("same-request re-reserve: %v", err)
	}
	other := "GH-3"
	if winner == "GH-3" {
		other = "GH-4"
	}
	if _, err := v.Reserve([]string{a.ID}, other, now+4); !errors.Is(err, ErrReserved) {
		t.Fatalf("other request reserve err = %v", err)
	}

	// Multi-entry reserve is atomic: if one cannot be reserved, none change.
	_, _ = v.Reserve([]string{b.ID}, "GH-9", now+5)
	if _, err := v.Reserve([]string{a.ID, b.ID}, "GH-10", now+6); err == nil {
		t.Fatal("mixed reserve should fail")
	}
	if meta, _ := v.Get(a.ID); meta.State != StateReserved || meta.ReservedFor != winner {
		t.Fatalf("a state changed on failed multi-reserve: %+v", meta)
	}

	// Destroying the reserved entry destroys its key; leftover ciphertext can
	// no longer be decrypted even if the entry ciphertext file is restored.
	file := filepath.Join(v.EntriesDir(), a.ID+".json")
	keyFile := filepath.Join(v.EntriesDir(), "keys", a.ID+".key")
	copied, _ := os.ReadFile(file)
	copiedKey, _ := os.ReadFile(keyFile)
	if len(copied) == 0 || len(copiedKey) == 0 {
		t.Fatal("expected entry and key bytes before destroy")
	}
	destroyed, err := v.DestroyReservedFor(winner)
	if err != nil || len(destroyed) != 1 || destroyed[0] != a.ID {
		t.Fatalf("DestroyReservedFor = %v, %v", destroyed, err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("entry file still exists: %v", err)
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("entry key file still exists: %v", err)
	}
	if _, err := v.Open(a.ID, winner); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Open destroyed err = %v", err)
	}
	// Restore only leftover ciphertext metadata without the destroyed key.
	if err := os.WriteFile(file, copied, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Open(a.ID, winner); err == nil {
		t.Fatal("leftover ciphertext was decryptable without its destroyed key")
	}
	_ = os.Remove(file)

	// Pending delete destroys immediately; pending expiry destroys on clock.
	pending, err := v.Create("pending", "", []byte("value-p"), now, now+10)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := v.DeletePending(pending.ID, now+1); err != nil || !ok {
		t.Fatalf("DeletePending = %v, %v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(v.EntriesDir(), pending.ID+".json")); !os.IsNotExist(err) {
		t.Fatalf("deleted pending entry still exists")
	}
	if _, err := v.Reserve([]string{pending.ID}, "GH-1", now+1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Reserve deleted err = %v", err)
	}

	expiring, err := v.Create("expiring", "", []byte("value-e"), now, now+5)
	if err != nil {
		t.Fatal(err)
	}
	if destroyed, err := v.ExpirePending(now + 5); err != nil || len(destroyed) != 1 || destroyed[0] != expiring.ID {
		t.Fatalf("ExpirePending = %v, %v", destroyed, err)
	}
	if _, err := os.Stat(filepath.Join(v.EntriesDir(), expiring.ID+".json")); !os.IsNotExist(err) {
		t.Fatalf("expired entry still exists")
	}
	// An entry that was reserved before its pending expiry is not destroyed by
	// pending expiry; it lives until its request is terminal.
	reserved, err := v.Create("reserved", "", []byte("value-r"), now, now+5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reserve([]string{reserved.ID}, "GH-7", now+1); err != nil {
		t.Fatal(err)
	}
	if destroyed, _ := v.ExpirePending(now + 100); len(destroyed) != 0 {
		t.Fatalf("ExpirePending destroyed reserved entry: %v", destroyed)
	}
	if _, err := v.Open(reserved.ID, "GH-7"); err != nil {
		t.Fatalf("reserved entry should survive pending expiry: %v", err)
	}
}

func TestNoPlaintextOrDerivedIdentifiersPersisted(t *testing.T) {
	v := newTestVault(t)
	const secret = "SENTINEL-NEVER-PERSISTED-77"
	meta, err := v.Create("label", "note", []byte(secret), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(v.MetaPath())
	var files []string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("plaintext sentinel found in %s", f)
		}
		// No plaintext-derived identifier fields in persisted JSON.
		if strings.HasSuffix(f, ".json") {
			var obj map[string]any
			if json.Unmarshal(raw, &obj) == nil {
				for _, forbidden := range []string{"value", "plaintext", "length", "sha256", "hash", "digest", "mac", "fingerprint"} {
					if _, exists := obj[forbidden]; exists {
						t.Fatalf("forbidden field %q persisted in %s", forbidden, f)
					}
				}
			}
		}
	}
	// Ciphertext and wrapped key are base64 fields; the wrapped key must not
	// itself equal the raw entry key or plaintext.
	entryRaw, _ := os.ReadFile(filepath.Join(v.EntriesDir(), meta.ID+".json"))
	var entry diskEntry
	if err := json.Unmarshal(entryRaw, &entry); err != nil {
		t.Fatal(err)
	}
	ct, _ := base64.StdEncoding.DecodeString(entry.Ciphertext)
	if bytes.Contains(ct, []byte(secret)) {
		t.Fatal("ciphertext contains plaintext")
	}
}

func TestExpiryRequiredAndBounds(t *testing.T) {
	v := newTestVault(t)
	if _, err := v.Create("x", "", []byte("v"), 1000, 1000); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("zero expiry should be rejected: %v", err)
	}
	if _, err := v.Create("", "", []byte("v"), 1000, 2000); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("empty label should be rejected: %v", err)
	}
	if _, err := v.Create("x", "", nil, 1000, 2000); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("empty value should be rejected: %v", err)
	}
	big := make([]byte, MaxSecretBytes+1)
	if _, err := v.Create("x", "", big, 1000, 2000); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("oversized value should be rejected: %v", err)
	}
	if _, err := v.Create("x", "", []byte("v"), 1000, 900); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("past expiry should be rejected: %v", err)
	}
	if err := v.Initialize("another-passphrase-123"); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("double initialize err = %v", err)
	}
}

func TestReservedForAndListReportUnreadableEntries(t *testing.T) {
	v := newTestVault(t)
	meta, err := v.Create("a", "", []byte("value-a"), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reserve([]string{meta.ID}, "GH-1", 1500); err != nil {
		t.Fatal(err)
	}
	entryPath := filepath.Join(v.EntriesDir(), meta.ID+".json")
	if err := os.WriteFile(entryPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ReservedFor("GH-1"); err == nil {
		t.Fatal("ReservedFor swallowed unreadable entry error")
	}
	if _, err := v.List(); err == nil {
		t.Fatal("List swallowed unreadable entry error")
	}
}

func TestDestroyReservedForUnreadableEntryErrors(t *testing.T) {
	v := newTestVault(t)
	a, err := v.Create("a", "", []byte("value-a"), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.Create("b", "", []byte("value-b"), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reserve([]string{a.ID, b.ID}, "GH-1", 1500); err != nil {
		t.Fatal(err)
	}
	bPath := filepath.Join(v.EntriesDir(), b.ID+".json")
	if err := os.WriteFile(bPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	destroyed, err := v.DestroyReservedFor("GH-1")
	if err == nil {
		t.Fatal("DestroyReservedFor reported success with an unreadable reserved entry")
	}
	if len(destroyed) != 1 || destroyed[0] != a.ID {
		t.Fatalf("destroyed = %v, want only %s", destroyed, a.ID)
	}
	if _, err := os.Stat(filepath.Join(v.EntriesDir(), a.ID+".json")); !os.IsNotExist(err) {
		t.Fatalf("healthy entry still exists: %v", err)
	}
	if _, err := os.Stat(bPath); err != nil {
		t.Fatalf("unreadable entry file disappeared: %v", err)
	}
	if _, err := os.Stat(filepath.Join(v.EntriesDir(), "keys", b.ID+".key")); err != nil {
		t.Fatalf("unreadable entry key disappeared: %v", err)
	}
}

func TestExpirePendingUnreadableEntryErrors(t *testing.T) {
	v := newTestVault(t)
	healthy, err := v.Create("healthy", "", []byte("value-h"), 1000, 1500)
	if err != nil {
		t.Fatal(err)
	}
	corrupt, err := v.Create("corrupt", "", []byte("value-c"), 1000, 1500)
	if err != nil {
		t.Fatal(err)
	}
	corruptPath := filepath.Join(v.EntriesDir(), corrupt.ID+".json")
	if err := os.WriteFile(corruptPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	destroyed, err := v.ExpirePending(2000)
	if err == nil {
		t.Fatal("ExpirePending reported success with an unreadable entry")
	}
	if len(destroyed) != 1 || destroyed[0] != healthy.ID {
		t.Fatalf("destroyed = %v, want only %s", destroyed, healthy.ID)
	}
	if _, err := os.Stat(corruptPath); err != nil {
		t.Fatalf("unreadable entry file disappeared: %v", err)
	}
	if _, err := os.Stat(filepath.Join(v.EntriesDir(), "keys", corrupt.ID+".key")); err != nil {
		t.Fatalf("unreadable entry key disappeared: %v", err)
	}
}

func TestDestroyReservedForIncompleteRemovalNotClaimedDestroyed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can unlink inside a 0500 directory")
	}
	v := newTestVault(t)
	meta, err := v.Create("a", "", []byte("value-a"), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reserve([]string{meta.ID}, "GH-1", 1500); err != nil {
		t.Fatal(err)
	}
	entriesDir := v.EntriesDir()
	keysDir := filepath.Join(entriesDir, "keys")
	if err := os.Chmod(entriesDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(entriesDir, 0o700)
	if err := os.Chmod(keysDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(keysDir, 0o700)
	destroyed, err := v.DestroyReservedFor("GH-1")
	if err == nil {
		t.Fatal("DestroyReservedFor reported clean success after incomplete removal")
	}
	if len(destroyed) != 0 {
		t.Fatalf("incomplete removal reported as destroyed: %v", destroyed)
	}
}

func TestReserveRollbackFailureSurfaced(t *testing.T) {
	v := newTestVault(t)
	a, err := v.Create("a", "", []byte("value-a"), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.Create("b", "", []byte("value-b"), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected write failure")
	calls := 0
	v.writeEntryHook = func(id string) error {
		calls++
		if id == b.ID {
			return injected
		}
		if id == a.ID && calls > 2 {
			return errors.New("rollback write failed")
		}
		return nil
	}
	reserved, err := v.Reserve([]string{a.ID, b.ID}, "GH-1", 2000)
	v.writeEntryHook = nil
	if err == nil || reserved != nil {
		t.Fatalf("Reserve = %v, %v; want failure without success", reserved, err)
	}
	if !strings.Contains(err.Error(), "rollback failed") || !errors.Is(err, injected) {
		t.Fatalf("Reserve rollback error = %v, want injected + rollback failure", err)
	}
}
