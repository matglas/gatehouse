package vault

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rewriteVaultRecord(t *testing.T, v *Store, mutate func(map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(v.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	mutate(rec)
	updated, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v.MetaPath(), updated, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVaultStoresExplicitScryptParameters(t *testing.T) {
	v := New(t.TempDir())
	if err := v.Initialize(testPass); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	raw, err := os.ReadFile(v.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	var rec vaultRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.KDF != "scrypt-sha256" {
		t.Fatalf("kdf = %q, want scrypt-sha256", rec.KDF)
	}
	if rec.KDFN != DefaultScryptN || rec.KDFR != DefaultScryptR || rec.KDFP != DefaultScryptP {
		t.Fatalf("kdf params = N=%d r=%d p=%d, want %d/%d/%d",
			rec.KDFN, rec.KDFR, rec.KDFP, DefaultScryptN, DefaultScryptR, DefaultScryptP)
	}
	if rec.Alg != "aes-256-gcm" || rec.V != version {
		t.Fatalf("record = %+v", rec)
	}
	if strings.Contains(string(raw), "pbkdf2") || strings.Contains(string(raw), "iterations") {
		t.Fatalf("vault record still mentions PBKDF2: %s", raw)
	}
	// A fresh store unlocks with the same explicit parameters.
	reopened := New(filepath.Dir(v.MetaPath()))
	if err := reopened.Unlock(testPass); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if reopened.Locked() {
		t.Fatal("reopened vault is locked after successful unlock")
	}
}

func TestVaultRejectsTamperedAndDowngradedKDFMetadata(t *testing.T) {
	v := newTestVault(t)
	original, err := os.ReadFile(v.MetaPath())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		mutate    func(map[string]any)
		weak      bool
		overwrite bool
	}{
		{name: "pbkdf2 downgrade", mutate: func(r map[string]any) { r["kdf"] = "pbkdf2-sha256" }, weak: true},
		{name: "algorithm change", mutate: func(r map[string]any) { r["alg"] = "aes-128-gcm" }, weak: true},
		{name: "version change", mutate: func(r map[string]any) { r["v"] = 1 }, weak: true},
		{name: "N change", mutate: func(r map[string]any) { r["kdfN"] = DefaultScryptN }},
		{name: "r change", mutate: func(r map[string]any) { r["kdfR"] = 9 }},
		{name: "p change", mutate: func(r map[string]any) { r["kdfP"] = 2 }},
		{name: "salt change", mutate: func(r map[string]any) {
			salt := make([]byte, saltLength)
			salt[0] = 1
			r["salt"] = base64.StdEncoding.EncodeToString(salt)
		}},
		{name: "weak N", mutate: func(r map[string]any) { r["kdfN"] = 1024 }, weak: true},
		{name: "non power of two N", mutate: func(r map[string]any) { r["kdfN"] = 16383 }, weak: true},
		{name: "weak r", mutate: func(r map[string]any) { r["kdfR"] = 1 }, weak: true},
		{name: "zero p", mutate: func(r map[string]any) { r["kdfP"] = 0 }, weak: true},
		{name: "memory too large", mutate: func(r map[string]any) {
			r["kdfN"] = MaxScryptN
			r["kdfR"] = MaxScryptR
		}, weak: true},
		{name: "legacy iterations record", mutate: func(r map[string]any) {
			delete(r, "kdfN")
			delete(r, "kdfR")
			delete(r, "kdfP")
			r["kdf"] = "pbkdf2-sha256"
			r["iterations"] = 600000
		}, weak: true},
		{name: "missing parameters", mutate: func(r map[string]any) {
			delete(r, "kdfN")
			delete(r, "kdfR")
			delete(r, "kdfP")
		}, weak: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(v.MetaPath(), original, 0o600); err != nil {
				t.Fatal(err)
			}
			rewriteVaultRecord(t, v, tc.mutate)
			reopened := New(filepath.Dir(v.MetaPath()))
			err := reopened.Unlock(testPass)
			if err == nil {
				t.Fatal("tampered vault record unlocked")
			}
			if !reopened.Locked() {
				t.Fatal("tampered vault record left vault unlocked")
			}
			if tc.weak && !errors.Is(err, ErrUnsupportedKDF) {
				t.Fatalf("error = %v, want ErrUnsupportedKDF", err)
			}
		})
	}
	if err := os.WriteFile(v.MetaPath(), original, 0o600); err != nil {
		t.Fatal(err)
	}
	// The restored record still unlocks.
	good := New(filepath.Dir(v.MetaPath()))
	if err := good.Unlock(testPass); err != nil {
		t.Fatalf("restored record Unlock: %v", err)
	}
}

func TestInitializeRejectsWeakKDFParams(t *testing.T) {
	cases := []struct {
		name    string
		n, r, p int
	}{
		{"tiny N", 1024, 8, 1},
		{"not power of two", MinScryptN + 1, 8, 1},
		{"low r", MinScryptN, 4, 1},
		{"zero p", MinScryptN, 8, 0},
		{"high p", MinScryptN, 8, MaxScryptP + 1},
		{"too much memory", MaxScryptN, MaxScryptR, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := New(t.TempDir())
			v.SetKDFParams(tc.n, tc.r, tc.p)
			err := v.Initialize(testPass)
			if !errors.Is(err, ErrUnsupportedKDF) {
				t.Fatalf("Initialize err = %v, want ErrUnsupportedKDF", err)
			}
			if v.Initialized() {
				t.Fatal("weak parameters wrote a vault record")
			}
		})
	}
}

func TestReserveRollsBackPartialWritesOnFailure(t *testing.T) {
	v := newTestVault(t)
	a, err := v.Create("a", "", []byte("value-a"), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.Create("b", "", []byte("value-b"), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected entry write failure")
	v.writeEntryHook = func(id string) error {
		if id == b.ID {
			return injected
		}
		return nil
	}
	if _, err := v.Reserve([]string{a.ID, b.ID}, "GH-1", 2000); !errors.Is(err, injected) {
		t.Fatalf("Reserve err = %v, want injected failure", err)
	}
	v.writeEntryHook = nil
	for _, id := range []string{a.ID, b.ID} {
		meta, ok := v.Get(id)
		if !ok {
			t.Fatalf("entry %s missing after rollback", id)
		}
		if meta.State != StatePending || meta.ReservedFor != "" || meta.ReservedAt != 0 {
			t.Fatalf("entry %s not rolled back to pending: %+v", id, meta)
		}
	}
	if got, err := v.ReservedFor("GH-1"); err != nil || len(got) != 0 {
		t.Fatalf("ReservedFor = %+v, %v", got, err)
	}
	// A subsequent reserve with no fault succeeds for all entries.
	reserved, err := v.Reserve([]string{a.ID, b.ID}, "GH-1", 2001)
	if err != nil || len(reserved) != 2 {
		t.Fatalf("Reserve retry = %+v, %v", reserved, err)
	}
	for _, meta := range reserved {
		if meta.State != StateReserved || meta.ReservedFor != "GH-1" {
			t.Fatalf("meta after retry = %+v", meta)
		}
	}
}

func TestOpenDecryptsIntoLockedBufferAndRejectsTamper(t *testing.T) {
	v := newTestVault(t)
	const secret = "direct-locked-decrypt-sentinel"
	meta, err := v.Create("db", "", []byte(secret), 1000, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reserve([]string{meta.ID}, "GH-1", 1500); err != nil {
		t.Fatal(err)
	}
	lb, err := v.Open(meta.ID, "GH-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got := string(lb.Bytes()); got != secret {
		t.Fatalf("Open = %q, want secret", got)
	}
	backing := lb.Bytes()
	lb.Destroy()
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("byte %d not zeroed after Destroy", i)
		}
	}

	// Direct unit check of the locked-buffer decrypt path, including that a
	// failed authentication destroys the preallocated locked buffer.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	nonce := make([]byte, nonceLength)
	ct, err := sealBytes(key, nonce, []byte("locked-plaintext"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	direct, err := openIntoLocked(key, nonce, ct, []byte("aad"))
	if err != nil {
		t.Fatalf("openIntoLocked: %v", err)
	}
	if string(direct.Bytes()) != "locked-plaintext" {
		t.Fatalf("direct plaintext = %q", direct.Bytes())
	}
	direct.Destroy()
	bad := append([]byte(nil), ct...)
	bad[0] ^= 0xff
	if _, err := openIntoLocked(key, nonce, bad, []byte("aad")); err == nil {
		t.Fatal("tampered ciphertext decrypted")
	}
	if _, err := openIntoLocked(key, nonce, ct, []byte("wrong-aad")); err == nil {
		t.Fatal("wrong AAD decrypted")
	}
}
