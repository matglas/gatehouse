package passphrase

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testPassword = "correct horse battery staple"

func encodeRecord(t *testing.T, password string, iterations int) []byte {
	t.Helper()
	raw, err := Encode(password, iterations)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return raw
}

func decodeRecord(t *testing.T, raw []byte) Record {
	t.Helper()
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("unmarshal record: %v", err)
	}
	return rec
}

func marshalRecord(t *testing.T, rec Record) []byte {
	t.Helper()
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	return raw
}

func TestPBKDF2SHA256Vectors(t *testing.T) {
	// PBKDF2-HMAC-SHA256 vectors (RFC 7914, section 11).
	cases := []struct {
		password string
		salt     string
		iter     int
		want     string
	}{
		{
			password: "password",
			salt:     "salt",
			iter:     1,
			want:     "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
		},
		{
			password: "password",
			salt:     "salt",
			iter:     2,
			want:     "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
		},
		{
			password: "password",
			salt:     "salt",
			iter:     4096,
			want:     "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
		},
	}
	for _, tc := range cases {
		got := hex.EncodeToString(pbkdf2SHA256([]byte(tc.password), []byte(tc.salt), tc.iter, 32))
		if got != tc.want {
			t.Errorf("pbkdf2(%q,%q,%d) = %s, want %s", tc.password, tc.salt, tc.iter, got, tc.want)
		}
	}
}

func TestEncodeVerify(t *testing.T) {
	raw := encodeRecord(t, testPassword, 1000)
	rec := decodeRecord(t, raw)

	if rec.V != 1 {
		t.Errorf("V = %d, want 1", rec.V)
	}
	if rec.Alg != "pbkdf2-sha256" {
		t.Errorf("Alg = %q", rec.Alg)
	}
	if rec.Iterations != 1000 {
		t.Errorf("Iterations = %d, want 1000", rec.Iterations)
	}
	if rec.CreatedAt <= 0 {
		t.Errorf("CreatedAt = %d, want positive", rec.CreatedAt)
	}
	salt, err := base64.StdEncoding.DecodeString(rec.Salt)
	if err != nil {
		t.Fatalf("decode salt: %v", err)
	}
	if len(salt) != 16 {
		t.Errorf("salt length = %d, want 16", len(salt))
	}
	hash, err := base64.StdEncoding.DecodeString(rec.Hash)
	if err != nil {
		t.Fatalf("decode hash: %v", err)
	}
	if len(hash) != 32 {
		t.Errorf("hash length = %d, want 32", len(hash))
	}

	ok, err := VerifyBytes(raw, testPassword)
	if err != nil {
		t.Fatalf("VerifyBytes correct: %v", err)
	}
	if !ok {
		t.Fatal("VerifyBytes rejected the correct passphrase")
	}

	ok, err = VerifyBytes(raw, "wrong horse battery staple")
	if err != nil {
		t.Fatalf("VerifyBytes wrong: %v", err)
	}
	if ok {
		t.Fatal("VerifyBytes accepted a wrong passphrase")
	}
}

func TestEncodeDefaultIterations(t *testing.T) {
	raw := encodeRecord(t, testPassword, 0)
	rec := decodeRecord(t, raw)
	if rec.Iterations != DefaultIterations {
		t.Errorf("Iterations = %d, want %d", rec.Iterations, DefaultIterations)
	}
}

func TestEncodeLengthPolicy(t *testing.T) {
	if _, err := Encode(strings.Repeat("a", MinLength-1), 1000); !errors.Is(err, ErrPasswordTooShort) {
		t.Errorf("15 characters: err = %v, want ErrPasswordTooShort", err)
	}
	if _, err := Encode(strings.Repeat("a", MinLength), 1000); err != nil {
		t.Errorf("16 characters rejected: %v", err)
	}
	if _, err := Encode(strings.Repeat("é", MinLength), 1000); err != nil {
		t.Errorf("16 multibyte characters rejected: %v", err)
	}
	if _, err := Encode(strings.Repeat("a", MaxLength+1), 1000); !errors.Is(err, ErrPasswordTooLong) {
		t.Errorf("too long: err = %v, want ErrPasswordTooLong", err)
	}
}

func TestVerifyTamperedRecord(t *testing.T) {
	raw := encodeRecord(t, testPassword, 1000)

	rec := decodeRecord(t, raw)
	hash, _ := base64.StdEncoding.DecodeString(rec.Hash)
	hash[0] ^= 0xff
	rec.Hash = base64.StdEncoding.EncodeToString(hash)
	ok, err := VerifyBytes(marshalRecord(t, rec), testPassword)
	if err != nil {
		t.Fatalf("tampered hash: %v", err)
	}
	if ok {
		t.Fatal("VerifyBytes accepted a tampered hash")
	}

	rec = decodeRecord(t, raw)
	salt, _ := base64.StdEncoding.DecodeString(rec.Salt)
	salt[0] ^= 0xff
	rec.Salt = base64.StdEncoding.EncodeToString(salt)
	ok, err = VerifyBytes(marshalRecord(t, rec), testPassword)
	if err != nil {
		t.Fatalf("tampered salt: %v", err)
	}
	if ok {
		t.Fatal("VerifyBytes accepted a tampered salt")
	}
}

func TestMalformedRecords(t *testing.T) {
	valid := encodeRecord(t, testPassword, 1000)
	shortSalt := base64.StdEncoding.EncodeToString([]byte("tooshort"))
	shortHash := base64.StdEncoding.EncodeToString([]byte("tooshort"))

	cases := map[string][]byte{
		"empty":            {},
		"not json":         []byte("this is not json"),
		"trailing garbage": append(append([]byte{}, valid...), []byte("{}")...),
		"empty object":     []byte(`{}`),
		"bad version":      marshalRecord(t, withField(t, valid, func(r *Record) { r.V = 2 })),
		"bad algorithm":    marshalRecord(t, withField(t, valid, func(r *Record) { r.Alg = "sha1" })),
		"zero iterations":  marshalRecord(t, withField(t, valid, func(r *Record) { r.Iterations = 0 })),
		"huge iterations":  marshalRecord(t, withField(t, valid, func(r *Record) { r.Iterations = maxIterations + 1 })),
		"bad salt b64":     marshalRecord(t, withField(t, valid, func(r *Record) { r.Salt = "!!!" })),
		"short salt":       marshalRecord(t, withField(t, valid, func(r *Record) { r.Salt = shortSalt })),
		"bad hash b64":     marshalRecord(t, withField(t, valid, func(r *Record) { r.Hash = "!!!" })),
		"short hash":       marshalRecord(t, withField(t, valid, func(r *Record) { r.Hash = shortHash })),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyBytes(raw, testPassword); err == nil {
				t.Fatal("VerifyBytes accepted a malformed record")
			}
		})
	}
}

func withField(t *testing.T, raw []byte, mutate func(*Record)) Record {
	t.Helper()
	rec := decodeRecord(t, raw)
	mutate(&rec)
	return rec
}

func TestSetFileModeAndAtomicWrite(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nested", "state")
	path := Path(root)
	if got, want := path, filepath.Join(root, "passphrase.json"); got != want {
		t.Fatalf("Path = %q, want %q", got, want)
	}

	if err := SetFile(path, testPassword, false); err != nil {
		t.Fatalf("SetFile: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("file mode = %o, want 600", got)
	}
	di, err := os.Stat(root)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if got := di.Mode().Perm(); got != 0o700 {
		t.Errorf("dir mode = %o, want 700", got)
	}
	if temps, _ := filepath.Glob(filepath.Join(root, ".passphrase-*.tmp")); len(temps) != 0 {
		t.Errorf("leftover temp files: %v", temps)
	}

	rec, err := ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if rec.Iterations != DefaultIterations {
		t.Errorf("iterations = %d, want %d", rec.Iterations, DefaultIterations)
	}

	ok, err := VerifyFile(path, testPassword)
	if err != nil || !ok {
		t.Fatalf("VerifyFile correct = %v, %v", ok, err)
	}
	ok, err = VerifyFile(path, "some other long passphrase")
	if err != nil {
		t.Fatalf("VerifyFile wrong: %v", err)
	}
	if ok {
		t.Fatal("VerifyFile accepted a wrong passphrase")
	}
}

func TestSetFileRefusesOverwrite(t *testing.T) {
	root := t.TempDir()
	path := Path(root)
	if err := SetFile(path, testPassword, false); err != nil {
		t.Fatalf("SetFile: %v", err)
	}
	replacement := "another correct horse battery"
	if err := SetFile(path, replacement, false); !errors.Is(err, ErrExists) {
		t.Fatalf("second SetFile = %v, want ErrExists", err)
	}
	if ok, _ := VerifyFile(path, testPassword); !ok {
		t.Fatal("original passphrase no longer verifies after refused overwrite")
	}
	if ok, _ := VerifyFile(path, replacement); ok {
		t.Fatal("refused overwrite changed the passphrase")
	}
}

func TestSetFileRotate(t *testing.T) {
	root := t.TempDir()
	path := Path(root)
	if err := SetFile(path, testPassword, false); err != nil {
		t.Fatalf("SetFile: %v", err)
	}
	replacement := "another correct horse battery"
	if err := SetFile(path, replacement, true); err != nil {
		t.Fatalf("SetFile rotate: %v", err)
	}
	if ok, _ := VerifyFile(path, replacement); !ok {
		t.Fatal("rotated passphrase does not verify")
	}
	if ok, _ := VerifyFile(path, testPassword); ok {
		t.Fatal("old passphrase still verifies after rotation")
	}
}

func TestReadVerifyMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nope", "passphrase.json")
	if _, err := ReadFile(path); !os.IsNotExist(err) {
		t.Errorf("ReadFile missing = %v, want not-exist", err)
	}
	if _, err := VerifyFile(path, testPassword); !os.IsNotExist(err) {
		t.Errorf("VerifyFile missing = %v, want not-exist", err)
	}
}

func TestReadFileMalformed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passphrase.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path); err == nil {
		t.Fatal("ReadFile accepted malformed JSON")
	}
}
