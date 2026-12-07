// Package passphrase implements the local passphrase proof used as a second
// dangerous-approval ceremony alongside Touch ID. It stores a PBKDF2-HMAC-SHA256
// verifier in the state root; the plaintext passphrase is never written.
//
// The package is deliberately dependency-free (standard library only) so the
// helper and the server can share it without pulling in the WebAuthn stack.
package passphrase

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"
)

const (
	// MinLength is the minimum passphrase length in characters.
	MinLength = 16
	// MaxLength is the maximum passphrase length in characters.
	MaxLength = 1024
	// DefaultIterations is the PBKDF2 work factor used for new records.
	DefaultIterations = 600000

	version       = 1
	algorithm     = "pbkdf2-sha256"
	saltLength    = 16
	hashLength    = 32
	maxIterations = 10_000_000
	filename      = "passphrase.json"
)

var (
	// ErrExists means a record already exists and rotation was not requested.
	ErrExists = errors.New("passphrase: already enrolled")
	// ErrPasswordTooShort means the passphrase is below MinLength characters.
	ErrPasswordTooShort = fmt.Errorf("passphrase: must be at least %d characters", MinLength)
	// ErrPasswordTooLong means the passphrase exceeds MaxLength characters.
	ErrPasswordTooLong = fmt.Errorf("passphrase: must be at most %d characters", MaxLength)
)

// Record is the on-disk passphrase verifier.
type Record struct {
	V          int    `json:"v"`
	Alg        string `json:"alg"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Hash       string `json:"hash"`
	CreatedAt  int64  `json:"createdAt"`
}

// Path returns root/passphrase.json.
func Path(root string) string {
	return filepath.Join(root, filename)
}

// ValidatePassword enforces the passphrase length policy.
func ValidatePassword(password string) error {
	n := utf8.RuneCountInString(password)
	if n < MinLength {
		return ErrPasswordTooShort
	}
	if n > MaxLength {
		return ErrPasswordTooLong
	}
	return nil
}

// Encode hashes password and returns the JSON record. A non-positive iterations
// value selects DefaultIterations.
func Encode(password string, iterations int) ([]byte, error) {
	if err := ValidatePassword(password); err != nil {
		return nil, err
	}
	if iterations <= 0 {
		iterations = DefaultIterations
	}
	if iterations > maxIterations {
		return nil, fmt.Errorf("passphrase: iterations %d exceed maximum %d", iterations, maxIterations)
	}

	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("passphrase: random salt: %w", err)
	}
	hash := pbkdf2SHA256([]byte(password), salt, iterations, hashLength)

	rec := Record{
		V:          version,
		Alg:        algorithm,
		Iterations: iterations,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Hash:       base64.StdEncoding.EncodeToString(hash),
		CreatedAt:  time.Now().UnixMilli(),
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("passphrase: encode record: %w", err)
	}
	return raw, nil
}

// VerifyBytes reports whether password matches the record in raw. A malformed
// record returns an error; a wrong passphrase returns (false, nil).
func VerifyBytes(raw []byte, password string) (bool, error) {
	rec, err := decode(raw)
	if err != nil {
		return false, err
	}
	if ValidatePassword(password) != nil {
		// Encode cannot produce a record for an out-of-policy passphrase.
		return false, nil
	}
	salt, _ := base64.StdEncoding.DecodeString(rec.Salt) // validated by decode
	want, _ := base64.StdEncoding.DecodeString(rec.Hash)
	got := pbkdf2SHA256([]byte(password), salt, rec.Iterations, len(want))
	return hmac.Equal(got, want), nil
}

// ReadFile loads and validates a record.
func ReadFile(path string) (*Record, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decode(raw)
}

// VerifyFile reports whether password matches the record at path.
func VerifyFile(path, password string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	return VerifyBytes(raw, password)
}

// SetFile writes a new record at path. It refuses to overwrite an existing
// record unless rotate is true. The parent directory is created 0700 and the
// file is written 0600 via a temp file, fsync, and rename.
func SetFile(path, password string, rotate bool) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	if !rotate {
		if _, err := os.Stat(path); err == nil {
			return ErrExists
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("passphrase: stat %s: %w", path, err)
		}
	}

	raw, err := Encode(password, DefaultIterations)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("passphrase: create state directory: %w", err)
	}
	// MkdirAll does not tighten an existing directory.
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("passphrase: tighten state directory: %w", err)
	}
	return writeFileAtomic(path, raw, 0o600)
}

func decode(raw []byte) (*Record, error) {
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("passphrase: malformed record: %w", err)
	}
	if rec.V != version {
		return nil, fmt.Errorf("passphrase: unsupported record version %d", rec.V)
	}
	if rec.Alg != algorithm {
		return nil, fmt.Errorf("passphrase: unsupported algorithm %q", rec.Alg)
	}
	if rec.Iterations <= 0 || rec.Iterations > maxIterations {
		return nil, fmt.Errorf("passphrase: iterations %d out of range", rec.Iterations)
	}
	salt, err := base64.StdEncoding.DecodeString(rec.Salt)
	if err != nil {
		return nil, fmt.Errorf("passphrase: malformed salt: %w", err)
	}
	if len(salt) != saltLength {
		return nil, fmt.Errorf("passphrase: salt length %d, want %d", len(salt), saltLength)
	}
	hash, err := base64.StdEncoding.DecodeString(rec.Hash)
	if err != nil {
		return nil, fmt.Errorf("passphrase: malformed hash: %w", err)
	}
	if len(hash) != hashLength {
		return nil, fmt.Errorf("passphrase: hash length %d, want %d", len(hash), hashLength)
	}
	return &rec, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".passphrase-*.tmp")
	if err != nil {
		return fmt.Errorf("passphrase: create temp file: %w", err)
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()

	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("passphrase: chmod temp file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("passphrase: write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("passphrase: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("passphrase: close temp file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("passphrase: rename temp file: %w", err)
	}
	cleanup = false

	// Persist the directory entry; a failure here does not invalidate the
	// record, so it is best effort.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// pbkdf2SHA256 implements PBKDF2 (RFC 8018) with HMAC-SHA256.
func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)
	var block [4]byte

	for i := 1; i <= numBlocks; i++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(block[:], uint32(i))
		prf.Write(block[:])
		u = prf.Sum(u[:0])

		copy(t, u)
		for n := 2; n <= iterations; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
