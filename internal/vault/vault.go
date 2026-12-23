// Package vault stores one-use secrets encrypted at rest under a vault master
// key. The master key is wrapped by a human-held unlock secret using a
// memory-hard scrypt KDF (N, r, p stored in vault metadata and bound as AEAD
// AAD) and AES-256-GCM. Unlocked key material and decrypted secret buffers
// live only in locked (non-swappable) memory and are zeroed on lock,
// destruction, and shutdown.
//
// Zeroization caveat: gatehouse decrypts ciphertext directly into a
// preallocated locked buffer and zeroes every key and plaintext slice it
// owns, but Go cannot guarantee removal of copies made by the runtime, garbage
// collector, compiler, or crypto/aes/crypto/cipher internals (for example AES
// key schedules and cipher/ghost state). The human unlock secret is a Go
// string and cannot be wiped in place. At rest, destruction relies on
// destroying the wrapped entry key, not on overwriting the filesystem.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

const (
	// MinPassphraseLength is the minimum vault unlock secret length.
	MinPassphraseLength = 12
	// MaxPassphraseLength bounds the unlock secret.
	MaxPassphraseLength = 1024
	// MaxSecretBytes bounds a single secret value.
	MaxSecretBytes = 16 * 1024

	// Scrypt parameters for new vault records. N=32768, r=8, p=1 uses
	// 32 MiB of memory per derivation; interactive defaults per RFC 7914.
	DefaultScryptN = 1 << 15
	DefaultScryptR = 8
	DefaultScryptP = 1
	// MinScryptN/R/P reject weak KDF parameters read from disk or supplied
	// for a new vault. MaxScryptN/R/P and MaxKDFMemoryBytes reject absurd or
	// denial-of-service parameters.
	MinScryptN = 1 << 14
	MaxScryptN = 1 << 20
	MinScryptR = 8
	MaxScryptR = 32
	MinScryptP = 1
	MaxScryptP = 16
	// MaxKDFMemoryBytes bounds 128*N*r for a single derivation.
	MaxKDFMemoryBytes = 512 << 20

	version       = 2
	algorithm     = "aes-256-gcm"
	kdfAlgorithm  = "scrypt-sha256"
	saltLength    = 16
	nonceLength   = 12
	masterKeyLen  = 32
	entryKeyLen   = 32
	maxLabelRunes = 200
	maxNoteRunes  = 2000
)

var (
	// ErrLocked means the vault master key is not in memory.
	ErrLocked = errors.New("vault: locked")
	// ErrNotInitialized means no vault record exists yet.
	ErrNotInitialized = errors.New("vault: not initialized")
	// ErrAlreadyInitialized means a vault record already exists.
	ErrAlreadyInitialized = errors.New("vault: already initialized")
	// ErrWrongPassphrase means the unlock secret did not unwrap the master key.
	ErrWrongPassphrase = errors.New("vault: wrong unlock secret")
	// ErrInvalidPassphrase means the unlock secret violates the length policy.
	ErrInvalidPassphrase = fmt.Errorf("vault: unlock secret must be %d..%d characters", MinPassphraseLength, MaxPassphraseLength)
	// ErrInvalidSecret means secret metadata or value is out of policy.
	ErrInvalidSecret = errors.New("vault: invalid secret")
	// ErrNotFound means no entry exists with that id.
	ErrNotFound = errors.New("vault: secret not found")
	// ErrNotPending means the entry cannot be deleted as a pending secret.
	ErrNotPending = errors.New("vault: secret is not pending")
	// ErrReserved means the entry cannot be reserved for this request.
	ErrReserved = errors.New("vault: secret is already reserved")
	// ErrExpired means the pending secret's expiry has elapsed.
	ErrExpired = errors.New("vault: secret expired")
	// ErrNotReserved means delivery was requested for an entry not reserved to
	// that request.
	ErrNotReserved = errors.New("vault: secret is not reserved to this request")
	// ErrInvalidID means the id is not a well-formed secret identifier.
	ErrInvalidID = errors.New("vault: invalid secret id")
	// ErrUnsupportedKDF means the vault record names an unknown algorithm or
	// weak/out-of-range KDF parameters.
	ErrUnsupportedKDF = errors.New("vault: unsupported or weak KDF parameters")
)

// Secret states. A terminal entry is destroyed (its file is removed), so only
// pending and reserved are persisted.
type State string

const (
	StatePending  State = "pending"
	StateReserved State = "reserved"
)

var idPattern = regexp.MustCompile(`^sec-[0-9a-f]{24}$`)

// Meta is the non-secret metadata for one entry. It never contains the value,
// a wrapped key, ciphertext, or a plaintext-derived identifier.
type Meta struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Note        string `json:"note,omitempty"`
	CreatedAt   int64  `json:"createdAt"`
	ExpiresAt   int64  `json:"expiresAt"`
	State       State  `json:"state"`
	ReservedFor string `json:"reservedFor,omitempty"`
	ReservedAt  int64  `json:"reservedAt,omitempty"`
}

type diskEntry struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Note        string `json:"note,omitempty"`
	CreatedAt   int64  `json:"createdAt"`
	ExpiresAt   int64  `json:"expiresAt"`
	State       State  `json:"state"`
	ReservedFor string `json:"reservedFor,omitempty"`
	ReservedAt  int64  `json:"reservedAt,omitempty"`
	Nonce       string `json:"nonce"`
	Ciphertext  string `json:"ciphertext"`
}

// keyRecord is the separately stored wrapped per-entry data key. Destroying an
// entry destroys this file first so leftover ciphertext alone cannot decrypt.
type keyRecord struct {
	ID         string `json:"id"`
	KeyNonce   string `json:"keyNonce"`
	WrappedKey string `json:"wrappedKey"`
}

func (e diskEntry) meta() Meta {
	return Meta{
		ID:          e.ID,
		Label:       e.Label,
		Note:        e.Note,
		CreatedAt:   e.CreatedAt,
		ExpiresAt:   e.ExpiresAt,
		State:       e.State,
		ReservedFor: e.ReservedFor,
		ReservedAt:  e.ReservedAt,
	}
}

type vaultRecord struct {
	V                int    `json:"v"`
	Alg              string `json:"alg"`
	KDF              string `json:"kdf"`
	KDFN             int    `json:"kdfN"`
	KDFR             int    `json:"kdfR"`
	KDFP             int    `json:"kdfP"`
	Salt             string `json:"salt"`
	Nonce            string `json:"nonce"`
	WrappedMasterKey string `json:"wrappedMasterKey"`
}

// Store is one on-disk vault rooted at a directory, with its unlock state.
type Store struct {
	dir        string
	metaPath   string
	entriesDir string
	kdfN       int
	kdfR       int
	kdfP       int

	// writeEntryHook is a test-only fault injection point consulted before
	// writing an entry file. Production code leaves it nil.
	writeEntryHook func(id string) error

	mu     sync.Mutex
	master *LockedBuffer
}

// Package-level per-directory locks coordinate separate Store instances over
// the same directory in this process (for example concurrent approvals).
var dirLocks sync.Map

func lockFor(dir string) *sync.Mutex {
	key := filepath.Clean(dir)
	if v, ok := dirLocks.Load(key); ok {
		return v.(*sync.Mutex)
	}
	m := &sync.Mutex{}
	actual, _ := dirLocks.LoadOrStore(key, m)
	return actual.(*sync.Mutex)
}

// New returns a vault rooted at root/vault.json with entries in root/secrets.
func New(root string) *Store {
	return &Store{
		dir:        filepath.Join(root, "secrets"),
		metaPath:   filepath.Join(root, "vault.json"),
		entriesDir: filepath.Join(root, "secrets"),
		kdfN:       DefaultScryptN,
		kdfR:       DefaultScryptR,
		kdfP:       DefaultScryptP,
	}
}

// SetKDFParams changes the scrypt parameters for newly initialized vault
// records only. Tests use the minimum valid parameters to stay fast;
// production keeps the defaults. Invalid parameters are rejected by
// Initialize.
func (s *Store) SetKDFParams(n, r, p int) {
	s.mu.Lock()
	s.kdfN, s.kdfR, s.kdfP = n, r, p
	s.mu.Unlock()
}

// Initialized reports whether a vault record exists on disk.
func (s *Store) Initialized() bool {
	_, err := os.Stat(s.metaPath)
	return err == nil
}

// Locked reports whether the master key is absent from memory.
func (s *Store) Locked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.master == nil
}

// UnlockSecretValid validates a vault unlock secret's length policy.
func UnlockSecretValid(secret string) error {
	n := utf8.RuneCountInString(secret)
	if n < MinPassphraseLength || n > MaxPassphraseLength {
		return ErrInvalidPassphrase
	}
	return nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("vault: random: %w", err)
	}
	return b, nil
}

func validateKDFParams(n, r, p int) error {
	if n < MinScryptN || n > MaxScryptN || n&(n-1) != 0 {
		return fmt.Errorf("%w: scrypt N=%d outside %d..%d or not a power of two", ErrUnsupportedKDF, n, MinScryptN, MaxScryptN)
	}
	if r < MinScryptR || r > MaxScryptR {
		return fmt.Errorf("%w: scrypt r=%d outside %d..%d", ErrUnsupportedKDF, r, MinScryptR, MaxScryptR)
	}
	if p < MinScryptP || p > MaxScryptP {
		return fmt.Errorf("%w: scrypt p=%d outside %d..%d", ErrUnsupportedKDF, p, MinScryptP, MaxScryptP)
	}
	if int64(128)*int64(n)*int64(r) > MaxKDFMemoryBytes {
		return fmt.Errorf("%w: scrypt memory exceeds %d bytes", ErrUnsupportedKDF, MaxKDFMemoryBytes)
	}
	return nil
}

// vaultWrapAAD binds the algorithm, KDF name, explicit scrypt parameters, and
// salt into the AEAD associated data. Tampering with or downgrading any of
// them makes unwrapping the master key fail authentication.
func vaultWrapAAD(rec vaultRecord) []byte {
	return []byte(fmt.Sprintf("gatehouse-vault-v%d|alg=%s|kdf=%s|n=%d|r=%d|p=%d|salt=%s",
		rec.V, rec.Alg, rec.KDF, rec.KDFN, rec.KDFR, rec.KDFP, rec.Salt))
}

func deriveWrapKey(passphrase string, salt []byte, n, r, p, length int) ([]byte, error) {
	if err := validateKDFParams(n, r, p); err != nil {
		return nil, err
	}
	if len(salt) != saltLength {
		return nil, fmt.Errorf("vault: malformed salt")
	}
	password := []byte(passphrase)
	defer SecureZero(password)
	return scrypt.Key(password, salt, n, r, p, length)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("vault: key length %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealBytes(key, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// openIntoLocked decrypts ciphertext directly into a preallocated locked
// buffer. The destination is sized from the ciphertext and passed to
// cipher.AEAD.Open with zero length and full capacity so Go's GCM writes
// plaintext in place without creating an ordinary heap plaintext slice. On
// any error the locked buffer is destroyed and zeroed.
func openIntoLocked(key, nonce, ciphertext, aad []byte) (*LockedBuffer, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	plainLen := len(ciphertext) - aead.Overhead()
	if plainLen <= 0 {
		return nil, fmt.Errorf("vault: malformed ciphertext length")
	}
	locked, err := LockBytes(make([]byte, plainLen))
	if err != nil {
		return nil, err
	}
	out, err := aead.Open(locked.Bytes()[:0], nonce, ciphertext, aad)
	if err != nil {
		locked.Destroy()
		return nil, err
	}
	if len(out) != plainLen {
		locked.Destroy()
		return nil, fmt.Errorf("vault: unexpected plaintext length")
	}
	return locked, nil
}

// Initialize creates the vault record and unlocks it. It refuses to overwrite
// an existing vault.
func (s *Store) Initialize(passphrase string) error {
	if err := UnlockSecretValid(passphrase); err != nil {
		return err
	}
	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := os.Stat(s.metaPath); err == nil {
		return ErrAlreadyInitialized
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(s.entriesDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.entriesDir, 0o700); err != nil {
		return err
	}
	if err := s.ensureDirs(); err != nil {
		return err
	}

	n, r, p := s.kdfN, s.kdfR, s.kdfP
	if err := validateKDFParams(n, r, p); err != nil {
		return err
	}
	salt, err := randomBytes(saltLength)
	if err != nil {
		return err
	}
	locked, err := LockBytes(make([]byte, masterKeyLen))
	if err != nil {
		return err
	}
	fail := func(err error) error {
		locked.Destroy()
		return err
	}
	if _, err := rand.Read(locked.Bytes()); err != nil {
		return fail(fmt.Errorf("vault: random: %w", err))
	}
	wrapKey, err := deriveWrapKey(passphrase, salt, n, r, p, masterKeyLen)
	if err != nil {
		return fail(err)
	}
	defer SecureZero(wrapKey)

	nonce, err := randomBytes(nonceLength)
	if err != nil {
		return fail(err)
	}
	record := vaultRecord{
		V:     version,
		Alg:   algorithm,
		KDF:   kdfAlgorithm,
		KDFN:  n,
		KDFR:  r,
		KDFP:  p,
		Salt:  base64.StdEncoding.EncodeToString(salt),
		Nonce: base64.StdEncoding.EncodeToString(nonce),
	}
	wrapped, err := sealBytes(wrapKey, nonce, locked.Bytes(), vaultWrapAAD(record))
	if err != nil {
		return fail(err)
	}
	record.WrappedMasterKey = base64.StdEncoding.EncodeToString(wrapped)
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fail(err)
	}
	if err := writeAtomic(s.metaPath, raw, 0o600); err != nil {
		return fail(err)
	}
	s.master = locked
	return nil
}

// Unlock derives the wrap key from passphrase and unwraps the master key into
// locked memory. A wrong passphrase leaves the vault locked.
func (s *Store) Unlock(passphrase string) error {
	if err := UnlockSecretValid(passphrase); err != nil {
		return ErrWrongPassphrase
	}
	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	record, err := s.readRecord()
	if err != nil {
		return err
	}
	salt, err := base64.StdEncoding.DecodeString(record.Salt)
	if err != nil || len(salt) != saltLength {
		return fmt.Errorf("vault: malformed salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(record.Nonce)
	if err != nil || len(nonce) != nonceLength {
		return fmt.Errorf("vault: malformed nonce")
	}
	wrapped, err := base64.StdEncoding.DecodeString(record.WrappedMasterKey)
	if err != nil {
		return fmt.Errorf("vault: malformed wrapped key")
	}
	wrapKey, err := deriveWrapKey(passphrase, salt, record.KDFN, record.KDFR, record.KDFP, masterKeyLen)
	if err != nil {
		return err
	}
	defer SecureZero(wrapKey)
	locked, err := openIntoLocked(wrapKey, nonce, wrapped, vaultWrapAAD(*record))
	if err != nil {
		return ErrWrongPassphrase
	}
	if len(locked.Bytes()) != masterKeyLen {
		locked.Destroy()
		return ErrWrongPassphrase
	}
	if s.master != nil {
		s.master.Destroy()
	}
	s.master = locked
	return nil
}

// Lock zeroes and releases the master key.
func (s *Store) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master != nil {
		s.master.Destroy()
		s.master = nil
	}
}

func (s *Store) readRecord() (*vaultRecord, error) {
	raw, err := os.ReadFile(s.metaPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotInitialized
		}
		return nil, err
	}
	var rec vaultRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("vault: malformed record: %w", err)
	}
	if rec.V != version || rec.Alg != algorithm {
		return nil, fmt.Errorf("%w: unsupported vault record algorithm or version", ErrUnsupportedKDF)
	}
	if rec.KDF != kdfAlgorithm {
		return nil, fmt.Errorf("%w: kdf %q is not supported", ErrUnsupportedKDF, rec.KDF)
	}
	if err := validateKDFParams(rec.KDFN, rec.KDFR, rec.KDFP); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) keysDir() string { return filepath.Join(s.entriesDir, "keys") }

func (s *Store) entryPath(id string) string {
	return filepath.Join(s.entriesDir, id+".json")
}

func (s *Store) keyPath(id string) string {
	return filepath.Join(s.keysDir(), id+".key")
}

func (s *Store) ensureDirs() error {
	if err := os.MkdirAll(s.entriesDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.entriesDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(s.keysDir(), 0o700); err != nil {
		return err
	}
	return os.Chmod(s.keysDir(), 0o700)
}

func (s *Store) readKey(id string) (*keyRecord, error) {
	if !validID(id) {
		return nil, ErrInvalidID
	}
	raw, err := os.ReadFile(s.keyPath(id))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("vault: entry key destroyed or missing")
		}
		return nil, err
	}
	var k keyRecord
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("vault: malformed entry key")
	}
	if k.ID != id {
		return nil, fmt.Errorf("vault: entry key id mismatch")
	}
	return &k, nil
}

func validID(id string) bool { return idPattern.MatchString(id) }

func (s *Store) readEntry(id string) (*diskEntry, error) {
	if !validID(id) {
		return nil, ErrInvalidID
	}
	raw, err := os.ReadFile(s.entryPath(id))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var e diskEntry
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("vault: malformed entry: %w", err)
	}
	if e.ID != id {
		return nil, fmt.Errorf("vault: entry id mismatch")
	}
	if e.State != StatePending && e.State != StateReserved {
		return nil, fmt.Errorf("vault: entry has unsupported state")
	}
	return &e, nil
}

func (s *Store) writeEntry(e diskEntry) error {
	if s.writeEntryHook != nil {
		if err := s.writeEntryHook(e.ID); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.entryPath(e.ID), raw, 0o600)
}

// Create encrypts value before persistence and returns only metadata. The
// caller owns the value buffer and should zero it afterward.
func (s *Store) Create(label, note string, value []byte, now, expiresAt int64) (Meta, error) {
	label = strings.TrimSpace(label)
	if label == "" || utf8.RuneCountInString(label) > maxLabelRunes {
		return Meta{}, fmt.Errorf("%w: label is required and must be at most %d characters", ErrInvalidSecret, maxLabelRunes)
	}
	if utf8.RuneCountInString(note) > maxNoteRunes {
		return Meta{}, fmt.Errorf("%w: note is too long", ErrInvalidSecret)
	}
	if len(value) == 0 {
		return Meta{}, fmt.Errorf("%w: value is required", ErrInvalidSecret)
	}
	if len(value) > MaxSecretBytes {
		return Meta{}, fmt.Errorf("%w: value is larger than %d bytes", ErrInvalidSecret, MaxSecretBytes)
	}
	if expiresAt <= now {
		return Meta{}, fmt.Errorf("%w: expiry must be in the future", ErrInvalidSecret)
	}

	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master == nil {
		return Meta{}, ErrLocked
	}
	if err := s.ensureDirs(); err != nil {
		return Meta{}, err
	}

	idBytes, err := randomBytes(12)
	if err != nil {
		return Meta{}, err
	}
	id := "sec-" + hex.EncodeToString(idBytes)
	dataKey, err := LockBytes(make([]byte, entryKeyLen))
	if err != nil {
		return Meta{}, err
	}
	defer dataKey.Destroy()
	if _, err := rand.Read(dataKey.Bytes()); err != nil {
		return Meta{}, fmt.Errorf("vault: random: %w", err)
	}
	nonce, err := randomBytes(nonceLength)
	if err != nil {
		return Meta{}, err
	}
	wrappedNonce, err := randomBytes(nonceLength)
	if err != nil {
		return Meta{}, err
	}
	ct, err := sealBytes(dataKey.Bytes(), nonce, value, []byte("gatehouse-secret:"+id))
	if err != nil {
		return Meta{}, err
	}
	wrappedKey, err := sealBytes(s.master.Bytes(), wrappedNonce, dataKey.Bytes(), []byte("gatehouse-key:"+id))
	if err != nil {
		return Meta{}, err
	}
	keyRaw, err := json.MarshalIndent(keyRecord{
		ID:         id,
		KeyNonce:   base64.StdEncoding.EncodeToString(wrappedNonce),
		WrappedKey: base64.StdEncoding.EncodeToString(wrappedKey),
	}, "", "  ")
	if err != nil {
		return Meta{}, err
	}
	entry := diskEntry{
		ID:         id,
		Label:      label,
		Note:       note,
		CreatedAt:  now,
		ExpiresAt:  expiresAt,
		State:      StatePending,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	// Persist the wrapped key first and the ciphertext second. A crash can at
	// worst leave an unused key (no ciphertext); ciphertext never exists
	// without its key file being written.
	if err := writeAtomic(s.keyPath(id), keyRaw, 0o600); err != nil {
		return Meta{}, err
	}
	if err := s.writeEntry(entry); err != nil {
		_, _ = s.destroyFile(id)
		return Meta{}, err
	}
	return entry.meta(), nil
}

// List returns metadata for every entry, ordered by creation then id. It never
// returns values or ciphertext.
func (s *Store) List() ([]Meta, error) {
	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()
	out := make([]Meta, 0)
	entries, err := os.ReadDir(s.entriesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(de.Name(), ".json")
		if !validID(id) {
			continue
		}
		e, err := s.readEntry(id)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return nil, fmt.Errorf("vault: cannot read entry %s: %w", id, err)
		}
		out = append(out, e.meta())
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Get returns metadata for one entry.
func (s *Store) Get(id string) (Meta, bool) {
	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()
	e, err := s.readEntry(id)
	if err != nil {
		return Meta{}, false
	}
	return e.meta(), true
}

// Reserve atomically reserves every id exclusively to requestID. Either all
// entries are reserved or none are: entries already reserved to the same
// request are accepted (idempotent), any entry pending in the future is
// reserved, and any missing/expired/otherwise-reserved entry fails the whole
// call without mutating anything. Reserved entries are never released back to
// pending.
func (s *Store) Reserve(ids []string, requestID string, now int64) ([]Meta, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if strings.TrimSpace(requestID) == "" {
		return nil, fmt.Errorf("%w: request id required", ErrReserved)
	}
	unique := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		unique = append(unique, id)
	}

	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()

	entries := make([]*diskEntry, 0, len(unique))
	for _, id := range unique {
		e, err := s.readEntry(id)
		if err != nil {
			return nil, err
		}
		if e.State == StateReserved {
			if e.ReservedFor != requestID {
				return nil, ErrReserved
			}
			entries = append(entries, e)
			continue
		}
		if e.ExpiresAt <= now {
			return nil, ErrExpired
		}
		entries = append(entries, e)
	}
	out := make([]Meta, 0, len(entries))
	// Remember the original pending records so a failure while persisting any
	// entry can roll back every reservation already written. Either all
	// selected entries are reserved or none are.
	rollback := make([]diskEntry, len(entries))
	reserved := make(map[int]bool, len(entries))
	for i, e := range entries {
		if e.State == StatePending {
			rollback[i] = *e
			e.State = StateReserved
			e.ReservedFor = requestID
			e.ReservedAt = now
			if err := s.writeEntry(*e); err != nil {
				var rbErr error
				for j := range entries {
					if !reserved[j] {
						continue
					}
					if rerr := s.writeEntry(rollback[j]); rerr != nil && rbErr == nil {
						rbErr = rerr
					}
				}
				if rbErr != nil {
					return nil, fmt.Errorf("vault: reserve failed: %w; rollback failed: %v", err, rbErr)
				}
				return nil, err
			}
			reserved[i] = true
		}
		out = append(out, e.meta())
	}
	return out, nil
}

// scrubPath overwrites a file in place with unusable JSON, destroying any
// wrapped key and ciphertext even when directory removal is not permitted.
func (s *Store) scrubPath(path, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write([]byte(content))
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if serr != nil {
		return serr
	}
	return cerr
}

// destroyPath removes a file, scrubbing it in place if removal fails so no
// usable key or ciphertext is retained. It returns whether the file existed and
// the removal error (if any), even when scrubbing succeeded.
func (s *Store) destroyPath(path, scrub string) (bool, error) {
	err := os.Remove(path)
	if err == nil {
		syncDir(filepath.Dir(path))
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	if scrubErr := s.scrubPath(path, scrub); scrubErr != nil {
		return false, err
	}
	return true, err
}

// destroyFile destroys an entry's wrapped key first, then its ciphertext. A
// removal error still scrubs the file in place and is returned so the caller
// reports the incomplete removal.
func (s *Store) destroyFile(id string) (bool, error) {
	keyExisted, keyErr := s.destroyPath(s.keyPath(id), `{"id":"`+id+`","state":"destroyed"}`)
	entryExisted, entryErr := s.destroyPath(s.entryPath(id), `{"id":"`+id+`","state":"destroyed"}`)
	syncDir(s.entriesDir)
	syncDir(s.keysDir())
	err := keyErr
	if err == nil {
		err = entryErr
	}
	return keyExisted || entryExisted, err
}

// Destroy removes an entry, destroying its wrapped key and ciphertext
// together. It reports whether the entry was destroyed. On a removal error the
// entry is still scrubbed in place, and the error is returned so the caller
// reports the incomplete removal.
func (s *Store) Destroy(id string) (bool, error) {
	if !validID(id) {
		return false, ErrInvalidID
	}
	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()
	return s.destroyFile(id)
}

// DeletePending destroys a pending, unexpired entry. A reserved entry cannot
// be deleted or returned to the pending pool.
func (s *Store) DeletePending(id string, now int64) (bool, error) {
	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()
	e, err := s.readEntry(id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if e.State != StatePending {
		return false, ErrNotPending
	}
	if e.ExpiresAt <= now {
		// An expired pending entry is destroyed on touch; leftover ciphertext
		// never survives past an explicit delete attempt either.
		return s.destroyFile(id)
	}
	existed, err := s.destroyFile(id)
	return existed, err
}

// ExpirePending destroys every pending entry whose expiry is at or before now,
// and returns the destroyed ids so the caller can journal metadata only.
func (s *Store) ExpirePending(now int64) ([]string, error) {
	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()
	entries, err := os.ReadDir(s.entriesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	destroyed := make([]string, 0)
	var firstErr error
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(de.Name(), ".json")
		if !validID(id) {
			continue
		}
		e, err := s.readEntry(id)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			// An unreadable entry cannot be confirmed as non-expiring or
			// destroyed. Fail closed and report it instead of silently
			// skipping leftover ciphertext and its wrapped key.
			if firstErr == nil {
				firstErr = fmt.Errorf("vault: cannot inspect entry %s for expiry: %w", id, err)
			}
			continue
		}
		if e.State == StatePending && e.ExpiresAt <= now {
			destroyedEntry, err := s.destroyFile(id)
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("vault: destroy expired entry %s: %w", id, err)
				}
				continue
			}
			if destroyedEntry {
				destroyed = append(destroyed, id)
			}
		}
	}
	return destroyed, firstErr
}

// DestroyReservedFor destroys every entry reserved to requestID. It is called
// on every terminal request transition and cannot fail open: even if a file
// removal fails, the returned error tells the caller destruction was
// incomplete. Entries whose removal succeeds leave no usable key or
// ciphertext.
func (s *Store) DestroyReservedFor(requestID string) ([]string, error) {
	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()
	entries, err := os.ReadDir(s.entriesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	destroyed := make([]string, 0)
	var firstErr error
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(de.Name(), ".json")
		if !validID(id) {
			continue
		}
		e, err := s.readEntry(id)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			// The entry cannot be inspected to decide whether it is reserved
			// to this request, so clean destruction cannot be claimed.
			if firstErr == nil {
				firstErr = fmt.Errorf("vault: cannot inspect entry %s for destruction: %w", id, err)
			}
			continue
		}
		if e.State != StateReserved || e.ReservedFor != requestID {
			continue
		}
		destroyedEntry, err := s.destroyFile(id)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("vault: destroy reserved entry %s: %w", id, err)
			}
			continue
		}
		if destroyedEntry {
			destroyed = append(destroyed, id)
		}
	}
	return destroyed, firstErr
}

// ReservedFor returns metadata for entries currently reserved to requestID.
// It fails closed if the vault entries cannot be enumerated, so callers never
// mistake an unreadable entry for an absent one.
func (s *Store) ReservedFor(requestID string) ([]Meta, error) {
	list, err := s.List()
	if err != nil {
		return nil, err
	}
	out := make([]Meta, 0)
	for _, m := range list {
		if m.State == StateReserved && m.ReservedFor == requestID {
			out = append(out, m)
		}
	}
	return out, nil
}

// Open decrypts an entry for delivery. The entry must be reserved exclusively
// to requestID and the vault must be unlocked. The plaintext is returned in a
// locked memory buffer the caller must Destroy after delivery; the per-entry
// key is zeroed before returning.
func (s *Store) Open(id, requestID string) (*LockedBuffer, error) {
	dirLock := lockFor(s.dir)
	dirLock.Lock()
	defer dirLock.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master == nil {
		return nil, ErrLocked
	}
	e, err := s.readEntry(id)
	if err != nil {
		return nil, err
	}
	if e.State != StateReserved || e.ReservedFor != requestID {
		return nil, ErrNotReserved
	}
	nonce, err := base64.StdEncoding.DecodeString(e.Nonce)
	if err != nil || len(nonce) != nonceLength {
		return nil, fmt.Errorf("vault: malformed entry nonce")
	}
	ct, err := base64.StdEncoding.DecodeString(e.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("vault: malformed ciphertext")
	}
	defer SecureZero(ct)
	keyRec, err := s.readKey(id)
	if err != nil {
		return nil, err
	}
	keyNonce, err := base64.StdEncoding.DecodeString(keyRec.KeyNonce)
	if err != nil || len(keyNonce) != nonceLength {
		return nil, fmt.Errorf("vault: malformed key nonce")
	}
	wrappedKey, err := base64.StdEncoding.DecodeString(keyRec.WrappedKey)
	if err != nil {
		return nil, fmt.Errorf("vault: malformed wrapped key")
	}
	defer SecureZero(wrappedKey)
	entryKey, err := openIntoLocked(s.master.Bytes(), keyNonce, wrappedKey, []byte("gatehouse-key:"+id))
	if err != nil {
		return nil, fmt.Errorf("vault: cannot unwrap entry key")
	}
	defer entryKey.Destroy()
	if len(entryKey.Bytes()) != entryKeyLen {
		return nil, fmt.Errorf("vault: invalid entry key")
	}
	plaintext, err := openIntoLocked(entryKey.Bytes(), nonce, ct, []byte("gatehouse-secret:"+id))
	if err != nil {
		return nil, fmt.Errorf("vault: cannot decrypt entry")
	}
	return plaintext, nil
}

// EntriesDir returns the on-disk entries directory. Tests use it to inspect
// what is persisted.
func (s *Store) EntriesDir() string { return s.entriesDir }

// MetaPath returns the vault record path.
func (s *Store) MetaPath() string { return s.metaPath }

func writeAtomic(path string, raw []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.%s.tmp", path, os.Getpid(), randomSuffix())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDir(dir)
	return nil
}

func randomSuffix() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}

// now helper for callers that only pass timestamps; kept exported so tests can
// build relative schedules with the same clock shape.
func NowMs() int64 { return time.Now().UnixMilli() }
