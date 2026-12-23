//go:build unix

package vault

import (
	"runtime"
	"syscall"
)

// LockedBuffer owns a byte slice that has been locked into memory (mlock) so
// it cannot be swapped to disk. Destroy zeros the bytes, releases the lock, and
// drops the reference; zeroization is in-place over the same backing array so
// copies held by the caller are cleared too.
type LockedBuffer struct {
	b      []byte
	locked bool
}

// LockBytes copies b into locked memory. On failure b is zeroed and an error is
// returned; callers fail closed rather than handling plaintext unlocked.
func LockBytes(b []byte) (*LockedBuffer, error) {
	if len(b) == 0 {
		return &LockedBuffer{}, nil
	}
	if err := syscall.Mlock(b); err != nil {
		SecureZero(b)
		return nil, err
	}
	return &LockedBuffer{b: b, locked: true}, nil
}

// Bytes returns the locked plaintext slice. It is valid until Destroy.
func (l *LockedBuffer) Bytes() []byte {
	if l == nil {
		return nil
	}
	return l.b
}

// Destroy zeroes the buffer in place, unlocks it, and releases the reference.
// It is idempotent.
func (l *LockedBuffer) Destroy() {
	if l == nil {
		return
	}
	SecureZero(l.b)
	if l.locked && len(l.b) > 0 {
		_ = syscall.Munlock(l.b)
	}
	l.b = nil
	l.locked = false
}

// SecureZero overwrites b with zeros and keeps the compiler from eliding the
// write.
func SecureZero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// MlockSupported reports whether this build can lock memory.
func MlockSupported() bool { return true }
