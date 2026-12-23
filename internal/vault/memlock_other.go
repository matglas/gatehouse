//go:build !unix

package vault

import (
	"errors"
	"runtime"
)

// ErrMlockUnsupported is returned by LockBytes on platforms without mlock.
var ErrMlockUnsupported = errors.New("vault: memory locking is not supported on this platform")

// LockedBuffer owns a byte slice. On platforms without mlock, LockBytes fails
// closed so plaintext secrets cannot be delivered without a locked buffer.
type LockedBuffer struct {
	b []byte
}

func LockBytes(b []byte) (*LockedBuffer, error) {
	SecureZero(b)
	return nil, ErrMlockUnsupported
}

func (l *LockedBuffer) Bytes() []byte {
	if l == nil {
		return nil
	}
	return l.b
}

func (l *LockedBuffer) Destroy() {
	if l == nil {
		return
	}
	SecureZero(l.b)
	l.b = nil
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
func MlockSupported() bool { return false }
