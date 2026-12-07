package core

import (
	"errors"
	"fmt"
)

// Invalid is a runbook or request validation error. It corresponds to the
// TypeScript Invalid class.
type Invalid struct {
	Msg string
}

func (e *Invalid) Error() string { return e.Msg }

func invalidf(format string, args ...any) error {
	return &Invalid{Msg: fmt.Sprintf(format, args...)}
}

// IsInvalid reports whether err is a validation error.
func IsInvalid(err error) bool {
	var inv *Invalid
	return errors.As(err, &inv)
}
