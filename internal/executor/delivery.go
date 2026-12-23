package executor

import (
	"fmt"

	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/vault"
)

// stepDelivery carries decrypted secret bytes from the vault to the child's
// declared channels. The slices point into locked buffers owned by the
// executor and are zeroed as soon as the child is done.
type stepDelivery struct {
	Stdin    []byte
	StdinSet bool
	FDs      map[int][]byte
}

// prepareSecretDelivery decrypts every password input bound to step into
// locked memory immediately before execution. On any error, every buffer
// already opened is destroyed before returning so no partial plaintext lives
// on.
func (e *Executor) prepareSecretDelivery(record *core.RequestRecord, decision core.DecisionRecord, step core.StepSpec) (*stepDelivery, []*vault.LockedBuffer, error) {
	if !step.SecretBearing() {
		return nil, nil, nil
	}
	delivery := &stepDelivery{FDs: make(map[int][]byte)}
	bufs := make([]*vault.LockedBuffer, 0, len(step.SecretBindings))
	fail := func(err error) (*stepDelivery, []*vault.LockedBuffer, error) {
		for _, b := range bufs {
			b.Destroy()
		}
		return nil, nil, err
	}
	for _, bind := range step.SecretBindings {
		entryID := decision.SecretBindings[bind.Input]
		if entryID == "" {
			return fail(fmt.Errorf("no reserved secret for input %q", bind.Input))
		}
		buf, err := e.store.OpenSecretForRequest(entryID, record.ID)
		if err != nil {
			return fail(err)
		}
		bufs = append(bufs, buf)
		if bind.Stdin {
			if delivery.StdinSet {
				return fail(fmt.Errorf("more than one secret cannot share stdin"))
			}
			delivery.Stdin = buf.Bytes()
			delivery.StdinSet = true
			continue
		}
		if _, dup := delivery.FDs[bind.FD]; dup {
			return fail(fmt.Errorf("more than one secret cannot share fd %d", bind.FD))
		}
		delivery.FDs[bind.FD] = buf.Bytes()
	}
	return delivery, bufs, nil
}
