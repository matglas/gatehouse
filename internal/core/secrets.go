package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/vault"
)

const transientLiveCap = 4096

/* ── vault wiring ──────────────────────────────────────── */

// Vault returns the store's one-use secret vault.
func (s *Store) Vault() *vault.Store { return s.vault }

// VaultInitialized reports whether a human has initialized the vault.
func (s *Store) VaultInitialized() bool { return s.vault.Initialized() }

// VaultUnlocked reports whether the vault master key is currently in memory.
func (s *Store) VaultUnlocked() bool { return !s.vault.Locked() }

// VaultLocked reports whether the vault master key is absent from memory.
func (s *Store) VaultLocked() bool { return s.vault.Locked() }

// InitializeVault creates the vault under a human-held unlock secret and
// unlocks it for this process. The unlock secret is never stored or journaled.
func (s *Store) InitializeVault(passphrase, actor string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.vault.Initialize(passphrase); err != nil {
		return err
	}
	_, _ = s.appendJournalWhileLocked(JournalEntry{
		Type: "vault.initialized", Actor: "human:" + actor, Payload: map[string]any{},
	})
	return nil
}

// UnlockVault unlocks the vault with the human-held unlock secret. A wrong
// secret leaves the vault locked and is journaled without the secret.
func (s *Store) UnlockVault(passphrase, actor string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.vault.Unlock(passphrase); err != nil {
		if errors.Is(err, vault.ErrWrongPassphrase) {
			_, _ = s.appendJournalWhileLocked(JournalEntry{
				Type: "vault.unlock_failed", Actor: "human:" + actor, Payload: map[string]any{},
			})
		}
		return err
	}
	_, _ = s.appendJournalWhileLocked(JournalEntry{
		Type: "vault.unlocked", Actor: "human:" + actor, Payload: map[string]any{},
	})
	return nil
}

// LockVault zeroes the master key and locks the vault.
func (s *Store) LockVault(actor string) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vault.Lock()
	_, _ = s.appendJournalWhileLocked(JournalEntry{
		Type: "vault.locked", Actor: "human:" + actor, Payload: map[string]any{},
	})
}

/* ── one-use secrets ───────────────────────────────────── */

// CreateSecret encrypts value inside the vault and returns metadata. The value
// is never returned, logged, or journaled; callers should zero their copy.
func (s *Store) CreateSecret(label, note string, value []byte, expiresAt int64, actor string) (vault.Meta, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowMs()
	meta, err := s.vault.Create(label, note, value, now, expiresAt)
	if err != nil {
		return vault.Meta{}, err
	}
	_, _ = s.appendJournalWhileLocked(JournalEntry{
		Type: "secret.created", Actor: "human:" + actor, Subject: meta.ID,
		Payload: map[string]any{"expires_at": isoFromMs(meta.ExpiresAt)},
	})
	return meta, nil
}

// ListSecrets expires overdue pending entries and returns metadata only. It
// never includes values or ciphertext.
func (s *Store) ListSecrets() ([]vault.Meta, error) {
	if err := s.ExpireSecrets(); err != nil {
		return nil, err
	}
	return s.vault.List()
}

// DeleteSecret destroys a pending secret. A reserved secret cannot be deleted;
// it lives until its request reaches a terminal state.
func (s *Store) DeleteSecret(id, actor string) (bool, error) {
	if !validSecretID(id) {
		return false, vault.ErrInvalidID
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	ok, err := s.vault.DeletePending(id, nowMs())
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	_, _ = s.appendJournalWhileLocked(JournalEntry{
		Type: "secret.deleted", Actor: "human:" + actor, Subject: id,
		Payload: map[string]any{"action": "delete_pending"},
	})
	return true, nil
}

// ExpireSecretsAt destroys pending entries whose expiry is at or before now.
func (s *Store) ExpireSecretsAt(now int64) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expireSecretsLocked(now)
}

// ExpireSecrets destroys pending entries expired at the current clock.
func (s *Store) ExpireSecrets() error { return s.ExpireSecretsAt(nowMs()) }

func (s *Store) expireSecretsLocked(now int64) error {
	destroyed, err := s.vault.ExpirePending(now)
	for _, id := range destroyed {
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "secret.expired", Actor: "gatehouse", Subject: id,
			Payload: map[string]any{"action": "expire_pending"},
		})
	}
	if err != nil {
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "secret.destroy_failed", Actor: "gatehouse", Subject: "expire",
			Payload: map[string]any{"reason": "pending expiry", "error": err.Error()},
		})
	}
	return err
}

// DestroyRequestSecrets destroys every entry reserved to requestID. It is
// called on every terminal request state.
func (s *Store) DestroyRequestSecrets(requestID, reason string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.destroyRequestSecretsLocked(requestID, reason)
}

func (s *Store) destroyRequestSecretsLocked(requestID, reason string) error {
	destroyed, err := s.vault.DestroyReservedFor(requestID)
	for _, id := range destroyed {
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "secret.destroyed", Actor: "gatehouse", Subject: id,
			Payload: map[string]any{"request": requestID, "reason": reason},
		})
	}
	if err != nil {
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "secret.destroy_failed", Actor: "gatehouse", Subject: requestID,
			Payload: map[string]any{"reason": reason, "error": err.Error()},
		})
	}
	return err
}

// OpenSecretForRequest decrypts a reserved entry for just-in-time delivery to
// requestID. The returned buffer is locked and must be destroyed by the caller.
func (s *Store) OpenSecretForRequest(id, requestID string) (*vault.LockedBuffer, error) {
	return s.vault.Open(id, requestID)
}

// reserveSecretsLocked atomically reserves every selected pending entry to
// requestID. It is called from Decide while the store write lock is held.
func (s *Store) reserveSecretsLocked(ids []string, requestID string, now int64) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := s.vault.Reserve(ids, requestID, now); err != nil {
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "secret.reserve_failed", Actor: "human", Subject: requestID,
			Payload: map[string]any{"error": err.Error()},
		})
		return err
	}
	sort.Strings(ids)
	for _, id := range ids {
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "secret.reserved", Actor: "human", Subject: id,
			Payload: map[string]any{"request": requestID},
		})
	}
	return nil
}

// destroyDeselectedReservedLocked destroys entries already reserved to
// requestID whose id is no longer selected by the current bindings. It fails
// closed when the reserved entries cannot be enumerated or destruction cannot
// be confirmed, reporting the failure in the journal and returning it.
func (s *Store) destroyDeselectedReservedLocked(requestID string, keep map[string]bool, reason string) error {
	reserved, err := s.vault.ReservedFor(requestID)
	if err != nil {
		enumErr := fmt.Errorf("cannot enumerate reserved secrets: %w", err)
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "secret.destroy_failed", Actor: "gatehouse", Subject: requestID,
			Payload: map[string]any{"request": requestID, "reason": reason, "error": enumErr.Error()},
		})
		return enumErr
	}
	var firstErr error
	for _, meta := range reserved {
		if keep[meta.ID] {
			continue
		}
		ok, err := s.vault.Destroy(meta.ID)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("destroy reserved secret %s: %w", meta.ID, err)
			}
			_, _ = s.appendJournalWhileLocked(JournalEntry{
				Type: "secret.destroy_failed", Actor: "gatehouse", Subject: meta.ID,
				Payload: map[string]any{"request": requestID, "reason": reason, "error": err.Error()},
			})
			continue
		}
		if ok {
			_, _ = s.appendJournalWhileLocked(JournalEntry{
				Type: "secret.destroyed", Actor: "gatehouse", Subject: meta.ID,
				Payload: map[string]any{"request": requestID, "reason": reason},
			})
		}
	}
	return firstErr
}

/* ── typed input revisions ─────────────────────────────── */

// InputUpdateResult reports the outcome of a human input revision edit.
type InputUpdateResult struct {
	OK       bool
	Status   int
	Message  string
	Changed  bool
	Revision int
	State    State
}

// SetInputs validates and stores human-supplied non-secret input values and
// password-input secret selections. Any change creates a new input revision,
// invalidates pending approval decisions, and requires reapproval. Changing a
// selection destroys any previously reserved secret that is no longer bound.
func (s *Store) SetInputs(id string, values map[string]string, bindings map[string]string, actor string) InputUpdateResult {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.requestLocked(id)
	status := s.statusLocked(id)
	if record == nil || status == nil {
		return InputUpdateResult{Status: 404, Message: "no such request", State: StateExpired}
	}
	changed, _, _, err := s.applyInputsLocked(record, status, values, bindings, actor)
	if err != nil {
		if IsInvalid(err) {
			return InputUpdateResult{Status: 400, Message: err.Error(), State: status.State}
		}
		return InputUpdateResult{Status: 409, Message: err.Error(), State: status.State}
	}
	state := status.State
	return InputUpdateResult{
		OK: true, Status: 303, Message: "inputs updated", Changed: changed,
		Revision: record.InputRevision, State: state,
	}
}

func mapEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func copyNonEmpty(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		if v == "" {
			continue
		}
		out[k] = v
	}
	return out
}

// renormalizeLocked re-parses and normalizes the frozen runbook for record.
func (s *Store) renormalizeLocked(record *RequestRecord) (*Normalized, error) {
	file := filepath.Join(s.p.Runbooks, record.RunbookSha+".txt")
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("frozen runbook bytes are missing")
	}
	if Sha256Bytes(raw) != record.RunbookSha {
		return nil, fmt.Errorf("frozen runbook bytes do not match the request hash")
	}
	doc, err := ParseDoc(string(raw))
	if err != nil {
		return nil, fmt.Errorf("frozen runbook cannot be parsed")
	}
	profile := record.Profile
	if profile == "" {
		profile = s.profile
	}
	norm, err := Normalize(doc, record.Requester.Cwd, profile)
	if err != nil {
		return nil, err
	}
	return norm, nil
}

// InputDraft is a validated prospective typed-input revision that has not been
// applied to the request. It is used to bind approval proofs to the exact
// revision the human is approving before any side effect occurs.
type InputDraft struct {
	InputValues    map[string]string
	SecretBindings map[string]string
	InputRevision  int
	Changed        bool
}

// prepareInputsLocked validates proposed values and bindings without mutating
// anything. Nil maps preserve the currently stored map. It assumes writeMu and
// mu are held (or that the caller owns a stable record copy for preview).
func (s *Store) prepareInputsLocked(record *RequestRecord, values map[string]string, bindings map[string]string) (InputDraft, *Normalized, []string, error) {
	norm, err := s.renormalizeLocked(record)
	if err != nil {
		return InputDraft{}, nil, nil, err
	}
	supplied := values
	if supplied == nil {
		supplied = record.InputValues
	}
	canonical, missing, err := ValidateInputValues(norm.InputSpecs, supplied)
	if err != nil {
		return InputDraft{}, nil, nil, err
	}
	bindingsIn := bindings
	if bindingsIn == nil {
		bindingsIn = record.SecretBindings
	}
	newBindings := copyNonEmpty(bindingsIn)
	if err := ValidatePartialSecretBindings(norm.InputSpecs, newBindings); err != nil {
		return InputDraft{}, nil, nil, err
	}
	oldValues := record.InputValues
	oldBindings := copyNonEmpty(record.SecretBindings)
	changed := !mapEqual(oldValues, canonical) || !mapEqual(oldBindings, newBindings)
	revision := record.InputRevision
	if changed {
		revision++
	}
	return InputDraft{
		InputValues:    canonical,
		SecretBindings: newBindings,
		InputRevision:  revision,
		Changed:        changed,
	}, norm, missing, nil
}

func (s *Store) previewFrozenLocked(record *RequestRecord, values map[string]string, bindings map[string]string) (InputDraft, *FrozenRunbook, error) {
	draft, norm, missing, err := s.prepareInputsLocked(record, values, bindings)
	if err != nil {
		return InputDraft{}, nil, err
	}
	if len(missing) > 0 {
		return InputDraft{}, nil, invalidf("input %q needs a value before approval", missing[0])
	}
	if err := ValidateSecretBindings(norm.InputSpecs, draft.SecretBindings); err != nil {
		return InputDraft{}, nil, err
	}
	preview := &FrozenRunbook{
		Steps:          MaterializeSteps(norm.Steps, draft.InputValues),
		Mode:           norm.Mode,
		Profile:        norm.Profile,
		Inputs:         norm.InputSpecs,
		InputValues:    draft.InputValues,
		SecretBindings: draft.SecretBindings,
		InputRevision:  draft.InputRevision,
	}
	return draft, preview, nil
}

// PreviewApprovalInputs validates proposed values and secret bindings for an
// approval and returns the prospective revision and invocation hash without
// mutating the request, status, decisions, or vault. A nil map preserves the
// currently stored map.
func (s *Store) PreviewApprovalInputs(id string, values map[string]string, bindings map[string]string, fromStep int, narrowed bool) (InputDraft, string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.requestLocked(id)
	if record == nil {
		return InputDraft{}, "", fmt.Errorf("no such request")
	}
	draft, preview, err := s.previewFrozenLocked(record, values, bindings)
	if err != nil {
		return InputDraft{}, "", err
	}
	if fromStep < 0 || fromStep >= len(preview.Steps) {
		return InputDraft{}, "", invalidf("no remaining steps")
	}
	return draft, preview.InvocationHashFor(id, fromStep, narrowed), nil
}

// PreviewFrozen returns the effective frozen runbook with proposed values and
// secret bindings materialized in memory only. It never mutates stored state.
func (s *Store) PreviewFrozen(id string, values map[string]string, bindings map[string]string) (*FrozenRunbook, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.requestLocked(id)
	if record == nil {
		return nil, fmt.Errorf("no such request")
	}
	_, preview, err := s.previewFrozenLocked(record, values, bindings)
	if err != nil {
		return nil, err
	}
	return preview, nil
}

// applyInputsLocked validates values/bindings, materializes the frozen steps,
// bumps the input revision on any change, invalidates pending decisions, and
// destroys deselected reserved secrets. A nil values or bindings map preserves
// the currently stored map. A changed selection cannot commit unless the old
// reserved entries are confirmed destroyed; on any failure no revision or
// selection change is committed, the failure is recorded in status/journal,
// and the error is returned. It assumes writeMu and mu are held.
func (s *Store) applyInputsLocked(record *RequestRecord, status *StatusRecord, values map[string]string, bindings map[string]string, actor string) (changed bool, canonical map[string]string, newBindings map[string]string, err error) {
	switch status.State {
	case StateRunning:
		return false, nil, nil, fmt.Errorf("request is running; inputs are frozen")
	case StateSucceeded, StateFailed, StateIndeterminate, StateDenied, StateExpired, StateCancelled, StateSuperseded:
		return false, nil, nil, fmt.Errorf("request is %s; inputs cannot change", status.State)
	}

	draft, norm, _, err := s.prepareInputsLocked(record, values, bindings)
	if err != nil {
		return false, nil, nil, err
	}
	canonical = draft.InputValues
	newBindings = draft.SecretBindings
	if !draft.Changed {
		return false, canonical, newBindings, nil
	}

	// A changed selection can never return an old reserved entry to the
	// pending pool: it is destroyed. Do this before mutating or committing the
	// new selection; if enumeration or destruction cannot be confirmed, leave
	// the stored revision/selection untouched and report the failure.
	keep := make(map[string]bool, len(newBindings))
	for _, id := range newBindings {
		keep[id] = true
	}
	if derr := s.destroyDeselectedReservedLocked(record.ID, keep, "selection changed"); derr != nil {
		msg := "secret destruction incomplete: " + derr.Error()
		status.Error = appendErrorText(status.Error, msg)
		if werr := writeJSONAtomic(filepath.Join(s.p.Status, record.ID+".json"), *status); werr != nil {
			return false, nil, nil, fmt.Errorf("%s; recording failure: %v", msg, werr)
		}
		return false, nil, nil, errors.New(msg)
	}

	now := nowMs()
	record.InputRevision = draft.InputRevision
	record.Inputs = norm.InputSpecs
	record.InputValues = canonical
	record.SecretBindings = newBindings
	record.Steps = MaterializeSteps(norm.Steps, canonical)

	invalidated := 0
	for _, d := range s.decisionsLocked(record.ID) {
		if d.ConsumedAt != nil || d.ExpiresAt <= now {
			continue
		}
		consumed := now
		d.ConsumedAt = &consumed
		if writeJSONAtomic(filepath.Join(s.p.Decisions, record.ID+"-"+d.Nonce+".json"), d) == nil {
			invalidated++
			_, _ = s.appendJournalWhileLocked(JournalEntry{
				Type: "decision.invalidated", Actor: "human:" + actor, Subject: record.ID, Mode: record.Mode,
				Payload: map[string]any{"reason": "inputs changed", "nonce": d.Nonce},
			})
		}
	}

	if status.State == StateApproved {
		status.State = StateNeedsYou
		status.Decision = nil
		status.InvocationSha = ""
		status.Steps = pendingSteps(record.Steps)
	} else if status.State == StatePaused {
		// Stay paused at the same checkpoint; a resume needs a fresh decision
		// against the new revision.
		if invalidated > 0 {
			status.Decision = nil
			status.InvocationSha = ""
		}
	}
	status.Updated = now
	if err := writeJSONAtomic(filepath.Join(s.p.Requests, record.ID+".json"), *record); err != nil {
		return false, nil, nil, err
	}
	if err := writeJSONAtomic(filepath.Join(s.p.Status, record.ID+".json"), *status); err != nil {
		return false, nil, nil, err
	}
	revisedPayload := map[string]any{"revision": record.InputRevision, "invalidated": invalidated}
	_, _ = s.appendJournalWhileLocked(JournalEntry{
		Type: "inputs.revised", Actor: "human:" + actor, Subject: record.ID, Mode: record.Mode,
		Payload: revisedPayload,
	})
	return true, canonical, newBindings, nil
}

// ValidateForApproval checks a frozen request has every required input value
// and a complete distinct secret selection, without mutating anything.
func (s *Store) ValidateForApproval(record *RequestRecord) error {
	norm, err := s.renormalizeLocked(record)
	if err != nil {
		return err
	}
	values, missing, err := ValidateInputValues(norm.InputSpecs, record.InputValues)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return invalidf("input %q needs a value before approval", missing[0])
	}
	_ = values
	if err := ValidateSecretBindings(norm.InputSpecs, record.SecretBindings); err != nil {
		return err
	}
	return nil
}

/* ── non-secret input review views ─────────────────────── */

// InputStatusLabel describes one input's readiness for the agent without
// revealing any value or secret-entry identifier.
func (s *Store) PublicInputs(record RequestRecord) []PublicInput {
	if len(record.Inputs) == 0 {
		return nil
	}
	out := make([]PublicInput, 0, len(record.Inputs))
	for _, spec := range record.Inputs {
		status := "missing"
		switch spec.Type {
		case InputPassword:
			id := record.SecretBindings[spec.Name]
			if id == "" {
				status = "missing"
			} else if s.vault.Locked() {
				status = "unavailable"
			} else if meta, ok := s.vault.Get(id); ok && meta.State == vault.StateReserved && meta.ReservedFor == record.ID {
				status = "reserved"
			} else if meta, ok := s.vault.Get(id); ok && meta.State == vault.StatePending {
				status = "pending"
			} else {
				status = "unavailable"
			}
		default:
			if _, ok := record.InputValues[spec.Name]; ok {
				status = "set"
			}
		}
		out = append(out, PublicInput{
			Name: spec.Name, Type: string(spec.Type), Label: spec.Label, Status: status,
		})
	}
	return out
}

// TransientLive stores a bounded in-memory-only tail for a running
// secret-bearing step. It is never written to disk or returned to the agent.
func (s *Store) SetTransientLive(id string, index int, tail string) {
	if len(tail) > transientLiveCap {
		tail = tail[len(tail)-transientLiveCap:]
	}
	key := fmt.Sprintf("%s:%d", id, index)
	s.liveMu.Lock()
	if s.live == nil {
		s.live = make(map[string]string)
	}
	if tail == "" {
		delete(s.live, key)
	} else {
		s.live[key] = tail
	}
	s.liveMu.Unlock()
}

// TransientLive returns the current memory-only tail for a step.
func (s *Store) TransientLive(id string, index int) string {
	key := fmt.Sprintf("%s:%d", id, index)
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	return s.live[key]
}

// ClearTransientLive drops any memory-only live tails for a request.
func (s *Store) ClearTransientLive(id string) {
	prefix := id + ":"
	s.liveMu.Lock()
	for k := range s.live {
		if strings.HasPrefix(k, prefix) {
			delete(s.live, k)
		}
	}
	s.liveMu.Unlock()
}

// timeNowMs is kept for tests that need a monotonic-ish time source.
func timeNowMs() int64 { return time.Now().UnixMilli() }
