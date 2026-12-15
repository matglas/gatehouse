package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Store is the filesystem-backed state store. All methods are safe for
// concurrent use within one process; on-disk leases and atomic writes preserve
// safety across processes.
type Store struct {
	p       Paths
	profile string
	// mu guards state reads and short read-modify-write sections. writeMu
	// serializes mutating operations across the moments when a writer releases
	// mu for journal I/O so UI reads can proceed.
	mu      sync.RWMutex
	writeMu sync.Mutex

	// viewMu guards the Views snapshot cache. Views are expensive to rebuild
	// because they parse every request and status file, and every page render
	// and inbox poll asks for them.
	viewMu    sync.Mutex
	viewCache *viewsCacheEntry
}

type cachedRequestFile struct {
	size int64
	mod  int64
	rec  RequestRecord
}

type cachedStatusFile struct {
	size int64
	mod  int64
	st   StatusRecord
}

type viewsCacheEntry struct {
	reqStamp    string
	statusStamp string
	views       []Request
	requests    map[string]cachedRequestFile
	statuses    map[string]cachedStatusFile
}

// New creates a Store rooted at root using the given default nono profile.
func New(root, profile string) (*Store, error) {
	s := &Store{p: DirsFor(root), profile: profile}
	if err := Mkdirs(s.p); err != nil {
		return nil, err
	}
	return s, nil
}

// NewDefault creates a Store at the process-wide Root/Profile.
func NewDefault() (*Store, error) {
	return New(Root, Profile)
}

// Paths returns the store's state locations.
func (s *Store) Paths() Paths { return s.p }

// Profile returns the default nono profile. It is read under the store lock so
// a live configuration change is safe to apply while requests are filed.
func (s *Store) Profile() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.profile
}

// SetProfile changes the default nono profile used for new requests. Requests
// already frozen keep the profile they were approved with.
func (s *Store) SetProfile(profile string) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profile = profile
}

/* ── journal ───────────────────────────────────────────── */

// Journal appends one audit entry to this store's journal.
func (s *Store) Journal(entry JournalEntry) (JournalEntry, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return AppendJournal(entry, s.p.Journal)
}

// appendJournalWhileLocked releases the state lock for the journal I/O while
// keeping writers serialized by writeMu, so readers are not blocked by fsyncs.
func (s *Store) appendJournalWhileLocked(entry JournalEntry) (JournalEntry, error) {
	s.mu.Unlock()
	written, err := AppendJournal(entry, s.p.Journal)
	s.mu.Lock()
	return written, err
}

// JournalEntries returns everything currently in the journal.
func (s *Store) JournalEntries() []JournalEntry {
	start := time.Now()
	defer TraceDuration("journal.entries", start)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ReadJournal(s.p.Journal)
}

/* ── identifiers ───────────────────────────────────────── */

// NextID allocates the next GH-n request id.
func (s *Store) NextID() string {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nextIDLocked()
}

func (s *Store) nextIDLocked() string {
	n := 1000
	if raw, err := os.ReadFile(s.p.Counter); err == nil {
		if v, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && v != 0 {
			n = v
		}
	}
	n++
	_ = writeJSONAtomic(s.p.Counter, n)
	return fmt.Sprintf("GH-%d", n)
}

/* ── requests and status ───────────────────────────────── */

// Request reads one request record.
func (s *Store) Request(id string) *RequestRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.requestLocked(id)
}

func (s *Store) requestLocked(id string) *RequestRecord {
	v, ok := readJSON[RequestRecord](filepath.Join(s.p.Requests, id+".json"))
	if !ok {
		return nil
	}
	return &v
}

// Status reads one status record.
func (s *Store) Status(id string) *StatusRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.statusLocked(id)
}

func (s *Store) statusLocked(id string) *StatusRecord {
	v, ok := readJSON[StatusRecord](filepath.Join(s.p.Status, id+".json"))
	if !ok {
		return nil
	}
	return &v
}

// AllRequests returns every request record, ordered by filename.
func (s *Store) AllRequests() []RequestRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.allRequestsLocked()
}

func (s *Store) allRequestsLocked() []RequestRecord {
	return listJSON[RequestRecord](s.p.Requests)
}

// SaveRequest atomically writes a request record.
func (s *Store) SaveRequest(r RequestRecord) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeJSONAtomic(filepath.Join(s.p.Requests, r.ID+".json"), r)
}

// SaveStatus atomically writes a status record.
func (s *Store) SaveStatus(st StatusRecord) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeJSONAtomic(filepath.Join(s.p.Status, st.ID+".json"), st)
}

// RequestInput is the input to Create.
type RequestInput struct {
	Doc        string
	Provenance Provenance
	Source     string
	Trigger    *Trigger
	ModeReason string
	Parent     string
}

// CreateResult identifies the newly filed request.
type CreateResult struct {
	ID            string `json:"id"`
	RunbookSha    string `json:"runbookSha"`
	InvocationSha string `json:"invocationSha"`
}

// Create validates a runbook, freezes its bytes, snapshots preconditions, and
// writes the request and initial status.
func (s *Store) Create(in RequestInput) (CreateResult, error) {
	start := time.Now()
	defer TraceDuration("store.create", start)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	doc, err := ParseDoc(in.Doc)
	if err != nil {
		return CreateResult{}, err
	}
	norm, err := Normalize(doc, in.Provenance.Cwd, s.profile)
	if err != nil {
		return CreateResult{}, err
	}

	observed := Snapshot(norm.Cwd, norm.Inputs, norm.Profile)
	if declared := norm.Git; declared != nil {
		if declared.Head != nil && *declared.Head != "" && observed.Head != nil && *declared.Head != *observed.Head {
			return CreateResult{}, invalidf("declared git head %s does not match %s", *declared.Head, *observed.Head)
		}
		if declared.Branch != nil && *declared.Branch != "" && observed.Branch != nil && *declared.Branch != *observed.Branch {
			return CreateResult{}, invalidf("declared branch %s does not match %s", *declared.Branch, *observed.Branch)
		}
		if declared.Dirty != nil && observed.Dirty != nil && *declared.Dirty != *observed.Dirty {
			return CreateResult{}, invalidf("declared worktree dirtiness does not match (declared %t, observed %t)", *declared.Dirty, *observed.Dirty)
		}
	}

	id := s.nextIDLocked()
	runbookSha := Sha256(in.Doc)
	rawPath := filepath.Join(s.p.Runbooks, runbookSha+".txt")
	if _, err := os.Stat(rawPath); os.IsNotExist(err) {
		if err := writeFileSync(rawPath, []byte(in.Doc)); err != nil {
			return CreateResult{}, err
		}
	} else if err != nil {
		return CreateResult{}, err
	}

	preconditions := Preconditions{
		Head:       observed.Head,
		Branch:     observed.Branch,
		Dirty:      observed.Dirty,
		ProfileSha: observed.ProfileSha,
		Files:      observed.Files,
	}

	source := in.Source
	if source == "" {
		source = "explicit"
	}
	trigger := Trigger{}
	if in.Trigger != nil {
		trigger = *in.Trigger
	} else {
		trigger = Trigger{
			Kind:   "explicit",
			Label:  norm.Summary,
			Detail: "filed by the agent through the gatehouse socket",
		}
	}

	record := RequestRecord{
		ID:            id,
		Created:       nowMs(),
		Source:        source,
		Trigger:       trigger,
		Requester:     in.Provenance,
		Summary:       norm.Summary,
		Rationale:     norm.Rationale,
		Mode:          norm.Mode,
		ModeReason:    in.ModeReason,
		Profile:       norm.Profile,
		RunbookSha:    runbookSha,
		Steps:         norm.Steps,
		Preconditions: preconditions,
		TTLMinutes:    norm.TTLMinutes,
		Thread:        []Message{},
		Parent:        in.Parent,
	}
	if err := writeJSONAtomic(filepath.Join(s.p.Requests, id+".json"), record); err != nil {
		return CreateResult{}, err
	}

	invocationSha := InvocationHash(id, record.Steps, record.Mode, record.Profile, true)
	status := StatusRecord{
		ID:            id,
		State:         StateNeedsYou,
		Updated:       nowMs(),
		Steps:         pendingSteps(record.Steps),
		InvocationSha: invocationSha,
	}
	if err := writeJSONAtomic(filepath.Join(s.p.Status, id+".json"), status); err != nil {
		return CreateResult{}, err
	}

	if _, err := s.appendJournalWhileLocked(JournalEntry{
		Type:    "request.created",
		Actor:   "agent:" + record.Requester.Agent,
		Subject: id,
		Mode:    record.Mode,
		Payload: map[string]any{
			"runbook_sha256":    runbookSha,
			"invocation_sha256": invocationSha,
			"summary":           record.Summary,
			"source":            record.Source,
			"trigger":           record.Trigger,
			"cwd":               record.Requester.Cwd,
			"profile":           record.Profile,
			"steps":             len(record.Steps),
		},
	}); err != nil {
		return CreateResult{}, err
	}

	if in.Parent != "" {
		if parent := s.requestLocked(in.Parent); parent != nil {
			if ps := s.statusLocked(parent.ID); ps != nil {
				ps.State = StateSuperseded
				ps.Updated = nowMs()
				if err := writeJSONAtomic(filepath.Join(s.p.Status, ps.ID+".json"), ps); err != nil {
					return CreateResult{}, err
				}
			}
			_, _ = s.appendJournalWhileLocked(JournalEntry{
				Type:    "request.superseded",
				Actor:   "gatehouse",
				Subject: parent.ID,
				Payload: map[string]any{"by": id},
			})
		}
	}

	return CreateResult{ID: id, RunbookSha: runbookSha, InvocationSha: invocationSha}, nil
}

func pendingSteps(steps []StepSpec) []StepResult {
	out := make([]StepResult, len(steps))
	for i, s := range steps {
		out[i] = StepResult{Index: s.Index, State: StepPending}
	}
	return out
}

/* ── tokens ────────────────────────────────────────────── */

// IssueToken creates a 32-hex agent token bound to session.
func (s *Store) IssueToken(session string) string {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	token := Nonce()
	_ = writeJSONAtomic(filepath.Join(s.p.Tokens, token+".json"), map[string]any{
		"session": session,
		"created": nowMs(),
	})
	return token
}

// SessionForToken resolves a token to its session.
func (s *Store) SessionForToken(token string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessionForTokenLocked(token)
}

func (s *Store) sessionForTokenLocked(token string) (string, bool) {
	if !validToken(token) {
		return "", false
	}
	rec, ok := readJSON[struct {
		Session string `json:"session"`
	}](filepath.Join(s.p.Tokens, token+".json"))
	if !ok {
		return "", false
	}
	return rec.Session, rec.Session != ""
}

// Owned returns the request only if token belongs to its session.
func (s *Store) Owned(id, token string) *RequestRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ownedLocked(id, token)
}

func (s *Store) ownedLocked(id, token string) *RequestRecord {
	session, ok := s.sessionForTokenLocked(token)
	if !ok {
		return nil
	}
	r := s.requestLocked(id)
	if r == nil || r.Requester.Session != session {
		return nil
	}
	return r
}

func validToken(token string) bool {
	if len(token) != 32 {
		return false
	}
	for _, r := range token {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

/* ── decisions ─────────────────────────────────────────── */

// Decisions returns every decision file for a request.
func (s *Store) Decisions(id string) []DecisionRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.decisionsLocked(id)
}

func (s *Store) decisionsLocked(id string) []DecisionRecord {
	entries, err := os.ReadDir(s.p.Decisions)
	if err != nil {
		return []DecisionRecord{}
	}
	out := make([]DecisionRecord, 0)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, id+"-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		if v, ok := readJSON[DecisionRecord](filepath.Join(s.p.Decisions, name)); ok {
			out = append(out, v)
		}
	}
	return out
}

// PendingDecision returns the newest unconsumed, unexpired decision.
func (s *Store) PendingDecision(id string) *DecisionRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pendingDecisionLocked(id)
}

func (s *Store) pendingDecisionLocked(id string) *DecisionRecord {
	decisions := s.decisionsLocked(id)
	now := nowMs()
	for i := len(decisions) - 1; i >= 0; i-- {
		d := decisions[i]
		if d.ConsumedAt == nil && d.ExpiresAt > now {
			return &d
		}
	}
	return nil
}

// Frozen re-parses and verifies the frozen runbook bytes for a record.
func (s *Store) Frozen(record RequestRecord) (*FrozenRunbook, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.frozenLocked(record)
}

func (s *Store) frozenLocked(record RequestRecord) (*FrozenRunbook, bool) {
	file := filepath.Join(s.p.Runbooks, record.RunbookSha+".txt")
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, false
	}
	if Sha256Bytes(raw) != record.RunbookSha {
		return nil, false
	}
	doc, err := ParseDoc(string(raw))
	if err != nil {
		return nil, false
	}
	// Re-normalize with the profile the request was frozen with, not the
	// store's current default. The frozen bytes do not record a profile that
	// was inherited at creation, so using the live default would change the
	// rendered invocation and invalidate a pending approval after a config
	// change. Empty is a legacy record; fall back to the current default.
	profile := record.Profile
	if profile == "" {
		profile = s.profile
	}
	norm, err := Normalize(doc, record.Requester.Cwd, profile)
	if err != nil {
		return nil, false
	}
	return &FrozenRunbook{Steps: norm.Steps, Mode: norm.Mode, Profile: norm.Profile}, true
}

// DecideInput is a human decision.
//
// Every execution approval (approve-scoped, full, and resume) requires a
// verified human-presence proof (CeremonyTouchID or CeremonyPassphrase plus
// ProofVerified) unless AllowLocalConfirm is set. AllowLocalConfirm exists only
// for an explicit development server; production callers must leave it false.
//
// A remote execution approval (Remote true) is only accepted with
// CeremonyPassphrase + ProofVerified: a logged-in remote session or a local
// Touch ID proof alone never authorizes execution. Deny, needs-info, info, and
// profile do not execute and never require a proof.
type DecideInput struct {
	Verb              string
	Note              string
	Actor             string
	Ceremony          Ceremony
	Remote            bool
	AllowLocalConfirm bool
	ProofVerified     bool
}

// DecideResult reports whether a decision was accepted and how to respond.
type DecideResult struct {
	OK      bool   `json:"ok"`
	Status  int    `json:"status"`
	Message string `json:"message"`
	State   State  `json:"state"`
	Binding string `json:"binding,omitempty"`
}

// Decide applies a human verb: needs-info, deny, info, profile, approve-scoped,
// full, or resume.
func (s *Store) Decide(id string, in DecideInput) DecideResult {
	start := time.Now()
	defer TraceDuration("store.decide "+in.Verb, start)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	record := s.requestLocked(id)
	status := s.statusLocked(id)
	if record == nil || status == nil {
		return DecideResult{Status: 404, Message: "no such request", State: StateExpired}
	}

	frozen, ok := s.frozenLocked(*record)
	if !ok {
		return DecideResult{
			Status:  409,
			Message: "the frozen runbook bytes are missing or do not match the request hash",
			State:   status.State,
		}
	}
	steps := frozen.Steps
	mode := frozen.Mode
	profile := frozen.Profile

	if blockedDecisionState(status.State) {
		return DecideResult{Status: 409, Message: fmt.Sprintf("request is %s", status.State), State: status.State}
	}

	verb := in.Verb
	note := strings.TrimSpace(in.Note)
	now := nowMs()

	skipAll := func() {
		for i := range status.Steps {
			status.Steps[i].State = StepSkipped
		}
	}

	switch verb {
	case "needs-info":
		status.State = StateNeedsInfo
		status.Updated = now
		if err := writeJSONAtomic(filepath.Join(s.p.Status, id+".json"), status); err != nil {
			return DecideResult{Status: 500, Message: err.Error(), State: status.State}
		}
		if note != "" {
			record.Thread = append(record.Thread, Message{Who: "you", At: now, Text: note})
			_ = writeJSONAtomic(filepath.Join(s.p.Requests, id+".json"), record)
		}
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "decision.needs-info", Actor: "human:" + in.Actor, Subject: id, Mode: record.Mode,
			Payload: map[string]any{"note": noteOrNil(note)},
		})
		return DecideResult{OK: true, Status: 303, Message: "returned to the agent", State: status.State}

	case "deny":
		status.State = StateDenied
		status.Updated = now
		status.Decision = &Decision{Verb: verb, By: in.Actor, At: now, Note: note, Expires: now, Hash: "", Ceremony: in.Ceremony}
		skipAll()
		_ = writeJSONAtomic(filepath.Join(s.p.Status, id+".json"), status)
		if note != "" {
			record.Thread = append(record.Thread, Message{Who: "you", At: now, Text: note})
			_ = writeJSONAtomic(filepath.Join(s.p.Requests, id+".json"), record)
		}
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "decision.deny", Actor: "human:" + in.Actor, Subject: id, Mode: record.Mode,
			Payload: map[string]any{"note": noteOrNil(note)},
		})
		return DecideResult{OK: true, Status: 303, Message: "denied", State: status.State}

	case "info":
		status.State = StateSucceeded
		status.Updated = now
		status.Decision = &Decision{Verb: "info-only", By: in.Actor, At: now, Note: note, Expires: now, Hash: "", Ceremony: in.Ceremony}
		skipAll()
		_ = writeJSONAtomic(filepath.Join(s.p.Status, id+".json"), status)
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "decision.info-only", Actor: "human:" + in.Actor, Subject: id, Mode: record.Mode,
			Payload: map[string]any{"note": noteOrNil(note)},
		})
		return DecideResult{OK: true, Status: 303, Message: "closed · nothing executed", State: status.State}

	case "profile":
		draft := map[string]any{
			"created": nowISO(),
			"request": id,
			"profile": record.Profile,
			"mode":    record.Mode,
			"grants":  Summarize(record.Steps, record.Requester.Cwd).Union,
			"note":    noteOrNil(note),
			"steps":   stepArgvs(record.Steps),
		}
		draftPath := filepath.Join(s.p.Drafts, id+".json")
		_ = writeJSONAtomic(draftPath, draft)
		status.State = StateSucceeded
		status.Updated = now
		status.Decision = &Decision{Verb: "draft-profile", By: in.Actor, At: now, Note: note, Expires: now, Hash: "", Ceremony: in.Ceremony}
		skipAll()
		_ = writeJSONAtomic(filepath.Join(s.p.Status, id+".json"), status)
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "decision.draft-profile", Actor: "human:" + in.Actor, Subject: id, Mode: record.Mode,
			Payload: map[string]any{"draft": draftPath, "note": noteOrNil(note)},
		})
		return DecideResult{OK: true, Status: 303, Message: "profile draft written · promote it with nono profile promote", State: status.State}
	}

	executionApproval := verb == "approve-scoped" || verb == "full" || verb == "resume"
	if !executionApproval {
		return DecideResult{Status: 400, Message: "unknown verb " + verb, State: status.State}
	}

	fromStep := 0
	if verb == "resume" {
		from := -1
		if status.PausedFrom != nil {
			from = *status.PausedFrom
		}
		fromStep = from + 1
		if status.State != StatePaused {
			return DecideResult{Status: 409, Message: "nothing to resume", State: status.State}
		}
	}
	if fromStep >= len(steps) {
		return DecideResult{Status: 409, Message: "no remaining steps", State: status.State}
	}

	risk := Summarize(steps, record.Requester.Cwd).Risk
	dangerous := mode == ModeHost || risk.Creds || risk.Shell || risk.WriteOutside

	// Remote execution is deliberately stricter than a local proof: the human
	// must re-enter the shared passphrase for this single-use approval. A
	// logged-in session, a local Touch ID signature, and WebAuthn are all
	// insufficient from a remote source. Dangerous requests keep their
	// risk-specific message, but the required proof is the same passphrase.
	if in.Remote {
		if in.Ceremony != CeremonyPassphrase || !in.ProofVerified {
			if dangerous {
				message := "this request touches credentials, a shell, or paths outside the project — remote approval requires re-entering the shared passphrase"
				if mode == ModeHost {
					message = "host execution from a remote session requires re-entering the shared passphrase"
				}
				return DecideResult{Status: 403, Message: message, State: status.State}
			}
			return DecideResult{Status: 403, Message: "remote execution approval requires re-entering the shared passphrase", State: status.State}
		}
	}

	if in.AllowLocalConfirm {
		// Explicit development mode only: the checkbox is accepted, but a
		// verified Touch ID / passphrase proof still wins when present.
		if in.Ceremony != CeremonyLocalConfirm && !verifiedLocalProof(in) {
			return DecideResult{Status: 403, Message: "execution approval needs the local confirmation checkbox", State: status.State}
		}
	} else if !verifiedLocalProof(in) {
		return DecideResult{Status: 403, Message: "execution approval needs a verified Touch ID or passphrase proof", State: status.State}
	}

	narrowed := verb != "full"
	current := Snapshot(record.Requester.Cwd, stepInputs(steps), profile)
	invSha := InvocationHash(id, steps[fromStep:], mode, profile, narrowed)
	n := Nonce()
	ttl := record.TTLMinutes
	if ttl < 1 {
		ttl = 1
	}
	decision := DecisionRecord{
		ID:            id,
		Verb:          verb,
		Mode:          mode,
		RunbookSha:    record.RunbookSha,
		InvocationSha: invSha,
		Nonce:         n,
		Approver:      in.Actor,
		CreatedAt:     now,
		ExpiresAt:     now + int64(ttl)*60000,
		Note:          note,
		FromStep:      fromStep,
		Ceremony:      in.Ceremony,
		ProofVerified: in.ProofVerified,
		Narrowed:      narrowed,
		Snapshot:      current,
	}
	// Journal first: the decision entry is the write-ahead record, and its prev
	// hash is the anchor the decision file will carry. Appending before the
	// decision exists means a crash can lose the approval but never leaves a
	// runnable decision without a journal record.
	written, err := s.appendJournalWhileLocked(JournalEntry{
		Type: "decision." + verb, Actor: "human:" + in.Actor, Subject: id, Mode: record.Mode,
		Payload: map[string]any{
			"nonce":             n,
			"runbook_sha256":    record.RunbookSha,
			"invocation_sha256": invSha,
			"from_step":         fromStep,
			"narrowed":          narrowed,
			"ceremony":          in.Ceremony,
			"proof_verified":    in.ProofVerified,
			"note":              noteOrNil(note),
			"expires_at":        isoFromMs(decision.ExpiresAt),
			"approver":          in.Actor,
		},
	})
	if err != nil {
		return DecideResult{Status: 500, Message: "journal: " + err.Error(), State: status.State}
	}
	decision.JournalSeq = written.Seq - 1
	decision.JournalHash = written.Prev
	if err := writeJSONAtomic(filepath.Join(s.p.Decisions, id+"-"+n+".json"), decision); err != nil {
		return DecideResult{Status: 500, Message: err.Error(), State: status.State}
	}

	status.State = StateApproved
	status.Updated = now
	status.Drift = nil
	status.InvocationSha = invSha
	fs := fromStep
	status.Decision = &Decision{
		Verb:          verb,
		By:            in.Actor,
		At:            now,
		Note:          note,
		Expires:       decision.ExpiresAt,
		Hash:          invSha,
		Ceremony:      in.Ceremony,
		ProofVerified: in.ProofVerified,
		FromStep:      &fs,
	}
	status.Steps = approvalStepStates(status.Steps, steps, fromStep)
	_ = writeJSONAtomic(filepath.Join(s.p.Status, id+".json"), status)
	if note != "" {
		record.Thread = append(record.Thread, Message{Who: "you", At: now, Text: note})
		_ = writeJSONAtomic(filepath.Join(s.p.Requests, id+".json"), record)
	}

	return DecideResult{OK: true, Status: 303, Message: "approved · bound to " + ShortSha(invSha), State: status.State, Binding: invSha}
}

// verifiedLocalProof reports whether a decision carries a verified local
// human-presence ceremony. Both the Touch ID helper and the passphrase helper
// produce this; anything else is not a proof.
func verifiedLocalProof(in DecideInput) bool {
	return in.ProofVerified && (in.Ceremony == CeremonyTouchID || in.Ceremony == CeremonyPassphrase)
}

func blockedDecisionState(s State) bool {
	switch s {
	case StateRunning, StateApproved, StateSucceeded, StateDenied, StateExpired,
		StateCancelled, StateSuperseded, StateIndeterminate:
		return true
	}
	return false
}

func approvalStepStates(existing []StepResult, steps []StepSpec, fromStep int) []StepResult {
	byIndex := make(map[int]StepResult, len(existing))
	for _, st := range existing {
		byIndex[st.Index] = st
	}
	out := make([]StepResult, len(steps))
	for i := range steps {
		if i < fromStep {
			if st, ok := byIndex[i]; ok {
				out[i] = st
			} else {
				out[i] = StepResult{Index: i, State: StepOK}
			}
			continue
		}
		out[i] = StepResult{Index: i, State: StepPending}
	}
	return out
}

func stepInputs(steps []StepSpec) []string {
	out := make([]string, 0)
	for _, s := range steps {
		out = append(out, s.Inputs...)
	}
	return out
}

func stepArgvs(steps []StepSpec) [][]string {
	out := make([][]string, len(steps))
	for i, s := range steps {
		out[i] = s.Argv
	}
	return out
}

/* ── agent-visible state ───────────────────────────────── */

// PublicStatus is the token-scoped status an agent may see.
func (s *Store) PublicStatus(id, token string) (*PublicStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	record := s.ownedLocked(id, token)
	if record == nil {
		return nil, false
	}
	status := s.statusLocked(id)
	if status == nil {
		return nil, false
	}
	note := ""
	for i := len(record.Thread) - 1; i >= 0; i-- {
		if record.Thread[i].Who == "you" {
			note = record.Thread[i].Text
			break
		}
	}
	requested := make(map[int]bool, len(record.Steps))
	for _, sp := range record.Steps {
		requested[sp.Index] = sp.RetrieveOutput
	}
	steps := make([]PublicStep, len(status.Steps))
	for i, st := range status.Steps {
		approved := st.Retrieval != nil
		// A failed step is always eligible: its output is diagnostic. A
		// successful step is eligible only when the runbook asked for it.
		eligible := !approved &&
			(st.State == StepFailed || (st.State == StepOK && requested[st.Index]))
		steps[i] = PublicStep{
			Index:             st.Index,
			State:             st.State,
			Exit:              st.Exit,
			RetrieveRequested: requested[st.Index],
			RetrieveApproved:  approved,
			RetrieveEligible:  eligible,
		}
		// Output crosses to the agent only after the human's approval.
		if approved {
			steps[i].Tail = st.Tail
		}
	}
	ps := &PublicStatus{
		ID:         id,
		State:      status.State,
		Updated:    status.Updated,
		Note:       note,
		PausedFrom: status.PausedFrom,
		Error:      status.Error,
		Steps:      steps,
	}
	if status.Drift != nil {
		ps.Drift = status.Drift.Summary
	}
	return ps, true
}

// ApproveRetrieval lets the agent read one step's retained output. Only the UI
// calls this: an agent may ask through the runbook, but never approve. A failed
// step is always eligible (its output is diagnostic); a successful step only
// when its frozen runbook set retrieve_output. Repeating an approval is a no-op.
func (s *Store) ApproveRetrieval(id string, index int, actor string) (bool, string) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	record := s.requestLocked(id)
	status := s.statusLocked(id)
	if record == nil || status == nil {
		return false, "no such request"
	}
	var step *StepSpec
	for i := range record.Steps {
		if record.Steps[i].Index == index {
			step = &record.Steps[i]
			break
		}
	}
	if step == nil {
		return false, "no such step"
	}
	var result *StepResult
	for i := range status.Steps {
		if status.Steps[i].Index == index {
			result = &status.Steps[i]
			break
		}
	}
	if result == nil || (result.State != StepOK && result.State != StepFailed) {
		return false, "the step has no finished output yet"
	}
	if result.Retrieval != nil {
		return true, ""
	}
	if result.State != StepFailed && !step.RetrieveOutput {
		return false, "this step's runbook did not request agent retrieval"
	}
	result.Retrieval = &Retrieval{ApprovedBy: actor, ApprovedAt: nowMs()}
	status.Updated = nowMs()
	if err := writeJSONAtomic(filepath.Join(s.p.Status, id+".json"), status); err != nil {
		return false, err.Error()
	}
	_, _ = s.appendJournalWhileLocked(JournalEntry{
		Type:    "retrieval.approved",
		Actor:   "human:" + actor,
		Subject: id,
		Mode:    record.Mode,
		Payload: map[string]any{"step": index, "approver": actor},
	})
	return true, ""
}

// AddAgentMessage appends a trimmed agent message to the request thread.
func (s *Store) AddAgentMessage(id, token, text string) bool {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	record := s.ownedLocked(id, token)
	status := s.statusLocked(id)
	if record == nil || status == nil {
		return false
	}
	clean := strings.TrimSpace(text)
	if clean == "" || utf16Len(clean) > 4000 {
		return false
	}
	record.Thread = append(record.Thread, Message{Who: "agent", At: nowMs(), Text: clean})
	_ = writeJSONAtomic(filepath.Join(s.p.Requests, id+".json"), record)
	_, _ = s.appendJournalWhileLocked(JournalEntry{
		Type: "message.agent", Actor: "agent:" + record.Requester.Agent, Subject: id, Mode: record.Mode,
		Payload: map[string]any{"chars": utf16Len(clean)},
	})
	return true
}

// Cancel moves a non-terminal request to cancelled and skips its steps.
func (s *Store) Cancel(id, token string) bool {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	record := s.ownedLocked(id, token)
	status := s.statusLocked(id)
	if record == nil || status == nil {
		return false
	}
	switch status.State {
	case StateSucceeded, StateDenied, StateExpired, StateCancelled, StateFailed, StateIndeterminate:
		return false
	}
	status.State = StateCancelled
	status.Updated = nowMs()
	for i := range status.Steps {
		status.Steps[i].State = StepSkipped
	}
	_ = writeJSONAtomic(filepath.Join(s.p.Status, id+".json"), status)
	_, _ = s.appendJournalWhileLocked(JournalEntry{
		Type: "request.cancelled", Actor: "agent:" + record.Requester.Agent, Subject: id, Mode: record.Mode,
		Payload: map[string]any{},
	})
	return true
}

/* ── executor helpers ──────────────────────────────────── */

// Claim takes the single-use on-disk lease for a decision and marks it
// consumed. It returns false if the lease exists or the decision is stale.
func (s *Store) Claim(decision DecisionRecord) bool {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	lease := filepath.Join(s.p.Leases, decision.Nonce+".json")
	data, err := marshalJSON(map[string]any{
		"pid":     os.Getpid(),
		"at":      nowMs(),
		"request": decision.ID,
	})
	if err != nil {
		return false
	}
	f, err := os.OpenFile(lease, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(lease)
		return false
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(lease)
		return false
	}

	file := filepath.Join(s.p.Decisions, decision.ID+"-"+decision.Nonce+".json")
	fresh, ok := readJSON[DecisionRecord](file)
	if !ok || fresh.ConsumedAt != nil || fresh.ExpiresAt <= nowMs() {
		_ = os.Remove(lease)
		return false
	}
	consumed := nowMs()
	fresh.ConsumedAt = &consumed
	if err := writeJSONAtomic(file, fresh); err != nil {
		_ = os.Remove(lease)
		return false
	}
	return true
}

// Release removes a decision's lease.
func (s *Store) Release(decision DecisionRecord) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = os.Remove(filepath.Join(s.p.Leases, decision.Nonce+".json"))
}

// ExpireOverdue turns approved requests without a live decision into expired,
// and consumed-but-never-run approvals into indeterminate.
func (s *Store) ExpireOverdue() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	var firstErr error
	for _, status := range listJSON[StatusRecord](s.p.Status) {
		if status.State != StateApproved {
			continue
		}
		decisions := s.decisionsLocked(status.ID)
		now := nowMs()
		hasPending := false
		var consumed *DecisionRecord
		for i := range decisions {
			d := decisions[i]
			if d.ConsumedAt == nil && d.ExpiresAt > now {
				hasPending = true
				break
			}
			if d.ConsumedAt != nil && consumed == nil {
				consumed = &decisions[i]
			}
		}
		if hasPending {
			continue
		}
		if consumed != nil {
			status.State = StateIndeterminate
			status.Updated = now
			status.Error = "approval was claimed but the executor never recorded a running step; not retried automatically"
			if err := writeJSONAtomic(filepath.Join(s.p.Status, status.ID+".json"), status); err != nil && firstErr == nil {
				firstErr = err
			}
			_, _ = s.appendJournalWhileLocked(JournalEntry{
				Type: "execution.indeterminate", Actor: "gatehouse", Subject: status.ID,
				Payload: map[string]any{"reason": status.Error, "nonce": consumed.Nonce},
			})
			continue
		}
		status.State = StateExpired
		status.Updated = now
		if err := writeJSONAtomic(filepath.Join(s.p.Status, status.ID+".json"), status); err != nil && firstErr == nil {
			firstErr = err
		}
		_, _ = s.appendJournalWhileLocked(JournalEntry{
			Type: "request.expired", Actor: "gatehouse", Subject: status.ID,
			Payload: map[string]any{"reason": "approval ttl elapsed before claim"},
		})
	}
	return firstErr
}

/* ── UI view ───────────────────────────────────────────── */

// View renders one request for the UI.
func (s *Store) View(record RequestRecord) Request {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.viewWithStatusLocked(record, s.statusLocked(record.ID))
}

func (s *Store) viewLocked(record RequestRecord) Request {
	return s.viewWithStatusLocked(record, s.statusLocked(record.ID))
}

func (s *Store) viewWithStatusLocked(record RequestRecord, status *StatusRecord) Request {
	summary := Summarize(record.Steps, record.Requester.Cwd)
	results := []StepResult{}
	if status != nil {
		results = status.Steps
	}

	stepViews := make([]StepView, len(record.Steps))
	for i, sp := range record.Steps {
		var result *StepResult
		for j := range results {
			if results[j].Index == sp.Index {
				result = &results[j]
				break
			}
		}
		state := StepPending
		if result != nil {
			state = result.State
		}
		fs := make([]string, 0, len(sp.Grant.Read)+len(sp.Grant.ReadFiles)+
			len(sp.Grant.AllowFiles)+len(sp.Grant.Write)+len(sp.Grant.WriteFiles))
		fs = append(fs, sp.Grant.Read...)
		fs = append(fs, sp.Grant.ReadFiles...)
		fs = append(fs, sp.Grant.AllowFiles...)
		fs = append(fs, sp.Grant.Write...)
		fs = append(fs, sp.Grant.WriteFiles...)
		note := ""
		if sp.Shell {
			note = "shell step · flagged dangerous"
		}
		var resultView *StepResultView
		if result != nil && result.Exit != nil {
			ms := int64(0)
			if result.Ms != nil {
				ms = *result.Ms
			}
			resultView = &StepResultView{Code: *result.Exit, Ms: ms, Tail: result.Tail}
		}
		retrieveApproved := result != nil && result.Retrieval != nil
		// A failed step is always eligible: its output is diagnostic. A
		// successful step is eligible only when the runbook asked for it.
		retrieveEligible := !retrieveApproved && result != nil &&
			(result.State == StepFailed || (result.State == StepOK && sp.RetrieveOutput))
		// A running step has no result yet, but the executor keeps its rolling
		// tail in the status record. Expose that tail only on the human view.
		live := ""
		if result != nil && result.State == StepRunning {
			live = result.Tail
		}
		stepView := StepView{
			Index:             sp.Index,
			Title:             sp.Name,
			Argv:              sp.Argv,
			Cwd:               sp.Cwd,
			Timeout:           sp.TimeoutS,
			Grant:             Grant{FS: fs, Net: sp.Grant.Network, Sockets: sp.Grant.Sockets},
			Checkpoint:        sp.Checkpoint,
			Note:              note,
			State:             state,
			Shell:             sp.Shell,
			Live:              live,
			Result:            resultView,
			RetrieveRequested: sp.RetrieveOutput,
			RetrieveApproved:  retrieveApproved,
			RetrieveEligible:  retrieveEligible,
		}
		if retrieveApproved {
			stepView.RetrievedBy = result.Retrieval.ApprovedBy
			stepView.RetrievedAt = result.Retrieval.ApprovedAt
		}
		stepViews[i] = stepView
	}

	view := Request{
		ID:            record.ID,
		Mode:          record.Mode,
		ModeReason:    record.ModeReason,
		State:         StateNeedsYou,
		Created:       record.Created,
		Updated:       record.Created,
		Agent:         record.Requester.Agent,
		Pane:          record.Requester.Pane,
		Workspace:     record.Requester.Workspace,
		Session:       record.Requester.Session,
		Host:          record.Requester.Host,
		Cwd:           record.Requester.Cwd,
		CapSha:        record.Requester.CapSha,
		Summary:       record.Summary,
		Rationale:     record.Rationale,
		Trigger:       record.Trigger,
		Steps:         stepViews,
		Union:         summary.Union,
		Preconditions: record.Preconditions,
		Thread:        record.Thread,
		TTLMinutes:    record.TTLMinutes,
		Risk:          summary.Risk,
		Parent:        record.Parent,
	}
	if status != nil {
		view.State = status.State
		view.Updated = status.Updated
		view.Drift = status.Drift
		view.Decision = status.Decision
		view.NonoSession = status.NonoSession
	}
	if view.Thread == nil {
		view.Thread = []Message{}
	}
	return view
}

// dirStamp fingerprints a state directory cheaply. Store writes replace files
// atomically with rename, which updates the directory mtime and size.
func dirStamp(dir string) string {
	info, err := os.Stat(dir)
	if err != nil {
		return "error:" + err.Error()
	}
	return fmt.Sprintf("%d:%d", info.ModTime().UnixNano(), info.Size())
}

func loadRequestCache(dir string, prev map[string]cachedRequestFile) map[string]cachedRequestFile {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return map[string]cachedRequestFile{}
	}
	out := make(map[string]cachedRequestFile, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		size, mod := info.Size(), info.ModTime().UnixNano()
		if old, ok := prev[name]; ok && old.size == size && old.mod == mod {
			out[name] = old
			continue
		}
		if rec, ok := readJSON[RequestRecord](filepath.Join(dir, name)); ok {
			out[name] = cachedRequestFile{size: size, mod: mod, rec: rec}
		}
	}
	return out
}

func loadStatusCache(dir string, prev map[string]cachedStatusFile) map[string]cachedStatusFile {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return map[string]cachedStatusFile{}
	}
	out := make(map[string]cachedStatusFile, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		size, mod := info.Size(), info.ModTime().UnixNano()
		if old, ok := prev[name]; ok && old.size == size && old.mod == mod {
			out[name] = old
			continue
		}
		if st, ok := readJSON[StatusRecord](filepath.Join(dir, name)); ok {
			out[name] = cachedStatusFile{size: size, mod: mod, st: st}
		}
	}
	return out
}

func cloneRequestView(v Request) Request {
	v.Steps = append([]StepView(nil), v.Steps...)
	for i := range v.Steps {
		if v.Steps[i].Result != nil {
			res := *v.Steps[i].Result
			v.Steps[i].Result = &res
		}
	}
	v.Thread = append([]Message(nil), v.Thread...)
	if v.Union.FSRead != nil {
		v.Union.FSRead = append([]string(nil), v.Union.FSRead...)
	}
	if v.Union.FSWrite != nil {
		v.Union.FSWrite = append([]string(nil), v.Union.FSWrite...)
	}
	if v.Union.Sockets != nil {
		v.Union.Sockets = append([]string(nil), v.Union.Sockets...)
	}
	if v.Union.Domains != nil {
		v.Union.Domains = append([]string(nil), v.Union.Domains...)
	}
	if v.Union.Creds != nil {
		v.Union.Creds = append([]string(nil), v.Union.Creds...)
	}
	if v.Preconditions.Files != nil {
		v.Preconditions.Files = append([]PreconditionFile(nil), v.Preconditions.Files...)
	}
	if v.Drift != nil {
		d := *v.Drift
		v.Drift = &d
	}
	if v.Decision != nil {
		d := *v.Decision
		v.Decision = &d
	}
	return v
}

func cloneRequestViews(in []Request) []Request {
	out := make([]Request, len(in))
	for i := range in {
		out[i] = cloneRequestView(in[i])
	}
	return out
}

// Views returns all non-superseded requests, newest first. Results are cached
// until any request or status file changes on disk.
func (s *Store) Views() []Request {
	start := time.Now()
	hit := false
	count := 0
	defer func() {
		TraceDuration(fmt.Sprintf("store.views hit=%t count=%d", hit, count), start)
	}()

	s.viewMu.Lock()
	defer s.viewMu.Unlock()

	s.mu.RLock()
	defer s.mu.RUnlock()
	reqStamp := dirStamp(s.p.Requests)
	statusStamp := dirStamp(s.p.Status)
	if s.viewCache != nil && s.viewCache.reqStamp == reqStamp && s.viewCache.statusStamp == statusStamp {
		hit = true
		count = len(s.viewCache.views)
		return cloneRequestViews(s.viewCache.views)
	}

	prev := s.viewCache
	var requests map[string]cachedRequestFile
	if prev != nil {
		requests = prev.requests
	}
	if prev == nil || prev.reqStamp != reqStamp {
		var prevReqs map[string]cachedRequestFile
		if prev != nil {
			prevReqs = prev.requests
		}
		requests = loadRequestCache(s.p.Requests, prevReqs)
	}
	var statuses map[string]cachedStatusFile
	if prev != nil {
		statuses = prev.statuses
	}
	if prev == nil || prev.statusStamp != statusStamp {
		var prevStats map[string]cachedStatusFile
		if prev != nil {
			prevStats = prev.statuses
		}
		statuses = loadStatusCache(s.p.Status, prevStats)
	}

	names := make([]string, 0, len(requests))
	for name := range requests {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]Request, 0, len(requests))
	for _, name := range names {
		rec := requests[name].rec
		var st *StatusRecord
		if entry, ok := statuses[rec.ID+".json"]; ok {
			v := entry.st
			st = &v
		}
		if st != nil && st.State == StateSuperseded {
			continue
		}
		out = append(out, s.viewWithStatusLocked(rec, st))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	s.viewCache = &viewsCacheEntry{
		reqStamp:    reqStamp,
		statusStamp: statusStamp,
		views:       cloneRequestViews(out),
		requests:    requests,
		statuses:    statuses,
	}
	count = len(out)
	return out
}

/* ── test/demo helpers ─────────────────────────────────── */

// AppendSyntheticRequest writes a prebuilt request and status.
func (s *Store) AppendSyntheticRequest(record RequestRecord, status StatusRecord) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeJSONAtomic(filepath.Join(s.p.Requests, record.ID+".json"), record); err != nil {
		return err
	}
	return writeJSONAtomic(filepath.Join(s.p.Status, status.ID+".json"), status)
}

// Compare is the method form of ComparePreconditions.
func (s *Store) Compare(a, b PreconditionSnapshot) string {
	return ComparePreconditions(a, b)
}

// ComparePreconditions returns a human summary of the first difference, or "".
// It matches Store.compare in the TypeScript store (dirtiness is not compared).
func ComparePreconditions(a, b PreconditionSnapshot) string {
	if !ptrStringEq(a.Head, b.Head) {
		return "git HEAD moved: " + ShortSha(ptrStringOr(a.Head, "none")) + " → " + ShortSha(ptrStringOr(b.Head, "none"))
	}
	if !ptrStringEq(a.Branch, b.Branch) {
		return "branch changed: " + ptrStringOr(a.Branch, "none") + " → " + ptrStringOr(b.Branch, "none")
	}
	if !ptrStringEq(a.ProfileSha, b.ProfileSha) {
		return "nono profile changed since approval"
	}
	for _, f := range a.Files {
		found := false
		for _, now := range b.Files {
			if now.Path == f.Path {
				found = now.Sha == f.Sha
				break
			}
		}
		if !found {
			return "input changed: " + f.Path
		}
	}
	return ""
}

/* ── snapshots and files ───────────────────────────────── */

// Sha256File returns the file's sha, or "missing".
func Sha256File(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "missing"
	}
	return Sha256Bytes(raw)
}

// ProfileSha returns the sha of the installed nono profile, if found.
func ProfileSha(profile string) (string, bool) {
	for _, ext := range []string{".json", ".yaml", ".yml"} {
		p := filepath.Join(Home, ".config", "nono", "profiles", profile+ext)
		if _, err := os.Stat(p); err == nil {
			return Sha256File(p), true
		}
	}
	return "", false
}

// Snapshot observes git and file preconditions.
func Snapshot(cwd string, inputs []string, profile string) PreconditionSnapshot {
	snap := PreconditionSnapshot{Files: make([]PreconditionFile, 0, len(inputs))}
	if head, ok := gitOutput(cwd, "rev-parse", "HEAD"); ok {
		snap.Head = &head
	}
	if branch, ok := gitOutput(cwd, "rev-parse", "--abbrev-ref", "HEAD"); ok {
		snap.Branch = &branch
	}
	if porcelain, ok := gitOutput(cwd, "status", "--porcelain"); ok {
		dirty := len(porcelain) > 0
		snap.Dirty = &dirty
	}
	if sha, ok := ProfileSha(profile); ok {
		snap.ProfileSha = &sha
	}
	for _, p := range inputs {
		snap.Files = append(snap.Files, PreconditionFile{Path: p, Sha: Sha256File(p)})
	}
	return snap
}

func gitOutput(cwd string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	full := append([]string{"-C", cwd}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

/* ── low-level helpers ─────────────────────────────────── */

func readJSON[T any](file string) (T, bool) {
	var out T
	raw, err := os.ReadFile(file)
	if err != nil {
		return out, false
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, false
	}
	return out, true
}

func listJSON[T any](dir string) []T {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []T{}
	}
	out := make([]T, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if v, ok := readJSON[T](filepath.Join(dir, e.Name())); ok {
			out = append(out, v)
		}
	}
	return out
}

func writeJSONAtomic(file string, value any) error {
	raw, err := marshalJSONIndent(value)
	if err != nil {
		return err
	}
	return writeFileAtomic(file, raw)
}

func writeFileAtomic(file string, raw []byte) error {
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.%s.tmp", file, os.Getpid(), Nonce()[:8])
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDir(dir)
	return nil
}

// writeFileSync writes a single content-addressed file and fsyncs it.
func writeFileSync(file string, raw []byte) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}

func nowMs() int64 { return time.Now().UnixMilli() }

func nowISO() string { return isoFromMs(nowMs()) }

func isoFromMs(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

func noteOrNil(note string) any {
	if note == "" {
		return nil
	}
	return note
}

func ptrStringEq(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func ptrStringOr(p *string, def string) string {
	if p == nil {
		return def
	}
	return *p
}
