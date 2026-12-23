// Package core holds the shared shapes, runbook handling, journal, and the
// on-disk Store used by the UI, executor, and CLI. Its behavior is a faithful
// port of the TypeScript reference under src/.
package core

import (
	"strconv"
	"time"
)

/* ── primitives ────────────────────────────────────────── */

// ExecMode selects how a step is executed.
type ExecMode string

const (
	ModeSandboxed ExecMode = "sandboxed"
	ModeHost      ExecMode = "host"
)

// State is the lifecycle state of a request.
type State string

const (
	StateNeedsYou      State = "needs_you"
	StateNeedsInfo     State = "needs_info"
	StateApproved      State = "approved"
	StateRunning       State = "running"
	StatePaused        State = "paused"
	StateDrifted       State = "drifted"
	StateSucceeded     State = "succeeded"
	StateFailed        State = "failed"
	StateIndeterminate State = "indeterminate"
	StateDenied        State = "denied"
	StateExpired       State = "expired"
	StateCancelled     State = "cancelled"
	StateSuperseded    State = "superseded"
)

// StepState is the per-step execution state.
type StepState string

const (
	StepPending StepState = "pending"
	StepOK      StepState = "ok"
	StepFailed  StepState = "failed"
	StepRunning StepState = "running"
	StepSkipped StepState = "skipped"
)

// Ceremony is how a human confirmed a decision.
type Ceremony string

const (
	CeremonyClick        Ceremony = "click"
	CeremonyLocalConfirm Ceremony = "local-confirm"
	CeremonyTouchID      Ceremony = "touch-id"
	CeremonyPassphrase   Ceremony = "passphrase"
)

// Exit codes shared with the CLI.
const (
	ExitOK            = 0
	ExitDenied        = 10
	ExitExpired       = 11
	ExitNeedsInfo     = 12
	ExitDrifted       = 13
	ExitPending       = 14
	ExitFailed        = 20
	ExitIndeterminate = 21
	ExitInvalid       = 30
	ExitRateLimited   = 31
	ExitNotPermitted  = 32
	ExitUnavailable   = 33
)

/* ── request shapes ────────────────────────────────────── */

// Trigger describes why a request exists.
type Trigger struct {
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Rule   string `json:"rule,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Grant is the UI-facing union of paths, domains, and sockets for one step.
type Grant struct {
	FS      []string `json:"fs"`
	Net     []string `json:"net"`
	Sockets []string `json:"sockets"`
}

// GrantSpec is the normalized per-step grant.
//
// Read/Write are directories and render to nono's --read/--write. The *_files
// lists are single files and render to --read-file/--allow-file/--write-file;
// nono rejects a file passed to the directory flags.
type GrantSpec struct {
	Read       []string `json:"read"`
	ReadFiles  []string `json:"read_files"`
	AllowFiles []string `json:"allow_files"`
	Write      []string `json:"write"`
	WriteFiles []string `json:"write_files"`
	Network    []string `json:"network"`
	Sockets    []string `json:"sockets"`
}

// Expect is a step's success expectation.
type Expect struct {
	Exit           *int    `json:"exit,omitempty"`
	StdoutContains *string `json:"stdout_contains,omitempty"`
}

// StepSpec is a normalized, frozen step.
type StepSpec struct {
	Index      int               `json:"index"`
	Name       string            `json:"name"`
	Argv       []string          `json:"argv"`
	Shell      bool              `json:"shell"`
	Cwd        string            `json:"cwd,omitempty"`
	TimeoutS   int               `json:"timeout_s"`
	Env        map[string]string `json:"env,omitempty"`
	Grant      GrantSpec         `json:"grant"`
	Checkpoint bool              `json:"checkpoint"`
	// RetrieveOutput asks the human to share this step's output with the agent.
	// It is a request, not a grant: the human still approves each step. A
	// failed step needs no request; its output is always eligible on approval.
	RetrieveOutput bool     `json:"retrieve_output,omitempty"`
	Expect         Expect   `json:"expect"`
	Inputs         []string `json:"inputs"`
	// ArgRefs/EnvRefs are typed bindings to declared non-password inputs. The
	// argv/env slots hold review placeholders until materialized with human
	// values; password inputs are never bound here.
	ArgRefs []InputRef        `json:"argRefs,omitempty"`
	EnvRefs map[string]string `json:"envRefs,omitempty"`
	// SecretBindings declare where a bound password input is delivered. Only
	// the input name and channel are stored; the value lives in the vault.
	SecretBindings []SecretBinding `json:"secretBindings,omitempty"`
}

// SecretBearing reports whether this step receives any password input.
func (s StepSpec) SecretBearing() bool { return len(s.SecretBindings) > 0 }

// PreconditionFile records the approved sha of a declared input.
type PreconditionFile struct {
	Path string `json:"path"`
	Sha  string `json:"sha"`
}

// Preconditions is the pre-approval snapshot attached to a request.
type Preconditions struct {
	Head       *string            `json:"head,omitempty"`
	Branch     *string            `json:"branch,omitempty"`
	Dirty      *bool              `json:"dirty,omitempty"`
	ProfileSha *string            `json:"profileSha,omitempty"`
	Files      []PreconditionFile `json:"files"`
}

// PreconditionSnapshot is the observed state captured at approval and checked
// before every step.
type PreconditionSnapshot struct {
	Head       *string            `json:"head,omitempty"`
	Branch     *string            `json:"branch,omitempty"`
	Dirty      *bool              `json:"dirty,omitempty"`
	ProfileSha *string            `json:"profileSha,omitempty"`
	Files      []PreconditionFile `json:"files"`
}

// Drift explains why a request stopped: the approved and observed HEAD.
type Drift struct {
	HeadWas string `json:"headWas"`
	HeadNow string `json:"headNow"`
	Summary string `json:"summary"`
}

// Message is a thread entry.
type Message struct {
	Who  string `json:"who"`
	At   int64  `json:"at"`
	Text string `json:"text"`
}

// Decision is the inline approval summary shown on a request.
type Decision struct {
	Verb          string   `json:"verb"`
	By            string   `json:"by"`
	At            int64    `json:"at"`
	Note          string   `json:"note,omitempty"`
	Expires       int64    `json:"expires"`
	Hash          string   `json:"hash"`
	Ceremony      Ceremony `json:"ceremony"`
	ProofVerified bool     `json:"proofVerified,omitempty"`
	FromStep      *int     `json:"fromStep,omitempty"`
}

// Union is the deduplicated set of everything a runbook touches.
type Union struct {
	FSRead  []string `json:"fsRead"`
	FSWrite []string `json:"fsWrite"`
	Sockets []string `json:"sockets"`
	Domains []string `json:"domains"`
	Creds   []string `json:"creds"`
}

// Risk is the summary of dangerous properties.
type Risk struct {
	Network      bool `json:"network"`
	Creds        bool `json:"creds"`
	Shell        bool `json:"shell"`
	WriteOutside bool `json:"writeOutside"`
	Checkpoints  int  `json:"checkpoints"`
}

// Summary is the UI-facing union and risk of a runbook.
type Summary struct {
	Union Union `json:"union"`
	Risk  Risk  `json:"risk"`
}

// StepView is the UI-facing step.
type StepView struct {
	Index      int       `json:"index"`
	Title      string    `json:"title"`
	Argv       []string  `json:"argv"`
	Cwd        string    `json:"cwd,omitempty"`
	Timeout    int       `json:"timeout"`
	Grant      Grant     `json:"grant"`
	Checkpoint bool      `json:"checkpoint"`
	Note       string    `json:"note,omitempty"`
	State      StepState `json:"state"`
	// Shell is the declared `shell: true` flag, carried through so the review
	// page can tell a script body from an argv step without re-reading the
	// runbook document.
	Shell bool `json:"shell"`
	// ArgvSegments classifies argv words for the chip row. Presentation-only.
	ArgvSegments []ScriptSegment `json:"-"`
	// Script is presentation-only data built by the UI for a declared shell
	// step. It is never serialized, hashed, or part of any decision.
	Script *ScriptView `json:"-"`
	// Live is the human-only rolling output of a step that is still running.
	// It is never part of PublicStatus; the agent sees output only after the
	// human approves retrieval.
	Live              string          `json:"live,omitempty"`
	Result            *StepResultView `json:"result,omitempty"`
	RetrieveRequested bool            `json:"retrieveRequested,omitempty"`
	RetrieveApproved  bool            `json:"retrieveApproved,omitempty"`
	RetrieveEligible  bool            `json:"retrieveEligible,omitempty"`
	RetrievedBy       string          `json:"retrievedBy,omitempty"`
	RetrievedAt       int64           `json:"retrievedAt,omitempty"`
	// SecretBearing marks a step that receives a password input. Its output is
	// never persisted or eligible for agent retrieval.
	SecretBearing  bool            `json:"secretBearing,omitempty"`
	SecretBindings []SecretBinding `json:"secretBindings,omitempty"`
}

// ScriptView is the request page's rendering of a declared shell body. It is
// derived from the frozen argv, never stored, and never influences approval:
// the human still reviews the whole body, and the highlighting only points at
// what the UI could classify.
type ScriptView struct {
	Interpreter string          // argv[0], e.g. "/bin/sh"
	Body        string          // argv[2], exactly as it will run
	Segments    []ScriptSegment // concatenates to Body
	Gutter      string          // "1\n2\n…" for the line-number column
	Facts       ScriptFacts
	ParseError  string // non-empty when the highlighter stopped early
	Truncated   bool   // body was too large to parse; shown plain

	// Formatted is a display-only reformatting of Body. It is never executed,
	// hashed, or part of a decision; the raw pane remains the exact argv bytes.
	// Empty when parsing failed, the formatter was skipped, or formatting did
	// not change anything.
	Formatted         string
	FormattedSegments []ScriptSegment // concatenates to Formatted
	FormattedGutter   string          // "1\n2\n…" for the formatted pane
	Formatter         string          // short label for the formatter used
}

// ScriptSegment is a run of body bytes sharing one highlight class.
type ScriptSegment struct {
	Text  string
	Class string
}

// ScriptFacts is what the highlighter could and could not classify. It is a
// reading aid, not a risk verdict.
type ScriptFacts struct {
	Commands      []string
	Writes        []string
	Substitutions int
	HasEval       bool
	HasSource     bool
	DownloadExec  bool
}

// StepResultView is the UI-facing result of one step.
type StepResultView struct {
	Code int    `json:"code"`
	Ms   int64  `json:"ms"`
	Tail string `json:"tail,omitempty"`
}

// Request is the server-rendered view of a request.
type Request struct {
	ID            string        `json:"id"`
	Mode          ExecMode      `json:"mode"`
	ModeReason    string        `json:"modeReason,omitempty"`
	State         State         `json:"state"`
	Created       int64         `json:"created"`
	Updated       int64         `json:"updated"`
	Agent         string        `json:"agent"`
	Pane          string        `json:"pane"`
	Workspace     string        `json:"workspace"`
	Session       string        `json:"session"`
	Host          string        `json:"host"`
	Cwd           string        `json:"cwd"`
	CapSha        string        `json:"capSha"`
	Summary       string        `json:"summary"`
	Rationale     string        `json:"rationale"`
	Trigger       Trigger       `json:"trigger"`
	Steps         []StepView    `json:"steps"`
	Union         Union         `json:"union"`
	Preconditions Preconditions `json:"preconditions"`
	Drift         *Drift        `json:"drift,omitempty"`
	Thread        []Message     `json:"thread"`
	Decision      *Decision     `json:"decision,omitempty"`
	NonoSession   string        `json:"nonoSession,omitempty"`
	TTLMinutes    int           `json:"ttlMinutes"`
	Risk          Risk          `json:"risk"`
	Parent        string        `json:"parent,omitempty"`

	// Typed inputs for review and human editing. Values are non-secret typed
	// inputs; password input values never appear here, only metadata and the
	// currently selected entry ids.
	Inputs         []InputSpec       `json:"inputs,omitempty"`
	InputValues    map[string]string `json:"inputValues,omitempty"`
	SecretBindings map[string]string `json:"secretBindings,omitempty"`
	InputRevision  int               `json:"inputRevision,omitempty"`
}

/* ── on-disk records ───────────────────────────────────── */

// Provenance identifies the requesting agent and its environment.
type Provenance struct {
	Agent     string `json:"agent"`
	Pane      string `json:"pane"`
	Workspace string `json:"workspace"`
	Session   string `json:"session"`
	Host      string `json:"host"`
	Cwd       string `json:"cwd"`
	CapSha    string `json:"capSha"`
	UID       int    `json:"uid"`
}

// RequestRecord is the immutable request document on disk.
type RequestRecord struct {
	ID            string        `json:"id"`
	Created       int64         `json:"created"`
	Source        string        `json:"source"`
	Trigger       Trigger       `json:"trigger"`
	Requester     Provenance    `json:"requester"`
	Summary       string        `json:"summary"`
	Rationale     string        `json:"rationale"`
	Mode          ExecMode      `json:"mode"`
	ModeReason    string        `json:"modeReason,omitempty"`
	Profile       string        `json:"profile"`
	RunbookSha    string        `json:"runbookSha"`
	Steps         []StepSpec    `json:"steps"`
	Preconditions Preconditions `json:"preconditions"`
	TTLMinutes    int           `json:"ttlMinutes"`
	Thread        []Message     `json:"thread"`
	Parent        string        `json:"parent,omitempty"`

	// Declared typed inputs, materialized human values for non-password inputs,
	// and password-input -> pending secret entry bindings. No password value
	// is ever stored here.
	Inputs         []InputSpec       `json:"inputs,omitempty"`
	InputValues    map[string]string `json:"inputValues,omitempty"`
	SecretBindings map[string]string `json:"secretBindings,omitempty"`
	InputRevision  int               `json:"inputRevision,omitempty"`
}

// Retrieval records the human's approval to share one step's output with the
// agent. Nil means the agent gets no output for that step.
type Retrieval struct {
	ApprovedBy string `json:"approvedBy,omitempty"`
	ApprovedAt int64  `json:"approvedAt"`
}

// StepResult is the executor's record for one step.
type StepResult struct {
	Index     int        `json:"index"`
	State     StepState  `json:"state"`
	Exit      *int       `json:"exit,omitempty"`
	Ms        *int64     `json:"ms,omitempty"`
	Tail      string     `json:"tail,omitempty"`
	Output    string     `json:"output,omitempty"`
	Retrieval *Retrieval `json:"retrieval,omitempty"`
}

// StatusRecord is the mutable execution status on disk.
type StatusRecord struct {
	ID            string       `json:"id"`
	State         State        `json:"state"`
	Updated       int64        `json:"updated"`
	Decision      *Decision    `json:"decision,omitempty"`
	NonoSession   string       `json:"nonoSession,omitempty"`
	CurrentStep   *int         `json:"currentStep,omitempty"`
	PausedFrom    *int         `json:"pausedFrom,omitempty"`
	LeaseUntil    *int64       `json:"leaseUntil,omitempty"`
	InvocationSha string       `json:"invocationSha,omitempty"`
	Error         string       `json:"error,omitempty"`
	Drift         *Drift       `json:"drift,omitempty"`
	Steps         []StepResult `json:"steps"`
}

// DecisionRecord is the persisted, single-use approval.
type DecisionRecord struct {
	ID            string               `json:"id"`
	Verb          string               `json:"verb"`
	Mode          ExecMode             `json:"mode"`
	RunbookSha    string               `json:"runbookSha"`
	InvocationSha string               `json:"invocationSha"`
	Nonce         string               `json:"nonce"`
	Approver      string               `json:"approver"`
	CreatedAt     int64                `json:"createdAt"`
	ExpiresAt     int64                `json:"expiresAt"`
	Note          string               `json:"note,omitempty"`
	FromStep      int                  `json:"fromStep"`
	Ceremony      Ceremony             `json:"ceremony"`
	ProofVerified bool                 `json:"proofVerified,omitempty"`
	Narrowed      bool                 `json:"narrowed"`
	Snapshot      PreconditionSnapshot `json:"snapshot"`
	// InputRevision/InputValues/SecretBindings are the exact typed input
	// revision and password -> reserved entry bindings this approval binds.
	// No password value or plaintext-derived identifier is stored.
	InputRevision  int               `json:"inputRevision,omitempty"`
	InputValues    map[string]string `json:"inputValues,omitempty"`
	SecretBindings map[string]string `json:"secretBindings,omitempty"`
	ConsumedAt     *int64            `json:"consumedAt,omitempty"`
	// JournalSeq/JournalHash anchor this approval to the journal head at the
	// moment it was written. The decision's own journal entry follows at
	// JournalSeq+1 with prev == JournalHash.
	JournalSeq  int64  `json:"journalSeq,omitempty"`
	JournalHash string `json:"journalHash,omitempty"`
}

// FrozenRunbook is the re-parsed, verified runbook for a request.
type FrozenRunbook struct {
	Steps          []StepSpec
	Mode           ExecMode
	Profile        string
	Inputs         []InputSpec
	InputValues    map[string]string
	SecretBindings map[string]string
	InputRevision  int
	// Unresolved lists declared non-password inputs without a value yet; a
	// decision cannot be approved while it is non-empty.
	Unresolved []string
}

/* ── agent-visible views ───────────────────────────────── */

// PublicStep is the agent-safe step status. Tail is present only after the
// human approved agent retrieval for that step: a failed step always qualifies
// for approval, a successful step only when its runbook asked for retrieval.
type PublicStep struct {
	Index             int       `json:"index"`
	State             StepState `json:"state"`
	Exit              *int      `json:"exit,omitempty"`
	RetrieveRequested bool      `json:"retrieveRequested,omitempty"`
	RetrieveApproved  bool      `json:"retrieveApproved,omitempty"`
	// RetrieveEligible is true while the human could still approve retrieval
	// and has not: the step finished and is either failed or asked for it.
	RetrieveEligible bool   `json:"retrieveEligible,omitempty"`
	Tail             string `json:"tail,omitempty"`
	SecretBearing    bool   `json:"secretBearing,omitempty"`
}

// PublicInput tells an agent whether a declared input is ready, missing,
// reserved, or unavailable. It never carries a value or a secret entry id.
type PublicInput struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Label  string `json:"label"`
	Status string `json:"status"`
}

// PublicStatus is the token-scoped status returned to an agent.
type PublicStatus struct {
	ID         string        `json:"id"`
	State      State         `json:"state"`
	Updated    int64         `json:"updated"`
	Note       string        `json:"note,omitempty"`
	PausedFrom *int          `json:"pausedFrom,omitempty"`
	Error      string        `json:"error,omitempty"`
	Drift      string        `json:"drift,omitempty"`
	Steps      []PublicStep  `json:"steps"`
	Inputs     []PublicInput `json:"inputs,omitempty"`
}

/* ── helpers ───────────────────────────────────────────── */

// Terminal reports whether a state is final and will not change again.
func Terminal(s State) bool {
	switch s {
	case StateSucceeded, StateFailed, StateIndeterminate, StateDenied,
		StateExpired, StateCancelled, StateSuperseded:
		return true
	}
	return false
}

// IsOpen reports whether a request still needs human or agent attention.
func IsOpen(s State) bool {
	switch s {
	case StateNeedsYou, StateNeedsInfo, StateDrifted, StatePaused:
		return true
	}
	return false
}

// ExitFor maps a state to the CLI exit code (matching store.exitFor).
func ExitFor(s State) int {
	switch s {
	case StateSucceeded:
		return ExitOK
	case StateDenied, StateCancelled:
		return ExitDenied
	case StateExpired:
		return ExitExpired
	case StateNeedsInfo:
		return ExitNeedsInfo
	case StateDrifted:
		return ExitDrifted
	case StateFailed:
		return ExitFailed
	case StateIndeterminate:
		return ExitIndeterminate
	default:
		return ExitPending
	}
}

// ExitForState is the model.ts variant, where cancelled falls through to
// pending. Prefer ExitFor for CLI parity.
func ExitForState(s State) int {
	switch s {
	case StateSucceeded:
		return ExitOK
	case StateDenied:
		return ExitDenied
	case StateExpired:
		return ExitExpired
	case StateNeedsInfo:
		return ExitNeedsInfo
	case StateDrifted:
		return ExitDrifted
	case StateFailed:
		return ExitFailed
	case StateIndeterminate:
		return ExitIndeterminate
	default:
		return ExitPending
	}
}

// DriftFrom builds a Drift, using an em dash for unknown hashes.
func DriftFrom(summary, was, now string) Drift {
	if was == "" {
		was = "—"
	}
	if now == "" {
		now = "—"
	}
	return Drift{HeadWas: was, HeadNow: now, Summary: summary}
}

// NewMessage builds a thread message.
func NewMessage(who, text string, at int64) Message {
	return Message{Who: who, At: at, Text: text}
}

// Counts is the dashboard summary of request states.
type Counts struct {
	NeedsYou  int `json:"needs_you"`
	NeedsInfo int `json:"needs_info"`
	Running   int `json:"running"`
	Drifted   int `json:"drifted"`
	Done      int `json:"done"`
}

// CountsOf computes the same dashboard counts as model.ts.
func CountsOf(requests []Request) Counts {
	var c Counts
	for _, r := range requests {
		switch r.State {
		case StateNeedsYou:
			c.NeedsYou++
		case StateNeedsInfo:
			c.NeedsInfo++
		case StateRunning, StateApproved:
			c.Running++
		case StateDrifted:
			c.Drifted++
		case StateSucceeded, StateFailed, StateDenied, StateExpired,
			StateCancelled, StateIndeterminate:
			c.Done++
		}
	}
	return c
}

// Ago renders a coarse relative time ("just now", "5m ago", "2h ago").
func Ago(ms int64) string {
	d := time.Now().UnixMilli() - ms
	if d < 0 {
		d = 0
	}
	m := (d + 30000) / 60000 // Math.round(d / 60_000)
	if m < 1 {
		return "just now"
	}
	if m < 60 {
		return strconv.FormatInt(m, 10) + "m ago"
	}
	h := (m + 30) / 60
	if h < 24 {
		return strconv.FormatInt(h, 10) + "h ago"
	}
	return strconv.FormatInt((h+12)/24, 10) + "d ago"
}

// Clock renders local HH:MM, matching toLocaleTimeString("en-GB").
func Clock(ms int64) string {
	return time.UnixMilli(ms).Format("15:04")
}

// Stamp renders the UTC "YYYY-MM-DD HH:MM:SSZ" form used in views.
func Stamp(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02 15:04:05Z")
}
