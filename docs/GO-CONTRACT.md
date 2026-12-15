# gatehouse core API contract

Status: implemented (`gatehouse/internal/core`).

Package: `gatehouse/internal/core` (module `gatehouse`, Go 1.24).
Dependencies: standard library + `gopkg.in/yaml.v3 v3.0.1` (vendored).

`internal/core` owns the shared model and on-disk state for the Go program: it
provides the records, paths, canonical hashing, runbook normalization, the
Store, and the journal. All timestamps are Unix milliseconds unless a field says
otherwise. JSON field names in the records are part of the contract.

This document is the compile contract for `internal/ui`, `internal/executor`,
`internal/cli`, and `internal/client`. If a symbol is not listed here, do not
depend on it.

## Package globals and paths

```go
var Home    string // os.UserHomeDir, resolved at startup
var Root    string // GATEHOUSE_STATE or ~/.local/state/gatehouse
var Socket  string // GATEHOUSE_SOCKET or <Root>/ui.sock
var Profile string // GATEHOUSE_PROFILE or "default"

func DirsFor(root string) Paths
func DefaultPaths() Paths
func Mkdirs(p Paths) error  // all state dirs, mode 0700
func Ensure() error         // Mkdirs(DefaultPaths())
func Expand(p, base string) string // ~ expansion + resolve; empty base = Home
func HomeShort(p string) string    // "~/..." for home-prefixed paths
```

`Paths` fields: `Root, Requests, Runbooks, Status, Decisions, Leases, Outputs,
Drafts, Tokens, Denials, AgentTokens, Journal, Passkey, TouchKey,
Passphrase, SetupCode, Counter, Socket`. `Passphrase` is `<root>/passphrase.json`
(the same value as `passphrase.Path(root)`).
`Drafts` is `<root>/profile-drafts`; `AgentTokens` is `<root>/agent-tokens`
(created by `Mkdirs` with mode `0700`; the CLI writes token files inside it).

## Model types

```go
type ExecMode string   // ModeSandboxed "sandboxed", ModeHost "host"
type State string      // StateNeedsYou, StateNeedsInfo, StateApproved,
                       // StateRunning, StatePaused, StateDrifted, StateSucceeded,
                       // StateFailed, StateIndeterminate, StateDenied,
                       // StateExpired, StateCancelled, StateSuperseded
type StepState string   // StepPending, StepOK, StepFailed, StepRunning, StepSkipped
type Ceremony string    // CeremonyClick, CeremonyLocalConfirm, CeremonyTouchID,
                        // CeremonyPassphrase
```

Exit codes:

```go
const (
    ExitOK = 0; ExitDenied = 10; ExitExpired = 11; ExitNeedsInfo = 12
    ExitDrifted = 13; ExitPending = 14; ExitFailed = 20
    ExitIndeterminate = 21; ExitInvalid = 30; ExitRateLimited = 31
    ExitNotPermitted = 32; ExitUnavailable = 33
)
func ExitFor(s State) int       // store.ts exitFor: cancelled -> denied
func ExitForState(s State) int  // model.ts exitForState: cancelled -> pending
func Terminal(s State) bool
func IsOpen(s State) bool
```

Records and views (JSON tags are part of the contract):

- `Trigger{Kind, Label, Rule, Detail}`
- `GrantSpec{Read, Write, Network, Sockets}`; UI `Grant{FS, Net, Sockets}`
- `Expect{Exit *int, StdoutContains *string}`
- `StepSpec{Index, Name, Argv, Shell, Cwd, TimeoutS, Env, Grant, Checkpoint,
  Expect, Inputs}`
- `PreconditionFile{Path, Sha}`
- `Preconditions` / `PreconditionSnapshot{Head, Branch, Dirty, ProfileSha,
  Files}` (optional fields are pointers)
- `Drift{HeadWas, HeadNow, Summary}`
- `Message{Who, At, Text}`
- `Decision{Verb, By, At, Note, Expires, Hash, Ceremony, ProofVerified, FromStep *int}`
- `Union{FSRead, FSWrite, Sockets, Domains, Creds}` and
  `Risk{Network, Creds, Shell, WriteOutside, Checkpoints}`
- `StepView`, `StepResultView`, `Request` (UI view)
- `Provenance{Agent, Pane, Workspace, Session, Host, Cwd, CapSha, UID}`
- `RequestRecord`, `StepResult`, `StatusRecord`, `DecisionRecord`
- `PublicStatus{ID, State, Updated, Note, PausedFrom, Error, Drift, Steps}`,
  `PublicStep{Index, State, Exit, RetrieveRequested, RetrieveApproved,
  RetrieveEligible, Tail}`.
  `Tail` is present only after the human approved agent retrieval for that
  step (`status/GH-####.json` `steps[].retrieval`). A failed step is always
  eligible for approval; a successful step only when its runbook set
  `retrieve_output`; `RetrieveEligible` is true while approval is still
  possible and not yet given. Output crosses to the agent over the token-scoped
  socket, never through a grant on `outputs/`.

Display helpers: `CountsOf([]Request) Counts`, `Ago(ms)`, `Clock(ms)`,
`Stamp(ms)`, `NewMessage(who, text, at)`, `DriftFrom(summary, was, now)`,
`DriftFrom` uses `"—"` for empty hashes.

## Canonical JSON and hashing

```go
func Canonical(v any) string            // sorted keys, no whitespace
func Sha256(s string) string            // lowercase hex
func Sha256Bytes(b []byte) string
func Sha256File(path string) string     // "missing" on error
func ShortSha(s string) string          // first 16 hex chars
func Nonce() string                     // 16 random bytes, 32 hex chars
```

`Canonical` sorts object keys by
UTF-16 code units, numbers use ECMAScript `JSON.stringify` formatting, strings
use JSON escaping without HTML escaping, and structs are converted through
their JSON tags. Use it for every hash that must be stable.

## Runbooks

```go
type RunbookDoc = map[string]any // parsed document, unknown fields preserved

func ParseDoc(text string) (RunbookDoc, error) // JSON first, then YAML
func Normalize(doc RunbookDoc, baseCwd, defaultProfile string) (*Normalized, error)
type Normalized struct {
    Summary, Rationale string
    Mode ExecMode
    ModeReason string
    Profile, Cwd string
    TTLMinutes int
    Steps []StepSpec
    Inputs []string
    Git *GitDeclared
}
func ParseSeconds(v any, def int) (int, error) // 30s / 5m / 1h or number
func Summarize(steps []StepSpec, cwd string) Summary
func RenderStep(step StepSpec, mode ExecMode, profile string, narrowed bool, name string) []string
func ExecutionName(requestID string, stepIndex int) string
func InvocationHash(requestID string, steps []StepSpec, mode ExecMode, profile string, narrowed bool) string
func RunbookHash(doc RunbookDoc) string
```

Normalization rules:

- `gatehouse: 1`, non-empty `summary` ≤ 200 chars, `rationale` ≤ 4000 chars,
  mode `sandboxed`/`host`, 1..20 steps.
- `cwd` and step `cwd` must be absolute or `~`-prefixed and contain no `*`/`?`.
  All grant paths, step inputs, and declared inputs are expanded against the
  runbook cwd.
- A string `run` requires `shell: true` and becomes `/bin/sh -c <string>`.
  An argv list is used as-is. NUL bytes are rejected. The UI renders the
  compiled shell body as a line-numbered block with raw/formatted panes when it
  parses; highlighting and formatting are derived from the frozen argv at
  render time and are never stored, hashed, or part of a decision. The raw pane
  is the exact argv bytes.
- Timeout: default 300s, 1..1800s. TTL: default 15m, clamped 1..1440.
- `grant.network` is not path-expanded; read/write/sockets and the file grants
  are.
- `grant.read`/`grant.write` are directories; `grant.read_files`,
  `grant.allow_files`, and `grant.write_files` are single files and render to
  nono's file flags.
- `retrieve_output` is a per-step boolean read with the same truthiness as
  `shell`/`checkpoint`; it requests human approval to share that step's output
  and is part of the frozen runbook.
- `Normalize` does not compute risk; call `Summarize` (the Store does).

`RenderStep` returns the exact argv the executor must run. Host mode returns
the argv unchanged. Sandboxed mode returns:
`nono run --profile <p> [--read ... --read-file ... --allow-file ... --write ...
--write-file ... --allow-unix-socket ... --allow-domain ...] [--name <n>] --
<argv>`. Grants are included only when `narrowed` is true.

`InvocationHash` hashes
`{mode, profile, narrowed, steps: [rendered argv...]}`. A decision's
`invocationSha` binds exactly this and the execution names
`gatehouse-<requestID>-<stepIndex>`.

## Journal

```go
type JournalEntry struct {
    Seq int64; Ts string; Type, Actor, Subject string
    Payload map[string]any
    NonoSession string `json:"nono_session,omitempty"`
    Mode ExecMode `json:"mode,omitempty"`
    V int `json:"v,omitempty"`       // 2 for chained records, 0 for legacy
    Prev string `json:"prev,omitempty"`
    Hash string `json:"hash,omitempty"`
}

func ReadJournal(file string) []JournalEntry
func AppendJournal(entry JournalEntry, file string) (JournalEntry, error)
func AppendJournalWithPolicy(entry JournalEntry, file string, policy JournalPolicy) (JournalEntry, error)
func FoldJournal(file string, policy JournalPolicy) (int, error)
func VerifyJournal(file string, opts VerifyOptions) VerifyReport
```

`hash = sha256("gatehouse-journal-v2\n" + canonical(entry without hash))` and
`prev` chains to the previous entry's hash; the first chained entry uses 64
zeros. A `journal.genesis` record binds a legacy unhashed prefix, a
`journal.checkpoint` record closes a run of `CheckpointEvery` entries with a
Merkle root, and `journal.fold` records a dropped run. `journal.head.json`
anchors the newest seq/hash and `journal.proofs.jsonl` keeps inclusion proofs
for folded `decision.*`/`execution.*` entries.

Append is read-last-seq + O_APPEND + fsync under an atomic `<file>.lock`
directory (20s deadline, stale after 60s), plus an in-process mutex. `Seq` and
`Ts` are filled when zero/empty. `ReadJournal` skips blank and unparseable
lines, so a torn final line is tolerated; the next append truncates a partial
final line before writing. `JournalPolicy` comes from
`GATEHOUSE_JOURNAL_CHECKPOINT_EVERY` (default 1000) and
`GATEHOUSE_JOURNAL_FOLD_AFTER` (default and floor 48h; `GATEHOUSE_DEV`/`Dev`
relaxes it).

## Store

```go
func New(root, profile string) (*Store, error) // creates state dirs
func NewDefault() (*Store, error)              // Root/Profile
func (s *Store) Paths() Paths
func (s *Store) Profile() string
```

All methods are safe for concurrent use in one process (mutex) and use atomic
temp+fsync+rename writes (`0600` files, `0700` directories). On-disk leases stay
exclusive across processes.

### Requests / status

```go
func (s *Store) NextID() string
func (s *Store) Create(in RequestInput) (CreateResult, error)
func (s *Store) Request(id string) *RequestRecord
func (s *Store) Status(id string) *StatusRecord
func (s *Store) AllRequests() []RequestRecord
func (s *Store) SaveRequest(r RequestRecord) error
func (s *Store) SaveStatus(st StatusRecord) error
func (s *Store) AppendSyntheticRequest(record RequestRecord, status StatusRecord) error
```

```go
type RequestInput struct {
    Doc string; Provenance Provenance
    Source string   // "" -> "explicit"
    Trigger *Trigger // nil -> explicit trigger built from the summary
    ModeReason string; Parent string
}
type CreateResult struct { ID, RunbookSha, InvocationSha string }
```

`Create` parses/normalizes the doc, checks declared git preconditions, freezes
the original bytes at `runbooks/<sha256>.txt`, snapshots `HEAD`, branch,
dirtiness, profile sha, and input shas, allocates `GH-1000+` (first id is
`GH-1001`), writes `requests/<id>.json` and `status/<id>.json`
(`needs_you`, all steps `pending`), and journals `request.created`. If `Parent`
is set and exists, its status becomes `superseded` and `request.superseded` is
journaled. Validation failures return `*Invalid`; use `IsInvalid(err)`.

### Tokens / agent visibility

```go
func (s *Store) IssueToken(session string) string
func (s *Store) SessionForToken(token string) (string, bool)
func (s *Store) Owned(id, token string) *RequestRecord
func (s *Store) PublicStatus(id, token string) (*PublicStatus, bool)
func (s *Store) AddAgentMessage(id, token, text string) bool

// ApproveRetrieval is a UI action, never an agent action.
func (s *Store) ApproveRetrieval(id string, index int, actor string) (bool, string)
func (s *Store) Cancel(id, token string) bool
```

Tokens are 32 hex chars stored under `tokens/<token>.json`, bound to a session.
`Owned`/`PublicStatus`/`AddAgentMessage`/`Cancel` return false/nil for a
different session or an invalid token. Agent messages are trimmed and limited
to 4000 UTF-16 units. `Cancel` refuses terminal states and skips pending steps.

### Decisions

```go
type DecideInput struct {
    Verb string; Note, Actor string
    Ceremony Ceremony; Remote bool
    AllowLocalConfirm bool; ProofVerified bool
}
type DecideResult struct {
    OK bool; Status int; Message string; State State; Binding string
}
func (s *Store) Decide(id string, in DecideInput) DecideResult
func (s *Store) Decisions(id string) []DecisionRecord
func (s *Store) PendingDecision(id string) *DecisionRecord
func (s *Store) Frozen(record RequestRecord) (*FrozenRunbook, bool)
```

Verbs: `needs-info`, `deny`, `info`, `profile`, `approve-scoped`, `full`,
`resume`. The user-facing meaning of each response is in
[RESPONSES.md](RESPONSES.md).

- Decisions over terminal/in-flight states return `OK=false, Status=409`.
- Missing/tampered frozen bytes return `409`.
- `deny`/`info`/`profile` skip all steps and set `denied`/`succeeded`.
  `profile` writes `profile-drafts/<id>.json`.
- Approval snapshots preconditions, binds `runbookSha`, `invocationSha`, mode,
  profile, `fromStep`, `narrowed`, and a random nonce in
  `decisions/<id>-<nonce>.json`, then sets status `approved`.
- `resume` starts at `pausedFrom+1` and requires state `paused`.
- Remote execution decisions (`Remote=true`, i.e. non-loopback source) are
  accepted only with `CeremonyPassphrase` + `ProofVerified`. A logged-in
  session, a local Touch ID proof, or a WebAuthn assertion is not enough
  remotely. `host` and dangerous requests remain allowed with that per-approval
  passphrase proof and keep their stronger warning. `full` is an execution
  response but is not broader: it omits the per-step grants.
- Every execution decision requires `ProofVerified` plus `CeremonyTouchID` or
  `CeremonyPassphrase`; otherwise `403`. `AllowLocalConfirm=true` is an explicit
  dev-mode escape that accepts `CeremonyLocalConfirm`; production callers must
  leave it false. The UI passes `Remote` from the request source IP, and a
  verified local Touch ID/passphrase proof (or optional WebAuthn assertion) or
  (dev only) the local-confirm checkbox. `deny`, `needs-info`, `info`, and
  `profile` are click-only and never require a proof.
- `DecideResult.Status` is an HTTP-style code (303 success, 400/403/404/409).
  `Binding` is the invocation sha on approval.

### Execution leases and expiry

```go
func (s *Store) Claim(decision DecisionRecord) bool
func (s *Store) Release(decision DecisionRecord)
func (s *Store) ExpireOverdue() error
```

`Claim` creates `leases/<nonce>.json` with `O_EXCL` (pid, at, request), then
re-reads the decision file, rejects missing/consumed/expired decisions, and
sets `consumedAt`. It is single-use across processes: a second claim fails.
`Release` removes the lease (call on pause, drift, failure, or success).
`ExpireOverdue` changes `approved` requests with no live decision to `expired`;
if an approval was consumed but execution never recorded a running step, it
becomes `indeterminate` and is never retried.

Executor flow: `Decisions`/`PendingDecision` → `Claim` → refuse unless status is
`approved` → `Frozen` + `InvocationHash` verification → `Snapshot` and
`ComparePreconditions(decision.Snapshot, now)` before every step → run
`RenderStep(...)` → `SaveStatus` + `Journal` → `Release`.

A checkpoint pauses **after** the marked step succeeds: if the step has
`Checkpoint` and more steps remain, the status becomes `paused` with
`PausedFrom = index`, the lease is released, and nothing else runs. `resume`
starts at `PausedFrom + 1`. A checkpoint on the final step is a no-op.

### Views

```go
func (s *Store) View(record RequestRecord) Request
func (s *Store) Views() []Request
func ComparePreconditions(a, b PreconditionSnapshot) string // "" = same
func (s *Store) Compare(a, b PreconditionSnapshot) string
func Snapshot(cwd string, inputs []string, profile string) PreconditionSnapshot
func ProfileSha(profile string) (string, bool)
```

`Views` returns all requests except `superseded`, newest first. `View` computes
the union/risk, per-step results, shell warning note, and defaults state to
`needs_you`. `ComparePreconditions` compares head, branch, profile sha, and
declared input shas; it deliberately does not compare dirty state. A non-empty
result is the drift summary; pair it with
`DriftFrom(summary, decision.Snapshot.Head, observed.Head)`.

## Notes for the other packages

- UI: render `s.Views()` and `s.JournalEntries()` on each request; there are no
  live package-level bindings to refresh. CSRF and source-IP gating stay in the
  UI; `Decide` only enforces the remote/ceremony rules described above.
- Executor: use `s.Paths().Outputs` for `outputs/<id>/NN.log`, `Paths().Leases`
  for recovery scans, and `Paths().Runbooks` to re-verify frozen bytes. Do not
  re-normalize from the request record; `Frozen` uses the frozen file.
- CLI: use `ExitForState` for `status`/`wait` exit-code behavior. Token
  cache is `Paths().AgentTokens/<sanitized-session>.token` (`0600`), or the
  `GATEHOUSE_TOKEN` env var.
- Do not hold `Store` methods open across a long-running step. Save status,
  release the lease, and call `Claim` only for a new execution.
