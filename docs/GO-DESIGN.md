# gatehouse — Go design and package contract

Status: implemented. The repository is a root Go module; `make build` produces
`bin/gatehouse`.

## Goal

One Go binary, one supervised process. `gatehouse serve` starts the human UI
(HTTP + Unix socket) and the executor as supervised components inside a single
process. Users start, stop, and observe one thing. The same binary also carries
the CLI subcommands that talk to that process over the socket.

The whole supervisor runs outside nono, as the user. Each executed step is still
its own child process: the executor runs sandboxed steps via `nono run` and host
steps directly. Combining UI and executor in one process is a packaging choice:
the executor stays unreachable from HTTP handlers. The UI must not gain a code
path that runs a step.

## Layout

```
go.mod                  module gatehouse; Go 1.24; gopkg.in/yaml.v3 and
                        github.com/go-webauthn/webauthn (vendored)
cmd/gatehouse/main.go   dispatch: serve [--dev] | admin | request | status |
                        wait | reply | cancel | whoami | wrap | seed | version
internal/core/          model, paths, canonical JSON, runbook, store, journal
internal/ui/            HTTP server, Unix socket RPC, html/template views,
                        embedded CSS, CSRF, dual bind
internal/executor/      claim, verify, run step, timeout, output cap, recovery
internal/client/        newline-JSON socket client used by the CLI
internal/cli/           CLI command implementations and exit codes
internal/admin/         human-only state maintenance (`admin drop`)
internal/supervisor/    component lifecycle, restart/backoff, signals
internal/seed/          demo requests
internal/e2e/           end-to-end tests
```

Components implement:

```go
type Component interface {
    Name() string
    Run(ctx context.Context) error
    Shutdown(ctx context.Context) error
}
```

Supervisor behavior: start all components, restart a component that returns an
error (panic-recovered too) with exponential backoff capped at 30s, log each
restart, and stop all on SIGINT/SIGTERM with a bounded graceful shutdown. One
bad component must not silently kill the process.

## Core API

`internal/core` is the behavioral source of truth for the rest of the program.
The exported API is documented in [GO-CONTRACT.md](GO-CONTRACT.md); change the
contract when the API changes.

`core.Store` exposes the methods used by the UI, executor, and CLI. `Store` is
safe for concurrent use within one process (mutex), while preserving on-disk
leases and atomic writes.

Required invariants:

- Runbook bytes are frozen once under `runbooks/<sha256>.txt`; decisions bind
  `runbookSha`, `invocationSha`, mode, profile, fromStep, narrowed, and nonce.
- Preconditions (git HEAD/branch/dirty, profile sha, declared input shas) are
  snapshotted at approval, checked at claim, and re-checked before every step.
  Mismatch aborts as `drifted`.
- Decisions are single-use: exclusive `O_EXCL` lease plus `consumedAt`.
- Recovery: a `running` request with a dead lease becomes `indeterminate` and is
  never retried.
- Journal is hash-chained JSONL with monotonic `seq`, fsync'd. `hash = sha256(tag + canonical(entry without hash))`; `prev` chains it. A `journal.checkpoint` closes every 1000 entries with a Merkle root and spine. `journal.head.json` anchors the newest seq/hash; decisions copy it. Checkpointed runs fold after a 48h floor, keeping checkpoints and decision/execution inclusion proofs; a fold record may itself be folded once a later checkpoint covers it.
- State directories `0700`; socket `0600`; atomic temp+fsync+rename writes.

## UI component

`ui.New(store *core.Store, cfg ui.Config) *ui.Server`

- `Run(ctx)` starts the Unix socket RPC listener and the HTTP listener(s), then
  blocks until context cancellation. `Shutdown(ctx)` closes listeners and
  removes the socket.
- Routes, CSP, CSRF, mobile pages, and dual-bind behavior are implemented in
  `internal/ui`; HTTP is server-rendered with no JavaScript.
- RPC is one JSON object per line: `hello`, `request`, `revision`, `denial`,
  `denial.get`, `status`, `message`, `cancel`. Tokens bound to the CLI session;
  per-session rate limit 20/10 min; inbox cap 200.
- CSRF: per-process random token in every decide/reply form and JSON begin/finish
  header; missing/wrong token returns 403 before any state change.
- Execution approvals (`approve-scoped`, `full`, `resume`) require a verified
  proof in production. Locally the proof runs on `http://localhost:<port>`: a
  Touch ID signature (`touch.pub`) or a passphrase check (`passphrase.json`),
  with a WebAuthn passkey as an optional fallback when neither is enrolled. A
  remote session must re-enter the shared passphrase for every single-use
  approval; a login session, local Touch ID, and WebAuthn alone are not enough.
  Confirmation creates one one-time five-minute server-side ceremony bound to
  request id, verb, note, from-step, runbook sha, and invocation sha. The page
  offers every enrolled local helper with the same token; whichever posts first
  consumes it. Touch proof applies `store.Decide` with `CeremonyTouchID` +
  `ProofVerified`; passphrase proof applies `CeremonyPassphrase` +
  `ProofVerified`. Passphrase attempts are limited to 5 per 5 minutes per
  source IP. Passkey registration also requires a one-time 32-hex enrollment
  code written to `passkey.setup-code` (0600) outside the agent sandbox; it is
  never rendered or logged, is rate-limited, and is deleted after enrollment.
  Non-executing responses stay click-only after the access gate; dangerous
  requests keep stronger warnings but the same proof requirement. `serve --dev`
  explicitly accepts the local-confirm checkbox, refuses a non-loopback `HOST`,
  and shows a banner.
- Dual bind: default `127.0.0.1:4137`. If `HOST` is non-loopback, also bind
  `127.0.0.1` on the same port with the same handler/store; gate execution
  responses on each request's source IP. Local proof helpers and WebAuthn still run only
  on the `localhost` origin; other origins get a link to the localhost URL.
- Templates and CSS are embedded. Review pages stay no-JS with a closed CSP.
  Only `/setup/passkey` and the execution-confirm page use external
  `/setup.js`/`/confirm.js` under `script-src 'self'`.

## Executor component

`executor.New(store *core.Store, cfg executor.Config) *Executor` implementing
`Component`.

- Poll unconsumed, unexpired decisions; claim once; refuse unless status is
  `approved`.
- Re-verify frozen runbook bytes, invocation hash, and preconditions.
- Run each step as a separate process. Sandboxed: `nono run --profile ...
  --read/--write/--allow-unix-socket/--allow-domain --name
  gatehouse-<id>-<n> -- argv`. Host: argv directly.
- Timeout kills the whole process group (`Setpgid`; `kill(-pid, SIGKILL)` on
  Unix). Capture stdout/stderr with a 256 KiB head cap and a rolling 4 KiB tail;
  record byte counts and truncation.
- Write `outputs/<id>/NN.log`, update status, journal every transition. Honor
  checkpoints (`paused`), drift, failure, expiry, and recovery.
- Unit tests cover timeout+descendants, output cap/tail, single claim, and
  dead-lease recovery.

## CLI and client

`internal/client` is a thin newline-JSON socket client. `internal/cli` implements
`request`, `status`, `wait`, `reply`, `cancel`, `whoami`, `wrap`, with the same
flags, output shapes, stdin behavior, token cache
(`agent-tokens/<session>.token`, `0600`), and exit codes as the CLI contract.

Human-facing subcommands stay server-rendered; the CLI never reads state files.

## Supervisor and binary

`cmd/gatehouse/main.go` dispatches:

- `serve [--dev]`: build Store, UI, Executor; run Supervisor; handle signals.
  `--dev`/`GATEHOUSE_DEV=1` requires a loopback HOST and disables the proof
  requirement for execution approvals.
- `admin drop <id>... [--yes]`: human-only state cleanup outside nono; it never rewrites the journal.
- `journal verify [--deep] [--json]` / `journal fold`: local integrity check and retention pass.
- CLI subcommands: run in the client process and talk to the socket.
- `seed`: write the demo requests.
- `version` / `help`.

`serve` is the one external surface: a single process exposing the HTTP UI and
the Unix socket. Log a clear startup line with the HTTP URL, socket path, and
executor status.

## Environment

Defaults: `GATEHOUSE_STATE` (`~/.local/state/gatehouse`), `GATEHOUSE_SOCKET`
(`$GATEHOUSE_STATE/ui.sock`), `GATEHOUSE_PROFILE` (`default`), `PORT`
(4137), `HOST` (127.0.0.1), `GATEHOUSE_USER` (`$USER`), `GATEHOUSE_POLL_MS`
(1000), `GATEHOUSE_DEV` (off; same as `serve --dev`), `GATEHOUSE_JOURNAL_CHECKPOINT_EVERY`
(1000), `GATEHOUSE_JOURNAL_FOLD_AFTER` (`48h`, clamped up outside dev), plus the CLI provenance
vars (`OPENCODE_SESSION_ID`, `HERDR_PANE_ID`, `HERDR_WORKSPACE_ID`,
`NONO_CAP_FILE`, `GATEHOUSE_TOKEN`).

## Build and test

Go 1.24 or newer. From the repository root:

```sh
make build                  # go build -mod=vendor -o bin/gatehouse ./cmd/gatehouse
make test                   # go test ./...
go vet ./...
```

Builds are offline: `gopkg.in/yaml.v3` and
`github.com/go-webauthn/webauthn` (v0.15.0, the latest release compatible with
Go 1.24) are vendored and the Makefile passes `-mod=vendor`.

Dependency rule: standard library plus `gopkg.in/yaml.v3` and
`github.com/go-webauthn/webauthn`. Do not hand-roll cryptography.

## Definition of done

- `go build ./...`, `go vet ./...`, `go test ./...` pass.
- End-to-end: `gatehouse serve` starts once; CLI files a runbook; a decision is
  approved via HTTP; the executor runs it; `status/wait` returns the outcome.
- CSRF and IP gating, checkpoints, drift, timeout/cap, and recovery are covered
  by tests.
- Execution approvals require a verified proof in production: local Touch
  ID/passphrase (or optional WebAuthn assertion), or the shared passphrase per
  approval from a remote session. Dev mode accepts the checkbox only on
  loopback; `admin drop` leaves the journal intact and `journal verify` passes afterwards.
- Root docs describe the Go binary and the single supervised process.
