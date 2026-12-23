# gatehouse

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/matglas/gatehouse/actions/workflows/ci.yml/badge.svg)](https://github.com/matglas/gatehouse/actions/workflows/ci.yml)

Human approval gate for [nono]-sandboxed agent harnesses. gatehouse freezes a
request into an exact runbook, waits for a human decision, and runs only what was
approved.

Source: <https://github.com/matglas/gatehouse>.

## What it is

An agent working inside a [nono] sandbox asks for something the sandbox will not
give it. gatehouse turns that request into a frozen runbook — the exact argv,
cwd, timeout, and capability grants — and puts it in a local inbox. A human
reviews the bytes and approves, denies, asks a question, or pauses. Approval
produces a single-use decision bound to the runbook and the rendered invocation.

One long-lived process does the work. `gatehouse serve` supervises the review UI,
the Unix socket RPC endpoint, and the executor together. The executor claims a
decision once and runs each step as its own child process, under `nono run`
(sandboxed) or directly as your user (host). The same binary carries the
short-lived agent CLI (`request`, `status`, `wait`, `reply`, `cancel`), which
talks only over the socket. `serve` runs outside nono; the sandbox applies per
step. It is a real local system, not a mock.

## Screenshots

<p align="center">
  <img src="docs/ui-desktop.png" alt="gatehouse desktop review screen" width="720">
  <img src="docs/ui-mobile.png" alt="gatehouse mobile review screen" width="220">
</p>

Desktop review and the same request at 390 px. Screenshots use the seeded demo
state; nothing was approved.

## The castle

The logo is a switcher. Hover it to move between local tools — gatehouse for
human approval and any other local tools you configure. The menu is static
links, never a proxy: a remote session cannot use gatehouse to reach an
unauthenticated loopback service. Configure additional tools in
`~/.config/gatehouse/tools.json`. See [docs/CASTLE.md](docs/CASTLE.md).

## Install

Prerequisites: **Go 1.24 or newer** and [nono] on `PATH`.

```sh
git clone https://github.com/matglas/gatehouse.git
cd gatehouse
make install
```

`make install` builds and installs `gatehouse`, `gatehouse-passphrase`, and — on
macOS — `gatehouse-touch` into `$(PREFIX)/bin` (default `~/.local/bin`). Use
`PREFIX=/usr/local make install` to choose another prefix, and add the
directory to `PATH` if needed:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

`make build` is Go-only. `make helpers` builds `gatehouse-touch` (macOS; Swift
and ad-hoc codesign) and `gatehouse-passphrase` (plain Go). The optional native
popup is separate: `make notify` builds it into `bin/gatehouse-notify`, and
`make install` installs it when that file exists. The Go binaries can also be
installed with `go install`; that does not build the Touch ID helper or the
popup:

```sh
go install github.com/matglas/gatehouse/cmd/gatehouse@latest
go install github.com/matglas/gatehouse/cmd/gatehouse-passphrase@latest
```

The macOS Touch ID helper needs `make install` or `make touch`. Enroll proofs
after installing. If you previously enrolled the Touch ID key from a source
checkout, re-enroll against the installed helper with
`gatehouse-touch enroll --rotate`.

Sandboxed steps run under your nono profile (`GATEHOUSE_PROFILE`, for example
`your-profile`). The agent profile needs only connect access to the gatehouse
socket and read/write access to its own token cache. Environment, state layout,
those grants, socket permissions, and exit codes are in
[docs/INSTALL.md](docs/INSTALL.md).

## Getting started

1. Install: `make install` (or `go install` for the Go binaries only).
2. Enroll the shared passphrase, in a terminal outside nono:
   `gatehouse-passphrase set`.
   This one secret covers remote login and execution approvals. Enrollment reads
   it from a TTY with echo disabled and stores only a PBKDF2 verifier; it is
   never accepted in argv, environment, or pipes. Remote login necessarily
   submits it in a form over the network.
3. Optional on macOS: `gatehouse-touch enroll` for Touch ID, the preferred local
   proof.
4. Start the supervisor outside nono (`gatehouse serve`) and open
   <http://localhost:4137> with `gatehouse open`.
5. File the smoke request: `gatehouse request examples/smoke.yaml`, then approve
   it in the UI with Touch ID or the shared passphrase. The confirm page offers
   **Use Touch ID on this Mac** (click to open the native prompt) and the
   matching Terminal helper command.
6. For remote use, bind a private-network address on the loopback-only
   `http://localhost:<port>/config` page (or start with `HOST=<zerotier-ip>
   gatehouse serve`). Sign in at that address with the shared passphrase, then
   re-enter it for each execution approval; a login session alone never
   authorizes execution. `/config` also changes the default nono profile; the
   supervisor restarts only the UI for an address change.

Remote login and exposure: [docs/REMOTE-LOGIN.md](docs/REMOTE-LOGIN.md). Touch ID
and passphrase details: [docs/LOCAL-TOUCH.md](docs/LOCAL-TOUCH.md). Typed
runbook inputs and one-use vault secrets: [docs/SECRETS.md](docs/SECRETS.md).

### Start at login

On macOS, `gatehouse service install` installs a per-user LaunchAgent that
starts `serve` at login and keeps it running. After upgrading the binary,
`gatehouse service restart` replaces the running process and waits for the new
pid. Run both yourself, outside nono and outside the job; agents must never
install, load, or restart the service. Details:
[docs/SERVICE.md](docs/SERVICE.md).

## How approval works

1. The agent runs `gatehouse request` inside its sandbox; the CLI sends the
   runbook to `serve` over the Unix socket.
2. The UI normalizes the runbook, records git preconditions, writes the raw bytes
   once, and creates a request in `needs_you`.
3. A human reviews provenance, argv tokens or the shell body (raw bytes, with
   a clearly labeled display-only formatted view when it parses), the union of
   grants, computed risk, and preconditions. Agent-authored text is rendered as
   untrusted text.
4. An execution decision binds the request, runbook sha256, rendered invocation
   sha256, mode, starting step, and a nonce; it expires after the runbook's TTL.
5. The executor claims the decision with an exclusive lease, re-checks the bytes
   and preconditions, and runs the steps as separate child processes. A mismatch
   fails closed; drift requires a fresh decision.

There are seven responses. Three are execution approvals — `approve-scoped`,
`full`, and `resume` — and they run the frozen runbook. The other four —
`needs-info`, `deny`, `info`, and `profile` — never execute and are click-only.
See [docs/RESPONSES.md](docs/RESPONSES.md) for what each one means.

A checkpoint pauses a run after the marked step; resuming is a new decision for
the remaining steps, and a checkpoint on the final step is a no-op. The UI also
serves a compact mobile inbox under `/m`. See
[docs/architecture.svg](docs/architecture.svg) for the data flow.

## Security model

- **Loopback is unauthenticated.** `localhost` and `127.0.0.1` need no UI login;
  the trust boundary is the Unix user. The loopback-only `/config` page can
  change the listen address and default nono profile; it is never reachable from
  a remote session, and an address change also requires the shared passphrase.
- **Remote needs a login.** A non-loopback peer requires the shared passphrase
  before the UI renders. A session lasts 12 hours and authorizes viewing, not
  execution. Remotely, every execution approval still needs the shared
  passphrase, host mode included; Touch ID stays local to the Mac. Gating uses
  the actual connection peer, never `Host` or forwarded headers.
- **Every execution approval needs proof.** `approve-scoped`, `resume`, and
  `full` require Touch ID or the shared passphrase in production — there is no
  plain-click execution, local or remote. Non-executing responses (deny,
  needs-info, info, profile) cannot run anything and stay click-only.
- **Single use, frozen execution, CSRF.** Approvals are nonce-bound, expiring,
  claimed by exclusive lease, and consumed before execution. The executor runs
  only the frozen, hash-bound invocation; it chooses nothing and re-checks
  preconditions before every step. Decision and reply POSTs carry a per-server
  CSRF token; request rate limits and an inbox cap bound flooding.
- **Sandboxed vs host.** Sandboxed steps run under `nono run --profile
  "$GATEHOUSE_PROFILE"` with per-step grants. Host steps run as your user outside
  nono and are the dangerous mode.
- **Local proof is local.** Touch ID uses a login-Keychain P-256 key, an explicit
  LocalAuthentication prompt, and no iCloud or Developer certificate;
  `gatehouse-touch enroll` / `confirm`. The proof page can start that helper for
  you, but only from a loopback, CSRF-bound confirmation with a live ceremony;
  the Keychain key and biometric prompt still gate the signature. The passphrase
  helper (`set` / `confirm`) stores PBKDF2; a readable state root exposes the
  verifier to offline guessing.
- **Dev mode is not production.** `serve --dev` (or `GATEHOUSE_DEV=1`) is
  loopback-only, accepts the local-confirm checkbox, and is only for tests with
  temporary state. Never point it at real state or the live service.
- **Transport and audit limits.** Remote HTTP is plain HTTP; ZeroTier encrypts
  the link, not the application. The journal is a local hash-chained ledger
  (`gatehouse journal verify [--deep]`) that detects edits, reordering, and
  truncation; it has no external witness, so a consistent rewrite of the state
  directory is not caught. Anchor `journal.head.json` off-box for that.

Details and threat model: [SECURITY.md](SECURITY.md),
[docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md), and
[docs/PRD.md](docs/PRD.md). Agent approval rules: [AGENTS.md](AGENTS.md).

## Development

```sh
make test
go vet ./...
make build
make helpers      # needed for proof-related tests on macOS
```

Tests use temporary state. Approval-flow tests must run against an explicit dev
serve:

```sh
GATEHOUSE_STATE=$(mktemp -d) PORT=0 ./bin/gatehouse serve --dev
```

Never test approvals against a production serve, real state, or port 4137. See
[CONTRIBUTING.md](CONTRIBUTING.md).

Optional: `make notify` builds a native Rune popup into `bin/gatehouse-notify`,
and the loopback `/config` page can start it as a supervised child of `serve`.
It raises a centered card when a request starts waiting. See
[tools/gatehouse-notify](tools/gatehouse-notify/). It is a read-only client and
is not part of `make build` or `make test`; `make install` installs it when it
has been built.

### nono host approvals

`serve` also opens a second Unix socket, `$GATEHOUSE_STATE/nono` (mode `0600`),
for nono's unsigned approval-webhook v1. A `nono run` profile that sends network
host approvals there gets a localhost `/nono` page and a native-popup card with
**Allow once**, **Always allow (this session)**, and **Deny**. No password or
Touch ID is involved: the decision grants one host and port for one connection
or one nono session, and never executes anything. Configure the profile's
`network.approval_backends` with `unix://$GATEHOUSE_STATE/nono`. See
[docs/NONO-APPROVALS.md](docs/NONO-APPROVALS.md). Keep this socket out of the
sandbox's grants.

## Docs

| Document | Contents |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | Build, environment, state, nono grants, exit codes |
| [docs/NONO-APPROVALS.md](docs/NONO-APPROVALS.md) | Approve nono network host requests on localhost, once or for the session |
| [docs/ONBOARDING.md](docs/ONBOARDING.md) | First-run `/setup`, the shared passphrase, remote access |
| [docs/SERVICE.md](docs/SERVICE.md) | Start `serve` at login with a macOS LaunchAgent |
| [docs/CASTLE.md](docs/CASTLE.md) | The logo switcher: `tools.json`, link rules, remote filtering |
| [docs/REMOTE-LOGIN.md](docs/REMOTE-LOGIN.md) | Remote binding, login, per-approval passphrase proof |
| [docs/LOCAL-TOUCH.md](docs/LOCAL-TOUCH.md) | Touch ID and passphrase helpers, endpoints, threat notes |
| [docs/RESPONSES.md](docs/RESPONSES.md) | The seven review responses: scoped, full, resume, needs-info, deny, info, profile |
| [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) | Trust boundaries, proofs, threat model, and what the audit journal means |
| [docs/PRD.md](docs/PRD.md) | Requirements, data model, state machine, threats |
| [docs/architecture.svg](docs/architecture.svg) | One-process architecture and data flow |
| [tools/gatehouse-notify/](tools/gatehouse-notify/) | Optional native Rune popup for new approvals |
| [skills/README.md](skills/README.md) | Installable agent skill for requesting elevation |
| [SECURITY.md](SECURITY.md) | Supported versions and private vulnerability reporting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Local development, tests, DCO, dev-serve policy |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [examples/](examples/) | Example runbooks, including `smoke.yaml` |

## License

gatehouse is licensed under the [Apache License, Version 2.0](LICENSE).
Copyright 2026 The gatehouse Authors. See [NOTICE](NOTICE) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for attribution; each
third-party component retains its own license.

[nono]: https://nono.sh
