# Install and run gatehouse

gatehouse is one long-lived Go process plus a CLI that runs inside the agent's
nono sandbox:

1. `gatehouse serve` — the supervisor. It runs the Store, the HTTP review UI,
   the Unix-socket RPC endpoint, and the executor in one process.
2. `gatehouse request|status|wait|reply|cancel|whoami|wrap` — short-lived client
   processes used by the agent. They talk to `serve` over the socket.

There is no second executor process and no database. The whole `serve` process
runs outside nono, as your user; only each executed step is a child process,
either under `nono run` (sandboxed) or as raw argv (host).

## Prerequisites

- **Go 1.24 or newer** (`go version`). The build uses the standard library plus
  the vendored `gopkg.in/yaml.v3` and `github.com/go-webauthn/webauthn`.
- **nono** (`nono --version`) on `PATH`. It is needed to run `sandboxed` steps;
  the `serve` process itself is not sandboxed.
- macOS or Linux. macOS is the primary target.
- Optional: `git`, used for precondition snapshots.

```sh
git clone https://github.com/matglas/gatehouse.git ~/Projects/gatehouse
cd ~/Projects/gatehouse
```

## Build

```sh
make build          # go build -mod=vendor -o bin/gatehouse ./cmd/gatehouse
```

`make build` is offline: the module uses the vendored dependencies, so no network
or module cache is required. To verify:

```sh
make test           # go test ./...
go vet ./...
```

## Install globally

```sh
make install        # default prefix: ~/.local, so binaries land in ~/.local/bin
```

`make install` builds `gatehouse` and `gatehouse-passphrase`, plus the macOS
`gatehouse-touch` helper on Darwin, and installs them with mode `0755` into
`$(PREFIX)/bin`. Choose another prefix with:

```sh
make install PREFIX=/usr/local
```

Add that directory to `PATH` if it is not already present:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

`make uninstall` removes only those three binaries; it does not delete state, the
launchd service, or Keychain keys. The Go binaries can also be installed with
`go install github.com/matglas/gatehouse/cmd/gatehouse@latest` and
`.../cmd/gatehouse-passphrase@latest`; Touch ID still needs `make install` or
`make touch`.

The local proof page resolves helper commands from the directory of the running
`gatehouse` executable. If you keep the helpers somewhere else (a wrapper,
symlink, or separate tool directory), set `GATEHOUSE_HELPER_DIR` to that
directory before `serve`. The loopback-only setup page follows the same rule;
remote pages never print local paths.

Enroll proofs after installing:

```sh
gatehouse-touch enroll          # macOS; writes touch.pub
gatehouse-passphrase set        # writes passphrase.json
```

If you enrolled the Touch ID key from a source checkout earlier, re-enroll the
installed helper with `gatehouse-touch enroll --rotate` after moving.

## Run one `serve` process

```sh
gatehouse serve
# HTTP   http://127.0.0.1:4137
# socket ~/.local/state/gatehouse/ui.sock
# nono   ~/.local/state/gatehouse/nono (host approvals, mode 0600)
# executor running (single supervised process)
# execution approvals use a verified proof: Touch ID or passphrase locally,
# or the shared passphrase per approval from a remote session
```

From a source checkout without `make install`, use `./bin/gatehouse` in place of
`gatehouse` in the examples below. `gatehouse service install` installs the
LaunchAgent from the absolute path of the running executable.

On first run, open <http://127.0.0.1:4137/setup> to set the shared passphrase;
see [ONBOARDING.md](ONBOARDING.md). `gatehouse open` opens the UI in your
browser. To start `serve` automatically at login on macOS, install the
LaunchAgent with `gatehouse service install` (run outside nono); see
[SERVICE.md](SERVICE.md).

### Optional native popup

`make notify` builds `tools/gatehouse-notify` and copies it to
`bin/gatehouse-notify`. Then open the loopback `/config` page and tick **Native
approval popup**: serve supervises it as a child, restarts it if it exits, stops
it on shutdown, and follows a runtime address change. Running serve outside nono
(the normal deployment) also lets clicking a card hand the request URL to your
browser. The popup only reads `GET /inbox/notify` and cannot approve or execute
anything.

The setting is saved as `"notify": true` in `$GATEHOUSE_STATE/config.json`;
`GATEHOUSE_NOTIFY=1` is the environment fallback. If `gatehouse-notify` is not
next to `gatehouse` or on `PATH`, the config page refuses to enable it and says
how to build it. It needs a Rust toolchain and is not part of `make build` or
`make test`; `make install` installs it only when `bin/gatehouse-notify` already
exists. See [tools/gatehouse-notify](../tools/gatehouse-notify/README.md).

`serve` creates the state directories with mode `0700`, removes a stale socket,
listens on the Unix socket, chmods it to `0600`, binds HTTP, and starts the
executor goroutine. If `HOST` is a non-loopback address, it also binds
`127.0.0.1` on the same port with the same handler and store; request-IP gating
is unchanged.

Do not start a second long-lived process. The executor is part of `serve`; it
polls every second by default (`GATEHOUSE_POLL_MS`). If the UI or executor
returns an error or panics, the supervisor restarts that component with
exponential backoff (1s doubling to 30s, reset after a minute of health). On
`SIGINT`/`SIGTERM` it stops both with a bounded graceful shutdown.

Optional demo data (writes requests, approves nothing, executes nothing):

```sh
gatehouse seed
```

## Enroll a local proof (for local execution approvals)

Touch ID is the preferred local proof for execution approvals; a local
passphrase is the second option. Remote execution approvals use the shared
passphrase per approval instead. `make install` builds and installs both
helpers; to build them in place instead:

```sh
make build
make helpers        # bin/gatehouse-touch (macOS) + bin/gatehouse-passphrase
```

`make touch` needs Swift/command-line tools and ad-hoc codesigns the helper;
`make passphrase` builds only the portable Go helper.

Then enroll at least one on the Mac that runs `serve`, in a terminal you control
outside nono:

```sh
gatehouse-touch enroll              # login-Keychain P-256 key + Touch ID
gatehouse-passphrase set            # PBKDF2 verifier; passphrase read twice, no echo
```

Touch ID writes `$GATEHOUSE_STATE/touch.pub`; the passphrase helper writes
`$GATEHOUSE_STATE/passphrase.json` (both mode `0600`, PBKDF2 at 600,000
iterations). Enrollment and local confirmation read it from a TTY with echo
disabled; the helpers never accept it in argv, environment variables, or pipes.
Remote login necessarily submits it in a form over the network. A local confirm
page offers every enrolled option with one shared, single-use token; run one
helper and the first verified proof consumes the token. Touch ID is preferred: a
passphrase record is subject to offline guessing if the state root is readable.

The production confirm page also offers **Use Touch ID on this Mac**, which posts
to `/r/:id/touch` and starts the installed helper so the native prompt appears
without a Terminal copy. It requires the helper next to `gatehouse` (or in
`GATEHOUSE_HELPER_DIR`) and an active GUI login session; `serve` started only
over SSH cannot present the prompt, so use the Terminal command instead.

### Optional WebAuthn passkey fallback

When no passkey exists, `serve` writes a one-time human enrollment code to
`$GATEHOUSE_STATE/passkey.setup-code` (default
`~/.local/state/gatehouse/passkey.setup-code`, mode `0600`, atomic write). The
code is never rendered in HTML or JSON, never written to the journal, and never
logged; only the file path is logged. Run `serve` in a terminal you control and
read the file outside nono:

```sh
cat ~/.local/state/gatehouse/passkey.setup-code
```

Open `http://localhost:4137/setup/passkey` on the Mac running `serve`, enter that
code, and follow the Touch ID prompt. Registration requires the code plus CSRF
and is rate-limited to five attempts per ten minutes. A successful registration
deletes the code file and stores exactly one WebAuthn credential at
`$GATEHOUSE_STATE/passkey.json` (mode `0600`, atomic write). Registration and
assertion run only on the `localhost` origin and only from a loopback peer. If
you reach the UI as `127.0.0.1`, a `.nip.io` name, or a mesh address, the
local execution-confirm flow shows a link to `http://localhost:<port>` instead of
running WebAuthn there.

If the code file is missing while no passkey exists, `serve` generates a new one
on the next setup page view, setup begin, or restart. If a passkey already
exists, no setup code is created. Do not copy the code into chat, tickets, shell
history, or agent input.

Every execution response (`approve-scoped`, `full`, and `resume`) requires a
verified proof in production, bound to the request id, verb, note, from-step,
runbook sha256, and invocation sha256. Locally that is a Touch ID signature or
the shared passphrase, with the optional passkey as a fallback only when neither
is enrolled. A remote session must re-enter the shared passphrase for each
single-use approval; Touch ID and WebAuthn stay local. The shared ceremony
expires in five minutes. Passphrase proof attempts are rate-limited to five per
five minutes per source IP, and a wrong passphrase consumes the token.
Non-executing responses (`deny`, `needs-info`, `info`, and `profile`) remain
click-only after login and never run a step. Dangerous requests (`host`,
credentials, shell, and write-outside) get stronger warnings, not a different
proof requirement. A profile-only run (`full`) is not broader: for sandboxed
steps it omits the runbook's step grants.

## Dev mode (temporary state only)

`gatehouse serve --dev` (or `GATEHOUSE_DEV=1`) is the only approved way to test
approval flows without a real local proof ceremony:

```sh
GATEHOUSE_STATE=$(mktemp -d) PORT=0 ./bin/gatehouse serve --dev
```

Dev mode refuses a non-loopback `HOST`, prints a startup warning, and shows a
prominent **DEV MODE — human-presence proof disabled** banner. Dangerous
approvals accept the local-confirm checkbox. Never point it at the real
`~/.local/state/gatehouse`, the live service, or port 4137. Agents may submit
approvals only against such a dev serve; see [AGENTS.md](../AGENTS.md).

## Remove incident state

`gatehouse admin drop` removes requests, statuses, decisions, outputs, matching
leases, and profile drafts for the given ids. Runbooks stay, and the journal is
not rewritten: its entries remain until the 48h retention floor folds them.
Use `gatehouse journal verify` to confirm the ledger is intact afterwards.

```sh
./bin/gatehouse admin drop GH-1001 GH-1002 GH-1003           # plan only
./bin/gatehouse admin drop GH-1001 GH-1002 GH-1003 --yes     # apply
```

Run it outside nono, after stopping or restarting the old `serve` that produced
the incident. Without `--yes` it changes nothing. It warns when a live `serve`
or matching lease is present; resolve that before applying.

## Verify and fold the journal

The journal is hash-chained and checkpointed; `verify` is read-only.

```sh
./bin/gatehouse journal verify            # chain, checkpoint roots, folds, head
./bin/gatehouse journal verify --deep     # plus proofs and decision anchors
./bin/gatehouse journal verify --json     # machine-readable report
./bin/gatehouse journal fold              # apply the 48h floor by hand
```

`serve` folds on its own ticker. Folded runs keep their checkpoint and
decision/execution proofs; a fold record lasts until a later fold covers it. See
[SECURITY-MODEL.md](SECURITY-MODEL.md#98-retention-and-folding).

## Use the CLI

The CLI is the same binary. From a shell outside the sandbox:

```sh
./bin/gatehouse whoami
./bin/gatehouse request runbook.yaml
./bin/gatehouse status GH-1042 --json
./bin/gatehouse wait GH-1042 --timeout 300
./bin/gatehouse reply GH-1042 --text "which environment?"
./bin/gatehouse reply GH-1042 revised.yaml
./bin/gatehouse cancel GH-1042
./bin/gatehouse wrap -- <command...>
```

Inside the agent sandbox, install or reference the binary as `gatehouse`. The
CLI resolves the state root (and therefore the socket) from the environment, so
run it with the same `GATEHOUSE_STATE` and `GATEHOUSE_SOCKET` as `serve`. It
prints `GH-####` on request creation; stderr carries validation errors. The CLI
never reads state files — only the socket.

## Environment variables

Effective values come from `$GATEHOUSE_STATE/config.json` first, then the
environment, then the built-in default. The loopback-only `/config` page writes
that file for `HOST`, `PORT`, `GATEHOUSE_PROFILE`, and the native notifier
setting; see [Configuration page](#configuration-page). The precedence is
deliberate: a launchd job always sets its plist environment, and an
environment-wins order would undo every change made from the page on the next
restart.

| Variable | Default | Used by | Purpose |
|---|---|---|---|
| `GATEHOUSE_STATE` | `~/.local/state/gatehouse` | serve, CLI | State root. Must match. |
| `GATEHOUSE_SOCKET` | `$GATEHOUSE_STATE/ui.sock` | serve, CLI | Unix socket path. Must match. |
| `GATEHOUSE_NONO_APPROVAL_SOCKET` | `$GATEHOUSE_STATE/nono`, or `nono` beside an overridden `GATEHOUSE_SOCKET` | serve, nono | HTTP-over-Unix-socket endpoint for nono's unsigned host approvals. The sandbox must never be granted this path. |
| `GATEHOUSE_PROFILE` | `default` | serve | nono profile for `sandboxed` steps and profile-sha preconditions. |
| `PORT` | `4137` | serve | HTTP listen port. |
| `HOST` | `127.0.0.1` | serve | HTTP bind address or a comma/space-separated list of addresses. Every address uses `PORT`. A non-loopback-only list also opens a loopback listener on the same port. List a wildcard alone. |
| `GATEHOUSE_USER` | `$USER` | serve | Approval actor label written to decisions and the journal. The local proof (or passkey) is the authentication boundary; the label is not separately authenticated. |
| `GATEHOUSE_DEV` | — | serve | `1`/`true`/`yes`/`on` enables dev mode (same as `serve --dev`). Refuses non-loopback `HOST`; disables the proof requirement for execution approvals and relaxes the journal retention floor for tests. |
| `GATEHOUSE_NOTIFY` | off | serve | `1`/`true`/`yes`/`on` starts the optional native approval popup as a supervised child. The loopback `/config` toggle wins over this fallback. |
| `GATEHOUSE_NOTIFY_BIN` | next to `gatehouse`, then `PATH` | serve | Explicit `gatehouse-notify` path. |
| `GATEHOUSE_JOURNAL_CHECKPOINT_EVERY` | `1000` | serve, journal | Entries per Merkle checkpoint run. |
| `GATEHOUSE_JOURNAL_FOLD_AFTER` | `48h` | serve, journal | Retention floor before a checkpointed run may be dropped. Values below 48h are clamped up outside dev mode. |
| `GATEHOUSE_POLL_MS` | `1000` | serve | Executor idle poll interval. |
| `GATEHOUSE_AGENT` | `opencode` when `OPENCODE_SESSION_ID` is set, else `agent` | CLI | Agent name in provenance. |
| `GATEHOUSE_SESSION` | `pid-<pid>` | CLI | Session id when `OPENCODE_SESSION_ID` is unset. |
| `GATEHOUSE_TOKEN` | — | CLI | Use this token instead of the cached one. |
| `OPENCODE_SESSION_ID` | — | CLI | Session identity for provenance and token binding. |
| `HERDR_PANE_ID`, `HERDR_WORKSPACE_ID` | `no-herdr` | CLI | Provenance labels only; no herdr API call is made. |
| `NONO_CAP_FILE` | — | CLI | If set, its sha256 is recorded as `capSha` provenance. |

## Configuration page

`http://localhost:<port>/config` is the supported way to change the listening
address, the default nono profile, and the optional native popup without
editing the environment or reinstalling the service. It is served by the same
supervisor process.

- **Loopback only.** A non-loopback peer is refused with `403`, even with a
  valid remote session. The nav link is hidden for remote requests.
- **CSRF protected.** The form carries the same per-process token as every
  other state-changing page.
- **Address changes need the shared passphrase.** The host field accepts a
  comma- or space-separated list (for example
  `127.0.0.1,192.168.192.101`); every address shares the port. A host or port
  change is a deliberate exposure decision, so it also requires the shared passphrase
  enrolled with `gatehouse-passphrase set` (the same secret used for remote
  login and execution approval). If no passphrase is enrolled, the page refuses
  the change and says how to set one. Attempts are rate limited.
- **Profile changes apply live.** The dropdown is populated from
  `nono profile list --json`, so built-in profiles such as `default`, installed
  pack profiles, and user profiles all appear. If nono cannot be run, the page
  falls back to the user profile directory plus `default` and says so. A new
  default nono profile takes effect for new requests immediately. Requests
  already filed keep the profile they were frozen and approved with; changing
  the default never invalidates a pending approval.
- **Native popup is a child.** Ticking the popup starts `gatehouse-notify`
  under the supervisor; unticking stops it. It only reads the inbox and opens
  request pages. If the binary is not installed, the page refuses the change and
  says how to build it.
- **Restart is handled by the supervisor.** When host or port changes, the new
  listener is bound before the old one is torn down when possible, then the UI
  component hands back to the supervisor, which restarts only the UI. The
  executor and in-flight work keep running. A saved address that cannot bind
  stays off; the previous address keeps serving and the page says so.
- **Journaled.** Every accepted change is appended as a `config.change`
  journal entry with the old and new values.

Values are saved to `$GATEHOUSE_STATE/config.json` (mode `0600`). An absent key
falls back to the environment and then the built-in default. `GATEHOUSE_STATE`
and `GATEHOUSE_SOCKET` are deliberately not editable from the page.

## State layout

Default root: `~/.local/state/gatehouse` (owner-only directories).

```
ui.sock                         Unix socket, mode 0600
nono                            Unix socket for nono host approvals, mode 0600
config.json                     saved host, port, default profile, and native popup setting, mode 0600
requests/GH-####.json           normalized request record
runbooks/<sha256>.txt           frozen raw runbook bytes, written once
status/GH-####.json             state, step results, lease, drift, decision summary
decisions/GH-####-<nonce>.json  single-use decision bound to runbook + invocation
leases/<nonce>.json             exclusive claim marker + heartbeat
outputs/GH-####/00.log          per-step stdout/stderr capture
profile-drafts/GH-####.json     draft written by the profile verb
tokens/<token>.json             UI-issued session tokens
agent-tokens/<session>.token    CLI token cache, mode 0600
denials/DN-########.json        captured nono denial records
passkey.json                    the single WebAuthn credential, mode 0600
touch.pub                       pinned Touch ID public key, mode 0600
passphrase.json                 PBKDF2 passphrase verifier, mode 0600
passkey.setup-code              one-time human enrollment code, mode 0600
journal.jsonl                   hash-chained JSONL journal
journal.head.json               newest seq/hash anchor, written after each append
journal.proofs.jsonl            inclusion proofs for folded decisions/executions
counter                         GH-#### sequence
```

`GATEHOUSE_SOCKET` may point outside this tree. The rest of the layout follows
`GATEHOUSE_STATE`.

## Socket permissions

`serve` creates the socket with mode `0600` and removes it on shutdown. State
directories are `0700`; token files are `0600`. The socket is the only RPC
surface on the agent side, so permissions are the first access control:

- same Unix user: may connect and use the CLI;
- other users: cannot connect;
- whole state root: readable only by the owning user (and, for `sandboxed`
  steps, whatever the nono profile grants).

Stale sockets from a previous crash are removed on startup. A second `serve`
against the same socket fails to bind; stop the first one.

## CLI exit codes

| Code | Meaning |
|---:|---|
| 0 | succeeded |
| 10 | denied, or cancelled by the agent |
| 11 | expired before execution |
| 12 | needs info |
| 13 | drifted; re-approval required |
| 14 | still pending (including `wait` timeout) |
| 20 | a step failed |
| 21 | indeterminate; executor vanished or the invocation did not verify |
| 30 | invalid request or argument |
| 31 | rate limited (20 requests per 10 minutes) or inbox full (200 open) |
| 32 | not permitted (token/session mismatch) |
| 33 | UI unavailable (missing socket or no answer) |

## nono grants for the agent profile

The agent runs `gatehouse` inside its existing nono profile (for example
`your-profile`, or whatever `GATEHOUSE_PROFILE` names). That profile needs two
grants and two environment pins:

1. **Connect to the gatehouse socket** —
   `$HOME/.local/state/gatehouse/ui.sock`.
2. **Read/write its own token cache** —
   `$HOME/.local/state/gatehouse/agent-tokens/`. `gatehouse serve` creates it with
   mode `0700` at startup; the CLI writes one token file per session with mode
   `0600`. The directory must exist before the sandboxed session starts, because
   nono resolves grants at launch.
3. **Point the CLI at that server** — set `GATEHOUSE_STATE` and
   `GATEHOUSE_SOCKET` to the same state and socket, so the CLI does not guess and
   does not inherit a dev/test state from the host shell.

Do not grant the agent the whole state root. It contains decisions, the journal,
and the supervisor's token table (`tokens/`, not `agent-tokens/`). Session
scoping is enforced by the token over the socket, so the filesystem grant should
stay narrow.

The nono approval socket is a separate path (`$GATEHOUSE_STATE/nono` by default).
It is for nono's supervisor, not for the sandboxed agent: do not add it to the
agent profile's `unix_socket` grants and do not grant write access to the state
root. See [NONO-APPROVALS.md](NONO-APPROVALS.md).

Merge this into the agent profile's existing `filesystem` and `environment`
objects (concept only; do not copy over the installed profile wholesale):

```json
{
  "environment": {
    "set_vars": {
      "GATEHOUSE_STATE": "$HOME/.local/state/gatehouse",
      "GATEHOUSE_SOCKET": "$HOME/.local/state/gatehouse/ui.sock"
    }
  },
  "filesystem": {
    "allow": [
      "$HOME/.local/state/gatehouse/agent-tokens"
    ],
    "unix_socket": [
      "$HOME/.local/state/gatehouse/ui.sock"
    ]
  }
}
```

Add those entries alongside your profile's current `read`, `allow`,
`unix_socket`, and `bypass_protection` lists, then validate the profile:

```sh
nono profile validate ~/.config/nono/profiles/your-profile.json
```

If you use a non-default state root, substitute the real path in the grants and
both environment pins. If an older `serve` has not created `agent-tokens/`, create
it once outside nono (adjust the state root):

```sh
install -d -m 700 "$HOME/.local/state/gatehouse/agent-tokens"
```
If a connect is denied, use `nono why` to inspect the rule before widening the
profile; the socket path may need the same `bypass_protection` treatment as other
socket paths in the profile.

Note that `serve` itself is not run under nono, so no UI profile is needed and
nothing in this repository is added to nono's profile directory.

## Exposure

The UI binds loopback by default. Binding a ZeroTier or LAN address is possible
with `HOST=...` (one or more addresses) or from the loopback-only `/config`
page, but there is no HTTPS.
A remote peer must log in with the shared passphrase, and every execution
response requires re-entering that passphrase for the single approval. Touch ID
and WebAuthn stay local. Treat wider binding as a deliberate risk, not a feature:
ZeroTier encrypts transport, but the application remains plain HTTP, and the
passphrase and session cookie are exposed on the wire.

When `HOST` is non-loopback, a second listener on `127.0.0.1` uses the same port
and handler, so local review keeps working. Each request is gated on the
receiving listener's actual source IP, not on forwarded headers.

## Troubleshooting

- **`gatehouse: ... not running (no socket at …)` / exit 33** — the CLI could
  not find or connect to the socket. Check that `serve` is running and that the
  CLI has the same `GATEHOUSE_STATE`/`GATEHOUSE_SOCKET`.
- **A request stays `approved`** — `serve` is not alive, or the executor is in
  supervisor backoff. Look at the `serve` stderr lines; there is no separate
  executor to start. A claim failure or invalid invocation leaves the request
  indeterminate (exit 21) rather than retrying.
- **`ui: ... restarting in 1s` or `executor: ... restarting in …`** — the
  supervisor caught a failed or panicked component and is backing off (1s, 2s,
  4s … capped at 30s). One restart is normal after a transient error; repeated
  restarts mean a real problem. Check for a port or socket conflict, then
  restart `serve`.
- **`drifted`** — git HEAD, branch, the nono profile, or a declared input file
  changed after approval. Review and approve again.
- **A saved `/config` address is not active** — the value in
  `$GATEHOUSE_STATE/config.json` takes precedence over the environment. If the
  address could not bind, the previous listener keeps serving and `/config`
  shows both addresses plus the bind error. Fix the saved value and save again.
- **403 / "refused" on a decision POST** — the CSRF token is missing or stale
  (for example after a `serve` restart, which rotates the per-process token), or
  a production execution approval had no verified proof. A remote execution
  approval needs the shared passphrase re-entered for that single-use token. In
  dev mode, execution approvals still need the local-confirm checkbox.
- **"Set up a local proof first"** — the state root has neither `touch.pub` nor a
  valid `passphrase.json`. Run `gatehouse-touch enroll` or
  `gatehouse-passphrase set` on the Mac, then return to the request.
- **"passphrase rejected" / 429** — the passphrase was wrong (the shared token is
  now consumed; restart the approval) or six attempts arrived within five
  minutes. Wait for the window; do not lower the limit.
- **"Register a passkey first"** — only applies to the optional WebAuthn
  fallback. Open `http://localhost:<port>/setup/passkey` on the Mac and complete
  Touch ID.
- **Setup code missing or rejected** — read
  `$GATEHOUSE_STATE/passkey.setup-code` outside nono (default
  `~/.local/state/gatehouse/passkey.setup-code`) and enter it on the setup page.
  The code is deliberately not in the page, JSON, journal, or logs. If the file
  is missing while no passkey exists, the next begin/restart generates a new one.
- **"Too many setup attempts"** — enrollment begin is limited to five attempts
  per ten minutes. Wait for the window or restart `serve`; do not lower the
  limit.
- **Dangerous confirm page says "Open this on localhost"** — you reached the UI
  as `127.0.0.1`, a `.nip.io` name, or a mesh address. WebAuthn only runs on the
  `localhost` origin; follow the link.
- **"confirmation expired or already used"** — the five-minute, single-use
  confirmation ceremony elapsed or was replayed. Reload the request and start
  the execution approval again.
- **Touch ID prompt never appears** — passkeys need a platform authenticator
  and a secure context. `http://localhost` qualifies; plain HTTP on any other
  host does not.
- **`not permitted` (exit 32)** — the token does not match the request's
  session. Run `gatehouse whoami`; clear the cached token under
  `agent-tokens/` if the session identity changed.
- **Permission denied on the socket or token directory inside the sandbox** —
  the agent profile lacks the two grants above. Add them and re-validate; do not
  widen to the whole state root.
- **Socket exists but nothing answers** — a crashed process left a stale file or
  another process owns it. Remove `ui.sock` only after confirming no `serve` is
  running; `serve` removes it on a clean shutdown.
