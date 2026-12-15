# Changelog

All notable changes to gatehouse are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- nono host approvals on localhost: `serve` now listens on a second Unix
  socket (`$GATEHOUSE_STATE/nono`, mode `0600`) for nono's unsigned
  approval-webhook v1. Network host requests appear on `/nono` and in the
  native popup with **Allow once**, **Always allow (this session)**, and
  **Deny**. The decision grants one host and port, never execution, and needs
  no password or Touch ID. Only `network` requests are decided; other
  capability types are denied. See [docs/NONO-APPROVALS.md](docs/NONO-APPROVALS.md).
- `gatehouse service restart [--dry-run] [--force]`: restart the launchd job
  from outside the job (`kickstart -k`, or bootstrap/enable when unloaded), wait
  up to 5s for the new pid, and warn when launchd runs a different binary than
  the one invoked. It refuses inside the job (`XPC_SERVICE_NAME=gatehouse` or
  `GATEHOUSE_STEP=1`) unless `--force` is set. `gatehouse service status` now
  reports a plist that is unreadable in the current sandbox as not visible
  instead of failing.
- Optional native approval popup built with [Rune](https://github.com/anomalyco/rune)
  in `tools/gatehouse-notify/`, plus the read-only `GET /inbox/notify` JSON
  snapshot it polls. `make notify` builds it into `bin/gatehouse-notify`; the
  loopback-only `/config` page can start it as a supervised child of `serve`
  (`"notify": true` in `config.json`, `GATEHOUSE_NOTIFY=1` as the environment
  fallback). The card is centered, always on top, and opens the request when
  clicked; it never approves or executes anything. See
  [tools/gatehouse-notify](tools/gatehouse-notify/).
- `gatehouse wait <id> --output` and `gatehouse request --wait --output`: after
  the request is terminal, wait up to 60 seconds for the human to approve agent
  retrieval of step output. The detail page shows a countdown bar on each
  eligible button while the CLI is waiting; the window is in-memory and the
  human's click is still the only approval.
- Hash-chained journal (`v`, `prev`, `hash`) with a Merkle checkpoint every
  1000 entries, a `journal.head.json` anchor written after every append, and the
  approval-time head copied into each execution decision record.
- `gatehouse journal verify [--deep] [--json]`: checks chain continuity,
  checkpoint roots, fold coverage, the head anchor, and with `--deep` folded-run
  inclusion proofs and decision anchors. `/audit` shows a shallow result.
- `gatehouse journal fold`, plus automatic folding from serve. A checkpointed
  run is dropped only after a 48h floor, keeping its checkpoint and its
  decision/execution inclusion proofs (`journal.proofs.jsonl`). A fold record
  lasts until a later fold covers it; the checkpoint spine still explains the
  older gap.
- Journal entries written before the chain are bound by a `journal.genesis`
  record and reported as an explicitly unverified prefix.
- Loopback-only `/config` page to change the HTTP listening address and the
  default nono profile. Address changes require the shared passphrase, bind the
  new listener before teardown when possible, and restart only the UI through
  the supervisor; profile changes apply to new requests immediately.
- `$GATEHOUSE_STATE/config.json` (mode `0600`) as a sparse overlay for `host`,
  `port`, and `profile`. It takes precedence over `HOST`, `PORT`, and
  `GATEHOUSE_PROFILE`, so a launchd restart keeps the values saved from the page.
- The host value accepts a comma- or space-separated list of listen addresses.
  Every address shares the port; a non-loopback-only list still gets a loopback
  companion so `/config` stays reachable.
- Live detail pages: the executor persists a rolling stdout+stderr tail for the
  running step, `/r/<id>/live` serves it to the authenticated page, and
  `detail.js` follows it in place. The active step and the finished output
  scroll into view automatically.
- The desktop and mobile progress bars are split into one segment per step:
  pending, blue and pulsing while running, green when finished, red on failure.
  The desktop bar sticks under the top bar while the page scrolls.
- `docs/mocks/` previews the five-minute proof countdown and the inbox-arrival
  countdown animation.
- The local proof pages show a live five-minute countdown with a ring, rail, and
  digits. It turns amber and then red, and disables the approval controls when
  the single-use token expires.
- Click-to-prompt Touch ID on the local proof page. A loopback-only,
  CSRF-gated `POST /r/<id>/touch` starts the installed `gatehouse-touch` for the
  live ceremony, so the native prompt appears without copying a Terminal
  command. The launcher uses fixed argv, one prompt per token, and a launch rate
  limit; the Terminal helper and browser passkey remain.
- Declared shell steps (`run: |` with `shell: true`) and explicit
  `bash -c` / `sh -c` argv steps render on the request page as a numbered block
  with the interpreter header, AST-based highlighting, and a strip that
  separates what the highlighter understood (commands, redirections) from what
  it could not resolve (substitutions, `eval`, `source`). When the body parses,
  a **raw / formatted** toggle offers a display-only AST-formatted view (same
  `mvdan.cc/sh/v3` printer as shfmt), with embedded `python`/`node` here-doc
  bodies re-indented for reading; raw remains the exact bytes that run. The body
  is never folded. argv chips use the same semantic palette (command, flag,
  path, leading `NAME=value`). Highlighting and formatting are
  presentation-only: derived from the frozen argv at render time and never
  changing the runbook hash, the decision binding, or execution. Vendors
  `mvdan.cc/sh/v3` (BSD-3-Clause) at v3.12.0 for the parser. `gatehouse seed`
  adds a fourth demo request with a compact `bash -c` body and both heredocs.

### Fixed

- The loopback `/config` form no longer lets a password manager write its saved
  username into the host or port input when it fills the shared-passphrase
  field. Both address inputs are marked `data-1p-ignore`, so only the passphrase
  is filled.
- The native approval popup is started with a `http://localhost:<port>` origin
  instead of a bound `127.0.0.1`/`::1` literal, so clicking a card opens a
  working approval page. Opening `127.0.0.1` sent dangerous approvals to the
  "open on localhost" interstitial because the passkey is registered for the
  `localhost` RP ID.
- The loopback `/config` profile dropdown now lists every profile nono can run
  by reading `nono profile list --json`: built-in profiles such as `default`
  and installed pack profiles were missing because only the user profile
  directory was scanned. When the CLI cannot be run, the page falls back to the
  directory plus the built-in default and explains the degraded list. Pack
  references (`namespace/name`) are accepted, and profiles that nono reports
  with a parse error are not offered.

### Changed

- The supervisor restarts a component immediately, without backoff, when it
  returns a restart request. Ordinary failures keep exponential backoff.
- Requests keep the nono profile they were frozen with. Changing the default
  profile no longer changes the re-rendered invocation of a pending request.
- `gatehouse admin drop` no longer rewrites `journal.jsonl` and no longer writes
  `journal.redactions.jsonl`. It removes requests, statuses, decisions, outputs,
  leases, and profile drafts; journal entries stay until retention folds them.
- The audit docs now describe the local tamper-evidence limits: a consistent
  rewrite of the whole state directory is not detected without an off-box anchor.

### Security

- Live step output is exposed only to the human detail page and its
  session-gated endpoint. The agent-facing status still withholds every tail
  until the human approves retrieval for that step.
- `/config` is loopback only even for an authenticated remote session, is CSRF
  protected, and requires the shared passphrase for any host or port change.
  Failed attempts are rate limited. If the saved address cannot bind, the
  previous listener keeps serving instead of taking the UI down.
- The journal now detects edits, reordering, mid-file deletion, and tail
  truncation locally. It is not signed and has no external witness, and it is
  not a compliance or non-repudiation artifact.

## [0.1.0] - 2026-12-06

Initial public release.

### Changed

- Rewrote the implementation in Go as a single supervisor process.
  `gatehouse serve` now runs the store, the loopback HTTP review UI, the Unix
  socket RPC endpoint, and the executor in one supervised binary, with restart
  and backoff per component and graceful shutdown on `SIGINT`/`SIGTERM`.
- Consolidated the agent CLI (`request`, `status`, `wait`, `reply`, `cancel`,
  `whoami`, `wrap`, `seed`, `version`, `admin`) into the same binary, talking
  to `serve` only over the socket.
- Replaced the previous TypeScript implementation and its build tooling with
  vendored Go dependencies (`gopkg.in/yaml.v3`,
  `github.com/go-webauthn/webauthn`) and an offline `make build`.

### Added

- Local Touch ID proof for dangerous approvals: a login-Keychain P-256 key
  with a trusted-application ACL, gated by an explicit LocalAuthentication
  prompt, verified by the server against a pinned public key. No Secure
  Enclave, no iCloud/Keychain syncing, no Developer certificate.
- Local passphrase proof for dangerous approvals: a PBKDF2 verifier (600,000
  iterations) typed only into the helper with echo disabled, rate-limited, and
  never accepted through argv, environment, pipes, HTML, or logs.
- One shared, single-use, five-minute confirmation ceremony for dangerous
  verbs, bound to the request id, verb, note, from-step, runbook sha256, and
  invocation sha256.
- Dev mode (`gatehouse serve --dev` or `GATEHOUSE_DEV=1`) for approval-flow
  testing with temporary state and a loopback port. It refuses a non-loopback
  `HOST`, shows a prominent warning banner, and accepts the local-confirm
  checkbox instead of a real proof.
- `gatehouse admin drop` for removing incident requests, statuses, decisions,
  outputs, matching leases, and profile drafts, with a plan-only default,
  journal redaction records, and warnings for a live serve or lease.
- Optional WebAuthn passkey fallback for dangerous approvals, with one-time
  human enrollment codes, localhost-origin enforcement, CSRF, and rate limits.
- `make helpers` to build the macOS Touch ID helper (Swift, ad-hoc codesign)
  and the portable Go passphrase helper.

### Security

- Decisions are nonce-bound, single-use, expiring, and claimed with an
  exclusive lease. The executor re-checks the runbook bytes, rendered
  invocation hash, and declared preconditions before every step, and fails
  closed on drift.
- Dangerous approvals require loopback and a verified local proof (Touch ID or
  passphrase) or the optional WebAuthn assertion; safe sandboxed
  `approve-scoped` work remains click/CSRF approval and can still be approved
  from the mesh.
- The HTTP UI has no execution path; agent text is escaped under a closed CSP,
  and decision/reply forms carry a per-server CSRF token.

[0.1.0]: https://github.com/matglas/gatehouse/releases/tag/v0.1.0
