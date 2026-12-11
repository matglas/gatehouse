# Security model and audit semantics

Status: implemented.

gatehouse is a local human approval gate. It does not sandbox a process, prove
who a remote user is, or produce tamper-evident evidence. It protects one
transition: an agent asks to do something, a human sees the exact frozen bytes,
and an executor runs only what that human approved.

This document describes the boundary the code actually enforces, the assumptions
it makes, and what the audit journal does and does not mean. It is not the
vulnerability-reporting policy ([SECURITY.md](../SECURITY.md)) or the full design
document ([PRD.md](PRD.md)).

## 1. Scope and non-goals

gatehouse assumes a single trusted Unix account on a trusted machine.

It is not:

- a sandbox — [nono] enforces sandboxed steps; `host` steps run as your user
  outside nono;
- an identity provider — the actor label is not an authenticated identity;
- a network service — loopback is the default, and remote access is a deliberate
  single-user exposure with a shared passphrase;
- a chat or steering surface — the agent receives only its own status and the
  human note;
- an evidence system — the journal is a local hash-chained ledger, but not a
  signed audit log or an externally witnessed transparency log.

It is a gate. Once a human approves a command, gatehouse is no longer deciding
what that command may do; for `host` steps, no sandbox remains.

## 2. Actors and trust boundaries

| Actor or component | Trust | Can do |
|---|---|---|
| Agent inside nono | Untrusted | File requests and revisions, read its own status, reply, cancel over the Unix socket |
| `gatehouse` CLI | Untrusted, but runs as the user | Authenticate to the socket with a session token and speak the RPC protocol |
| `gatehouse serve` | Trusted code, untrusted input | Run the Store, UI, RPC, and executor in one process outside nono |
| HTTP reviewer | Trusted human presence, untrusted agent text | View requests and the journal; submit decisions after proof |
| Executor | Trusted, deliberately ignorant | Claim a decision, verify hashes and preconditions, run the frozen steps |
| nono | External enforcement boundary | Apply the per-step profile and grants for `sandboxed` steps |
| State directory | Trusted because only the Unix user can write it | Hold requests, runbooks, decisions, leases, outputs, proofs, journal |

The important boundaries are:

1. **The agent never writes state.** Its only channel is the Unix socket. It
   cannot create a decision, change a status, or append to the journal.
2. **The UI cannot execute.** HTTP handlers can write a decision but have no code
   path into the executor. The executor polls the shared Store independently.
3. **The executor does not choose.** It re-reads the frozen runbook, recomputes
   the approved invocation hash, and runs exactly those bytes.
4. **The human is the authorization authority.** gatehouse does not infer intent
   or turn a policy result into an approval.
5. **The Unix account is the outer wall.** A same-user process that can write the
   state directory can forge or delete state. That is out of scope, not a bug in
   the gate.

```text
agent in nono ──socket──> gatehouse serve ──> executor ──> nono run / host argv
                              │  ▲
                              │  └── HTTP review UI ── human + local proof
                              └───── Store (state files, journal)
```

## 3. The approval path

1. The CLI sends a runbook and provenance over the socket.
2. `serve` normalizes it, records the request, writes the raw runbook bytes once
   under `runbooks/<sha256>.txt`, and puts the request in `needs_you`.
3. The human reviews provenance, argv tokens, the union of grants, computed risk,
   and preconditions. Agent-authored text is rendered as text.
4. An execution decision binds the request id, runbook sha256, rendered
   invocation sha256, mode, starting step, narrowing, and a nonce. It expires
   after the runbook's TTL (default 15 minutes).
5. The executor claims the decision with an exclusive lease, marks it consumed,
   re-reads the frozen bytes, rechecks the invocation hash, and checks
   preconditions before every step. A mismatch fails closed.
6. Each step is a separate child process: `nono run` for `sandboxed`, raw argv for
   `host`.

A checkpoint pauses **after the marked step succeeds**, before the next step
starts. Resuming is a new decision, with its own proof, for the remaining steps.
A checkpoint on the final step is a no-op. The seven human responses, and how
the three execution approvals differ from the four non-executing responses, are
described in [RESPONSES.md](RESPONSES.md).

## 4. Security invariants

| # | Invariant |
|---|---|
| S1 | Agents cannot write decisions, status, or the journal. |
| S2 | The HTTP UI has no execution path; the executor is a separate package and goroutine in the supervised process. |
| S3 | The executor has no code path that chooses what to run. |
| S4 | Execution uses only frozen argv; no re-reading of agent-authored files at run time. |
| S5 | An approval is `(request, runbook_sha256, invocation_sha256, nonce)`, single-use, TTL-bound, and consumed on claim. |
| S6 | Precondition mismatch aborts. There is no warnings-and-continue mode. |
| S7 | Every `sandboxed` execution names a nono session; `host` executions have no nono record. |
| S8 | Agent text is text: strict CSP, no inline script, no auto-linking, no HTML, no remote assets. |
| S9 | Provenance is stamped from inherited environment and `NONO_CAP_FILE`; v1 records it but does not independently verify it. |
| S10 | Execution verbs require a verified human-presence proof; dev mode is an explicit, loopback-only exception. |
| S11 | Decision and reply POSTs require a per-server CSRF token; CSRF is not authentication. |
| S12 | nono host approvals are loopback-only, have no execution path, and grant one host/port for at most one nono session. |

## 5. Authentication, proof, and authorization

### Agent socket access

The Unix socket is the agent's only RPC surface. `serve` creates it with mode
`0600`; other Unix users cannot connect. The agent profile needs only connect
access to the socket and read/write access to its own token cache, not the state
root.

`hello` issues a token bound to the CLI's session string. The CLI caches it at
`agent-tokens/<session>.token` with mode `0600`. The token scopes `status`,
`revision`, `reply`, and `cancel` to that session, so one agent cannot read
another session's requests or see the journal. Request creation is rate-limited
per session, and the inbox has a fixed cap.

Step output is withheld by default. The `status` reply carries a step's bounded
4 KiB tail only after the human clicks **Approve agent retrieval** for that
step — always available for a failed step, and for a successful step only when
its runbook set `retrieve_output`. Each approval is stored in
`status/GH-####.json` (`steps[].retrieval`) and journaled as
`retrieval.approved`. The full output stays in `outputs/GH-####/NN.log` under the
state root and never crosses to the agent.

`gatehouse wait --output` may arm a 60-second, in-memory display window so the
human sees which retrieval button the waiting agent needs. It is advisory only:
it survives while the CLI polls (10-second presence lease), is never journaled,
cannot approve anything, and disappears on restart. The human's click remains
the only disclosure event.

### Loopback

Loopback (`localhost`, `127.0.0.1`, `::1`) is unauthenticated. The trust boundary
is the Unix user. Any same-user process can load the UI, but execution still
requires a human-presence proof. Gating is based on the actual socket peer, never
on `Host` or forwarded headers.

### nono host approvals

`serve` opens a second Unix socket (`$GATEHOUSE_STATE/nono`, mode `0600`) for
nono's unsigned approval-webhook v1. Only `network` host requests are decided.
The human clicks **Allow once**, **Always allow (this session)**, or **Deny** on
the loopback `/nono` page. There is no execution path and no proof ceremony: the
grant is one host and port for one connection, or for the rest of the nono proxy
session. The socket belongs to nono's supervisor; the agent profile must not
grant it. Because loopback is unauthenticated, a sandbox that can reach the UI
port could scrape the CSRF token and approve its own host requests, so keep the
agent's network blocked. Every decision is journaled as `nono.approval.*`; the
native popup only opens the page and never submits a decision.

### Remote login

A non-loopback peer must log in with the shared passphrase. With no passphrase
enrolled, remote access is disabled. Enrollment reads the plaintext from a TTY
with echo disabled and stores only a PBKDF2 verifier in `passphrase.json`; the
plaintext is never stored. Remote login necessarily submits the passphrase in a
form over the network, which is why remote exposure belongs on a trusted private
network or behind HTTPS.

- A successful login creates a random in-memory session valid for 12 hours.
- The cookie is `HttpOnly` and `SameSite=Lax`; `Secure` is set over TLS.
- The login POST carries a short-lived CSRF cookie and matching form field.
- Login attempts are limited to 5 per 5 minutes per source IP.
- Login is viewing access only. It never authorizes execution.

### Execution proof

Every execution verb — `approve-scoped`, `resume`, and `full` — requires a
verified proof in production. There is no plain-click execution path.

- **Local:** Touch ID (login-Keychain P-256 key plus an explicit
  LocalAuthentication prompt) or the shared passphrase, entered either into the
  local helper or into the loopback-only proof page. An optional WebAuthn
  passkey can be chosen on the proof page when registered; it may be backed by
  iCloud Keychain and is not the local-only key.
- **Click to prompt:** the local proof page may start the installed
  `gatehouse-touch` for a live ceremony. The launcher requires a loopback socket
  peer, the `localhost` origin, CSRF, and a live binding, uses fixed argv, and
  never resolves the helper through `PATH`. It can open the prompt but cannot
  produce a signature without the Keychain key and a biometric match.
- **Remote:** the human re-enters the shared passphrase for that single
  approval. Touch ID and WebAuthn stay local/loopback. A logged-in session, a
  local Touch ID signature, and a WebAuthn assertion are all insufficient from a
  remote source.
- A confirmation creates one single-use ceremony valid for 5 minutes, bound to
  the request id, verb, note, from-step, runbook sha256, and invocation sha256.
  For local proof, whichever enrolled helper posts first consumes it.
- Wrong passphrase attempts are limited to 5 per 5 minutes per source IP. The
  ceremony token is consumed even on failure, so a failed proof must restart from
  the request page.

Non-executing responses — `deny`, `needs-info`, `info`, and `profile` — cannot
run anything and stay click-only after the access gate. `profile` writes a draft
only; promotion remains manual.

`GATEHOUSE_USER` is an actor label written to decisions and the journal. It is
not authenticated and is not a security boundary.

### CSRF

Every decision and reply form carries a per-server CSRF token. A missing or wrong
token returns 403 before any state change. The token stops cross-origin form
forgery; it is not authentication, and any peer that can load the UI can read it.
CSRF is explicitly insufficient for execution approvals.

### Development mode

`gatehouse serve --dev` (or `GATEHOUSE_DEV=1`) is loopback-only, refuses a
non-loopback `HOST`, accepts the local-confirm checkbox, and shows a banner. It
disables the production proof requirement. Use it only with temporary state and
never against the real state root or the live service.

## 6. Execution modes and blast radius

| Mode | How it runs | Evidence | Risk |
|---|---|---|---|
| `sandboxed` | Each step is `nono run --profile …` with the approved grants | nono session named `gatehouse-GH-####-<step>` | Bounded by the nono profile and per-step grants |
| `host` | Each step is raw argv as your user, outside nono | gatehouse journal only | Unbounded by gatehouse; the dangerous mode |

The mode is proposed by the agent, shown on the card, frozen into the decision,
and never hidden. `host`, credential paths, shell use, and writes outside the
project are treated as dangerous for messaging and review. A profile-only run
(`full`) is not broader: for sandboxed steps it omits the step grants.

Preconditions (git HEAD/branch/dirty, profile sha, declared input shas) are
snapshotted at approval, checked at claim, and rechecked before every step.
Undeclared inputs are labelled "unverified" rather than implying they were
checked.

## 7. Exposure and transport

- The UI binds `127.0.0.1:4137` by default.
- Setting `HOST` to a non-loopback address opens a second loopback listener on the
  same port and handler. Each request is gated on the receiving listener's actual
  source IP, so a mesh connection stays remote.
- Remote HTTP is plain HTTP. ZeroTier or another private mesh encrypts the link,
  not the application. Use a trusted network or terminate HTTPS at a reverse
  proxy.
- Do not put the UI behind a reverse proxy that makes all upstream connections
  appear to come from loopback. The server trusts the socket peer; a
  loopback-terminating proxy would silently turn unauthenticated loopback mode
  into unauthenticated remote access.
- The whole `serve` process runs outside nono as your user. Only executed steps
  are sandboxed, and only when their mode is `sandboxed`.

## 8. Threats and residual risk

| Threat | Mitigation | Residual risk |
|---|---|---|
| Prompt-injected agent writes a persuasive malicious runbook | Facts/claims separation; computed risk; argv tokens; grants enumerated; shell and writes flagged | The human can still misjudge an intentionally approved command |
| Forged provenance | Environment and cap-file hash recorded in the request | Not independently verified in v1 |
| Approval replay | Nonce, TTL, exclusive lease, consumed flag, hash binding | Same-user state write can forge state |
| TOCTOU after review | Content-addressed frozen bytes; executor never reads the agent's request directory | Only declared inputs are checked; undeclared inputs are unverified |
| Confused deputy / broad grant | Union delta rendered; per-step grants; profile-only run is a separate verb | The approved union can still be broad; the profile-only run uses fewer grants |
| Journal tampering | Hash chain, Merkle checkpoints, head anchor, `journal verify` | A consistent rewrite of the whole state directory is not caught without an off-box anchor; a forged self-consistent record is indistinguishable |
| Request flooding | 20 requests per 10 minutes per session; inbox cap of 200; 64 KB runbook cap | New sessions can create new budgets |
| Cross-origin form forgery | Per-server CSRF token on every decision/reply form | CSRF is not authentication; same-user peers can read the token |
| XSS via agent text | `html/template` escaping; strict CSP; no inline script, HTML, or remote assets | Browser or OS compromise |
| Data exfiltration by composition | Cumulative egress view; checkpoint after the step before a write/egress step | The human must notice the composition |
| Stolen remote device | Login session is view-only; per-approval passphrase proof | Anyone with the shared passphrase can approve |
| Plain HTTP on the mesh | ZeroTier or another private network | No application-layer confidentiality |
| Local account compromise | Out of scope | A same-user process can read state, edit the journal, connect to the socket, or run the CLI |

Explicitly out of scope:

- a process that can already write the state directory, read `passphrase.json`,
  or run code as your user;
- offline guessing of a passphrase record if the state root is readable;
- direct edits to state files by the owner;
- root or administrator compromise;
- compromise of nono, the nono profile, or the operating system;
- an intentionally approved destructive command;
- compliance evidence, chain of custody, or non-tamper-evidence claims.

## 9. What “audit” means

“Audit” in gatehouse means two different records. Keep them separate.

### 9.1 Two records

| Record | Where | What it is |
|---|---|---|
| gatehouse journal | `journal.jsonl`; `/audit` and `/m/audit`; `gatehouse journal verify` | Hash-chained JSONL ledger of requests, decisions, and executions |
| nono audit | nono's own store; `nono audit list/show/verify` per nono | Per-sandbox evidence of what nono allowed for a `sandboxed` step |

gatehouse records the deterministic nono session name
(`gatehouse-GH-####-<step>`) but does not duplicate, import, or verify nono's
record. For `host` steps there is no nono session, so the gatehouse journal is
the only record — and it is an operational log, not independent evidence.

The agent CLI has no audit access; `/audit` is a human reviewer view of the
journal. `gatehouse journal verify` is a local integrity check, not a
compliance artifact.

### 9.2 The gatehouse journal

The journal is a JSONL file at `$GATEHOUSE_STATE/journal.jsonl`, created with mode
`0600`. Each record is written with `O_APPEND`, fsync'd, and assigned a monotonic
`seq` under a lock directory. The reader skips blank or unparseable lines, so a
crash can tear only the final line and everything that parses is kept.

It is a hash-chained ledger:

- each v2 record carries `v`, `prev`, and `hash`. `hash` is the sha256 of a
  domain tag plus the canonical record without `hash`; `prev` is the previous
  record's hash. The first chained record uses 64 zeros.
- a `journal.checkpoint` record closes a run every 1000 entries with a Merkle
  root over that run, its `from_seq`/`to_seq`, and a spine summary
  (`first_ts`, `last_ts`, counts by type and actor).
- after every append the newest `seq` and `hash` are written to
  `journal.head.json`. For an execution approval the journal entry is written
  before the decision file, and its `seq`/`prev` are stored in the decision as
  `journalSeq`/`journalHash`, so the approval and its evidence are adjacent and
  bind each other.
- `gatehouse journal verify [--deep]` re-walks the chain, re-checks every
  retained checkpoint root, confirms that a missing run is covered by a
  checkpoint and is either past the retention floor or named by a fold record,
  checks the head, and with `--deep` checks folded-run inclusion proofs and the
  decision anchors.
- `/audit` shows the shallow result as a badge.

What this detects: edits, reordering, insertions, deletion of a middle record,
and truncation of the tail relative to the anchor.

What it still cannot do:

- an attacker who can rewrite the whole state directory consistently (journal,
  head, decisions, proofs) is not caught; the check is local and has no external
  witness;
- a record forged by any process that can write the state directory is
  self-consistent;
- events gatehouse never saw, and for `host` steps any independent sandbox
  record;
- root can do anything.

Treat verification as corruption- and accident-evidence, not as proof against a
determined same-user attacker. To turn it into real evidence, copy
`journal.head.json` (or a signed checkpoint) somewhere the writer cannot reach.
That export is the remaining step, and the anchor is already the right value to
carry.

### 9.3 Record shape

```json
{
  "seq": 42,
  "ts": "2026-12-06T12:34:56.789Z",
  "type": "decision.approve-scoped",
  "actor": "human:matthias",
  "subject": "GH-1042",
  "payload": {
    "nonce": "…",
    "runbook_sha256": "…",
    "invocation_sha256": "…",
    "ceremony": "touch-id",
    "proof_verified": true,
    "from_step": 0,
    "narrowed": true
  },
  "nono_session": "",
  "mode": "sandboxed",
  "v": 2,
  "prev": "…64 hex characters…",
  "hash": "…64 hex characters…"
}
```

| Field | Meaning |
|---|---|
| `seq` | Monotonic sequence number assigned by the writer |
| `ts` | UTC timestamp written by the writer |
| `type` | Event family and action |
| `actor` | `agent:<name>`, `human:<label>`, `executor`, or `gatehouse` |
| `subject` | Request id, or empty for journal control records |
| `payload` | Event-specific facts: hashes, argv, notes, exit data, refs |
| `nono_session` | Session name for a sandboxed step; empty for host and non-execution events |
| `mode` | `sandboxed` or `host` when applicable |
| `v`, `prev`, `hash` | Chain format version, previous hash, and this record's hash (absent on legacy entries) |

The actor label is a label, not a verified identity. The proof ceremony and
`proof_verified` flag are the security-relevant fields for an execution
approval.

### 9.4 Event families

| Type | Meaning |
|---|---|
| `request.created`, `request.superseded` | A request was filed; a revision is a new request and the parent is superseded |
| `request.cancelled`, `request.expired` | The agent cancelled or the approval TTL elapsed |
| `decision.needs-info`, `decision.deny`, `decision.info-only` | A non-executing human response |
| `decision.draft-profile` | A profile draft was written; nothing was promoted |
| `decision.approve-scoped`, `decision.full`, `decision.resume` | An execution approval, with nonce, hashes, ceremony, and expiry |
| `message.agent` | The agent replied; only the character count is journaled |
| `denial.captured` | A nono denial was captured for intake |
| `execution.refused` | The executor refused to run a claimed decision; no step started |
| `execution.start` | An approved invocation began |
| `execution.step.start` | One step's exact rendered argv, argv hash, cwd, and nono session |
| `execution.step.ok`, `execution.step.failed` | Exit code, duration, timeout, output sizes and hashes, output reference |
| `execution.checkpoint` | The run paused after the marked step, before the remaining steps |
| `execution.succeeded`, `execution.failed` | Terminal outcome of the approved invocation |
| `execution.drifted` | Preconditions changed; the run stopped and needs a new approval |
| `execution.indeterminate` | The executor disappeared mid-step or a consumed approval was never run; it is not retried automatically |
| `journal.genesis` | Binds the unhashed legacy prefix when an older journal is upgraded; carries its count and sha256 |
| `journal.checkpoint` | Closes a run with a Merkle root, sequence range, and spine summary |
| `journal.fold` | Records that a checkpointed run was dropped after the retention floor |

### 9.5 What the journal can answer

- Which request existed, who (by label) filed it, and what it claimed.
- Which raw runbook hash and which rendered invocation hash were approved.
- Which human verb ran, with which ceremony, note, expiry, from-step, and
  narrowing.
- What the executor actually ran: argv, argv hash, cwd, exit status, duration,
  expected exit, timeout, output sizes and hashes, and the output file reference.
- Which nono session belongs to a sandboxed step.
- When a checkpoint paused the run, when drift stopped it, and when a refusal or
  indeterminate state occurred.

### 9.6 What the journal cannot prove

- That the whole state directory was not rewritten consistently after the fact,
  or that the head was not replaced. Verification is local and unanchored
  outside this machine.
- That the actor label corresponds to a real person. The proof shows that a
  Touch ID signature or passphrase check succeeded; it does not establish a
  separate identity.
- That a `host` execution happened as recorded. There is no independent sandbox
  record for host steps.
- That no execution happened outside gatehouse.
- That the complete output was captured. Each stream keeps the first 256 KiB and
  a rolling 4 KiB tail; the journal records hashes and an `output_ref`, not a
  promise of a complete transcript.
- That the human read or understood the page. The ceremony binds the approval to
  the request, verb, note, from-step, and hashes; it does not prove comprehension.
- Regulatory compliance, chain of custody, or non-repudiation.

### 9.7 Reading and correlating

The `/audit` page is a newest-first view of `journal.jsonl` with the shallow
verification result. `/m/audit` is the mobile view. Check integrity from a
shell, ideally outside nono:

```sh
./bin/gatehouse journal verify          # chain, checkpoints, folds, head
./bin/gatehouse journal verify --deep    # also proofs and decision anchors
```

Folded runs are reported by range, count, and Merkle root rather than as gaps.

For a sandboxed execution, correlate:

1. `request.created` — the runbook and invocation hashes.
2. `decision.<verb>` — the human verb, nonce, ceremony, and binding.
3. `execution.start` and `execution.step.*` — the nonce, argv, exit, and
   `nono_session`.
4. `nono audit list/show/verify` — nono's own record for that session name.

The decision record on disk is `decisions/GH-####-<nonce>.json`; the frozen
runbook is `runbooks/<sha256>.txt`; step output is `outputs/GH-####/NN.log`. The
journal references these by hash or path, so keep them together if you care about
later review. If nono prunes a session before you inspect it, the journal's
session reference becomes unverifiable.

### 9.8 Retention and folding

Journal entries are never dropped sooner than 48 hours after they were
recorded. `GATEHOUSE_JOURNAL_FOLD_AFTER` may raise that floor; it is clamped up
to 48h outside dev mode.

serve (and `gatehouse journal fold`) closes a run with a `journal.checkpoint`
every `GATEHOUSE_JOURNAL_CHECKPOINT_EVERY` entries (default 1000). When the
newest event in a checkpointed run is at least 48h old, it appends a
`journal.fold` record and removes that run's entries. This is the only automatic
deletion.

Kept indefinitely: each checkpoint (with its Merkle root and spine),
`journal.head.json`, and `journal.proofs.jsonl` inclusion proofs for every
`decision.*` and `execution.*` entry in a dropped run. A specific approval or
execution therefore stays provable against its retained root even after its
neighbours are gone. A `journal.fold` record is kept with the run until a later
checkpoint covers it; if it is itself folded, verification still accepts the
older gap because the retained checkpoint's spine is older than the floor.

`gatehouse admin drop <id>... --yes` is incident cleanup, not audit preservation.
It removes requests, statuses, decisions, outputs, matching leases, and profile
drafts and leaves the journal alone, so the request's journal entries remain
until the retention floor folds them. Run it outside nono, after stopping or
restarting the old `serve`. Do not expect it to erase a record before 48h; if
that matters, treat the state directory as compromised and follow the incident
procedure instead.

## 10. Operational checklist

- Keep the state root `0700` and the socket/token files `0600`. Do not loosen
  them to make a tool work.
- Run `serve` outside nono; let nono scope only executed steps.
- Keep the UI on loopback unless you deliberately need remote access. On a mesh,
  use a trusted private network and remember the application traffic is plain
  HTTP.
- Enroll the shared passphrase if you use remote access; prefer Touch ID locally.
  Never put the passphrase in argv, environment, a pipe, or logs; the remote login
  form is the necessary network path, so protect that path.
- Treat `GATEHOUSE_USER` as a label, not authentication.
- Use `--dev` only with temporary state and a loopback host. Never against real
  state, the live service, or port 4137.
- Run `gatehouse journal verify --deep` after an incident and keep the output.
  For stronger evidence, copy `journal.head.json` and the journal off-box to
  append-only/WORM storage or sign the head externally. For sandboxed steps,
  preserve the corresponding nono sessions.
- Remember the scope: the gate protects the approval, not the machine after an
  approval. `host` mode is the dangerous mode.

## 11. Related docs

- [SECURITY.md](../SECURITY.md) — vulnerability reporting and supported versions
- [AGENTS.md](../AGENTS.md) — hard approval rules for agents
- [RESPONSES.md](RESPONSES.md) — the seven review responses and when to use them
- [PRD.md](PRD.md) — requirements, state machine, and design threats
- [INSTALL.md](INSTALL.md) — state layout, socket permissions, dev mode
- [REMOTE-LOGIN.md](REMOTE-LOGIN.md) — remote login and per-approval proof
- [LOCAL-TOUCH.md](LOCAL-TOUCH.md) — Touch ID and passphrase helpers
- [SERVICE.md](SERVICE.md) — running `serve` at login

[nono]: https://nono.sh
