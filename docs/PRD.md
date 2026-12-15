# gatehouse — Product Requirements

**Status:** implemented (Go, local v1)
**Version:** 0.1
**Date:** 2026-12-05
**Owner:** The gatehouse Authors
**Scope:** v1 (approval inbox)

---

## 1. Summary

`gatehouse` is the human gate for a sandboxed agent harness. Agents run inside
[nono] profiles with least privilege. When an agent needs something outside its
sandbox — a network domain, a path, a socket, a shell step, a sequence of
commands — it files a **request**. The request is rendered as a **frozen
runbook** with attested provenance, a computed capability delta, and checked
preconditions. A human reviews it in a light web UI and approves, denies, or
sends it back for clarification. Approval produces a single-use, hash-bound
decision that the **executor** — a separate package and goroutine inside the one
supervised `gatehouse serve` process — claims and runs as a deterministic `nono`
invocation. Every step of that chain lands in a hash-chained JSONL journal;
`sandboxed` steps also leave nono's own session record, referenced by session
name.

The product is not a chat UI and not a terminal replacement. It is the one place
where an agent's escalation becomes a human decision, and the only place where a
human decision becomes an executed capability.

---

## 2. Problem and context

Today the human-in-the-loop surface is fragmented across three systems:

1. **OpenCode permission prompts.** `opencode.json` carries a long
   allow/`ask`/deny policy for shell and external directories. Decisions happen
   in the TUI, one modal at a time, with no durable record of *why*.
2. **nono denials.** A blocked `connect()`, `open()`, or profile rule surfaces
   as stderr inside the agent's terminal. The agent improvises; the human
   usually never sees it.
3. **herdr panes.** Agent state and "needs input" indicators live in a terminal
   workspace manager. Nothing about an escalation is structured.

All of this is local, single-user, and security-sensitive. The agents are
untrusted by construction: they run under nono because they may be wrong, may be
prompt-injected, or may be compromised. The human is the only party allowed to
widen a capability boundary.

The missing piece is a **reviewable, deterministic, auditable handoff**: an
agent proposes a precise action, a human decides on exactly those bytes, and an
executor performs exactly that action once.

### What exists already and should be reused, not rebuilt

| Capability | Owner | How gatehouse uses it |
|---|---|---|
| Capability scoping / sandbox | nono | Executes only `nono run` with explicit grants |
| One-shot grants | nono `--allow`/`--read`/`--allow-file`/`--read-file`/`--allow-unix-socket`/`--allow-domain` | Rendered into the frozen invocation |
| Verified execution audit | `nono audit list/show/verify`, `nono logs` | Referenced by session id, not duplicated |
| Durable policy change | `nono profile-drafts` + `nono profile promote` | "Draft profile change" verb |
| Session/agent topology | herdr socket API (`snapshot`, `agent read`, `notification`) | Provenance, links, (later) notifications |
| Conversation context | OpenCode session id / server API | Deep link back to the message that caused the request |
| Resolved capability view | `NONO_CAP_FILE` (JSON, per-entry `source`) | Risk panel and delta computation |

---

## 3. Goals and non-goals

### Goals

- **G1.** One inbox for every agent escalation that needs a human decision.
- **G2.** The approved artifact is byte-identical to what executes.
- **G3.** A decision is attributable to a human, single-use, expiring, and
  bound to the exact runbook and rendered invocation.
- **G4.** Every request, decision, execution, and outcome is reconstructable
  after the fact from durable, chained records.
- **G5.** Non-executing responses are fast; every execution approval is
  deliberately heavyweight and requires a verified proof.
- **G6.** Nothing in the system requires the agent to be trusted, including the
  agent's own explanation.

### Non-goals (v1)

- Chat with agents, prompt injection of arbitrary instructions.
- Replacing OpenCode's in-TUI permission prompts.
- Multi-user, teams, roles, delegated approval.
- Credential brokering or secret reveal.
- Deploy orchestration, CI, issue tracking integration.
- Push notifications.
- Arbitrary shell execution. Ever.

---

## 4. Users and contexts

**Primary user:** the operator, on the laptop, reviewing between tasks.
**Secondary context:** phone or tablet over ZeroTier, for decisions that cannot
wait. v1 permits review and non-executing responses there; execution approvals
require re-entering the shared passphrase per single-use token (Q2, §16).

**Non-users:** agents. Agents are requesters, never reviewers. They cannot read
other sessions' requests, cannot write decisions, and cannot read the audit
store.

---

## 5. Concepts

- **Request** — a structured ask from one agent session, either triggered by a
  nono denial or filed explicitly.
- **Runbook** — an ordered list of steps (argv array, cwd, timeout, optional
  grant, optional checkpoint, expected outcome). Frozen and content-addressed at
  decision time.
- **Capability delta** — the union of filesystem paths, sockets, and domains the
  runbook needs beyond the requesting session's profile. Displayed with each
  entry's `source` and marked `approval:<id>` where it is new.
- **Decision** — a human verb applied to a frozen runbook, producing a
  single-use approval record.
- **Execution** — the executor's claim and run of a frozen `nono` invocation.
- **Journal** — the gatehouse hash-chained ledger. References nono session ids;
  does not reproduce nono's evidence.
- **Checkpoint** — a step that pauses the runbook after it succeeds, before the
  next step runs, for a separate human decision. A checkpoint on the final step
  has no effect.

---

## 6. Core flows

### F1 — Denial becomes a request

1. Agent runs inside nono. A rule denies a filesystem/socket/network operation.
2. The launch wrapper tees the session's stderr and recognises a structured
   nono denial (rule id, operation, target, originating argv, nonce).
3. Wrapper tees the session and sends a denial record (`op: denial`) over the
   gatehouse socket, stamped with `NONO_CAP_FILE`, pane/workspace, OpenCode
   session id, cwd, host, and uid. It prints the `DN-########` id and the
   command to file a remediation runbook.
4. The agent files a runbook with `gatehouse request --denial DN-########`.
   The CLI sends the raw runbook to the UI over the socket; the UI parses and
   normalizes it, writes `requests/GH-####.json`, and prints the id.
5. Agent calls `gatehouse wait <id>` (or continues and polls later).

### F2 — Review and approve

1. UI shows the item with provenance, the denial, the untrusted narrative, the
   steps as argv tokens, the union delta, computed risk, and preconditions.
2. Human picks a verb:
   - **Run · profile + step grants** — run the reviewed runbook from the first
     step with the profile plus its declared per-step grants.
   - **Run · profile only** — run from the first step with the profile and no
     per-step grants. This is less access than the scoped run, not more.
   - **Run · remaining steps** — continue after a checkpoint.
   - **Draft profile change** — no execution; write a nono profile draft.
   - **Info only** — close, execute nothing, record the decision.
   - **Needs info** — send a question back, keep the item open.
   - **Deny** — close with a note.
   - **Approve agent retrieval** (per step, once output exists) — disclose that
     step's bounded output to the agent. A failed step always qualifies; a
     successful step only when its runbook set `retrieve_output: true`. This is
     click-only, like the non-executing responses: it runs nothing.

   The seven responses and their differences are described in
   [RESPONSES.md](RESPONSES.md).
3. On approval the UI renders the exact invocation — a `nono run` argv for
   `sandboxed` steps, or a plain argv for `host` steps — hashes it together
   with the runbook sha, the mode, and a nonce, writes a decision record, and
   appends to the journal.
4. The executor claims the decision (lease + heartbeat), re-checks
   preconditions, consumes the approval, and launches nono.
5. Status and results flow back to `status/<id>.json`; the requesting agent's
   `wait` returns.

### F3 — Checkpoint

1. Executor finishes step *n*; the step is flagged `checkpoint`.
2. It journals the step result and creates a **continuation request** carrying
   the remaining steps plus the preceding step's output.
3. The item appears in the inbox as its own decision. **Run · remaining steps**
   is a fresh approval bound to the remaining bytes.
4. Nothing runs between the checkpoint and that approval.

### F4 — Duplicate or concurrent submissions

Same request filed twice in v1 becomes two requests: there is no dedupe window.
Two approvals for one request cannot both execute, because the decision nonce
is single-use and the executor's claim is an exclusive lease.

### F5 — Stale world

If git HEAD, worktree cleanliness, a hashed file, or the resolved profile
changed after approval, the executor refuses. The item returns as `drifted` with
a diff and must be re-approved against the new state.

---

## 7. Functional requirements

| ID | Requirement | Acceptance |
|---|---|---|
| FR-1 | In-sandbox CLI creates requests | Schema-invalid input rejected; request appears in inbox with attested fields; no network needed |
| FR-2 | Runbooks are frozen | Canonical bytes stored content-addressed; approval and execution reference only that hash |
| FR-3 | Inbox lists and filters requests | Needs-you, needs-info, running, drifted, done; counts correct; sorted by urgency then recency |
| FR-4 | Detail view separates facts from claims | Provenance, trigger, delta and risk are visually distinct from narrative; narrative rendered as text only |
| FR-5 | Decision verbs | Each produces a distinct journal record; needs-info and deny carry a note |
| FR-6 | Single-use approval | Approval binds request id + runbook hash + rendered argv hash + nonce; uses the runbook TTL (default 15 min); second claim fails |
| FR-7 | Needs-info round trip | Question delivered to requesting agent; reply returns as a linked request revision |
| FR-8 | Executor claims and verifies | Lease prevents double execution; precondition failure = no execution |
| FR-9 | Deterministic execution | Only the frozen `nono run` argv; a declared `shell: true` string compiles to `/bin/sh -c` at normalize time and the human reviews that exact raw body (a labeled formatted view is display-only); timeout kills the process group; stdout/stderr/exit captured per step with a size cap |
| FR-10 | Checkpoints | Pause after the marked step succeeds; continuation is its own decision; no auto-resume; a final-step checkpoint is a no-op |
| FR-11 | Audit journal | Hash-chained JSONL with per-entry `prev`/`hash`; Merkle checkpoint per 1000 entries; head anchor; `gatehouse journal verify [--deep]`; sandboxed records carry a nono session id |
| FR-12 | Denial capture | Wrapper recognises denial events and files denial records without agent cooperation |
| FR-13 | Agent status API | `wait`/`status` return state plus the human note; no journal access |
| FR-14 | Profile draft verb | Writes a draft under the gatehouse state dir; does not execute and does not promote |
| FR-15 | Remote gating | Loopback is unauthenticated; a remote peer must log in. Every execution response (`approve-scoped`, `resume`, `full`) additionally requires re-entering the shared passphrase for that single-use approval. Touch ID and WebAuthn stay local. Non-executing responses are click-only after login. `serve --dev` explicitly substitutes the local-confirm checkbox and is loopback-only |
| FR-16 | Flood control | Per-session rate limit and inbox cap; excess is rejected with a clear reason. No dedupe window in v1 |
| FR-17 | Mobile review parity | Inbox, detail, decide and needs-info work at 390px with no JS; identical decision records and validation |

---

## 8. Data model

### 8.1 Request (`requests/GH-####.json`)

| Field | Type | Notes |
|---|---|---|
| `id` | string | `GH-####`, allocated by the UI |
| `created` | epoch ms | request side, not trusted for ordering |
| `source` | `explicit` \| `denial` | how the request was triggered |
| `trigger` | object | `explicit`, or `denial` with label/rule/detail |
| `requester` | object | agent, pane, workspace, session, host, cwd, `capSha` (all CLI-stamped) |
| `summary` | string | ≤ 200 chars, from the runbook |
| `rationale` | string | untrusted narrative, ≤ 4000 chars |
| `mode` | `sandboxed` \| `host` | execution mode proposed by the runbook |
| `modeReason` | string? | optional agent note about the mode |
| `profile` | string | nono profile for sandboxed steps and profile-sha preconditions |
| `runbookSha` | sha256 | content address of the frozen raw bytes |
| `steps` | StepSpec[] | normalized steps (8.2) |
| `preconditions` | object | git head/branch/dirty, profile sha, input file shas |
| `ttlMinutes` | number | runbook TTL, default 15, clamped 1–1440 |
| `thread` | Message[] | human/agent notes |
| `parent` | string? | revision after needs-info |

### 8.2 Step (`StepSpec`)

`index`, `name`, `argv: string[]`, `shell`, `cwd`, `env`, `timeout_s`,
`grant {read[], read_files[], allow_files[], write[], write_files[],
network[], sockets[]}`, `checkpoint`, `retrieve_output`, `expect {exit,
stdout_contains}`, `inputs[]`. `read`/`write` are directories; `read_files`,
`allow_files`, and `write_files` are single files and render to nono's file
flags. A string `run` requires `shell: true` and is frozen as
`["/bin/sh", "-c", body]`; the request page shows that raw body verbatim, with
line numbers and advisory highlighting. When the body parses as a shell script
(including explicit `bash -c` / `sh -c` argv steps), the page also offers a
display-only formatted pane: the raw/formatted toggle never changes the frozen
argv, and embedded python/node here-doc bodies are only re-indented for
reading. `retrieve_output: true` asks the human to share that step's output
with the agent; it is a request, not a grant.

### 8.3 Decision (`decisions/GH-####-<nonce>.json`)

`id`, `verb`, `mode`, `runbookSha`, `invocationSha`, `nonce`, `approver`,
`createdAt`, `expiresAt`, `note`, `fromStep`, `ceremony` (`click` or
`local-confirm`), `narrowed`, `snapshot` (observed preconditions at approval).
`consumedAt` is stamped on claim.

### 8.4 Status (`status/GH-####.json`)

`id`, `state`, `updated`, `decision` (summary), `nonoSession`, `currentStep`,
`pausedFrom`, `invocationSha`, `error`, `drift`, `steps[{index, state, exit, ms,
tail, output, retrieval?}]`. `retrieval` records the human approval to share
that step's output with the agent.

### 8.5 Journal (`journal.jsonl`)

`seq`, `ts`, `type`, `actor`, `subject`, `payload`, `nono_session?`,
`mode`, and for chained entries `v`, `prev`, `hash`. `hash` covers the canonical
record without `hash`; `prev` links to the previous entry. A
`journal.checkpoint` record closes each run of 1000 entries with a Merkle root,
sequence range, and spine summary. `journal.head.json` anchors the newest
seq/hash, and execution decision records copy the head they were approved
against. Legacy entries without `v` are bound by a `journal.genesis` record.

---

## 9. State machine

| From | Event | To |
|---|---|---|
| — | request accepted | `needs_you` |
| `needs_you` | needs-info | `needs_info` |
| `needs_info` | agent reply (new request) | `superseded` → new `needs_you` |
| `needs_you`/`needs_info` | approve | `approved` |
| `approved` | executor claim | `running` |
| `approved` | ttl elapsed | `expired` |
| `running` | step ok, more steps | `running` |
| `running` | checkpoint reached | `paused` |
| `paused` | continuation approved | `running` |
| `running` | all steps ok | `succeeded` |
| `running` | step failed / timeout | `failed` |
| `running` | executor died mid-step | `indeterminate` |
| `approved`/`paused` | precondition drift | `drifted` |
| `drifted` | re-approve | `approved` |
| any open | deny | `denied` |

**Invariants:** one decision per execution; one execution per decision; a
transition is journaled before the action it authorises; `indeterminate` is
never auto-retried.

---

## 10. Security model

### Trust boundaries

`gatehouse serve` is one process, running outside nono as the user. It hosts the
UI, the socket RPC and Store, and the executor. The executor is a separate
package and goroutine: no HTTP handler or socket RPC op reaches it.

| Layer | Trust | Can read | Can write | Can exec |
|---|---|---|---|---|
| Agent session | none | own requests/status via the CLI | `agent-tokens/` only | inside its nono profile |
| `gatehouse` CLI | none (runs in agent sandbox) | own request/status via socket | own token cache; sends requests but writes no state | no |
| `serve` — UI, socket, Store | low | requests, runbooks, status, decisions, journal | requests, decisions, status, drafts, journal, tokens | no execution path |
| `serve` — executor component | medium (same process, separate package/goroutine) | decisions, runbooks, status, leases | decision consumed flag, status, output, journal, leases | frozen approved argv only |
| nono (per step) | high | — | — | enforces |

### Invariants

- **S1.** Agents cannot write decisions, status, or the journal.
- **S2.** The UI has no code path that executes a command. The executor is a
  separate package and goroutine in the same supervised process; HTTP handlers
  and socket RPC ops cannot reach it. The process as a whole runs outside nono
  and starts only approved step children.
- **S3.** The executor has no code path that chooses *what* to run.
- **S4.** Execution is only a frozen `nono` invocation; no shell, no
  interpolation, no re-reading of agent-authored files.
- **S5.** Approval = `(request, runbook_sha, rendered_argv_sha, nonce)`,
  single-use, runbook TTL (default 15 minutes), consumed on claim.
- **S6.** Precondition mismatch aborts. No warnings-and-continue.
- **S7.** Every `sandboxed` decision and execution joins to a nono session id;
  `host` executions have no nono record.
- **S8.** Agent-authored text is rendered as text: strict CSP, no inline script,
  no auto-linking, no HTML, no remote assets.
- **S9.** Provenance is stamped by the CLI from inherited env and `NONO_CAP_FILE`;
  v1 records it but does not independently verify it (no `nono ps` cross-check).
- **S10.** Every execution verb (`approve-scoped`, `resume`, `full`) requires,
  in production, a verified proof bound to the request id, verb, note, from-step,
  runbook sha256, and invocation sha256 in a one-time five-minute ceremony.
  Locally that is a Touch ID signature or passphrase check, with the optional
  WebAuthn assertion as a fallback when neither is enrolled. A remote session
  must re-enter the shared passphrase for each single-use approval; Touch ID and
  WebAuthn stay local. Dangerous verbs (`host`, credentials, shell, and
  write-outside) get stronger warnings but still use the same proof requirement. `serve --dev` explicitly disables that requirement, accepts the
  local-confirm checkbox, refuses a non-loopback HOST, and shows a banner.
  Passkey registration is additionally gated by a one-time 32-hex code file
  (`passkey.setup-code`, mode 0600) outside the agent sandbox; the code is never
  rendered or logged.
- **S11.** Decision and reply POSTs require a per-server CSRF token; a missing or
  wrong token changes nothing. The token stops cross-origin form forgery, but it
  is not authentication and any peer that can load the UI can read it. CSRF is
  explicitly insufficient for execution approvals.

### Threats

| Threat | Path | Mitigation |
|---|---|---|
| Prompt-injected agent writes a persuasive but malicious runbook | narrative + runbook | Facts/claims separation; computed risk; argv tokens; no shell; grants enumerated |
| Forged provenance | request fields | Env and cap-file hash recorded; not independently verified in v1 |
| Approval replay | stolen decision | Nonce, TTL, consumed flag, hash binding, lease |
| TOCTOU | agent changes runbook after review | Content-addressed frozen bytes; executor never reads request dir |
| Confused deputy | UI or executor tricked into broad grant | Union delta rendered; per-step grants; the profile-only run is a separate verb |
| Audit tampering | local write | Detected locally: hash chain, checkpoint roots, fold coverage, head anchor, and decision anchors catch edits, reordering, mid-file deletion, and tail truncation. A consistent rewrite of the whole state dir is not caught; anchor the head off-box for that. Host-mode executions have no independent sandbox trail. |
| Request flooding | agent loop | Rate limit, inbox cap |
| Cross-origin form forgery | malicious page in the reviewer's browser | Per-server CSRF token on every decision/reply form; POST refused before any state change |
| Data exfil by composition | step 1 downloads, step 3 uploads | Cumulative egress view; network domain list; put a checkpoint on the step before an egress/write step |
| Stolen device on the mesh | remote session | Login is view-only; every execution requires re-entering the shared passphrase for that approval. Plain HTTP exposes the passphrase to anyone who can observe the path |

---

## 11. Audit design

The implemented trust boundaries and the precise meaning of the journal are in
[SECURITY-MODEL.md](SECURITY-MODEL.md). This section records the design
rationale.

Two kinds of record, joined where possible:

1. **nono** — per-execution evidence of what the sandbox allowed, for
   `sandboxed` steps. gatehouse records the deterministic session name
   (`gatehouse-<id>-<step>`) but does not duplicate or verify nono's record.
2. **gatehouse** — a hash-chained JSONL ledger of decisions and executions: who asked,
   what they claimed, what the harness computed, what the human chose, which
   frozen bytes were authorised, what exited.

**Scope (Q5, revised):** the journal is a hash-chained ledger. It is not
signed and has no external witness, but edits, reordering, mid-file deletion,
and tail truncation are detected by `gatehouse journal verify`. `host`
executions have no nono session, so for those the journal is the only record and
it remains an operational log rather than independent evidence.

What is not claimed: a consistent rewrite of the whole state directory, a
record forged by a process that can write it, or non-repudiation. Copying
`journal.head.json` (or a signed checkpoint) off-box is the documented path to
closing that gap; no key management is required for the local chain.

**Retention:** outputs and requests stay until removed by hand. Journal entries
are never dropped before 48h (outside dev mode); after that, checkpointed runs
are folded, keeping the checkpoint, head, and decision/execution proofs. A fold
record lasts until a later fold covers it. Do not let nono
prune sessions before the journal's references are meaningless.

---

## 12. Integrations

### Transport

`gatehouse serve` is the single process and the single transport surface. It
starts the socket RPC and HTTP listeners and runs the executor over one shared
Store:

- **Unix socket** at `$GATEHOUSE_STATE/ui.sock` (default
  `~/.local/state/gatehouse/ui.sock`), mode `0600`, owned by `serve`. The
  in-sandbox CLI connects to it over a newline-delimited JSON protocol. Messages
  are one JSON object per line; replies are one JSON object per line. Ops:
  `hello`, `request`, `revision`, `denial`, `denial.get`, `status`, `message`,
  `cancel`. `hello` issues a token bound to the CLI's session string; the CLI
  caches it at `agent-tokens/<session>.token` (mode `0600`).
- **HTTP** on `127.0.0.1:4137` by default (`HOST`/`PORT` override).
  Server-rendered HTML only: inbox, detail, decision form, journal, mobile
  routes. No API, no JavaScript, closed CSP. Every decision/reply form carries a
  per-server CSRF token; `POST /r/:id/decision` rejects a missing or wrong token
  with 403 before touching state. When `HOST` is non-loopback, a second loopback
  listener binds the same port and handler.

- **HOST=ZeroTier** is one process with two listeners: the non-loopback address
  and a second `127.0.0.1` bind on the same port with the same handler and store.
  They share one state dir and one CSRF token. Each request is gated on the
  receiving listener's actual source IP, so a mesh connection stays `remote`.
- **Supervisor** restarts a UI or executor component that returns an error or
  panics, with exponential backoff (1s doubling to 30s), and stops both on
  `SIGINT`/`SIGTERM`. There is no second executor process to launch or
  monitor.

The executor component does not use either listener. It reads leases, decisions,
and runbooks from the same Store and writes status, output, and the journal.
HTTP handlers can write a decision but cannot call the executor; the executor
polls independently.

### nono

- Launch: `nono run` with the resolved profile and the runbook's union grants.
- One-shot grants rendered explicitly into the invocation, never as env.
- `--name` sets a deterministic session name per step; joinable with
  `nono audit list` for `sandboxed` steps.
- `--log-file`/stderr tee is the denial intake channel (FR-12).
- Profile drafts for the durable-change verb; promotion stays manual and human.

### herdr

- The CLI stamps `HERDR_PANE_ID`/`HERDR_WORKSPACE_ID` into provenance when the
  variables are present. v1 makes no herdr API call.
- Deep links to `herdr agent focus <pane>` are a later addition; nothing in v1
  needs herdr to be running.

### OpenCode

- Provenance: `OPENCODE_SESSION_ID` (agent name becomes `opencode`).
- v2: deep link to the session and optional integration with the permission
  lifecycle. v1 does neither; the TUI keeps its prompts.

### ZeroTier

- The UI binds loopback by default. `HOST=<zt-ip>` binds a ZeroTier address
  instead; it is a deliberate exposure choice, not the default.
- Plain HTTP over the mesh (ZeroTier encrypts transport). No WebAuthn
  off-localhost, which constrains FR-15.

---

## 13. UX principles

1. **Facts before narrative.** The harness-computed panels come first; the
   agent's prose is visually quarantined and labelled.
2. **Show the bytes.** Every command is a sequence of argv tokens, not a shell
   line. Nothing can hide behind quoting.
3. **Make the delta legible.** "What becomes reachable" beats "what the agent
   asked for".
4. **One primary action.** **Run · profile + step grants** is the big button;
   profile-only and non-executing responses are smaller and separately
   justified.
5. **Silence is a decision.** Expiry is explicit, default-deny, and visible.
6. **Keyboard-first, phone-tolerant.** `j/k` navigation, `a` approve, `d` deny,
   `?` needs-info (v1.1); layout collapses to one column under 1000 px.
7. **No surprise motion.** Static, dense, dark, monospaced where precision
   matters.

### Page inventory

- `/` inbox with filters and counts
- `/r/:id` request detail (review + decide)
- `/audit` journal viewer
- `/runbooks` (v2) curated registry
- `/m` mobile inbox, `/m/r/:id` mobile detail, `/m/r/:id/reply` needs-info
  composer, `/m/audit` mobile journal view

### 13.1 Mobile

The phone is a second-class-but-real surface: it is where an approval happens
when the laptop is closed. It must be usable one-handed, in the dark, without
precision tapping.

**MU-1. One primary action.** **Run** owns the sticky bottom bar. Deny sits
beside it. Every other verb — profile-only run, profile draft, info only, needs
info — is one level down behind a `•••` sheet, so the expensive option is never
a mis-tap away.

**MU-2. Facts before story.** Runbook expanded by default; capability delta,
risk, provenance, preconditions, and the agent narrative are native
`<details>` sections. No JavaScript required to review.

**MU-3. Tokens, not lines.** argv remains word-broken at 11px, never collapsed
into a shell string, even on a 390pt viewport.

**MU-4. Persistent state.** Checkpoints and drift get in-flow blocks, not
transient toasts. A running request shows progress and the nono session id
without opening anything.

**MU-5. Thumb geometry.** Interactive targets ≥ 44pt, sticky bars respect
`safe-area-inset-bottom`, content never sits under the bar (`has-bar` padding).

**MU-6. Ceremony follows capability.** A remote session can sign in and review
anything, but every execution response requires re-entering the shared
passphrase for that single-use token, including `host` and dangerous requests.
Touch ID and WebAuthn stay local; remote WebAuthn still waits for the
mkcert/HTTPS path. The server refuses and says why; it does not hide the verb.

**MU-7. Same data, same bindings.** Mobile approval writes the identical
decision record; there is no mobile-only path, no reduced validation, and no
cached approval.

**MU-8. Degrades without JS.** Forms, links, and `<details>` only. This also
keeps the CSP closed: `default-src 'none'`, no inline script, no remote assets.

Acceptance: the three-screen flow (inbox → detail → decide) is completable on a
390×844 viewport with one hand, and every fact present on desktop is reachable
on mobile without horizontal scrolling.

---

## 14. Non-functional

- **Footprint:** one Go process (`gatehouse serve`) plus one child process per
  executed step; no database, no frontend toolchain or asset pipeline, no
  runtime dependency beyond the single binary and `nono` for sandboxed steps.
- **Latency:** inbox render < 50 ms local; decision write fsync'd before
  redirect.
- **Durability:** write-ahead hash-chained journal; decision and status files
  written atomically (temp file + fsync + rename); approvals survive UI restart.
- **Retention:** journal entries are checkpointed and folded no sooner than
  48h; requests and outputs are not pruned automatically.
- **Portability:** macOS first; Linux where nono supports it.

---

## 15. Milestones

| Milestone | Scope | Exit criteria |
|---|---|---|
| M0 | Shared model, canonical hashing, journal, CLI `request`/`wait` | A request created in a sandbox is queued and readable; journal is readable |
| M1 | Read-only inbox + detail | Review screen shows provenance, trigger, steps, delta, risk, preconditions |
| M2 | Decisions + executor, single step | Approve → claim → `nono run` → status; replay and expiry rejected |
| M3 | Multi-step runbooks, checkpoints, preconditions | One invocation per step; checkpoint continuation; drift fails closed |
| M4 | Denial wrapper | Real nono denial produces an inbox item without herdr or agent cooperation |
| M5 | Execution modes + exposure | Every execution approval needs a verified proof: local Touch ID/passphrase on `http://localhost`, or the shared passphrase per approval from a remote session; non-executing responses click-only; dev mode is explicit and loopback-only |
| M6 | Remote WebAuthn (future) | HTTPS on the ZeroTier name and a trusted RP ID; passkey assertions accepted for remote execution approvals |
| M7 | `audit` view, retention, docs | Log readable; docs match behaviour |

---

## 16. Resolved questions

| # | Question | Decision |
|---|---|---|
| Q1 | One live sandbox, or a capability union? | **Capability union.** One approval covers N steps, but each step is its own process — a separate `nono run` with the same approved union, or a separate host process. No long-lived sandbox in v1. Most real escalations need to run **outside** nono because the restriction is not expressible as a grant; that is the `host` mode, shown explicitly on the card. Per-case nono profiles are a later expansion. |
| Q2 | Dangerous verbs over ZeroTier | **Per-approval passphrase, with mkcert planned.** Remote execution requires re-entering the shared passphrase for each single-use token; `host` and dangerous requests are allowed with that proof and keep stronger warnings. A local CA (mkcert) + HTTPS on the ZeroTier name is the documented path to WebAuthn on the phone. |
| Q3 | Precondition drift | **Hard fail.** Refuse at claim; re-check declared inputs before every step; re-approve in place with a visible diff; label undeclared inputs "unverified" rather than implying they were checked. |
| Q4 | Where the denial tee lives | **At process launch, no herdr dependency.** `gatehouse wrap` sits in front of the agent command (`nono run … -- gatehouse wrap opencode`), or the equivalent in whatever launcher is used. An OpenCode plugin is optional and adds the intended argv. Agent self-report is the fallback and is marked unattested. |
| Q5 | Journal | **Local hash-chained ledger.** Each record carries `v`/`prev`/`hash`; checkpoints close runs with a Merkle root and `journal.head.json` anchors the newest record. `gatehouse journal verify [--deep]` detects local edits, reordering, deletion, and tail truncation; it is not signed and has no external witness. |
| Q6 | What agents may learn | **Own state plus the human note.** No audit access, no other sessions' requests, rate-limited to blunt oracle probing. |
| Q7 | Streaming vs captured | **Captured, bounded tail.** Running items poll with a 5-second `<meta refresh>`; no JavaScript, no SSE. |

### 16.1 Execution modes

Every runbook declares how it must run:

- **`sandboxed`** — each step is `nono run` with the requesting profile plus the approved union. Preferred when the operation is expressible as grants. Bounded blast radius, own nono session per step.
- **`host`** — each step runs directly as the user, outside nono. Used when the restriction is not expressible as a grant, when a fresh sandbox breaks the workflow, or when the operation targets host state. This is the dangerous mode: the approval card says so, and it requires a verified proof — local Touch ID/passphrase, or re-entering the shared passphrase per approval from a remote session. `serve --dev` substitutes the local-confirm checkbox and must use temp state.

The mode is proposed by the agent, visible on the card, and frozen into the decision. It is not a hidden executor detail. A host execution has no nono session to point at, so its only record is the gatehouse journal — a local hash-chained ledger, not independently witnessed, per Q5.

### 16.2 Still open

- Exact retention numbers for request bodies and step output (proposal: 30 days, journal kept).
- Human authentication: OIDC (loopback PKCE for the browser UI, device flow for the CLI) versus staying single-user and loopback/overlay-only. This is identity only, not per-approval presence. Tracked as `gatehouse-2gy`.
- Whether the first mkcert iteration ships in v1 or immediately after.
- Which operations are worth a dedicated nono profile once the host-mode list stabilises.

---

## 17. Success metrics

- Median time from denial to a decision.
- Share of escalations that arrive via the wrapper vs agent cooperation.
- Share of approvals that expire unreviewed (should trend down, never zero by
  accident).
- Drift rate at claim (how often the world moved under an approval).
- Post-hoc overturns: approvals you revoke or regret within 7 days.
- Duplicate requests suppressed.

---

## 18. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Approval fatigue → rubber-stamping | Security | Risk-tiered UI, dangerous verbs gated, approve only frozen bytes |
| Wrapper misses a denial | Silent gaps | Fallback explicit requests; reconcile nono audit for sessions with no request |
| Runbook composition hides intent | Exfil / damage | Cumulative view, checkpoint before egress/writes, no shell |
| Executor bug double-runs | Duplicate side effects | Lease, nonce, write-ahead journal, idempotency warnings per step |
| UI compromise via agent text | XSS → approval forgery | No HTML, strict CSP, no inline script, no remote assets, verified proof on every execution approval |
| Profile drift makes grants stale | Unexpected capability | Profile sha precondition; regenerate delta at review |
| Scope creep into chat/steering | Loss of focus | Non-goals enforced; inbox-only v1 |

---

## 19. Decision log

| # | Decision | Locked choice |
|---|---|---|
| 1 | Executor boundary | Separate package/goroutine in the same supervised `serve` process, outside the agent sandbox; nono scopes each step |
| 2 | Intake | Explicit agent requests + nono denials |
| 3 | OpenCode prompts | Separate lane in v1; no replacement |
| 4 | Exposure | Localhost + ZeroTier, plain HTTP on the mesh |
| 5 | v1 scope | Approval inbox only |
| 6 | Escalation verbs | Choose per request |
| 7 | Approval lifetime | Always single-use |
| 8 | Execution style | Captured, non-interactive, no TTY |
| 9 | Audit | Hash-chained JSONL, Merkle checkpoints, head anchor, 48h folding with decision/execution proofs, `journal verify [--deep]`; no signing or external witness |
| 10 | Stack | Go stdlib + `html/template`, vendored `gopkg.in/yaml.v3` and `github.com/go-webauthn/webauthn`; server-rendered HTML with JS only on setup/confirm |
| 11 | UI placement | Inside the `serve` supervisor process, outside nono (no separate UI profile) |
| 12 | Ceremony | Click-only for non-executing responses; verified local Touch ID/passphrase (or optional WebAuthn) or per-approval shared passphrase for every execution approval in production; local-confirm checkbox only under `serve --dev` |
| 13 | Notifications | None in v1 |
| 14 | Approval unit | Multi-step runbook |
| 15 | Sandboxing | One sandbox, union of grants (see Q1) |
| 16 | Checkpoints | Yes, in v1 |
| 17 | Runbook source | Agent-submitted, frozen on request |
| 18 | Name | gatehouse |
| 19 | Q1 resolved | One approval, N processes: per-step `nono run` with the same union, or per-step host execution. No live sandbox in v1. |
| 20 | Host mode | First-class execution mode for operations that cannot be expressed as grants; dangerous, requires a verified proof locally or the shared passphrase per approval remotely |
| 21 | Q2 resolved | Remote execution requires re-entering the shared passphrase per single-use approval; remote WebAuthn still needs HTTPS + a trusted RP ID |
| 22 | Q4 resolved | Tee at process launch; herdr is optional, OpenCode plugin optional, self-report marked unattested |
| 23 | Q5 resolved | Journal is a local hash-chained ledger with checkpoints and a head anchor; no signing or external witness in v1, head export documented |
| 24 | Q7 resolved | Captured output with a bounded tail; 5s meta-refresh while running |
| 25 | Human presence | Touch ID/passphrase local proof for execution approvals, with a WebAuthn platform passkey as an optional localhost fallback; one credential per state root; one-time five-minute ceremony bound to id/verb/note/fromStep/runbook+invocation hashes; registration gated by a 0600 human enrollment code outside the agent sandbox; `serve --dev` is explicit, loopback-only, and temp-state-only |
