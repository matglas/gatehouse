---
name: gatehouse
description: |
  Use when an agent inside a nono sandbox needs a capability the sandbox denies
  and must request human-approved elevation through gatehouse. Trigger on nono
  denials, requests to "ask for elevation", run operations outside nono, or
  filing/checking a gatehouse runbook. The agent may file/read requests but must
  never approve them. Collaborates with the nono skills (`nono-sandbox` to
  diagnose a denial, `my-nono` to fix the profile) when the right mitigation is
  a profile change rather than an elevation request.
---

# gatehouse — request human-approved elevation

## What gatehouse is

gatehouse is one supervised process (`gatehouse serve`): the human review UI, a
Unix-socket RPC endpoint, and the executor. You file a **frozen runbook** —
exact argv arrays, cwd, timeout, grants, preconditions. A human approves it in
the UI; only then does the executor claim the single-use decision and run each
step as a child process, under `nono run` for `sandboxed` or directly as the
Unix user for `host`. The executor chooses nothing and re-checks the frozen
bytes. You may file and read requests; you never decide.

## Prerequisites

- `gatehouse` on `PATH` (same binary as `serve`), using the same
  `GATEHOUSE_STATE` and `GATEHOUSE_SOCKET` as the running server.
- Your nono profile grants exactly two things: connect to
  `$GATEHOUSE_STATE/ui.sock` and read/write `$GATEHOUSE_STATE/agent-tokens/`.
  Do not ask for the whole state root.
- A human is reachable through the UI (usually `http://localhost:4137`). If the
  socket is missing, stop and tell the human to start `serve`; do not create it,
  guess a state path, or read state files.

## The elevation flow

1. **Detect the need.** You hit a nono denial, or need something the current
   profile cannot express (path, domain, socket, host-only operation). Capture
   the denial text; do not silently work around it.
2. **Reuse a `.gatehouse` runbook first.** Before writing one from scratch, look
   in the project's `.gatehouse/` directory for a checked-in runbook that
   already covers the action (`ls .gatehouse/*.yml .gatehouse/*.yaml
   .gatehouse/*.json`). Prefer filing that file, or a copy you adapt, over
   inventing a new one. For example, a checkout may keep
   `.gatehouse/self-install-restart.yml` for its build-and-deploy flow. A
   checked-in runbook is a head start, not standing approval: re-read its mode,
   cwd, steps, grants, and preconditions against this request and change
   anything that does not fit.
3. **Choose the smallest fix.** Prefer a specific path/domain/socket over broad
   `~` or `/`, and sandboxed over host. Prefer argv over a shell (`run` is argv;
   a string `run` needs `shell: true`, which raises risk). A script body is
   shown to the human with its exact raw bytes, line numbers, advisory
   highlighting, and a labeled display-only formatted view when it parses; raw
   is what runs, so write it to be read rather than hiding several operations
   on one long line. Drop unused grants;
   the UI shows the union.
4. **Pick the mode.** `mode: sandboxed` is normal; steps run under
   `nono run --profile "$GATEHOUSE_PROFILE"` with your grants. `mode: host` runs
   as the Unix user with no sandbox and is dangerous: use it only when the
   operation cannot be expressed as nono grants (host service manager, device,
   session bus). Explain that risk in `rationale`.

**5. Write a `gatehouse: 1` runbook.** JSON or YAML. Required: `summary`,
`mode`, `steps`. Optional: `rationale`, `cwd`, `ttl`, `profile`, `inputs`,
`preconditions`; per step: `cwd`, `timeout`, `env`, `grant`, `checkpoint`,
`retrieve_output`, `inputs`, `secrets`, `expect`. In `grant`, `read`/`write` take
directories; use `read_files`/`allow_files`/`write_files` for a single file,
because nono rejects a file path on the directory flags.

Write the runbook with the default umask and do **not** `chmod` it — not even
`chmod 600`. The file needs no special mode, and permission changes are blocked
by shell guards or add needless approval friction. If a mode change is truly
required, give `chmod` a literal absolute path, never a variable or command
substitution.

Sandboxed example:

```yaml
gatehouse: 1
summary: Read the project lockfile to resolve the dependency conflict
rationale: The sandbox denies read access to the lockfile; only this file is needed.
mode: sandboxed
cwd: ~/project
ttl: 15m
preconditions: {inputs: ["~/project/go.sum"], git: {branch: main}}
steps:
  - name: Inspect the lockfile
    run: ["/bin/cat", "go.sum"]
    timeout: 30s
    grant: {read_files: ["~/project/go.sum"]}
    expect: {exit: 0}
```

Host example (dangerous):

```yaml
gatehouse: 1
summary: Restart the local dev service outside the sandbox
rationale: The service is managed by the user session bus, which a nono sandbox cannot reach; host mode runs this as the requesting Unix user without sandboxing.
mode: host
steps:
  - name: Restart the service
    run: ["systemctl", "--user", "restart", "example.service"]
    checkpoint: true        # pause after this step
    expect: {exit: 0}
  - name: Confirm the service is running
    run: ["systemctl", "--user", "is-active", "example.service"]
    expect: {exit: 0}
```

`checkpoint: true` pauses **after that step succeeds**, before the next step.
The request enters `paused`; nothing after the checkpoint runs until the human
gives a new execution response. `wait` returns exit `14` while paused. The human
continues with **Run · remaining steps**, which starts at the next step as a new
single-use decision; the original approval cannot be reused. A checkpoint on the
final step has no effect. To gate before an irreversible write or egress, put the
checkpoint on the preceding step.

### Runbook inputs and one-use passwords

Declare user-supplied values under top-level `inputs`. Non-password inputs
take `string`, `bool`, or `int` and are filled by the human at approval.
Reference them as typed objects (`{input: name}`) in argv or env; never use
shell/text interpolation. Use literal values only for things that are not
user input.

A `password` input has no value and no default in the runbook. Declare the need
with a clear label; the human creates the secret in the vault and selects it at
approval. Never ask for a password in the thread, note, rationale, or runbook,
and never try to read or select the vault entry. Passwords are delivered only
through a step's `secrets` block. Sandboxed steps use `channel: stdin` (only one
secret per step); host steps may also use `fd: 3..32`. The same password input
may be listed on several steps; each gets a fresh copy.

```yaml
gatehouse: 1
summary: Seed the staging database with the selected inputs
rationale: The staging seed needs the database credential, which the human supplies from the vault as a one-use secret.
mode: sandboxed
cwd: /srv/app
ttl: 15m
inputs:
  environment:
    type: string
    label: Target environment
    choices: [staging]
  dry_run:
    type: bool
    label: Dry run
    default: true
  retries:
    type: int
    label: Retry count
    min: 1
    max: 3
    default: 2
  db_password:
    type: password
    label: Staging database password
steps:
  - name: Seed staging
    run: ["/usr/local/bin/seed", "--env", {input: environment}, "--dry-run", {input: dry_run}, "--retries", {input: retries}]
    timeout: 2m
    secrets:
      - input: db_password
        channel: stdin
    expect: {exit: 0}
```

Thresholds to design around:

- Limits: at most 20 steps; timeout 1s–1800s (default 300s); TTL 1–1440
  minutes (default 15); `summary` ≤ 200 characters; `rationale` ≤ 4000.
- Flooding: 20 requests per 10 minutes and 200 open requests per inbox.
- "Dangerous" (stronger warning): `mode: host`; grants touching credentials
  (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.config/gh`, `~/.docker`, `~/.gnupg`,
  `.netrc`, `id_rsa`, …); any shell invocation; any write outside the request
  cwd. Every execution response needs a human proof, so these raise friction and
  risk rather than changing the proof requirement. Stay below these when you can.

**6. File it — only after the human gives an explicit go.**

Ask for the go-ahead with the harness's blocking question tool — OpenCode's
`question` tool, Claude Code's `AskUserQuestion`, or the equivalent — so the
human has to take an action and cannot answer in passing. Do not just write a
chat prompt like "tell me go" and wait for a reply. State what the runbook will
do in the question and offer a clear **Go** choice plus safe alternatives, for
example:

> **File this gatehouse request?** Restart `example.service` outside the sandbox
> (host mode, 2 steps, no grants).
> **Go — file the request** · **Change the runbook first** · **Cancel**

The go-ahead is the human choosing **Go** in that tool call; it blocks until
they answer. Do not file on your own initiative, and do not read an earlier
general instruction ("fix it", "deploy", "go ahead with the task") as the
go-ahead: the `go` must be a fresh answer to this specific request. If the human
chooses *Change* or asks for changes first, revise the runbook and ask again
with the same tool. Only if the harness has no question tool at all may a fresh,
explicit reply that names this request count as the go-ahead.

```sh
gatehouse request .gatehouse/runbook.yml --wait  # reusable project runbook
gatehouse request runbook.yaml --wait   # prints GH-####, blocks up to 900s
gatehouse request runbook.yaml          # returns immediately
gatehouse status GH-####                # or: status GH-#### --json
gatehouse wait GH-#### --timeout 300    # block later, default 300s
gatehouse wait GH-#### --output        # also wait up to 60s for output approval
```

The human decides in the UI: **Run · profile + step grants**, **Run · profile
only**, **Run · remaining steps**, needs-info, deny, info-only, or a profile
draft. Only the three run responses execute, and every one needs proof.

- **needs-info**: answer with `gatehouse reply GH-#### --text "…"`, or submit a
  changed runbook with `gatehouse reply GH-#### revised.yaml` (the revision gets
  a new id).
- **drifted**: git HEAD/branch, the nono profile, or a declared input changed
  after review. Re-file at the current state and ask the human to review again;
  do not retry the old decision.
- **denied/expired**: stop; do not widen the request without new instructions.
- **cancel** only your own request: `gatehouse cancel GH-####`.

**7. Read the result.** `gatehouse status GH-#### --json` has the state,
per-step results (`state`, `exit`, and — only once approved — the bounded `tail`
of what the step printed), drift, error, and the human's note. Output is
withheld by default: set `retrieve_output: true` on every step whose successful
output you need, then ask the human to click **Approve agent retrieval** on that
step. A failed step is always eligible for that approval; a successful step is
not without the flag. Until then `status` shows `retrieveRequested` and no
`tail`. Prefer `gatehouse wait GH-#### --output` (or `request --wait --output`)
when you need the output: after the request finishes it shows the human a
60-second countdown on each eligible button and returns as soon as they click,
or after the window with the same exit code and a withheld line. Never read
`outputs/` from the state directory, and never claim output you were not given.
Exit codes:

- `0` succeeded · `10` denied/cancelled · `11` expired · `12` needs info ·
  `13` drifted (re-approval) · `14` pending (including `wait` timeout) · `20`
  step failed · `21` indeterminate (executor vanished or bad invocation) · `30`
  invalid · `31` rate limited/inbox full · `32` not permitted (token/session) ·
  `33` UI unavailable (missing socket or no answer)

On 21, never retry: report it to the human. On 31, back off; do not re-file in a
loop. On 32, run `gatehouse whoami` and let the CLI refresh its cached token.

**8. Capture a denial when needed.** If a wrapped command emitted the nono
denial, `gatehouse wrap -- <argv…>` tees its output and files a denial record:

```sh
gatehouse wrap -- go build ./...
gatehouse request --denial DN-######## runbook.yaml
```

Use `wrap` when the denial source is the wrapped command; otherwise copy the
denial text into the rationale.

## Hard rules

- Always get an explicit "go" naming the request before you file it, using the
  harness's question tool with a **Go** option (not a plain chat prompt); an
  earlier general instruction is not consent to submit.
- Never approve, deny, or execute a decision; never submit a decision form.
- Never scrape a CSRF or login token, log in to the remote UI, or reuse a human
  session cookie. Never run `gatehouse-touch` or `gatehouse-passphrase`, never
  POST `/r/:id/touch` to start a Touch ID prompt, and never set, enter, request,
  or store a passphrase; it is human-only.
- All execution approvals require the human's Touch ID or passphrase. Remote
  execution additionally requires the human to re-enter the shared passphrase;
  remote login is human-only and is viewing access only.
- Never read or write state files (`requests/`, `decisions/`, `journal.jsonl`,
  tokens, proofs). The CLI socket is your only interface. Never bypass a denial
  or retry with a broader grant; file a new, minimal request.
- Test approvals only against `gatehouse serve --dev` with a temporary
  `GATEHOUSE_STATE` and loopback `HOST`/`PORT`; never against production, real
  state, or port 4137.
- Least privilege: narrow grants, no shell unless unavoidable, and a
  `checkpoint` after the step that precedes an irreversible write or egress.
  A profile-only run omits step grants; it is not a broader fallback.
- Never ask for or claim step output beyond the approved tail. Retrieval is a
  human click ("Approve agent retrieval"); the `retrieve_output` flag only asks.
- Never restart `serve` from a step, or via a submitted launchd job: the
  kickstart kills the executor mid-step, and `launchctl submit` jobs are
  keep-alive, so the restart becomes a loop. `gatehouse service restart`
  refuses inside the job (and on `GATEHOUSE_STEP=1`), but the rule is still
  yours. Hand the one-line restart to the human, or use a command that has left
  `serve`'s process group.

## Troubleshooting

- **Exit 33 / "no socket"**: `serve` is down or the env differs; tell the human.
- **`not permitted` (32)**: token/session mismatch. Run `gatehouse whoami`; the
  CLI may refresh its token under `agent-tokens/`. Never read another session's
  token.
- **`needs_info` (12) or `drifted` (13)**: answer/submit a revision, or re-file
  at the current git/profile/input state; do not retry the old decision.
- **`indeterminate` (21)**: never retry; ask the human to inspect `status --json`
  and the serve logs.
- **Rate limit / inbox full (31)**: wait, consolidate, and ask the human.
- **Sandboxed step fails inside nono**: grant too narrow or mis-scoped; re-file
  with the specific grant, never a broad `$HOME` or `/`.

## Docs

In the gatehouse repository (`https://github.com/matglas/gatehouse`):

- `docs/INSTALL.md` — build, environment, state layout, nono grants, exit codes.
- `docs/LOCAL-TOUCH.md` — Touch ID and passphrase proof (human-only).
- `docs/REMOTE-LOGIN.md` — remote login and per-approval passphrase proof.
- `docs/PRD.md` — requirements, data model, state machine, threats.
- `SECURITY.md` — security policy and reporting.
