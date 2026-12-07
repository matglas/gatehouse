# Responses and decision verbs

Status: implemented.

When a request is waiting for you, you give one of **seven responses**. Only
three can run anything:

- **Execution approvals:** `approve-scoped`, `full`, `resume`
- **Non-executing responses:** `needs-info`, `deny`, `info`, `profile`

The code and journal call all seven **decision verbs**. “Response” is the
umbrella term; “approval” is best reserved for the three execution decisions.
Using “approval” for a denial or an info-only close makes the security model
harder to read, because those responses cannot execute and do not need a proof.

## At a glance

| UI label | Verb | Executes? | What it means | State it leaves |
|---|---|---|---|---|
| Run · profile + step grants | `approve-scoped` | yes | Run the frozen runbook from the first step with the profile plus each step's declared grants | `approved` → `running` → outcome |
| Run · profile only | `full` | yes | Run the frozen runbook from the first step with the profile and no per-step grants | `approved` → `running` → outcome |
| Run · remaining steps | `resume` | yes | Run only the steps after a checkpoint, with the profile plus step grants | `approved` → `running` → outcome |
| Needs info | `needs-info` | no | Ask the agent a question, or answer one; keep the request open | `needs_info` |
| Deny | `deny` | no | Reject the request and skip every step | `denied` |
| Info only | `info` | no | Close the request as handled without executing anything | `succeeded` |
| Draft profile change | `profile` | no | Write a nono profile draft for manual promotion; never change the live profile | `succeeded` |

Only the three execution approvals create a single-use decision record under
`decisions/GH-####-<nonce>.json` and can be claimed by the executor. The other
four write a status and a journal entry; they never produce a runnable decision.

## Agent output retrieval

Step output does not go to the agent by default. The UI shows each step's tail
to the human; the agent's `status` carries it only after **Approve agent
retrieval** is clicked for that step. It is not a decision verb: it executes
nothing, writes no decision record, and can be repeated (a repeat is a no-op).

- A **failed** step is always eligible — its output is diagnostic.
- A **successful** step is eligible only when its frozen runbook set
  `retrieve_output: true`.
- A step with no finished result has no button.
- Each approval is recorded as `steps[].retrieval` in the status file and
  journaled as `retrieval.approved`.
- The agent receives the same bounded 4 KiB tail the UI shows; the full output
  stays in `outputs/GH-####/NN.log`.

`gatehouse wait <id> --output` (or `request --wait --output`) keeps the agent
around after the request is terminal: it asks the server to show a 60-second
countdown on each still-eligible retrieval button and polls until every one is
approved or the window closes. The window is a single in-memory nudge for the
human, kept alive only while the CLI polls (a 10-second presence lease); it is
not a grant, is not journaled, and never approves anything. On timeout the CLI
prints the status plus `output withheld · no retrieval approval within 60s` and
still exits with the request's outcome code.

## Execution approvals

All three execution approvals share the same binding and lifecycle:

- They run the **frozen runbook**; they never re-read an agent-authored file.
- They record `runbook_sha256`, the rendered `invocation_sha256`, mode, profile,
  starting step, `narrowed`, a fresh nonce, and a precondition snapshot.
- They expire after the runbook's TTL (default 15 minutes).
- They are single-use: the executor claims the nonce with an exclusive lease,
  marks the decision consumed, and rechecks the frozen bytes and preconditions
  before running.
- They recheck declared preconditions before every step. Drift stops the run and
  requires a fresh response.
- In production they require a verified human-presence proof. Local proof is
  Touch ID or the shared passphrase (WebAuthn is a fallback only when neither is
  enrolled); a remote session must re-enter the shared passphrase for that single
  approval. Dev mode accepts the local-confirm checkbox.

### `approve-scoped` — run with profile + step grants

The primary button, labeled **Run · profile + step grants**. It runs the
reviewed runbook from the first step, with `narrowed=true`.

For each sandboxed step, the executor renders:

```text
nono run --profile <profile> \
  --read <dir> --read-file <file> --allow-file <file> \
  --write <dir> --write-file <file> \
  --allow-unix-socket <grant> --allow-domain <grant> \
  --name gatehouse-GH-####-<step> -- <frozen argv>
```

The exact flags come from that step's declared grants: `read`/`write` are
directories, `read_files`/`allow_files`/`write_files` are single files (nono
rejects a file on the directory flags). This is the “step grants” part. It is not a delta-only execution and it does not remove the
profile's baseline: the profile still applies, and the per-step grants are added
to the invocation. The profile sha is part of the precondition snapshot.

Use it when the runbook as reviewed is what you want to run.

### `full` — run with profile only

The secondary **Run · profile only** action. It also starts at the first step,
but records `narrowed=false`.

For sandboxed steps, the executor omits the per-step `--read`, `--read-file`,
`--allow-file`, `--write`, `--write-file`, `--allow-unix-socket`, and
`--allow-domain` flags. The step runs under the profile alone. This is **less access** than `approve-scoped` for the same
profile, not more: the profile + step grants run adds access on top of the
profile.

For `host` steps there is no grant layer, so `full` and `approve-scoped` produce
the same argv. The UI does not offer **Run · profile only** for host.

Use it when the profile already grants what the steps need and you want to avoid
adding the runbook's per-step grants. It is not a proof bypass: it still needs
the same verified proof, is still single-use, and is still hash-bound.

### `resume` — run remaining steps

Only valid when the request is `paused` after a checkpoint. It starts at the step
after the checkpoint (`pausedFrom + 1`), not at the first step.

A checkpoint is a pause **after the marked step succeeds**, before the next step
starts. The checkpoint step itself is already complete. A checkpoint on the
final step has no effect. The pause is automatic; it is not a decision and has no
approval TTL. Nothing after the checkpoint runs until a new response.

- Earlier step results are kept; the remaining steps are marked pending.
- It adds the per-step grants to the profile, like **Run · profile + step
  grants**.
- It creates a new nonce, invocation hash, and proof ceremony. The original
  approval cannot be reused.
- There is no auto-resume. A checkpoint is deliberately a second human decision.

If preconditions drifted, or a step failed, `resume` is not the right response:
use a fresh `approve-scoped`/`full` if you want to run again, or `deny`/`info`.

## Non-executing responses

These four never run a step and never need a human-presence proof. They still
need the normal access gate: loopback, or a remote login, plus the per-server
CSRF token on the POST.

### `needs-info` — keep it open and talk to the agent

Moves the request to `needs_info` and optionally adds your note to the thread.
The agent sees the note through `status`/`wait`. It can answer with
`reply <id> --text "..."`, or file a revised runbook. A revised runbook is a new
request and the old one becomes `superseded`; a text reply leaves the original
open.

Use it when the request is unclear, under-specified, or missing context. It is
not a rejection, and it does not close the request.

### `deny` — reject without running

Moves the request to `denied`, marks every step skipped, and records your note.
The agent sees a denied outcome. Nothing executes.

### `info` — close as handled without executing

Moves the request to `succeeded`, marks every step skipped, and records the
decision as `info-only`. Nothing executes.

Use it when you already have the information, the request is unnecessary, or you
resolved the need another way. Note that this reports **success** to the agent,
even though no step ran; use `deny` when you mean no.

### `profile` — draft a durable policy change

Writes `profile-drafts/GH-####.json` with the mode, profile, union grants, step
argv, and your note. The request moves to `succeeded` and every step is skipped.
The installed nono profile is not modified; promotion stays manual
(`nono profile promote`). The agent sees success, but only a draft exists.

Use it when the right outcome is a durable profile change rather than a one-off
run. It is not a way to execute the request.

## Proof and access

| Response | Local production | Remote session | Dev mode |
|---|---|---|---|
| `approve-scoped` | verified Touch ID or shared passphrase; WebAuthn only when neither is enrolled | re-enter the shared passphrase for this single approval | local-confirm checkbox |
| `full` | same proof as `approve-scoped` | same per-approval passphrase | same checkbox |
| `resume` | same proof as `approve-scoped` | same per-approval passphrase | same checkbox |
| `needs-info`, `deny`, `info`, `profile` | click (CSRF) | click after login (CSRF) | click (CSRF) |

“Dangerous” is a warning tier, not a separate access tier: `host`, credential
paths, shell steps, and writes outside the project are called out prominently.
Every execution approval already requires proof, so dangerous does not mean
“extra proof on top of the normal proof.” A profile-only run is not treated as
more dangerous than a profile + step grants run: for sandboxed steps it has
fewer grants.

CSRF is required on every decision POST. It stops cross-origin form forgery; it
is not authentication and it does not authorize execution.

## State, journal, and disk

| Verb | Journal type | Ends in | Decision file |
|---|---|---|---|
| `approve-scoped` | `decision.approve-scoped` | `succeeded` / `failed` / `paused` / `drifted` / `indeterminate` | yes |
| `full` | `decision.full` | same | yes |
| `resume` | `decision.resume` | same | yes |
| `needs-info` | `decision.needs-info` | stays `needs_info` | no |
| `deny` | `decision.deny` | `denied` | no |
| `info` | `decision.info-only` | `succeeded` | no |
| `profile` | `decision.draft-profile` | `succeeded` | no |

Execution approval journal entries carry the nonce, runbook and invocation
hashes, starting step, `narrowed`, ceremony, and proof flag. Non-executing
entries carry the note and outcome, but no runnable binding. See
[SECURITY-MODEL.md](SECURITY-MODEL.md) for what the journal does and does not
prove.

## What is not a response

- `request`, `revision`, `reply`, and `cancel` are agent actions, not human
  decisions. `cancel` moves the request to `cancelled`; it is not a denial.
- Expiry is automatic: an approved request with an unconsumed decision past its
  TTL becomes `expired`; a consumed approval whose execution never started
  becomes `indeterminate`. Nothing is retried automatically.
- Drift is automatic: a precondition mismatch stops the run and requires a fresh
  response.
- A checkpoint pause is automatic. The pause is not the decision; `resume` is.

## Choosing a response

- **Default:** **Run · profile + step grants**, if the reviewed runbook and its
  per-step grants are what you want.
- **`full`:** **Run · profile only** when the profile already grants what the
  steps need and you want to avoid adding the runbook's step grants. For `host`
  there is no profile-only action; the command is the same.
- **`resume`:** **Run · remaining steps** after a checkpoint.
- **`needs-info`:** when you are unsure or need a change; keeps the request open.
- **`deny`:** when the answer is no.
- **`info`:** when no execution is needed; it closes as success.
- **`profile`:** when the right fix is a durable nono policy change, promoted
  manually.

## Related docs

- [SECURITY-MODEL.md](SECURITY-MODEL.md) — trust boundaries, proofs, and audit
  semantics
- [REMOTE-LOGIN.md](REMOTE-LOGIN.md) — remote login and per-approval passphrase
- [LOCAL-TOUCH.md](LOCAL-TOUCH.md) — Touch ID and passphrase helpers
- [PRD.md](PRD.md) — requirements and state machine
- [INSTALL.md](INSTALL.md) — state layout and nono grants
