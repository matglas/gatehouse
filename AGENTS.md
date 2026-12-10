# Agent Instructions

gatehouse is a local human approval gate: an agent may ask for elevation, but a
human decides and the executor runs only the frozen, approved bytes. The approval
boundary is the product. Treat it as a security boundary, not a suggestion.

Start with [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and
[SECURITY.md](SECURITY.md) for vulnerability reporting. Do not open a public
issue or pull request for a vulnerability.

## Using the gatehouse skill

If the `gatehouse` agent skill is installed (see [skills/README.md](skills/README.md)),
load it for the elevation workflow: detect a nono denial, write the smallest
frozen runbook, file it with `gatehouse request --wait`, and stop at the human
decision. The skill is the how-to; this file and SECURITY/CONTRIBUTING are the
project policy.

## Development flow

`main` is review-only. Every change lands through a pull request that the human
reviews and merges.

- Start on a topic branch: `git switch -c <area>/<short-name>` (for example
  `ui/pr-flow` or `fix/socket-race`).
- Sign every commit off: `git commit -s -m "<area>: <summary>"`. See
  [CONTRIBUTING.md](CONTRIBUTING.md) for the DCO.
- Push the branch and open the PR with `gh pr create --fill`, or pass
  `--title`/`--body` when `--fill` would be vague. The template in
  `.github/pull_request_template.md` is the description skeleton; fill in the
  testing and security-impact sections honestly.
- Never push to `main`, never force-push a branch you do not own, and never
  merge, close, or reopen a PR. Merging is the human's decision even when CI is
  green and the review is approved. No `gh pr merge`.
- Repository settings (merge strategy, branch protection, rulesets, secrets,
  collaborators) are human decisions. Ask before running `gh api` or `gh repo
  edit` against them.
- Use `git fetch origin` and rebase your own branch when `main` moves. Do not
  rebase or force-push another contributor's branch.
- Install the local guard once per clone with `make hooks`. beads owns
  `core.hooksPath`, so the script chains `.githooks/pre-push` into the existing
  beads pre-push shim instead of replacing it. It refuses pushes to `main`
  before they leave the machine.
- CI (`.github/workflows/ci.yml`) runs on every PR. A red PR is not ready for
  review.

## Hard approval policy for agents

- An agent may **file requests** (`gatehouse request`, `reply`, `cancel` its own
  work) and **read status** (`status`, `wait`). That is the request/status
  socket, and it is never permission to decide.
- An agent **must never submit a decision** — not `approve-scoped`, `full`,
  `resume`, `deny`, `needs-info`, `info`, or `profile` — against a production
  `gatehouse serve`, and must never click, POST, or otherwise submit an approval
  form there. Remote login is for the human only: an agent must never log in to
  the remote UI, enter the shared passphrase, or reuse a human's session cookie.
- Remote execution approval is a human ceremony. Even a logged-in remote session
  never authorizes execution; the human must re-enter the shared passphrase for
  each single-use approval token. Never ask the human to share that passphrase,
  never read it from a helper, and never run the remote approval form yourself.
- An agent **must never scrape a CSRF token** for the purpose of approving, and
  must never drive a browser (Playwright, Chrome DevTools, AppleScript, `open`,
  etc.) to reach an approval. Same-user agents can reach loopback; CSRF is not
  authentication. This applies to login CSRF and session cookies as well.
- **Approvals and approval-flow testing are allowed only against an explicit
  dev serve**: `gatehouse serve --dev` (or `GATEHOUSE_DEV=1`) with a temporary
  `GATEHOUSE_STATE` and a loopback host/port. An agent may submit a decision
  only there, only to test the gate, and never against production. Never use the
  real `~/.local/state/gatehouse`, never the live service, and never port 4137.
- In dev mode dangerous approvals may use the local-confirm checkbox. In
  production, **all** execution approvals (`approve-scoped`, `resume`, `full`)
  require a verified local Touch ID or passphrase proof. A plain click never
  executes. Remote execution requires the human to re-enter the shared
  passphrase; Touch ID stays local/loopback. Do not try to mint, fake, or bypass
  that proof. `deny`, `needs-info`, `info`, and `profile` do not execute and stay
  click-only.
- An agent **must never set or enter a passphrase**, and must never run
  `gatehouse-passphrase set`, `gatehouse-passphrase confirm`,
  `gatehouse-touch enroll`, or `gatehouse-touch confirm` against a production
  serve. The shared passphrase (the same `passphrase.json` used for execution
  proof and remote login) is human-only: never request it, capture it, pipe it,
  log it, store it, or type it into the remote login or approval form. Only the
  human runs those helpers and enters that passphrase. Agents must not POST the
  click-to-prompt launch endpoint (`/r/:id/touch`) either; starting the Touch ID
  prompt is a human action.
- First-run setup is human-only. Never open `/setup`, read or enter
  `passphrase.setup-code` or `passkey.setup-code`, or run the launchd service
  commands (`gatehouse service install|uninstall|restart|status`) on the user's
  behalf. The service runs `serve` outside nono; only the human installs,
  starts, restarts, or stops it.
- No browser-driven approvals in either mode unless the human is the one
  authenticating the WebAuthn prompt. If a human is present, hand them the
  localhost URL rather than automating the ceremony.
- If an agent finds itself able to approve, stop and report the path; do not
  demonstrate it.

## Build and test

Go 1.24 or newer. Dependencies are vendored; a normal build needs no network.

```sh
make build          # Go binary (bin/gatehouse); offline, -mod=vendor
make helpers        # gatehouse-touch (macOS/Swift) + gatehouse-passphrase
make test           # go test ./...
go vet ./...
```

`make build` is Go-only. `make touch` needs Swift and ad-hoc codesigns the Touch
ID helper; `make passphrase` builds the portable Go helper. The checks are the
same ones CI runs; see [CONTRIBUTING.md](CONTRIBUTING.md) for the full macOS
check and dev-serve command.

## Deployment

When the user says "deploy", default to **use `gatehouse request`**. A rebuild is
not a deploy, and an agent session is not the place to run the deployment
command directly.

- File the smallest `host`-mode runbook that performs the deployment while
  `serve` stays alive: install or copy the built binary, run migrations, update a
  unit/plist, or restart a non-gatehouse service. Explain in the rationale why
  host mode is needed, keep the step list minimal, and stop at the human
  decision. Never approve or submit the decision yourself.
- Restarting the gatehouse `serve` process itself is the exception. A
  `launchctl kickstart` step would kill the executor mid-step and leave the
  request indeterminate, and a submitted launchd job can loop. Hand the human the
  exact one-line restart (`gatehouse service restart`, or
  `launchctl kickstart -k gui/$(id -u)/gatehouse`) and the binary path instead.
  Do not schedule the restart from a step or wrap it in a submitted job.
- After the human restarts the service, verify the running version read-only and
  report it. Only then is the change deployed.

## UI screenshots

`README.md` embeds `docs/ui-desktop.png` and `docs/ui-mobile.png`. Refresh both
whenever the UI changes (templates, CSS, page copy, or layout).

- Build first and use a **temporary** state with the demo requests:
  `GATEHOUSE_STATE=$(mktemp -d) ./bin/gatehouse seed`, then serve on a loopback
  port other than 4137. Never capture the real state or a production request.
- Seed with demo identity so no personal pane, session, or hostname leaks into
  the image: `HOSTNAME=demo-mac.local HERDR_PANE_ID=w1:p3
  HERDR_WORKSPACE_ID=demo OPENCODE_SESSION_ID=ses-demo-gatehouse`.
- The desktop browser viewport is narrow. Render the page in a fixed-width
  iframe (1440 px desktop, 390×844 mobile) and take a full-page screenshot; crop
  the mobile capture to the 390 px phone column.
- Review both images before committing: decision first, a “Trigger” card (not
  “The wall”), no dev banner, no real session IDs, and the demo runbook visible.
- Browser tooling is attached to the parent session. Do screenshot work in the
  parent; child agents can hang waiting on the browser.

## Non-interactive shell commands

Always use non-interactive flags so a command cannot hang on a confirmation
prompt:

```sh
cp -f source dest
mv -f source dest
rm -f file
rm -rf directory
```

For tools that prompt, use their batch flags (for example
`ssh -o BatchMode=yes`, `scp -o BatchMode=yes`, `apt-get -y`,
`HOMEBREW_NO_AUTO_UPDATE=1 brew ...`).
