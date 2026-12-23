# Contributing to gatehouse

Thanks for helping improve gatehouse. This project is a local human approval
gate for nono-sandboxed agent harnesses, and the approval boundary is the
product. Changes that weaken it need an explicit design discussion.

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

Prerequisites:

- **Go 1.24 or newer** (`go version`).
- **macOS or Linux.** macOS is the primary target.
- **Swift/Command-line Tools** only for the Touch ID helper on macOS
  (`xcode-select --install`). The portable passphrase helper is Go-only.
- **[nono](https://nono.sh)** on `PATH` only when exercising sandboxed
  end-to-end execution.
- Optional: `git` for precondition snapshots.

Dependencies are vendored, so a normal build needs no network access or module
cache.

```sh
git clone https://github.com/matglas/gatehouse.git
cd gatehouse
make build          # go build -mod=vendor -o bin/gatehouse ./cmd/gatehouse
make helpers        # bin/gatehouse-touch (macOS) + bin/gatehouse-passphrase
```

`make build` is Go-only. `make helpers` builds the local confirmation helpers:
`make touch` needs Swift and ad-hoc codesigns the binary; `make passphrase`
builds the portable Go helper. Neither helper prompts for Touch ID during a
build.

## Test and vet

```sh
go test -count=1 ./...
go vet ./...
make build
```

`internal/e2e` starts a real `serve` against temporary state. It does not touch
`~/.local/state/gatehouse`, the live service, or port 4137. If a test needs a
sandbox, it uses `GATEHOUSE_STATE` and `PORT=0` with a temporary directory.

The sandboxed secret-descriptor path runs through `nono`, which cannot itself
run inside the nono sandbox used by agent sessions. Verify it outside nono with:

```sh
GATEHOUSE_TEST_NONO=1 go test -mod=vendor ./internal/executor -run TestSandboxedFDSecretDelivery -v
```

For the macOS check (run locally; CI only covers Linux):

```sh
make build
make helpers
go test -count=1 ./internal/core/... ./internal/ui/...
```

## Approval and dev-serve policy

- **Never test approvals against a production `serve`.** Use an explicit dev
  serve with temporary state and a loopback port:

  ```sh
  GATEHOUSE_STATE=$(mktemp -d) PORT=0 ./bin/gatehouse serve --dev
  ```

- Do not point dev mode at `~/.local/state/gatehouse`, the live service, or
  port 4137. Dev mode refuses a non-loopback `HOST`.
- Do not submit approvals, scrape CSRF tokens, or drive a browser against a
  production serve. The hard rules for agents are in [AGENTS.md](AGENTS.md).
- Never enroll, set, or enter a real Touch ID/passphrase proof as part of a
  test. Unit tests use fakes or temporary state. Touch ID enrollment is a human
  action on the machine that runs `serve`.
- Do not commit real state, tokens, `touch.pub`, `passphrase.json`,
  `passkey.json`, `passkey.setup-code`, journals, outputs, or logs.

## Pull requests

- Keep changes focused. Separate product behavior changes from refactors.
- Match the surrounding package layout, naming, and error handling.
- Add or update tests for behavior changes. Run the gates above before
  opening the PR.
- Do not change the approval semantics casually. If you do, explain the threat
  model impact in the PR description and link the relevant issue.
- Describe what changed, why, how it was tested, and any user-visible or
  security-relevant impact.
- Update documentation when behavior, build steps, or configuration change.

Use the pull request template and link the issue it closes (for example
`Closes #123`). Maintainers may ask for a narrower change or a design note
before review.

## Developer Certificate of Origin and sign-off

This project uses the [Developer Certificate of Origin](https://developercertificate.org/)
(DCO), not a CLA. Every commit must be signed off:

```sh
git commit -s -m "your message"
```

The sign-off certifies that you have the right to submit the contribution under
the project's license. If you forgot, amend the commit:

```sh
git commit --amend -s --no-edit
```

## License of contributions

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in gatehouse is licensed under the Apache License, Version 2.0,
without additional terms or conditions, as described in Section 5 of the
license. You retain copyright in your contribution; you grant the project the
rights in the Apache License. See [LICENSE](LICENSE).

## Security reports

Do **not** open a public issue for a vulnerability. Follow
[SECURITY.md](SECURITY.md) and use GitHub Security Advisories. Reports about
the approval gate, local proofs, the Unix socket, or the HTTP review UI are in
scope.
