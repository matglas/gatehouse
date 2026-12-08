# Security policy

gatehouse is a local approval gate. It decides whether a frozen runbook may
execute, so reports about the approval boundary are taken seriously.

For the implemented trust boundaries, proof model, and what the audit journal
does and does not mean, see [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` (current release) | Yes |
| `main` | Best effort, for issues that affect the next release |
| Older snapshots or forks | No |

This is a young project; only the current release line receives security fixes.
Fix releases are published from the `main` branch.

## Reporting a vulnerability

**Do not open a public issue, discussion, or pull request for a
vulnerability.**

Use GitHub's private vulnerability reporting:

1. Open <https://github.com/matglas/gatehouse/security/advisories/new>.
2. Describe the issue and its impact.
3. Include a minimal reproduction if you can, using **temporary state** and a
   **dev serve** (`GATEHOUSE_STATE=$(mktemp -d) PORT=0 ./bin/gatehouse serve --dev`).

If GitHub Security Advisories are unavailable, contact the maintainer,
[@matglas](https://github.com/matglas), through GitHub to arrange a private
channel before sharing details.

We will acknowledge the report, investigate, and coordinate disclosure and a
fix. Please give us a reasonable window before publishing.

## Scope

In scope:

- The approval gate: decision binding, single-use nonces, leases, expiry,
  CSRF, loopback checks, precondition/drift checks, and the boundary that keeps
  the HTTP UI from executing runbooks.
- Local proofs: Touch ID signature verification, passphrase verification and
  rate limits, the one-time confirmation ceremony, WebAuthn registration and
  assertion handling, and the loopback-only launcher that starts the Touch ID
  helper for a live confirmation.
- The Unix socket RPC and loopback HTTP surfaces, including token/session
  scoping, socket and state-file permissions, and escaping of untrusted agent
  text.
- Dev-mode isolation: refusing a non-loopback `HOST` and disabling dangerous
  approvals safely.

Out of scope, by design:

- A same-user process that can already write the state directory, read
  `passphrase.json`, or run code as your user. The local proof is a
  human-presence check, not a defense against a compromised account.
- Direct edits to state files by the owner, and offline guessing of a
  passphrase record if the state root is readable. Touch ID is the stronger
  option.
- The journal being non-tamper-evident, and the lack of dedupe/retention.
- Anyone with the same Unix account approving safe sandboxed work over
  loopback; do not expose the HTTP port to an untrusted network.
- Touch ID and WebAuthn on a remote/mesh origin; both stay local/loopback.
  Remote dangerous approvals require re-entering the shared passphrase for each
  single-use token.

## What not to include in reports

- Real state directories, journals, outputs, tokens, `touch.pub`,
  `passphrase.json`, `passkey.json`, or `passkey.setup-code`.
- Real passphrases, private keys, Touch ID material, or WebAuthn credentials.
- Public proof-of-concept that targets a live service at port 4137 or
  `~/.local/state/gatehouse`.
- Third-party personal data or unrelated secrets.

Redact paths, tokens, and identifiers. Reproduce with temporary state. If a
proof requires a real local proof ceremony, describe it rather than capturing
the proof.

## Agent policy

If you are an AI agent contributing to or testing this repository, the hard
approval rules in [AGENTS.md](AGENTS.md) apply. In short: agents may file and
read requests but must never submit decisions against a production `serve`,
never scrape CSRF tokens to approve, never drive a browser to an approval, and
never set or enter a real passphrase or Touch ID proof. Approval testing is
allowed only against an explicit dev serve with temporary state.
