# One-use vault secrets and typed inputs

gatehouse can declare typed runbook inputs and one-use secrets. A human creates
a pending secret in the encrypted vault, matches it to a password input at
approval, and gatehouse destroys it when the request ends.

## Human workflow

1. Open `/vault` on `http://localhost:<port>` and initialize a vault unlock
   secret (minimum 12 characters). The vault starts locked after every
   `gatehouse serve` restart; enter the unlock secret to unwrap the master key
   in memory.
2. Open `/secrets`, enter a label, optional note, a **value** (accepted
   write-only), and a required expiry such as `15m`, `1h`, or `300s`. The value
   is encrypted before persistence and is never displayed again. Pending
   entries can be deleted or expire; reserved entries live until their request
   reaches a terminal state.
3. On a request that declares password inputs, choose a pending secret for each
   password input and supply any string/bool/int input values on the review
   page. Approval reserves the selected entries exclusively to that request.
   Changing an input value or selection creates a new revision and invalidates
   the earlier approval.

Remote humans can create, list metadata, and delete pending secrets after
signing in, but still need the vault unlock secret. Agents have no secret
operations: the RPC socket exposes no create/list/reserve/delete or reveal op.

## Remote transport and TLS

Gatehouse does not currently provide TLS. Traffic to gatehouse is plain HTTP,
including the vault unlock secret and any secret value submitted on `/secrets`.
Remote login authenticates the human but does not encrypt the connection.
Built-in HTTPS/TLS is on the roadmap, but it is **not available now**.

Until HTTPS is available, enter secrets and unlock the vault only on loopback
(`http://localhost:<port>` or `http://127.0.0.1:<port>`) or over a transport
you already trust to encrypt and authenticate the whole connection. A private
mesh can provide transport encryption, but gatehouse itself does not add TLS.
If you expose gatehouse remotely, use a correctly configured TLS path that
preserves remote-peer handling; see the reverse-proxy warning in
[REMOTE-LOGIN.md](REMOTE-LOGIN.md).

## Runbook schema

Declare inputs under `inputs`:

```yaml
gatehouse: 1
summary: rotate database credential
rationale: use the one-use password from the vault
mode: sandboxed
inputs:
  environment:
    type: string
    label: Target environment
    choices: ["staging", "production"]
  retries:
    type: int
    min: 1
    max: 3
  force:
    type: bool
    default: false
  db_password:
    type: password
    label: Database password
    description: supplied by the human from the pending vault secrets
steps:
  - name: migrate
    run: ["/usr/local/bin/migrate", {"input": "environment"}, "--retries", {"input": "retries"}]
    env:
      FORCE: {"input": "force"}
    secrets:
      - input: db_password
        channel: stdin
  - name: verify
    run: ["/usr/local/bin/verify", "--env", {"input": "environment"}]
    secrets:
      - input: db_password
        channel: stdin
```

- `type`: `string`, `bool`, `int`, or `password`.
- Non-password constraints: `string` supports `min_length`, `max_length`,
  `pattern`, `choices`, and `default`; `int` supports `min`, `max`, and
  `default`; `bool` supports `default`.
- `password` accepts only `type`, `label`, and `description`. It has no
  default, no value, and no pending-entry identifier in the runbook.
- Typed references are whole-element bindings written as `{"input": name}` in
  argv or env values. They are not shell or text interpolation. References in
  cwd, grants, modes, timeouts, or precondition inputs are rejected, as are
  password references in argv, shell source, or environment.
- `secrets` delivers a password input to a step over `stdin` (the default).
  Several steps of one request may bind the same password input; each delivery
  decrypts a fresh copy into a locked memory buffer and zeroes it after the
  child is done. Sandboxed steps use stdin only: `nono run` closes inherited
  descriptors above stdio before starting the command, so `fd` bindings are
  rejected in sandboxed runbooks. Host-mode steps may instead declare a file
  descriptor `fd` in `3..32`. At most one secret may use stdin and each fd may
  be used once per step.

## Guarantees and limits

- Pending secrets are encrypted at rest with AES-256-GCM under a random
  per-entry key wrapped by the vault master key. The master key is wrapped
  under the human unlock secret with the memory-hard scrypt KDF
  (`scrypt-sha256`): explicit `N`, `r`, and `p` parameters are stored in
  `vault.json` alongside the algorithm name, and all of them (plus the salt)
  are bound into the wrapping AEAD's associated data. Tampering with or
  downgrading the algorithm/KDF/parameters fails authentication, and
  weak/unsupported parameters are rejected on read and on creation.
- No plaintext, password hash, digest, MAC, separate length field, or
  plaintext-derived identifier is persisted or journaled. As with any
  length-preserving AEAD, the ciphertext length inherently reveals the
  plaintext length (AES-GCM adds only a fixed tag); gatehouse stores no
  separate length or derived fingerprint.
- Decryption allocates a locked buffer sized from the ciphertext and asks
  AES-GCM to decrypt directly into it; every key and plaintext slice gatehouse
  owns is zeroed after use. Go cannot guarantee removal of copies made by the
  runtime, garbage collector, compiler, or `crypto/aes`/`crypto/cipher`
  internals (for example AES key schedules and cipher state), and the human
  unlock secret arrives as a Go string that cannot be wiped in place. At rest,
  erasure relies on destroying the wrapped entry key, not on overwriting
  storage.
- A locked vault fails closed. An approved decision that needs a secret is not
  claimed while the vault is locked; unlock it and the executor proceeds.
- Reserved entries are never released back to pending. Every terminal request
  state destroys the entry and its key file; if unlinking fails, gatehouse
  scrubs the file in place and reports the incomplete destruction. Unreadable
  or corrupt entries fail closed: enumeration, deselection, expiry, and terminal
  cleanup return an error in the status/journal and operation response rather
  than reporting clean destruction.
- Input values and secret selections submitted with an execution approval are
  validated without mutating the request or vault. They are applied only after
  the required human proof (or explicit dev local confirmation) and any
  required vault-session authorization pass; changing a password selection
  requires a live human vault session.
- A step receiving a password is secret-bearing: its output is never written to
  `outputs/`, never placed in journals or status tails, and never eligible for
  agent retrieval. Exit status and timing are recorded. A bounded live tail is
  memory-only for the human during the run. The child process can still save or
  print what it receives; that is outside gatehouse's guarantee.
