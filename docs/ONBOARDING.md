# Onboarding

First-run setup for a new gatehouse state root. Everything here is local to the
Mac that serves gatehouse; use temporary state while trying it out.

## First run

1. Start the UI with `gatehouse serve --open-if-unconfigured` (or set
   `GATEHOUSE_OPEN_IF_UNCONFIGURED=1`; the macOS LaunchAgent already passes the
   flag). When no valid shared passphrase is enrolled, gatehouse opens
   `http://localhost:<port>/setup` automatically after startup. It does not open
   in `--dev` mode, and it does not open once a passphrase is enrolled.
2. On startup, when no valid `passphrase.json` exists, gatehouse writes a
   one-time setup code to:

   ```text
   $GATEHOUSE_STATE/passphrase.setup-code   (mode 0600)
   ```

   The path is also printed to the serve log. Read the file in Terminal
   **outside nono**; the agent sandbox and the web UI never show the code.
3. On the setup page, paste the setup code, choose a shared passphrase of at
   least 16 characters, and confirm it.
4. On success gatehouse writes a PBKDF2 verifier to
   `$GATEHOUSE_STATE/passphrase.json`, removes `passphrase.setup-code`, and
   returns to the inbox with a confirmation.

The setup page is **loopback-only** and has no JavaScript. A non-loopback
request cannot reach the form even with a valid remote session; it gets `403`.
Attempts are limited to 5 per 5 minutes per source IP.

## Open the UI

Open the running UI in the default browser at any time:

```sh
gatehouse open
```

It uses `PORT` (default `4137`) and prints the URL it opened. It never reads
state files. If the UI was started with `PORT=0`, the command cannot know the
kernel-assigned port, so it prints a clear error; use the URL that `serve`
printed at startup instead. If the system browser opener fails, the command
still prints the URL and exits nonzero.

## The shared passphrase

The same passphrase protects two things:

- **Remote sign in.** A non-loopback browser signs in at `/login`; the session
  lasts 12 hours. Loopback stays unauthenticated by design.
- **Remote execution approval.** Each execution approval still requires
  re-entering the passphrase for that single-use token, even after sign in.

The plaintext is never stored or written to logs or the audit journal; remote
login submits it in a form over the network. Only the PBKDF2 verifier is
persisted, at mode `0600`.

## Touch ID (optional)

Touch ID is a separate, optional local proof for execution approvals:

```sh
gatehouse-touch enroll
```

It stores a non-synchronized P-256 key in the login Keychain and pins the
public half at `$GATEHOUSE_STATE/touch.pub`. It never uses iCloud and is not a
substitute for the shared passphrase: remote login still needs the passphrase.

You can also register a WebAuthn passkey as a fallback at `/setup/passkey`.
On macOS platform passkeys may synchronize through iCloud Keychain, so prefer
Touch ID or the local passphrase unless you specifically want that fallback.

## Remote access

With no valid `passphrase.json`, remote login is disabled. Once the shared
passphrase is enrolled, a remote browser can sign in and view the inbox, and
can re-enter the passphrase per approval. Plain HTTP on a mesh/VPN does not
protect the passphrase or session cookie in transit; use a trusted private
network or an HTTPS reverse proxy.

## Reset or rotate

To replace the shared passphrase deliberately from Terminal outside nono:

```sh
gatehouse-passphrase set --rotate
```

The loopback `/setup` page never overwrites an existing verifier: it shows
"configured" instead of a form, and removes any stale `passphrase.setup-code`.
To start over in a disposable environment, use a fresh `GATEHOUSE_STATE`
directory rather than deleting a live one.
