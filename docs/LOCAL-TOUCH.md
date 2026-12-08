# Local approval helpers: Touch ID and passphrase

Status: implemented. Two local helpers can prove an execution approval on macOS:
Touch ID (preferred) and a local passphrase (second option). Both replace
WebAuthn as the primary execution-approval proof. WebAuthn remains available as
an optional fallback (it may use iCloud Keychain).

## Why

WebAuthn platform passkeys on macOS are backed by iCloud Keychain; there is no
local-only WebAuthn option. The data-protection Keychain’s biometric ACL needs
an entitlement, which an ad-hoc CLI does not have. The probe verified that a
**legacy login-Keychain P-256 key with a trusted-app ACL plus an explicit
LocalAuthentication Touch ID prompt** works without a Developer certificate or
iCloud, provided the login Keychain is unlocked.

The passphrase helper covers machines or sessions where Touch ID is unavailable
(for example a Mac mini with the lid closed, or an SSH session). It stores a
PBKDF2-HMAC-SHA256 verifier, never the plaintext.

Security model: the proof material is local and non-synchronized. The helper
displays the exact request context, asks for its proof, and posts it. The server
pins or validates the proof in the state root (the agent cannot write it) before
applying the decision. The helper must be run by the human; the Touch ID private
key is in the login Keychain trusted to the helper executable. The shared
passphrase is typed into the helper, or, when the human chooses, into the local
proof page; either way it goes only over loopback, is never put in a URL, and is
never written to a log.

## Option 0 — click to prompt (loopback only)

When a Touch ID key is enrolled **and** the installed helper exists, the proof
page offers **Use Touch ID on this Mac**. Clicking it posts to
`POST /r/:id/touch`; `serve` starts
`gatehouse-touch confirm --token … --server http://localhost:<port>` with no
shell, and the native Touch ID prompt appears. The helper fetches the context,
signs the exact payload, and posts the proof exactly as the Terminal command
does. The Terminal command stays visible as the fallback.

The launch endpoint is deliberately narrow:

- `POST`, a per-server CSRF token, a loopback socket peer, and the
  browser-visible `localhost` origin (`proofOriginAllowed`). A remote or mesh
  origin is refused before the token is examined.
- A live ceremony bound to this request; the request must still be open and the
  runbook/invocation binding must validate.
- Fixed argv and the resolved installed helper path. The page cannot choose
  `--server`, `--state`, or any other argument, and `serve` never resolves the
  helper through `PATH` for this path.
- One prompt per token (a second click returns 409), six launches per five
  minutes per source IP, and a deadline at the ceremony expiry.

The endpoint starts the helper but cannot sign for it: the Keychain ACL and the
biometric prompt remain the proof. A same-user process could already run the
helper directly, so this adds convenience, not capability. `serve` needs an
active GUI login session (the launchd service uses
`LimitLoadToSessionType=Aqua`); an SSH-only `serve` cannot show the prompt, the
page reports the helper error, and the Terminal command remains available.

Cancelling the prompt, a locked login Keychain, or a missing helper does not
consume the ceremony unless the helper actually posted a proof. With JavaScript
the page shows the error inline; without it the form still waits for Touch ID
and redirects to the request on success, or back with a flash on failure.

## Option 1 — Touch ID

### Keychain

- Service/tag: `sh.gatehouse.touch.key`
- Label: `gatehouse local touch key`
- P-256 (`kSecAttrKeyTypeECSECPrimeRandom`, 256 bits)
- Stored in the legacy login Keychain with `SecAccess` (trusted application =
  the helper executable) and `kSecAttrSynchronizable = false`.
- The helper calls `LAContext.evaluatePolicy(
  .deviceOwnerAuthenticationWithBiometrics)` before every signature.
- If the login Keychain is locked, the helper reports a clear error and asks the
  human to unlock it (`security unlock-keychain`).
- Ad-hoc signing (`codesign --force --sign -`) is sufficient. Rebuilding the
  helper may invalidate the trusted-app ACL; re-enroll with `--rotate`.

### State file: `$GATEHOUSE_STATE/touch.pub`

JSON, mode `0600`, written by `gatehouse-touch enroll`:

```json
{
  "v": 1,
  "alg": "ES256",
  "publicKey": "<base64 X9.63 uncompressed P-256 point, 65 bytes>",
  "createdAt": 1796500000000,
  "label": "gatehouse local touch key"
}
```

The server loads this file to enable the Touch ID option. A malformed or
missing file disables the touch path (the UI offers enrollment).

### Helper CLI

```text
gatehouse-touch enroll [--state PATH] [--rotate]
gatehouse-touch confirm --token TOKEN [--server http://localhost:4137]
gatehouse-touch status [--state PATH]
gatehouse-touch help
```

- `enroll`: create/reuse the keychain key; require Touch ID; write `touch.pub`;
  print the fingerprint and path. Refuse to overwrite a key unless `--rotate`.
- `confirm`: fetch the context, display id/verb/mode/summary/hashes/steps and
  expiry, prompt Touch ID, sign the exact `payload` bytes, POST the proof, print
  the result. Do not sign if the human cancels.
- `status`: show whether a key exists, its fingerprint, and the `touch.pub` path.
- `--state` defaults to `$GATEHOUSE_STATE` or `~/.local/state/gatehouse`.
- `--server` defaults to `http://localhost:4137`.

## Option 2 — Passphrase

### State file: `$GATEHOUSE_STATE/passphrase.json`

JSON, mode `0600`, written by `gatehouse-passphrase set`:

```json
{
  "v": 1,
  "alg": "pbkdf2-sha256",
  "iterations": 600000,
  "salt": "<base64 16-byte salt>",
  "hash": "<base64 32-byte derived key>",
  "createdAt": 1796500000000
}
```

The passphrase must be 16–1024 characters. Enrollment and local confirmation read
the plaintext twice with echo disabled from an interactive terminal; the helpers
never accept it through argv, environment variables, or pipes. Remote login
necessarily submits it in a form over the network. The verifier uses
PBKDF2-HMAC-SHA256 with 600,000 iterations for new records. A malformed or
missing file disables the passphrase path.

### Helper CLI

```text
gatehouse-passphrase set [--state PATH] [--rotate]
gatehouse-passphrase status [--state PATH]
gatehouse-passphrase confirm --token TOKEN [--server http://localhost:4137] [--state PATH]
gatehouse-passphrase help
```

- `set`: read the passphrase twice (minimum 16 characters); write
  `passphrase.json`; refuse to replace an existing record unless `--rotate`.
- `status`: show whether a valid record exists and its algorithm/iterations.
- `confirm`: fetch the context, display it, read the passphrase with echo
  disabled, POST the proof, print the result.

## Server endpoints (loopback only)

Touch ID signs; passphrase verifies a shared secret. Neither endpoint needs CSRF
because loopback-only access plus the single-use ceremony token is the proof.

### `GET /touch/context?token=<token>`

Generic proof context; it does **not** require `touch.pub`, so it works for a
passphrase-only enrollment. Returns:

```json
{
  "token": "...",
  "id": "GH-1001",
  "verb": "approve-scoped",
  "note": "...",
  "fromStep": 0,
  "summary": "...",
  "mode": "host",
  "runbookSha": "...",
  "invocationSha": "...",
  "expiresAt": 1796500000000,
  "payload": "<exact UTF-8 string the Touch ID helper signs>",
  "steps": [{"name": "...", "argv": ["..."], "cwd": "..."}],
  "risk": {"network": false, "creds": false, "shell": false, "writeOutside": false, "checkpoints": 0}
}
```

The UI creates one token in the production execution-confirm flow (after CSRF
and request validation), bound to request id, verb, note, fromStep, runbook sha,
and invocation sha. TTL 5 minutes; single use across both helpers.

`payload` is a canonical JSON string used by the Touch ID helper:

```json
{"v":1,"id":"GH-1001","verb":"approve-scoped","note":"","fromStep":0,"runbookSha":"...","invocationSha":"...","token":"...","expiresAt":1796500000000}
```

### `POST /touch/proof`

```json
{"token": "...", "signature": "<base64 DER ECDSA signature>"}
```

- Signature: ECDSA P-256 with SHA-256, DER-encoded.
- Verify with the public key in `touch.pub`; a missing/malformed key returns 409.
- Re-check the ceremony binding (request/runbook/invocation/fromStep/verb/note)
  and expiry; consume the token even on failure.
- Apply `store.Decide` with `CeremonyTouchID` and `ProofVerified: true`.
- Return `{"ok":true,"redirect":"/r/GH-1001"}` or an error.

### `POST /passphrase/proof`

```json
{"token": "...", "passphrase": "..."}
```

- Loopback peer only; rate-limited to **5 attempts per 5 minutes per loopback
  IP** (429 after that).
- Consume the same single-use ceremony token as the Touch ID helper, even when
  the passphrase is wrong.
- Re-check binding and expiry.
- Verify with `passphrase.VerifyFile(store.Paths().Passphrase, input.Passphrase)`.
  Missing or malformed record → 409. Wrong passphrase → 403
  `{"ok":false,"error":"passphrase rejected"}`.
- Apply `store.Decide` with `CeremonyPassphrase`, `ProofVerified: true`,
  `Remote: false`; return `{"ok":true,"redirect":"/r/GH-1001"}`.

## UI

Production execution `POST /r/:id/confirm`:

- If `touch.pub` is valid **or** a valid `passphrase.json` exists, create one
  single-use ceremony and render a server-rendered “Confirm locally” page with the
  request summary/verb/mode/hashes/note/expiry and every available option:
  - **Use Touch ID on this Mac** (when a touch key and the installed helper
    exist): posts to `/r/:id/touch`, which starts the local helper and shows the
    native Touch ID prompt. See Option 0 above for the launch gates. It keeps
    the proof page open while the prompt is shown and reports a cancel or a
    locked Keychain inline.
  - **Passphrase in the page** (when enrolled): a password field that posts to
    `/r/:id/passphrase` over loopback. It uses the same CSRF, rate limit
    (5 attempts / 5 minutes) and single-use token as the remote form. The page
    works without JavaScript.
  - **Passkey in this browser** (only when a WebAuthn passkey is registered):
    forces the existing WebAuthn confirm page. This is a passkey, which may be
    backed by iCloud Keychain; it is not the local-only Keychain key the
    helpers use.
  - **Local helpers in Terminal**:
    `gatehouse-touch confirm --token <token> --server <origin>` and
    `gatehouse-passphrase confirm --token <token> --server <origin>`, each with a
    Copy button. Both commands carry the same token; the first proof to complete
    consumes it. Include `--server http://localhost:<actual-port>` when the port
    is not 4137.
  - A small same-origin script (`/touch.js`) adds Copy, drives the click-to-
    prompt button, and polls the confirm URL without reloading, so a half-typed
    passphrase is not cleared. Without JavaScript the forms still work and the
    page simply does not auto-update.
- If neither helper is enrolled but a WebAuthn passkey exists, or the human
  explicitly chose browser Touch ID, use the WebAuthn confirm page.
- If none of the three exists: render setup instructions for
  `./bin/gatehouse-touch enroll`, `./bin/gatehouse-passphrase set`, and the
  optional WebAuthn `/setup/passkey` (iCloud warning).
- Dev mode unchanged: local-confirm checkbox.

A `GET /r/:id/confirm` is never a confirmation. While a ceremony is live it
re-renders the same proof page (so the poll and a browser refresh keep it);
once the token is consumed or expires it redirects to the request detail page.
Every execution response runs this proof flow, and `/r/:id/decision` is an alias
for it so it cannot bypass the proof.

## Build

```sh
make build                 # Go binary
make helpers               # touch + passphrase helpers
make touch                 # swiftc + ad-hoc codesign bin/gatehouse-touch
make passphrase            # go build bin/gatehouse-passphrase
```

`make touch` is macOS-only. `make build` stays Go-only.

## Security caveat

Touch ID binds the proof to a non-synchronized key and an explicit biometric
prompt. The passphrase is only as strong as the human-chosen secret, is typed into
a local helper, and is subject to offline guessing against the PBKDF2 record if an
attacker can read the state root. A same-user process can already read state and
reach loopback; neither helper defends against a compromised local account or
direct state edits. Prefer Touch ID when available.

## Test plan

- Go: generate a P-256 key, write `touch.pub`; create a request; create a touch
  ceremony; sign the payload; POST proof; assert approved. Refuse tampered
  signatures, replayed/expired tokens, changed runbook/invocation, and remote
  callers.
- Passphrase: write a low-iteration record in a temp state root; correct proof
  approves with `CeremonyPassphrase`; wrong proof is 403 and consumes the token;
  missing/malformed record is 409; six attempts trigger 429; remote callers are
  403; the context works with no touch key.
- Pages: both helpers enrolled shows both commands with one token; only one
  shows only that option; neither shows both enrollment commands.
- Swift: compile; `--help`/`status`; the human enroll/confirm test exercises
  Touch ID. The probe already validated Keychain add + LAContext + sign/verify.
- E2E: dev-mode tests unchanged; production execution refusal without proof;
  helper proof server paths covered with generated keys and temp state.
