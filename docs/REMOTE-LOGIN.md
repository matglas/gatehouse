# Remote UI login and execution proof

Status: implemented.

The gatehouse UI has two access modes:

- **Loopback** (`localhost`, `127.0.0.1`, `::1`) is unauthenticated. The human
  at the Mac is already the local account; the request source is the strongest
  signal available.
- **Remote** (any non-loopback socket peer) requires a passphrase login, and
  every execution approval still requires a per-token passphrase proof.

The login passphrase and the execution-approval passphrase are the **same shared
passphrase**: the PBKDF2 verifier in `$GATEHOUSE_STATE/passphrase.json`, written
by `gatehouse-passphrase set`. There is no second secret to manage.

## Loopback stays unauthenticated

Requests whose socket peer is a canonical loopback address skip authentication
entirely. `Host` headers are never used to decide this; a reverse proxy or mesh
listener cannot make a remote peer look local by forwarding
`Host: localhost`. `/login` and `/logout` from loopback are harmless redirects.

## Remote login

An unauthenticated remote request is redirected to `/login?next=<local path>`.
The login page is no-JS and uses the same inline-CSS CSP as the rest of the UI.

- With no valid `passphrase.json`, remote access is **disabled**. `/login`
  renders instructions to run, on the Mac:

  ```sh
  ./bin/gatehouse-passphrase set
  ```

  No form is offered. Having only Touch ID enrolled is not enough: Touch ID is
  local, while the shared passphrase is what a remote session can re-enter.
- Otherwise the page offers a passphrase form with a hidden `next` path and a
  login CSRF token.
- Login CSRF is a random value in a `SameSite=Lax`, `HttpOnly` cookie plus a
  hidden form field. The POST compares the two in constant time. It lives as
  long as a session (12 hours), so a login page left open on a phone does not
  expire before the passphrase is entered; the passphrase check and its rate
  limit are what gate the login.
- A wrong passphrase returns the login page with `401` and `passphrase
  rejected`. A missing or mismatched CSRF token returns `403`.
- Login attempts are rate limited to **5 per 5 minutes per source IP**. Further
  attempts return `429`.

### Session

A successful login creates a new random 32-byte session ID (64 hex characters).
The session is held in server memory with a **12 hour** expiry. The cookie is:

```text
gatehouse_session=<random>; Path=/; HttpOnly; SameSite=Lax
```

`Secure` is set when the request arrived over TLS (`r.TLS != nil`). Every login
creates a fresh session ID; an existing cookie is never reused, so there is no
session fixation. Expired sessions are pruned on access. Logging out invalidates
the in-memory session and clears the cookie.

Login is viewing access only. It never authorizes execution.

## Execution approval

Every execution verb — `approve-scoped`, `resume`, and `full` — requires proof,
whether the request is local or remote. Safe sandboxed work is no longer
click-to-execute. `deny`, `needs-info`, `info`, and `profile` do not execute and
stay click-only after login.

### Local (loopback)

`POST /r/:id/confirm` with an execution verb renders the local proof page. It
creates one single-use ceremony token and shows both enrolled helper commands:

```sh
./bin/gatehouse-touch confirm --token <token> --server <origin>
./bin/gatehouse-passphrase confirm --token <token> --server <origin>
```

Whichever helper completes first consumes the token. Touch ID remains local and
never works remotely.

### Remote

`POST /r/:id/confirm` with an execution verb renders a web passphrase form at
`POST /r/:id/passphrase`. It carries the same single-use token, a CSRF field, and
a passphrase input. It never shows Touch ID or a CLI command remotely.

- The logged-in session is required, but is not enough by itself.
- The human re-enters the shared passphrase **for that single approval**.
- Wrong passphrase attempts are rate limited to **5 per 5 minutes per source
  IP**. The token is consumed even when the passphrase is wrong, so a failed
  proof must be restarted from the request page.
- Success applies the decision with the `passphrase` ceremony and
  `ProofVerified: true`, records the actual remote/local source, and redirects
  to the request detail with a flash message.
- Dangerous/host/full requests are allowed remotely with this passphrase proof.
  The old local-only rule is replaced for passphrase; Touch ID and WebAuthn
  remain local/loopback.

The JSON endpoints remain loopback-only:

- `GET /touch/context` is generic (no `touch.pub` requirement), so a
  passphrase-only enrollment works.
- `POST /touch/proof` requires a valid `touch.pub`.
- `POST /passphrase/proof` is the CLI helper path and always applies with
  `Remote: false`.

## Dev mode

`gatehouse serve --dev` stays loopback-only (a non-loopback `HOST` is refused).
It uses the local-confirm checkbox and disables passkey setup. Agents may test
approval flows only against an explicit dev serve with temp state and a loopback
host/port; never against a production serve or the real state root.

## Network caveat

Plain HTTP exposes the passphrase and the session cookie to anyone who can
observe the path. ZeroTier or another private mesh limits who can reach the
listener, but it does not add transport encryption. Use a trusted network, or
terminate HTTPS at a reverse proxy.

**Reverse-proxy warning:** do not put the UI behind a reverse proxy that makes
all upstream connections appear to come from loopback. The server trusts the
socket peer; a loopback-terminating proxy would silently turn the
unauthenticated loopback mode into unauthenticated remote access. If you proxy,
preserve a non-loopback peer address or add authentication at the proxy and
treat the upstream as remote.

## Routes

| Route | Access |
| --- | --- |
| `GET /login` | unauthenticated remote; loopback redirects `/` |
| `POST /login` | unauthenticated remote; loopback redirects `/` |
| `GET /logout` | unauthenticated; invalidates session, redirects `/login` |
| `GET /styles.css`, `GET /mobile.css` | unauthenticated (static assets) |
| `GET /` | remote session or loopback |
| `GET /audit` | remote session or loopback |
| `GET /m`, `/m/audit`, `/m/r/...` | remote session or loopback |
| `GET /r/:id` | remote session or loopback |
| `POST /r/:id/confirm` | remote session or loopback; CSRF; execution verbs render proof |
| `POST /r/:id/decision` | alias for `/confirm` |
| `POST /r/:id/passphrase` | remote session or loopback; CSRF; single-use token + shared passphrase |
| `GET /touch/context` | loopback only |
| `POST /touch/proof` | loopback only, requires `touch.pub` |
| `POST /passphrase/proof` | loopback only |
| `GET /setup/passkey` | loopback only |
| `POST /setup/passkey/begin`, `/finish` | loopback only |
