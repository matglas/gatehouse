# nono host approvals

gatehouse can be the approval backend for nono's **network host approvals**.
When a sandbox tries to CONNECT to a host that is not on its static allowlist,
nono asks gatehouse; the request appears on the loopback `/nono` page and in the
native popup; you click **Allow once**, **Always allow (this session)**, or
**Deny**.

This surface is deliberately narrow:

- It decides **network** requests only. File, endpoint, command, and Unix-socket
  approval requests are denied with a reason, not guessed.
- It grants **one host and port**, never execution. No argv, path, credential,
  or runbook is involved.
- It needs **no password and no Touch ID**. The page is loopback-only and the
  decision cannot run anything. "Always" means the rest of that nono session,
  not a permanent rule.
- It is **not** the runbook approval path. Runbook approvals still require a
  verified proof; this page never submits one.

## Configure nono

`serve` listens on a second Unix socket, `$GATEHOUSE_STATE/nono` by default
(it follows an overridden `GATEHOUSE_SOCKET`; override it directly with
`GATEHOUSE_NONO_APPROVAL_SOCKET`). Point the profile's network approvals at it:

```json
{
  "network": {
    "block": false,
    "approval_backends": {
      "gatehouse": {
        "type": "webhook",
        "url": "unix:///Users/you/.local/state/gatehouse/nono",
        "timeout_secs": 120
      }
    },
    "approval_defaults": { "backend": "gatehouse" }
  }
}
```

Then validate and run:

```sh
nono profile validate ~/.config/nono/profiles/your-profile.json
nono run --profile your-profile -- your-agent
```

Notes:

- A non-empty `network.approval_backends` turns on strict host filtering. Hosts
  not on `allow_domain` ask gatehouse. Explicit `deny_domain` entries,
  metadata/link-local SSRF protection, and a hard `network.block` / `--block-net`
  are never sent for approval. Remove the hard block to use approvals.
- Use the Unix socket, not a loopback TCP URL. nono refuses to launch when the
  sandbox could write or bind the socket; a 0600 socket in the owner-only state
  directory is the intended shape.
- `timeout_secs` is nono's patience. gatehouse answers a little before it
  expires, and the page refreshes every two seconds while a request is waiting.

## What the human sees

**Loopback page.** `http://localhost:<port>/nono` lists each pending host, its
nono session, the backend name, and the time left. The inbox shows a banner and
the top nav shows a count; both are hidden for remote sessions.

**Notify popup.** If `gatehouse-notify` is running, a host approval raises the
same native card as a runbook request, marked `nono host` with a `network` chip.
Clicking it opens `/nono` in the browser. The popup stays read-only: it never
approves or denies anything.

## Decisions

| Click | nono response | Scope |
| --- | --- | --- |
| Allow once | `granted` | This connection only. Nothing is cached. |
| Always allow · this session | `grant_session` (`allow_session`) | The same normalized host and port for the rest of the nono proxy session. |
| Deny | `denied` | This request. |
| No answer / timeout | `timeout` | nono treats it as denial. |

"Always allow" is cached by nono, not persisted by gatehouse. It does not
survive the nono session and does not become a profile allowlist entry.

## Security notes

- **Socket isolation.** The approval socket is mode `0600` under a `0700` state
  directory. It is a different path from `ui.sock`. Do not add it to the agent
  profile's `unix_socket` grants and do not grant the sandbox write access to
  the state root. nono's own launch check refuses a socket the sandbox could
  replace; keep that property.
- **Loopback is the trust boundary.** The `/nono` page accepts no remote
  decision, even from a logged-in remote session. But loopback is
  unauthenticated: any same-user process that can reach the UI port and read the
  page could scrape the CSRF token and click. Keep the agent's nono profile from
  reaching `127.0.0.1:<port>` (the normal gatehouse profile grants only the RPC
  socket). If your sandbox can reach loopback, use nono's terminal approval
  backend or a native helper instead.
- **No proof is intentional.** A host approval grants one network destination
  for one session; it cannot execute a command, read a file, or inject a
  credential. That is why it is click-only. Runbook execution approvals remain
  proof-gated.
- **Audit.** Accepted decisions and timeouts are journaled as
  `nono.approval.requested`, `nono.approval.decided`, `nono.approval.timeout`,
  and `nono.approval.refused`. The decision entry records the host, port, and
  `ceremony: click`.

## Limitations

- Network host approvals only.
- No standing grants, no cross-session memory, no mobile page.
- No remote approval: a remote session is shown the localhost URL instead.
- Endpoint policies, file capability expansion, and command-policy `approve`
  decisions are denied until they get their own review surface.
