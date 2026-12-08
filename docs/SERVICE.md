# Run gatehouse at login (macOS launchd)

`gatehouse service` installs a per-user macOS **LaunchAgent** so that
`gatehouse serve` starts at login and keeps running. The job is named
`gatehouse`, so it appears as **gatehouse** in System Settings → General →
Login Items and Allow in Background.

This is a login service, not a boot service. It starts when you log in to the
Aqua session (`LimitLoadToSessionType = Aqua`), not before login and not while
the Mac sits at the login window.

## Run install yourself, outside nono

`serve` is intentionally not sandboxed: it supervises `nono run` child
processes, reads the state root, and uses the local Touch ID/passphrase proof.
The agent sandbox must never be able to install or load this job.

Run `gatehouse service install` from a terminal you control, **outside nono**,
as your normal user. Do not install it from an agent session. The installed job
runs as that same user outside nono. It does not grant the agent any new
capability: agent commands still talk to `serve` over the Unix socket, and
execution approvals still require the human's proof (local Touch ID/passphrase,
or the shared passphrase per approval from a remote session).

## Install

```sh
gatehouse service install
```

From a source checkout without a global install, use
`./bin/gatehouse service install`. Either way, the plist records the absolute
path of the executable you ran, so install the service from the copy you intend
to keep running.

This:

1. writes `~/Library/LaunchAgents/gatehouse.plist` (mode `0644`);
2. creates `~/Library/Logs/gatehouse/`;
3. runs:

```sh
/bin/launchctl bootout gui/$(id -u)/gatehouse        # best effort
/bin/launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/gatehouse.plist
/bin/launchctl enable gui/$(id -u)/gatehouse
/bin/launchctl kickstart -k gui/$(id -u)/gatehouse
```

`bootout` is best effort so a stale or already-loaded job does not block
installation. `bootstrap`, `enable`, and `kickstart` errors are reported.

The command prints the plist path, both log paths, and the exact launchctl
commands it ran. An existing plist is not overwritten unless you pass
`--force`.

### Preview without changing anything

```sh
gatehouse service install --dry-run
gatehouse service install --print   # same as --dry-run
```

Dry run prints the plist and the launchctl commands but does not write the
plist, create directories, or call launchctl.

### First login and web setup

The LaunchAgent starts `gatehouse serve --open-if-unconfigured`. When no shared
passphrase is enrolled yet, `serve` opens the browser to `/setup` on first login
so you can complete the web setup page. Once a passphrase is enrolled, the flag
has no effect: a normal login starts the service without opening a browser.

The loopback-only `/setup` page is how the human sets the shared passphrase on
first run: paste the one-time setup code from
`$GATEHOUSE_STATE/passphrase.setup-code` (mode `0600`, read in a terminal
outside nono), choose a passphrase of at least 16 characters, and confirm. The
page writes only the PBKDF2 verifier; it cannot approve anything. A non-loopback
request is refused even with a remote session, and attempts are rate-limited. If
the service is running headless or the browser cannot open, reach the UI directly
at `http://127.0.0.1:<port>/setup` (or `/setup/passkey` for the optional WebAuthn
fallback). See [ONBOARDING.md](ONBOARDING.md) for the full first-run flow.

### Change host, port, profile, state, or socket

Defaults come from the saved overlay, then the current environment, then the
normal `serve` defaults: `HOST=127.0.0.1`, `PORT=4137`,
`GATEHOUSE_PROFILE=default`, `GATEHOUSE_STATE=~/.local/state/gatehouse`, and
`GATEHOUSE_SOCKET=<state>/ui.sock`.

**Host, port, and profile:** change them on the loopback-only
`http://localhost:<port>/config` page. The values are saved to
`$GATEHOUSE_STATE/config.json`, which takes precedence over the plist
environment, so they survive a launchd restart. A host or port change asks the
supervisor to restart only the UI; a profile change applies immediately. You do
not need to reinstall the service.

**State, socket, or binary path:** reinstall with explicit values; `--force` is
required because the plist already exists:

```sh
gatehouse service install --force \
  --host 127.0.0.1 --port 4137 \
  --profile your-profile \
  --state "$HOME/.local/state/gatehouse" \
  --socket "$HOME/.local/state/gatehouse/ui.sock"
```

Any value omitted falls back to the saved `/config` overlay, then the current
environment, then the normal default. All values are written into the plist's
`EnvironmentVariables`, so the service does not depend on your shell's exports at
login. The overlay still wins for host, port, and profile.

## Status

```sh
gatehouse service status
```

It reports whether the plist is present and whether launchd currently has the
job loaded. It checks `launchctl print gui/<uid>/gatehouse` and falls back to
`launchctl list gatehouse` on older macOS releases.

Inside nono, `~/Library/LaunchAgents` may be unreadable. In that case the plist
is reported as *not visible in this sandbox* rather than as a missing plist, and
the launchd state is still printed. `service restart` and `service uninstall`
still need the plist and must run from a terminal outside nono when they have to
bootstrap or remove it.

Raw launchd checks:

```sh
launchctl print gui/$(id -u)/gatehouse
launchctl list gatehouse
```

## Logs

The LaunchAgent redirects stdout and stderr to:

```
~/Library/Logs/gatehouse/serve.log
~/Library/Logs/gatehouse/serve.err.log
```

Follow them with:

```sh
tail -f ~/Library/Logs/gatehouse/serve.log ~/Library/Logs/gatehouse/serve.err.log
```

launchd rotates neither file. Truncate or rotate them yourself if they grow
large; the service keeps the same open paths until it restarts.

## Restart

```sh
gatehouse service restart
```

From a terminal outside the job, this is the convenience wrapper for
`launchctl kickstart -k gui/$(id -u)/gatehouse`. It waits up to 5 seconds for
launchd to report a new pid and prints the commands it ran, the pid, and the log
paths. If the job is not loaded but the plist exists, it bootstraps and enables
it instead of kicking.

`--dry-run` prints the planned commands without calling launchctl. If launchd
runs a different binary than the one you invoked, the output says so: a restart
keeps the plist binary, so run `gatehouse service install --force` (or copy the
new binary to the plist path) to change it.

The command refuses to run from inside the job. launchd sets
`XPC_SERVICE_NAME=gatehouse` for `serve` and every child, including execution
steps, and steps also carry `GATEHOUSE_STEP=1`; either marker makes `restart`
refuse with an explanation. `--force` overrides that refusal, but the process
running the command is killed before it can report anything.

## Stop or remove

Temporarily stop it:

```sh
launchctl bootout gui/$(id -u)/gatehouse
```

Never restart the job from inside the job. A gatehouse step or a
`launchctl submit` job that runs `launchctl kickstart -k gui/$(id -u)/gatehouse`
kills the `serve` process (and the step executing it) before launchd can start
the replacement, and submitted jobs are keep-alive, so the kickstart repeats in
a loop. Run the restart from a terminal outside `serve`, or schedule it from a
process that has left the job's process group. `gatehouse service restart`
refuses when it detects that it is running inside the job; see
[Restart](#restart).

Start it again without reinstalling:

```sh
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/gatehouse.plist
launchctl kickstart -k gui/$(id -u)/gatehouse
```

Remove it completely:

```sh
gatehouse service uninstall
```

Uninstall boots the job out (best effort) and removes
`~/Library/LaunchAgents/gatehouse.plist`. It does not delete the state root or
the logs.

If `KeepAlive` is true, launchd restarts `serve` after a crash with the
`ThrottleInterval` backoff (5 seconds). To stop it for good, uninstall rather
than only killing the process.

## What the plist contains

| Key | Value |
|---|---|
| `Label` | `gatehouse` (the display name in Login Items) |
| `ProgramArguments` | absolute path to the current `gatehouse` binary, `serve`, `--open-if-unconfigured` |
| `RunAtLoad` | `true` |
| `KeepAlive` | `true` |
| `ThrottleInterval` | `5` seconds |
| `ProcessType` | `Background` |
| `LimitLoadToSessionType` | `Aqua` |
| `WorkingDirectory` | your home directory |
| `StandardOutPath` | `~/Library/Logs/gatehouse/serve.log` |
| `StandardErrorPath` | `~/Library/Logs/gatehouse/serve.err.log` |
| `EnvironmentVariables` | `PATH`, `GATEHOUSE_STATE`, `GATEHOUSE_SOCKET`, `GATEHOUSE_PROFILE`, `HOST`, `PORT` |

`$GATEHOUSE_STATE/config.json` overrides `HOST`, `PORT`, and `GATEHOUSE_PROFILE`
from the plist. Change them on the loopback-only `/config` page; the plist is
only the fallback.

`PATH` is
`/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin`, so `nono`, `git`, and other
tools in the usual Homebrew and system locations resolve without your shell
profile. `HOME` is provided by launchd; it is not duplicated in the plist.

The plist contains **no secrets**. It never contains the shared approval
passphrase, a passphrase verifier, a WebAuthn credential, a token, or an
environment dump. The UI login passphrase and the state root's Touch ID /
passphrase proofs are read by `serve` at runtime from `GATEHOUSE_STATE`.

Because the binary path is absolute, moving or rebuilding the binary at a
different path requires reinstalling the service. `make install` puts the usual
path at `~/.local/bin/gatehouse` (or `$(PREFIX)/bin/gatehouse`); a source
checkout without a global install uses
`/Users/<you>/Projects/gatehouse/bin/gatehouse`. If you replace the binary in
place, no reinstall is needed.

## Security notes

- The LaunchAgent runs `gatehouse serve` as you, **outside nono**. The agent
  sandbox still cannot reach state except through the socket and the narrow
  grants described in [INSTALL.md](INSTALL.md).
- Installing the service is a human action. Agents must not run
  `gatehouse service install`, `launchctl bootstrap`, or any command that loads
  this job.
- Approvals remain human ceremonies. The service does not pre-authorize
  anything, does not store approval secrets, and does not weaken the proof
  requirement for execution responses.
- The state root and its proofs must remain readable only by your user. The
  launchd job inherits your user's access; do not install it as another user or
  as root.
- `HOST`/`PORT` are recorded as plain environment values; `HOST` may be a
  comma-separated list. Binding a non-loopback address has the same exposure
  trade-offs as running `serve` manually; see
  [INSTALL.md](INSTALL.md#exposure). Do not enable dev mode in a long-lived
  LaunchAgent.

## Not supported

`gatehouse service install` is macOS-only. On other operating systems it exits
with a clear error; use a systemd user unit or your platform's service manager
instead.
