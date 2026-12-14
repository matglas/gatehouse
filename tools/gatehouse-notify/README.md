# gatehouse-notify

A small native popup that tells you when gatehouse has a new request waiting on
you. It shows runbook requests and live nono network host approvals in the same
card stream; host cards are marked `nono host` and open the loopback `/nono`
page. It is built with [Rune], Anomaly's GPU-rendered Rust UI framework, and uses
the same palette, type, badges, and buttons as the gatehouse review UI.

<p align="center">
  <img src="docs/approval.png" alt="gatehouse-notify approval card" width="440">
</p>

The window sits centered on the primary display, stays above other windows, and
does not take focus away from what you are doing. Clicking the card opens the
request in your browser; **Later** dismisses it.

This is a convenience client, not an approval surface. It only reads the inbox;
it never approves, denies, or executes anything. Every decision still happens in
the gatehouse UI with its normal proof ceremony.

## Build

Rust is only needed for this optional tool; the gatehouse server and CLI remain
Go-only.

```sh
cd tools/gatehouse-notify
cargo build --release
```

The first build downloads Rune at the revision pinned in `Cargo.toml` and
compiles a GPU renderer, so it takes a few minutes. `rust-toolchain.toml` pins
the same Rust version Rune uses; `rustup` fetches it automatically.

From the repository root:

```sh
make notify        # cargo build --release, then copy to bin/gatehouse-notify
```

`make install` also installs `bin/gatehouse-notify` when it exists. `make build`
does not build it, so a normal Go-only install does not require Rust.

## Run under serve (recommended)

Build it into `bin/` next to `gatehouse`:

```sh
make notify
```

Then open the loopback-only `/config` page and tick **Native approval popup**.
serve starts the popup as a supervised child: it restarts it if it exits, stops
it on shutdown, and follows a runtime listen-address change. Because the child
inherits serve's environment, running serve outside nono (the normal deployment)
also lets a click hand the URL to your browser.

The setting is saved as `"notify": true` in `$GATEHOUSE_STATE/config.json`;
`GATEHOUSE_NOTIFY=1` is the environment fallback. The toggle is only on the
loopback config page. If the binary is missing, the page says so and the save is
refused; serve also logs a warning on startup.

serve passes `--url http://localhost:<port> --notify-existing`, so requests
already waiting are shown once when the popup starts. It follows the bound
listener when the port changes. The localhost origin is deliberate: gatehouse
registers its passkey for the `localhost` RP ID, so a request opened on
`127.0.0.1` could not use it. The notifier tries every resolved address, so
polling still reaches a listener bound to only `127.0.0.1` or only `::1`.

## Run manually

Start `gatehouse serve` as usual, then:

```sh
bin/gatehouse-notify
```

or, from this directory:

```sh
target/release/gatehouse-notify
```

It polls `http://127.0.0.1:4137/inbox/notify` every two seconds. The first
successful poll is a **baseline**: requests that were already waiting do not
raise a card. After that, every request that starts waiting is shown once. If a
reply moves a request back to `needs_you`, or a run pauses at a checkpoint, it
raises a new card for that state. "Waiting" is the same set the inbox marks for
attention: `needs_you`, `needs_info`, `paused`, and `drifted`.

Use the loopback URL. A remote-only serve needs a browser login session, and
this client deliberately does not log in or store the shared passphrase.

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--url URL` | `GATEHOUSE_URL` | `http://127.0.0.1:4137` | Base URL of the running UI. |
| `--interval DURATION` | `GATEHOUSE_NOTIFY_INTERVAL` | `2s` | Poll interval (`2s`, `750ms`, `1m`). Clamped to 250 ms–60 s. |
| `--notify-existing` | `GATEHOUSE_NOTIFY_EXISTING=1` | off | Also show requests already waiting at startup. |

Examples:

```sh
bin/gatehouse-notify --url http://127.0.0.1:4141
bin/gatehouse-notify --notify-existing
bin/gatehouse-notify --interval 750ms
```

If several approvals arrive together, the newest card is shown and the footer
counts how many are waiting. Closing a card with **Later** clears the batch; a
new approval brings the window back. A card also clears itself when its request
stops waiting: once you approve it and the run starts, the popup gets out of the
way without a click, and the next queued request (if any) takes over.

Keys: **Enter** opens the current request, **Esc** dismisses the card, and
**Cmd-Q** (Ctrl-Q on Windows/Linux) quits the notifier while a card is visible.
Run it from a terminal so Ctrl-C is always available as well.

## How it works

- `internal/ui/notify.go` adds the read-only `GET /inbox/notify` endpoint. It
  returns the waiting count and the newest actionable requests (id, state,
  kind, summary, agent, pane, mode, timestamps, risk, step count, path). It
  returns no argv, rationale, thread, or output. Live nono host approvals are
  included for loopback pollers with `kind: "nono"` and `path: "/nono"`; the
  card opens the localhost decision page.
- A background thread in the notifier fetches that JSON with a four-second
  timeout and wakes the Rune event loop. The UI thread decides what is new,
  queues it, and shows or hides the native window.
- Clicking a card calls `Tx::open_url` on the request path. **Enter** does the
  same; **Later** and **Esc** hide the window. If the system cannot open the
  browser, the card stays up, copies the URL to the clipboard, and says so in
  the footer instead of disappearing.

The endpoint is gated exactly like the rest of the inbox: loopback needs no
login, a remote peer needs the UI session, and the response is `no-store`. It is
a read-only GET, so no CSRF token is involved and no action can be submitted
through it.

## Platform notes

- macOS uses a borderless, transparent, non-activating panel with a rounded
  native window and native shadow. It runs as an accessory app (no Dock icon),
  appears on every Space including full-screen apps, and appears centered on the
  primary display without stealing focus.
- Windows and X11 use a borderless, transparent, always-on-top window.
- Wayland does not allow applications to place windows; the compositor chooses
  the position there.
- Run the notifier outside nono. A sandbox that blocks macOS LaunchServices (or
  the platform's URL handler) can display the card but cannot hand the URL to
  your browser; the footer fallback copies it instead.

## Development

```sh
cargo test
cargo run -- --snap docs/approval.png --scene approval --window notifier --scale 2
```

The app has named scenes (`approval`, `long`, `idle`, `error`) for headless
inspection. Polling is skipped while Rune's headless tooling is active so
snapshots are deterministic.

[Rune]: https://github.com/anomalyco/rune
