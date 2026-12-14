//! gatehouse-notify: a small native approval card drawn with Rune (Anomaly's
//! GPU UI framework). It polls gatehouse's read-only inbox snapshot and raises a
//! centered, always-on-top card when a request starts waiting on a human.
//!
//! Clicking the card opens that request in the browser. The card borrows the
//! gatehouse palette and type so it reads as part of the same tool. A card also
//! clears itself when its request stops waiting, for example once it is
//! approved and the run is underway.
//!
//! ```sh
//! cargo run                       # poll http://127.0.0.1:4137
//! cargo run -- --url http://127.0.0.1:4141
//! cargo run -- --notify-existing  # alert for requests already waiting
//! ```

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rune::{
    App, AppHandle, AppSpec, Color, Cursor, Cx, El, Key, KeyEvent, MacWindowOptions, RunOptions,
    TextStyle, Tx, Waker, WindowOptions, WindowSpec, col, el, row, run_windows_with_args, text,
};
#[cfg(test)]
use rune::{Env, Runtime};
use serde::Deserialize;

/// Logical window size in points. The card fills it; the window itself is
/// transparent and rounded, so only the card is visible on screen.
const WIDTH: f32 = 440.0;
const HEIGHT: f32 = 252.0;
const CARD_RADIUS: f32 = 12.0;

const USAGE: &str = "\
gatehouse-notify — a native popup for new gatehouse approvals

  gatehouse-notify [--url URL] [--interval DURATION] [--notify-existing]

  --url URL            gatehouse base URL (default http://127.0.0.1:4137,
                       or $GATEHOUSE_URL)
  --interval DURATION  poll interval, e.g. 2s or 750ms (default 2s)
  --notify-existing    also alert for requests already waiting at startup
  -h, --help           show this help

Rune's own flags (--snap, --tree, --scene, --window, ...) pass through.";

/* ── configuration ─────────────────────────────────────── */

#[derive(Clone)]
struct Config {
    /// Base URL without a trailing slash.
    url: String,
    interval: Duration,
    /// Whether the first successful snapshot raises cards for work that was
    /// already waiting. Off by default: "new approval" means new since launch.
    notify_existing: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            url: "http://127.0.0.1:4137".into(),
            interval: Duration::from_secs(2),
            notify_existing: false,
        }
    }
}

impl Config {
    fn from_env() -> Self {
        let mut cfg = Config::default();
        if let Ok(url) = std::env::var("GATEHOUSE_URL")
            && !url.trim().is_empty()
        {
            cfg.url = normalize_url(&url);
        }
        if let Ok(raw) = std::env::var("GATEHOUSE_NOTIFY_INTERVAL")
            && let Ok(interval) = parse_interval(&raw)
        {
            cfg.interval = interval;
        }
        if let Ok(raw) = std::env::var("GATEHOUSE_NOTIFY_EXISTING") {
            cfg.notify_existing = matches!(raw.trim(), "1" | "true" | "yes" | "on");
        }
        cfg
    }

    fn snapshot_url(&self) -> String {
        format!("{}/inbox/notify", self.url.trim_end_matches('/'))
    }

    fn request_url(&self, path: &str) -> String {
        format!("{}{}", self.url.trim_end_matches('/'), path)
    }
}

fn normalize_url(raw: &str) -> String {
    let raw = raw.trim().trim_end_matches('/');
    if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    }
}

fn parse_interval(raw: &str) -> Result<Duration, String> {
    let raw = raw.trim();
    let (number, unit) = if let Some(n) = raw.strip_suffix("ms") {
        (n, 0.001)
    } else if let Some(n) = raw.strip_suffix('s') {
        (n, 1.0)
    } else if let Some(n) = raw.strip_suffix('m') {
        (n, 60.0)
    } else {
        (raw, 1.0)
    };
    let value: f64 = number
        .trim()
        .parse()
        .map_err(|_| format!("invalid interval {raw:?}"))?;
    if !value.is_finite() || value <= 0.0 {
        return Err(format!("interval must be positive: {raw:?}"));
    }
    let millis = (value * unit * 1000.0).round() as u64;
    Ok(Duration::from_millis(millis.clamp(250, 60_000)))
}

/// Splits our flags from the arguments Rune's headless tooling understands.
fn parse_args(raw: Vec<String>) -> Result<(Config, Vec<String>), String> {
    let mut cfg = Config::from_env();
    let mut rest = Vec::new();
    let mut it = raw.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--url" => {
                let value = it.next().ok_or("--url needs a value")?;
                cfg.url = normalize_url(&value);
            }
            "--interval" => {
                let value = it.next().ok_or("--interval needs a value")?;
                cfg.interval = parse_interval(&value)?;
            }
            "--notify-existing" => cfg.notify_existing = true,
            _ if arg.starts_with("--url=") => {
                cfg.url = normalize_url(&arg["--url=".len()..]);
            }
            _ if arg.starts_with("--interval=") => {
                cfg.interval = parse_interval(&arg["--interval=".len()..])?;
            }
            _ => rest.push(arg),
        }
    }
    Ok((cfg, rest))
}

/* ── gatehouse wire shape ──────────────────────────────── */

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Risk {
    network: bool,
    creds: bool,
    shell: bool,
    #[serde(rename = "writeOutside")]
    write_outside: bool,
    checkpoints: i32,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Approval {
    id: String,
    state: String,
    /// Empty for a runbook request, `nono` for a live host approval.
    kind: String,
    summary: String,
    agent: String,
    pane: String,
    mode: String,
    created: i64,
    updated: i64,
    risk: Risk,
    steps: usize,
    path: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Snapshot {
    waiting: usize,
    newest: Option<String>,
    requests: Vec<Approval>,
}

enum PollResult {
    Snapshot(Snapshot),
    Error(String),
}

/* ── state and polling ─────────────────────────────────── */

struct State {
    cfg: Config,
    /// Present once the App exists; used to show/hide the native window.
    handle: Option<AppHandle<State>>,
    /// Newest answer from the background poller, taken by `poll`.
    latest: Arc<Mutex<Option<PollResult>>>,
    /// The approval currently on the card.
    current: Option<Approval>,
    /// New approvals waiting behind the current card.
    queue: VecDeque<Approval>,
    /// Every `id:state` already considered, so a request alerts once per state
    /// (and again if a reply moves it back to needs_you).
    seen: HashSet<String>,
    /// The first successful answer establishes the baseline.
    baseline: bool,
    /// Requests blocked on a human, per the last snapshot (may exceed the cap).
    waiting: usize,
    /// Last transport/HTTP error, cleared by the next good snapshot.
    error: Option<String>,
    /// A click that could not reach the browser. Kept on the current card until
    /// the card is dismissed or replaced.
    open_error: Option<String>,
    /// Whether we last asked the window to be visible.
    shown: bool,
}

impl State {
    fn new(cfg: Config, handle: Option<AppHandle<State>>) -> Self {
        Self {
            cfg,
            handle,
            latest: Arc::new(Mutex::new(None)),
            current: None,
            queue: VecDeque::new(),
            seen: HashSet::new(),
            baseline: false,
            waiting: 0,
            error: None,
            open_error: None,
            shown: false,
        }
    }

    #[cfg(test)]
    fn demo(cfg: Config) -> Self {
        let mut state = Self::new(cfg, None);
        state.current = Some(demo_approval());
        state.waiting = 2;
        state.baseline = true;
        state
    }

    fn show(&mut self) {
        if self.shown {
            return;
        }
        if let Some(handle) = &self.handle {
            handle.show();
        }
        self.shown = true;
    }

    fn hide(&mut self) {
        if !self.shown {
            return;
        }
        if let Some(handle) = &self.handle {
            handle.hide();
        }
        self.shown = false;
    }

    fn advance(&mut self) {
        self.current = self.queue.pop_front();
        self.open_error = None;
        if self.current.is_some() {
            self.show();
        } else {
            self.hide();
        }
    }

    fn dismiss(&mut self) {
        self.current = None;
        self.queue.clear();
        self.open_error = None;
        self.hide();
    }

    fn open_current(&mut self, tx: &mut Tx) {
        let Some(current) = &self.current else { return };
        let url = self.cfg.request_url(&current.path);
        let result_url = url.clone();
        let queued = tx.open_url_then(&url, move |state: &mut State, result, tx| match result {
            Ok(()) => state.dismiss(),
            Err(err) => state.browser_failed(&result_url, err, tx),
        });
        if let Err(err) = queued {
            self.browser_failed(&url, err, tx);
        }
    }

    /// A click that cannot reach the browser must not hide the card: keep it,
    /// put the URL on the clipboard, and say so in the footer.
    fn browser_failed(&mut self, url: &str, err: impl std::fmt::Display, tx: &mut Tx) {
        eprintln!("gatehouse-notify: could not open {url}: {err}");
        tx.copy(url.to_string());
        self.open_error = Some("couldn't open the browser · URL copied".into());
    }

    fn take_snapshot(&mut self, snapshot: Snapshot) -> bool {
        let had_error = self.error.take().is_some();
        let waiting_changed = self.waiting != snapshot.waiting;
        self.waiting = snapshot.waiting;

        let first = !self.baseline;
        self.baseline = true;

        // The snapshot lists every waiting request unless it hit its cap. Only
        // a complete list proves that an absent request stopped waiting.
        let complete = snapshot.waiting <= snapshot.requests.len();
        let mut active = HashSet::new();
        let mut fresh = Vec::new();
        for approval in &snapshot.requests {
            if approval.id.is_empty() {
                continue;
            }
            active.insert(approval.id.clone());
            let key = format!("{}:{}", approval.id, approval.state);
            if self.seen.insert(key) {
                fresh.push(approval.clone());
            }
        }

        // Approving a request starts its run, and a running request no longer
        // waits on a human, so it drops out of the snapshot. Clear its card
        // (and any queued card that left the inbox) without waiting for a
        // click, and let the next waiting request take the window.
        let mut resolved = false;
        if complete {
            if self
                .current
                .as_ref()
                .is_some_and(|current| !active.contains(&current.id))
            {
                self.current = None;
                self.open_error = None;
                resolved = true;
            }
            let queued = self.queue.len();
            self.queue.retain(|approval| active.contains(&approval.id));
            resolved |= self.queue.len() != queued;
        }

        // The first answer is the baseline unless the user asked otherwise:
        // otherwise opening the notifier would alert for yesterday's inbox.
        if first && !self.cfg.notify_existing {
            return had_error || waiting_changed || resolved;
        }
        let raised = !fresh.is_empty();
        // If the request already on the card changed state (for example a reply
        // moved it back to needs_you), update that card in place rather than
        // hiding the new state behind the old one.
        if let Some(current) = &self.current
            && let Some(position) = fresh.iter().position(|approval| approval.id == current.id)
        {
            self.current = Some(fresh.remove(position));
            self.open_error = None;
        }
        self.queue.extend(fresh);
        if self.current.is_none() {
            self.advance();
        }
        had_error || waiting_changed || raised || resolved
    }

    fn take_error(&mut self, error: String) -> bool {
        let changed = self.error.as_deref() != Some(error.as_str());
        self.error = Some(error);
        changed
    }
}

fn setup(state: &mut State, waker: Waker) {
    // Headless snapshots and scene dumps must be deterministic: do not let a
    // live gatehouse answer overwrite the demo state mid-render.
    if headless_tooling() {
        return;
    }
    let cfg = state.cfg.clone();
    let latest = state.latest.clone();
    std::thread::spawn(move || {
        loop {
            let result = fetch(&cfg);
            if let Ok(mut slot) = latest.lock() {
                *slot = Some(result);
            }
            waker();
            std::thread::sleep(cfg.interval);
        }
    });
}

fn headless_tooling() -> bool {
    std::env::args().any(|arg| {
        matches!(
            arg.as_str(),
            "--snap"
                | "--tree"
                | "--scene"
                | "--list-scenes"
                | "--list-windows"
                | "--script"
                | "--trace"
                | "--frames"
                | "--strip"
                | "--first-pixels"
        )
    })
}

fn fetch(cfg: &Config) -> PollResult {
    let url = cfg.snapshot_url();
    let response = match minreq::get(&url).with_timeout(4).send() {
        Ok(response) => response,
        Err(err) => return PollResult::Error(format!("{url}: {err}")),
    };
    if !(200..300).contains(&response.status_code) {
        return PollResult::Error(format!("{url}: HTTP {}", response.status_code));
    }
    match response.as_str() {
        Ok(body) => match serde_json::from_str::<Snapshot>(body) {
            Ok(snapshot) => PollResult::Snapshot(snapshot),
            Err(err) => PollResult::Error(format!("{url}: bad JSON: {err}")),
        },
        Err(err) => PollResult::Error(format!("{url}: {err}")),
    }
}

fn poll(state: &mut State, _t: f64, _tx: &mut Tx) -> bool {
    let Some(result) = state.latest.lock().ok().and_then(|mut slot| slot.take()) else {
        return false;
    };
    match result {
        PollResult::Snapshot(snapshot) => state.take_snapshot(snapshot),
        PollResult::Error(error) => state.take_error(error),
    }
}

fn on_key(state: &mut State, event: &KeyEvent, tx: &mut Tx) -> bool {
    if event.key == Key::Command('q') {
        tx.quit();
        return true;
    }
    if state.current.is_none() {
        return false;
    }
    match event.key {
        Key::Escape => {
            state.dismiss();
            true
        }
        Key::Enter => {
            state.open_current(tx);
            true
        }
        _ => false,
    }
}

/* ── gatehouse palette ─────────────────────────────────── */

struct Palette {
    panel: Color,
    panel2: Color,
    line: Color,
    line2: Color,
    text: Color,
    muted: Color,
    dim: Color,
    amber: Color,
    red: Color,
    green: Color,
    blue: Color,
    orange: Color,
    chip_bg: Color,
    chip_net_fg: Color,
    chip_net_bg: Color,
    chip_net_line: Color,
    chip_danger_fg: Color,
    chip_danger_bg: Color,
    chip_danger_line: Color,
    chip_warn_fg: Color,
    chip_warn_bg: Color,
    chip_warn_line: Color,
    badge_amber_bg: Color,
    badge_amber_line: Color,
    badge_blue_bg: Color,
    badge_blue_line: Color,
    badge_green_bg: Color,
    badge_green_line: Color,
    badge_orange_bg: Color,
    badge_orange_line: Color,
    badge_red_bg: Color,
    badge_red_line: Color,
}

fn hex(value: &str) -> Color {
    rune::color::hex(value).expect("gatehouse palette is valid hex")
}

fn palette() -> Palette {
    Palette {
        panel: hex("#101318"),
        panel2: hex("#141820"),
        line: hex("#1e242d"),
        line2: hex("#2a323d"),
        text: hex("#d9dee5"),
        muted: hex("#8a93a0"),
        dim: hex("#5d6673"),
        amber: hex("#e8b04b"),
        red: hex("#ef5a63"),
        green: hex("#45c08a"),
        blue: hex("#5fa8ef"),
        orange: hex("#e79a63"),
        chip_bg: hex("#1a1f27"),
        chip_net_fg: hex("#8fc4f5"),
        chip_net_bg: hex("#111c26"),
        chip_net_line: hex("#24384a"),
        chip_danger_fg: hex("#f2949a"),
        chip_danger_bg: hex("#1d1214"),
        chip_danger_line: hex("#452830"),
        chip_warn_fg: hex("#e6bd7f"),
        chip_warn_bg: hex("#1d1810"),
        chip_warn_line: hex("#453a24"),
        badge_amber_bg: hex("#1d1811"),
        badge_amber_line: hex("#4a3c1e"),
        badge_blue_bg: hex("#111a24"),
        badge_blue_line: hex("#24384a"),
        badge_green_bg: hex("#101c17"),
        badge_green_line: hex("#23463a"),
        badge_orange_bg: hex("#1d1510"),
        badge_orange_line: hex("#4a3222"),
        badge_red_bg: hex("#1d1214"),
        badge_red_line: hex("#452830"),
    }
}

fn font(size: f32, weight: f32) -> TextStyle {
    TextStyle::new(size, weight)
}

/* ── view ──────────────────────────────────────────────── */

fn view(state: &State, _cx: &mut Cx<State>) -> El {
    let p = palette();
    let root = el().key("root").w_full().h_full();
    match &state.current {
        Some(approval) => root.child(approval_card(
            &p,
            approval,
            state.waiting,
            state.open_error.as_deref(),
        )),
        None => match &state.error {
            Some(error) => root.child(error_card(&p, error, &state.cfg)),
            None => root.child(idle_card(&p, &state.cfg)),
        },
    }
}

fn card_shell(p: &Palette, accent: Color) -> El {
    col()
        .key("card")
        .w_full()
        .h_full()
        .radius(CARD_RADIUS)
        .clip_rounded(CARD_RADIUS)
        .fill(p.panel)
        .border(1.0, p.line)
        .child(el().w_full().h(3.0).fill(accent))
}

fn approval_card(p: &Palette, approval: &Approval, waiting: usize, error: Option<&str>) -> El {
    let (accent, _, _) = state_style(p, &approval.state);

    let meta = match (approval.agent.is_empty(), approval.pane.is_empty()) {
        (true, true) => format!("{}  ·  {}", approval.id, ago(approval.created)),
        (false, true) => format!(
            "{}  ·  {}  ·  {}",
            approval.id,
            approval.agent,
            ago(approval.created)
        ),
        (true, false) => format!(
            "{}  ·  @{}  ·  {}",
            approval.id,
            approval.pane,
            ago(approval.created)
        ),
        (false, false) => format!(
            "{}  ·  {} @ {}  ·  {}",
            approval.id,
            approval.agent,
            approval.pane,
            ago(approval.created)
        ),
    };

    let open_body = col()
        .key("open-body")
        .w_full()
        .grow(1.0)
        .gap(10.0)
        .role("button")
        .label(format!("Open {} in gatehouse", approval.summary))
        .cursor(Cursor::Pointer)
        .on_press_tx(|state: &mut State, tx: &mut Tx| state.open_current(tx))
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .child(brand(p))
                .child(badge(p, &approval.state)),
        )
        .child(
            text(approval.summary.clone())
                .font(font(15.5, 600.0))
                .color(p.text)
                .wrap()
                .max_lines(2)
                .w_full(),
        )
        .child(
            text(meta)
                .font(font(11.5, 400.0).mono())
                .color(p.muted)
                .nowrap()
                .w_full(),
        )
        .child(chips(p, approval));

    let footer = row()
        .w_full()
        .gap(7.0)
        .child(
            button(p, "open", "Open in gatehouse", true)
                .grow(1.0)
                .on_press_tx(|state: &mut State, tx: &mut Tx| state.open_current(tx)),
        )
        .child(button(p, "later", "Later", false).on_press(|state: &mut State| state.dismiss()));

    let footer_note = match error {
        Some(error) => text(error.to_string())
            .font(font(10.5, 500.0))
            .color(p.red)
            .nowrap()
            .w_full(),
        None if approval.kind == "nono" => text(if waiting > 1 {
            format!("{waiting} waiting on you · host approvals, no password")
        } else {
            "host approval · open to allow once or for the session".to_string()
        })
        .font(font(10.5, 400.0))
        .color(p.dim)
        .w_full(),
        None => text(if waiting > 1 {
            format!("{waiting} waiting on you · single-use approvals")
        } else {
            "single-use approval · deny by default".to_string()
        })
        .font(font(10.5, 400.0))
        .color(p.dim)
        .w_full(),
    };

    card_shell(p, accent).child(
        col()
            .w_full()
            .h_full()
            .px(18.0)
            .py(14.0)
            .gap(11.0)
            .child(open_body)
            .child(footer)
            .child(footer_note),
    )
}

fn idle_card(p: &Palette, cfg: &Config) -> El {
    card_shell(p, p.green).child(
        col()
            .w_full()
            .h_full()
            .px(18.0)
            .py(14.0)
            .gap(10.0)
            .child(
                row()
                    .w_full()
                    .justify_between()
                    .center_y()
                    .child(brand(p))
                    .child(badge(p, "watching")),
            )
            .child(
                text("Watching for approvals")
                    .font(font(15.5, 600.0))
                    .color(p.text),
            )
            .child(
                text("This window stays hidden until a request starts waiting on you.")
                    .font(font(12.5, 400.0))
                    .color(p.muted)
                    .wrap(),
            )
            .child(
                text(cfg.url.clone())
                    .font(font(11.5, 400.0).mono())
                    .color(p.dim),
            )
            .child(el().grow(1.0))
            .child(
                text(format!(
                    "polling every {:.0}s · the card appears on a new approval",
                    cfg.interval.as_secs_f32()
                ))
                .font(font(10.5, 400.0))
                .color(p.dim)
                .w_full(),
            ),
    )
}

fn error_card(p: &Palette, error: &str, cfg: &Config) -> El {
    card_shell(p, p.red).child(
        col()
            .w_full()
            .h_full()
            .px(18.0)
            .py(14.0)
            .gap(10.0)
            .child(
                row()
                    .w_full()
                    .justify_between()
                    .center_y()
                    .child(brand(p))
                    .child(badge(p, "unreachable")),
            )
            .child(
                text("gatehouse is not answering")
                    .font(font(15.5, 600.0))
                    .color(p.text),
            )
            .child(
                text(error.to_string())
                    .font(font(11.5, 400.0).mono())
                    .color(p.muted)
                    .wrap()
                    .max_lines(2),
            )
            .child(el().grow(1.0))
            .child(
                text(format!(
                    "retrying every {:.0}s · {}",
                    cfg.interval.as_secs_f32(),
                    cfg.url
                ))
                .font(font(10.5, 400.0))
                .color(p.dim)
                .w_full(),
            ),
    )
}

fn brand(p: &Palette) -> El {
    let mark = col()
        .gap(3.0)
        .w(22.0)
        .child(el().w_full().h(4.0).radius(1.0).border(1.0, p.muted))
        .child(el().w_frac(0.68).h(4.0).radius(1.0).border(1.0, p.muted))
        .child(el().w_frac(0.36).h(4.0).radius(1.0).fill(p.amber));

    row().gap(11.0).center_y().child(mark).child(
        col()
            .gap(0.0)
            .child(
                text("gatehouse")
                    .font(font(13.5, 600.0).tracking(0.2))
                    .color(p.text),
            )
            .child(
                text("HUMAN GATE")
                    .font(font(10.5, 400.0).tracking(1.2))
                    .color(p.dim),
            ),
    )
}

fn state_style(p: &Palette, state: &str) -> (Color, Color, Color) {
    // (accent, foreground, background) matching the inbox badges.
    match state {
        "needs_you" => (p.amber, p.amber, p.badge_amber_bg),
        "needs_info" => (p.blue, p.blue, p.badge_blue_bg),
        "paused" | "watching" => (p.green, p.green, p.badge_green_bg),
        "drifted" => (p.orange, p.orange, p.badge_orange_bg),
        _ => (p.muted, p.muted, p.panel2),
    }
}

fn state_label(state: &str) -> String {
    match state {
        "needs_you" => "needs you".into(),
        "needs_info" => "needs info".into(),
        "watching" => "watching".into(),
        "unreachable" => "unreachable".into(),
        other => other.replace('_', " "),
    }
}

fn badge(p: &Palette, state: &str) -> El {
    let (accent, fg, bg) = match state {
        "unreachable" => (p.red, p.red, p.badge_red_bg),
        _ => state_style(p, state),
    };
    let border = match state {
        "needs_you" => p.badge_amber_line,
        "needs_info" => p.badge_blue_line,
        "paused" | "watching" => p.badge_green_line,
        "drifted" => p.badge_orange_line,
        "unreachable" => p.badge_red_line,
        _ => p.line2,
    };
    row()
        .center_y()
        .gap(6.0)
        .px(9.0)
        .py(4.0)
        .radius(20.0)
        .border(1.0, border)
        .fill(bg)
        .child(el().size(5.0, 5.0).radius(2.5).fill(accent))
        .child(text(state_label(state)).font(font(10.5, 500.0)).color(fg))
}

fn chips(p: &Palette, approval: &Approval) -> El {
    let mut chips = row().w_full().gap(5.0).flex_wrap();

    if approval.kind == "nono" {
        chips = chips.child(chip(p, "nono host", Kind::Net));
    }
    if approval.mode == "host" {
        chips = chips.child(chip(p, "outside nono", Kind::Danger));
    }
    if approval.risk.network {
        chips = chips.child(chip(p, "network", Kind::Net));
    }
    if approval.risk.creds {
        chips = chips.child(chip(p, "credentials", Kind::Danger));
    }
    if approval.risk.shell {
        chips = chips.child(chip(p, "shell", Kind::Danger));
    }
    if approval.risk.write_outside {
        chips = chips.child(chip(p, "writes outside", Kind::Warn));
    }
    if approval.risk.checkpoints > 0 {
        chips = chips.child(chip(
            p,
            &format!(
                "{} checkpoint{}",
                approval.risk.checkpoints,
                if approval.risk.checkpoints == 1 {
                    ""
                } else {
                    "s"
                }
            ),
            Kind::Ghost,
        ));
    }
    if approval.kind != "nono" {
        chips = chips.child(chip(
            p,
            &format!(
                "{} step{}",
                approval.steps,
                if approval.steps == 1 { "" } else { "s" }
            ),
            Kind::Ghost,
        ));
    }
    chips
}

enum Kind {
    Net,
    Danger,
    Warn,
    Ghost,
}

fn chip(p: &Palette, label: &str, kind: Kind) -> El {
    let (fg, bg, line) = match kind {
        Kind::Net => (p.chip_net_fg, p.chip_net_bg, p.chip_net_line),
        Kind::Danger => (p.chip_danger_fg, p.chip_danger_bg, p.chip_danger_line),
        Kind::Warn => (p.chip_warn_fg, p.chip_warn_bg, p.chip_warn_line),
        Kind::Ghost => (p.dim, p.chip_bg, p.line2),
    };
    el().px(7.0)
        .py(4.0)
        .radius(5.0)
        .border(1.0, line)
        .fill(bg)
        .child(text(label.to_string()).font(font(10.5, 500.0)).color(fg))
}

fn button(p: &Palette, key: &str, label: &str, primary: bool) -> El {
    let (fill, border, fg) = if primary {
        (hex("#1d2b24"), hex("#2f5a46"), hex("#c2ecd8"))
    } else {
        (p.panel, p.panel2, p.muted)
    };
    let (hover_fill, hover_border) = if primary {
        (hex("#223329"), hex("#3a6d55"))
    } else {
        (hex("#1b212a"), hex("#384250"))
    };
    el().key(key)
        .h(32.0)
        .px(12.0)
        .center()
        .radius(7.0)
        .border(1.0, border)
        .fill(fill)
        .hover_fill(hover_fill)
        .hover_border(hover_border)
        .cursor(Cursor::Pointer)
        .role("button")
        .label(label.to_string())
        .child(
            text(label.to_string())
                .font(font(12.5, if primary { 500.0 } else { 400.0 }))
                .color(fg),
        )
}

fn demo_approval() -> Approval {
    Approval {
        id: "GH-3f8a12c4".into(),
        state: "needs_you".into(),
        kind: String::new(),
        summary: "Deploy the gatehouse build to the staging host".into(),
        agent: "opencode".into(),
        pane: "w1:p3".into(),
        mode: "sandboxed".into(),
        created: now_millis() - 42_000,
        updated: now_millis() - 42_000,
        risk: Risk {
            network: true,
            creds: true,
            ..Risk::default()
        },
        steps: 3,
        path: "/r/GH-3f8a12c4".into(),
    }
}

fn long_approval() -> Approval {
    let mut approval = demo_approval();
    approval.summary = "Rotate the production deploy token, update the staging environment, and restart the backup service after the config change".into();
    approval.mode = "host".into();
    approval.risk = Risk {
        network: true,
        creds: true,
        shell: true,
        write_outside: true,
        checkpoints: 2,
    };
    approval.steps = 4;
    approval
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn ago(created: i64) -> String {
    let secs = ((now_millis() - created) / 1000).max(0);
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

/* ── window ────────────────────────────────────────────── */

/// Centers the card on the primary display's work area, in the physical pixels
/// `WindowOptions::position` takes. Wayland ignores application placement.
fn centered_position(displays: &[rune::Display], width: f32, height: f32) -> Option<(i32, i32)> {
    let display = displays
        .iter()
        .find(|display| display.primary)
        .or_else(|| displays.first())?;
    let ((x, y), (w, h)) = display.work_area();
    let scale = if display.scale.is_finite() && display.scale > 0.0 {
        display.scale
    } else {
        1.0
    };
    let card_w = (f64::from(width) * scale).round() as i32;
    let card_h = (f64::from(height) * scale).round() as i32;
    Some((
        x + (w as i32 - card_w).max(0) / 2,
        y + (h as i32 - card_h).max(0) / 2,
    ))
}

fn app_spec() -> AppSpec<State> {
    AppSpec {
        scenes: &[
            ("approval", |state: &mut State| {
                state.current = Some(demo_approval());
                state.waiting = 2;
            }),
            ("idle", |state: &mut State| {
                state.current = None;
                state.error = None;
            }),
            ("error", |state: &mut State| {
                state.current = None;
                state.error = Some("http://127.0.0.1:4137: connection refused".into());
            }),
            ("long", |state: &mut State| {
                state.current = Some(long_approval());
                state.waiting = 3;
            }),
        ],
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        // Rune's default minimum is 420×400; the card is shorter than that, so
        // without this the OS clamps the window and leaves a large empty body.
        min_size: Some((WIDTH, HEIGHT)),
        ..AppSpec::new(
            "gatehouse notify",
            (WIDTH, HEIGHT),
            || State::new(Config::default(), None),
            view,
        )
    }
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return;
    }
    let (cfg, rune_args) = match parse_args(raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("gatehouse-notify: {err}\n\n{USAGE}");
            std::process::exit(2);
        }
    };

    let app = App::new(app_spec());
    let handle = app.handle();
    let init_handle = handle.clone();
    let init_cfg = cfg.clone();
    let app = app.init(move || State::new(init_cfg, Some(init_handle)));

    #[cfg(target_os = "macos")]
    let run_options = RunOptions { accessory: true };
    #[cfg(not(target_os = "macos"))]
    let run_options = RunOptions::default();

    run_windows_with_args(run_options, rune_args, move |displays| {
        let position = centered_position(displays, WIDTH, HEIGHT);
        vec![
            WindowSpec::from_app("notifier", app)
                .options(WindowOptions {
                    transparent: true,
                    borderless: true,
                    always_on_top: true,
                    visible: false,
                    resizable: false,
                    min_size: Some((WIDTH, HEIGHT)),
                    max_size: Some((WIDTH, HEIGHT)),
                    position,
                    ..WindowOptions::default()
                })
                .macos_window(
                    MacWindowOptions::default()
                        .nonactivating_panel(true)
                        .collection_behavior(1 | 64) // all Spaces + full-screen auxiliaries
                        .corner_radius(CARD_RADIUS),
                ),
        ]
    });
}

/* ── tests ─────────────────────────────────────────────── */

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime(state: State) -> Runtime<State> {
        Runtime::new(state, view, (WIDTH, HEIGHT), Env::new(true, 2.0))
    }

    #[test]
    fn approval_card_renders_the_request_and_actions() {
        let mut rt = runtime(State::demo(Config::default()));
        rt.frame(0.0);

        assert!(rt.find("card").is_some(), "card shell is mounted");
        assert!(rt.find("open-body").is_some(), "clickable body is mounted");
        assert!(rt.find("open").is_some(), "open button is mounted");
        assert!(rt.find("later").is_some(), "later button is mounted");

        let texts: Vec<String> = rt
            .elements()
            .into_iter()
            .filter_map(|element| element.text)
            .collect();
        assert!(
            texts
                .iter()
                .any(|text| text.contains("Deploy the gatehouse")),
            "summary text is drawn: {texts:?}"
        );
        assert!(
            texts.iter().any(|text| text == "needs you"),
            "state badge is drawn: {texts:?}"
        );
        assert!(
            texts.iter().any(|text| text.contains("network")),
            "risk chip is drawn: {texts:?}"
        );
        assert!(
            texts.iter().any(|text| text.contains("2 waiting on you")),
            "queue count is drawn: {texts:?}"
        );
    }

    #[test]
    fn idle_and_error_views_mount() {
        let mut idle = runtime(State::new(Config::default(), None));
        idle.frame(0.0);
        let idle_text = idle
            .elements()
            .into_iter()
            .filter_map(|element| element.text)
            .collect::<Vec<_>>();
        assert!(
            idle_text
                .iter()
                .any(|text| text == "Watching for approvals")
        );

        let mut state = State::new(Config::default(), None);
        state.error = Some("connection refused".into());
        let mut error = runtime(state);
        error.frame(0.0);
        let error_text = error
            .elements()
            .into_iter()
            .filter_map(|element| element.text)
            .collect::<Vec<_>>();
        assert!(
            error_text
                .iter()
                .any(|text| text == "gatehouse is not answering")
        );
    }

    #[test]
    fn first_snapshot_is_a_baseline_unless_asked_otherwise() {
        let mut state = State::new(Config::default(), None);
        assert!(!state.seen.contains("GH-a:needs_you"));
        state.take_snapshot(Snapshot {
            waiting: 1,
            newest: Some("GH-a".into()),
            requests: vec![Approval {
                id: "GH-a".into(),
                ..demo_approval()
            }],
        });
        assert!(state.seen.contains("GH-a:needs_you"));
        assert!(
            state.current.is_none(),
            "an existing request is not a new approval"
        );

        let mut notify = State::new(
            Config {
                notify_existing: true,
                ..Config::default()
            },
            None,
        );
        notify.take_snapshot(Snapshot {
            waiting: 1,
            newest: Some("GH-a".into()),
            requests: vec![Approval {
                id: "GH-a".into(),
                ..demo_approval()
            }],
        });
        assert!(
            notify.current.is_some(),
            "--notify-existing raises the card"
        );
    }

    #[test]
    fn a_new_id_raises_and_dismiss_clears_the_card() {
        let mut state = State::new(Config::default(), None);
        state.take_snapshot(Snapshot::default());
        state.take_snapshot(Snapshot {
            waiting: 1,
            newest: Some("GH-b".into()),
            requests: vec![Approval {
                id: "GH-b".into(),
                ..demo_approval()
            }],
        });
        assert_eq!(state.current.as_ref().map(|a| a.id.as_str()), Some("GH-b"));
        assert_eq!(state.waiting, 1);
        assert!(state.shown, "the card asks the window to show");

        state.dismiss();
        assert!(state.current.is_none());
        assert!(state.queue.is_empty());
        assert!(!state.shown, "dismiss hides the window");
    }

    #[test]
    fn a_reply_that_returns_to_needs_you_alerts_again() {
        let mut state = State::new(Config::default(), None);
        state.take_snapshot(Snapshot::default());

        let mut approval = Approval {
            id: "GH-c".into(),
            state: "needs_info".into(),
            ..demo_approval()
        };
        state.take_snapshot(Snapshot {
            waiting: 1,
            newest: Some(approval.id.clone()),
            requests: vec![approval.clone()],
        });
        assert_eq!(
            state.current.as_ref().map(|a| a.state.as_str()),
            Some("needs_info")
        );

        approval.state = "needs_you".into();
        state.take_snapshot(Snapshot {
            waiting: 1,
            newest: Some(approval.id.clone()),
            requests: vec![approval],
        });
        assert_eq!(
            state.current.as_ref().map(|a| a.state.as_str()),
            Some("needs_you"),
            "the same id in a new actionable state replaces the card in place"
        );
    }

    #[test]
    fn an_approved_request_takes_its_card_away() {
        let mut state = State::new(Config::default(), None);
        state.take_snapshot(Snapshot::default());
        state.take_snapshot(Snapshot {
            waiting: 1,
            newest: Some("GH-d".into()),
            requests: vec![Approval {
                id: "GH-d".into(),
                ..demo_approval()
            }],
        });
        assert_eq!(state.current.as_ref().map(|a| a.id.as_str()), Some("GH-d"));
        assert!(state.shown, "the card asks the window to show");

        // Approval moves the request to approved/running, which drops it out of
        // the waiting snapshot entirely.
        assert!(state.take_snapshot(Snapshot::default()));
        assert!(
            state.current.is_none(),
            "the card follows the request out of the inbox"
        );
        assert!(!state.shown, "the window hides without a click");
    }

    #[test]
    fn a_queued_request_that_stops_waiting_is_dropped() {
        let mut state = State::new(Config::default(), None);
        state.take_snapshot(Snapshot::default());
        let current = Approval {
            id: "GH-e".into(),
            ..demo_approval()
        };
        let queued = Approval {
            id: "GH-f".into(),
            ..demo_approval()
        };
        state.take_snapshot(Snapshot {
            waiting: 2,
            newest: Some(current.id.clone()),
            requests: vec![current.clone(), queued],
        });
        assert_eq!(state.current.as_ref().map(|a| a.id.as_str()), Some("GH-e"));
        assert_eq!(state.queue.len(), 1);

        // The queued request is approved before the human gets to it.
        state.take_snapshot(Snapshot {
            waiting: 1,
            newest: Some(current.id.clone()),
            requests: vec![current],
        });
        assert!(
            state.queue.is_empty(),
            "the approved request leaves the queue"
        );
        assert_eq!(state.current.as_ref().map(|a| a.id.as_str()), Some("GH-e"));
    }

    #[test]
    fn a_capped_snapshot_does_not_dismiss_uncertain_cards() {
        let mut state = State::new(Config::default(), None);
        state.take_snapshot(Snapshot::default());
        state.take_snapshot(Snapshot {
            waiting: 1,
            newest: Some("GH-g".into()),
            requests: vec![Approval {
                id: "GH-g".into(),
                ..demo_approval()
            }],
        });

        // 21 waiting but the list is capped at 20, so the current card may
        // simply be past the cap. Absence is not proof it was approved.
        let many: Vec<Approval> = (0..20)
            .map(|i| Approval {
                id: format!("GH-cap-{i}"),
                ..demo_approval()
            })
            .collect();
        state.take_snapshot(Snapshot {
            waiting: 21,
            newest: Some("GH-cap-0".into()),
            requests: many,
        });
        assert_eq!(
            state.current.as_ref().map(|a| a.id.as_str()),
            Some("GH-g"),
            "an incomplete snapshot leaves the card alone"
        );
    }

    #[test]
    fn parse_args_strips_our_flags_and_keeps_rune_tooling() {
        let (cfg, rest) = parse_args(vec![
            "--url".into(),
            "localhost:4141".into(),
            "--interval=750ms".into(),
            "--notify-existing".into(),
            "--snap".into(),
            "card.png".into(),
            "--scene".into(),
            "approval".into(),
        ])
        .unwrap();
        assert_eq!(cfg.url, "http://localhost:4141");
        assert_eq!(cfg.interval, Duration::from_millis(750));
        assert!(cfg.notify_existing);
        assert_eq!(rest, vec!["--snap", "card.png", "--scene", "approval"]);
    }

    #[test]
    fn fetch_reads_the_snapshot_over_http() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = r#"{"waiting":1,"newest":"GH-12345678","requests":[{"id":"GH-12345678","state":"needs_you","summary":"Deploy","agent":"opencode","pane":"w1:p3","mode":"sandboxed","created":1,"updated":2,"risk":{"network":true,"creds":false,"shell":false,"writeOutside":false,"checkpoints":0},"steps":2,"path":"/r/GH-12345678"}]}"#;
        let body = body.to_string();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let _ = stream.read(&mut request);
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(reply.as_bytes());
        });

        let cfg = Config {
            url: format!("http://{addr}"),
            ..Config::default()
        };
        match fetch(&cfg) {
            PollResult::Snapshot(snapshot) => {
                assert_eq!(snapshot.waiting, 1);
                assert_eq!(snapshot.newest.as_deref(), Some("GH-12345678"));
                assert_eq!(snapshot.requests[0].summary, "Deploy");
                assert!(snapshot.requests[0].risk.network);
                assert_eq!(snapshot.requests[0].path, "/r/GH-12345678");
            }
            PollResult::Error(error) => panic!("fetch failed: {error}"),
        }
    }

    #[test]
    fn the_longest_card_fits_the_window() {
        let mut state = State::new(Config::default(), None);
        state.current = Some(long_approval());
        state.waiting = 3;
        let mut rt = runtime(state);
        rt.frame(0.0);

        let elements = rt.elements();
        let fine = elements
            .iter()
            .find(|element| {
                element
                    .text
                    .as_deref()
                    .is_some_and(|text| text.contains("waiting on you"))
            })
            .expect("footer count is drawn");
        assert!(
            fine.rect[1] + fine.rect[3] <= HEIGHT + 0.5,
            "footer count fits inside the card: {:?}",
            fine.rect
        );
        for key in ["open", "later"] {
            let element = elements
                .iter()
                .find(|element| element.key.as_deref() == Some(key))
                .unwrap_or_else(|| panic!("{key} button is drawn"));
            assert!(
                element.rect[1] >= 0.0 && element.rect[1] + element.rect[3] <= HEIGHT + 0.5,
                "{key} button fits inside the card: {:?}",
                element.rect
            );
        }
    }

    #[test]
    fn a_failed_open_keeps_the_card_and_shows_the_fallback() {
        let mut state = State::demo(Config::default());
        state.open_error = Some("couldn't open the browser · URL copied".into());
        let mut rt = runtime(state);
        rt.frame(0.0);

        assert!(rt.find("open-body").is_some(), "card stays mounted");
        assert!(
            rt.find("open").is_some() && rt.find("later").is_some(),
            "actions stay available"
        );
        let texts: Vec<String> = rt
            .elements()
            .into_iter()
            .filter_map(|element| element.text)
            .collect();
        assert!(
            texts
                .iter()
                .any(|text| text.contains("couldn't open the browser")),
            "the fallback is visible: {texts:?}"
        );
    }

    #[test]
    fn centered_position_uses_the_primary_work_area() {
        let display = rune::Display {
            id: None,
            name: Some("test".into()),
            position: (0, 0),
            size: (1920, 1080),
            scale: 2.0,
            primary: true,
        };
        assert_eq!(
            centered_position(&[display], 440.0, 252.0),
            Some((520, 288))
        );
    }
}
