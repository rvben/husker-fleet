//! Interactive `husker-fleet top` terminal UI.
//!
//! Zero external TUI crate dependencies: uses POSIX `termios` raw mode via `libc`,
//! disables `ISIG` so Ctrl-C exits through RAII restoration, installs `SIGTERM`/
//! `SIGHUP` + panic restoration hooks, tracks selection stably by lease/host ID,
//! and requires explicit confirmation (`c`/`d` then `y`) before mutating state.

use crate::{
    display::{format_duration, lease_kind, progress_bar, short_id},
    health::{self, Report},
    notify,
    store::{Lease, Store},
};
use anyhow::{Context, Result};
use std::{
    io::{Read, Write},
    os::unix::io::AsRawFd,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);
static SAVED_TERMIOS: Mutex<Option<(i32, libc::termios)>> = Mutex::new(None);

extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

fn restore_terminal_best_effort() {
    if let Ok(mut guard) = SAVED_TERMIOS.lock()
        && let Some((fd, orig)) = guard.take()
    {
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &orig);
        }
        let mut stdout = std::io::stdout();
        let _ = write!(stdout, "\x1b[?25h\x1b[?1049l");
        let _ = stdout.flush();
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Filter {
    #[default]
    Active,
    All,
    Sandboxes,
    Issues,
}

impl Filter {
    fn next(self) -> Self {
        match self {
            Self::Active => Self::All,
            Self::All => Self::Sandboxes,
            Self::Sandboxes => Self::Issues,
            Self::Issues => Self::Active,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::All => "ALL",
            Self::Sandboxes => "SANDBOXES",
            Self::Issues => "ISSUES",
        }
    }

    fn matches(self, lease: &Lease) -> bool {
        match self {
            Self::Active => !lease.terminal(),
            Self::All => true,
            Self::Sandboxes => lease.profile.sandbox,
            Self::Issues => {
                lease.issue.is_some()
                    || lease.failure.is_some()
                    || matches!(lease.outcome.as_deref(), Some("failed" | "runner_failed"))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingConfirm {
    CancelLease(String),
    DrainHost { host: String, drain: bool },
}

#[derive(Default)]
pub struct TuiState {
    pub filter: Filter,
    /// Stable selection by lease ID so list shifts never redirect `c` to a neighbor.
    pub selected_lease_id: Option<String>,
    /// Stable selection by host ID.
    pub selected_host_id: Option<String>,
    /// Destructive/stateful action awaiting `y` confirmation.
    pub pending_confirm: Option<PendingConfirm>,
    pub focus_hosts: bool,
    pub status_message: Option<String>,
}

impl TuiState {
    pub fn resolve_lease_index(&mut self, visible: &[&Lease]) -> Option<usize> {
        if visible.is_empty() {
            self.selected_lease_id = None;
            return None;
        }
        if let Some(id) = &self.selected_lease_id
            && let Some(pos) = visible.iter().position(|l| &l.id == id)
        {
            return Some(pos);
        }
        self.selected_lease_id = Some(visible[0].id.clone());
        Some(0)
    }

    pub fn resolve_host_index(&mut self, hosts: &[health::Capacity]) -> Option<usize> {
        if hosts.is_empty() {
            self.selected_host_id = None;
            return None;
        }
        if let Some(id) = &self.selected_host_id
            && let Some(pos) = hosts.iter().position(|h| &h.host == id)
        {
            return Some(pos);
        }
        self.selected_host_id = Some(hosts[0].host.clone());
        Some(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(u8),
    Up,
    Down,
    Tab,
    CtrlC,
    Escape,
}

/// Parse a raw terminal read buffer cleanly so multi-byte ANSI escape sequences
/// (arrows, paste tails) never leak stray `[` or `A` keypresses.
pub fn parse_key_bytes(buf: &[u8]) -> Option<Key> {
    let first = *buf.first()?;
    match first {
        0x03 => Some(Key::CtrlC),
        b'\t' => Some(Key::Tab),
        0x1b => {
            if buf.len() >= 3 && buf[1] == b'[' {
                match buf[2] {
                    b'A' => Some(Key::Up),
                    b'B' => Some(Key::Down),
                    _ => None,
                }
            } else if buf.len() == 1 {
                Some(Key::Escape)
            } else {
                None
            }
        }
        byte if byte.is_ascii_graphic() || byte == b' ' => Some(Key::Char(byte)),
        _ => None,
    }
}

struct TerminalGuard {
    prev_sigterm: libc::sighandler_t,
    prev_sighup: libc::sighandler_t,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        let fd = std::io::stdin().as_raw_fd();
        let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
        let rc = unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) };
        anyhow::ensure!(rc == 0, "top requires an interactive terminal");
        let original = unsafe { original.assume_init() };

        let mut raw = original;
        // Disable canonical mode, echo, and ISIG so Ctrl-C/Ctrl-Z are handled
        // inside our loop and always restore termios cleanly via Drop.
        raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 0;
        let rc = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) };
        anyhow::ensure!(rc == 0, "failed to enter raw terminal mode");

        if let Ok(mut guard) = SAVED_TERMIOS.lock() {
            *guard = Some((fd, original));
        }

        // Ensure panics restore the terminal too.
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal_best_effort();
            prev_hook(info);
        }));

        SIGNAL_STOP.store(false, Ordering::SeqCst);
        let prev_sigterm = unsafe {
            libc::signal(
                libc::SIGTERM,
                handle_stop_signal as *const () as libc::sighandler_t,
            )
        };
        let prev_sighup = unsafe {
            libc::signal(
                libc::SIGHUP,
                handle_stop_signal as *const () as libc::sighandler_t,
            )
        };

        let mut stdout = std::io::stdout();
        let _ = write!(stdout, "\x1b[?1049h\x1b[?25l\x1b[2J");
        let _ = stdout.flush();

        Ok(Self {
            prev_sigterm,
            prev_sighup,
        })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        unsafe {
            libc::signal(libc::SIGTERM, self.prev_sigterm);
            libc::signal(libc::SIGHUP, self.prev_sighup);
        }
        restore_terminal_best_effort();
    }
}

fn terminal_size() -> (usize, usize) {
    let mut ws = std::mem::MaybeUninit::<libc::winsize>::zeroed();
    let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, ws.as_mut_ptr()) };
    if rc == 0 {
        let ws = unsafe { ws.assume_init() };
        let cols = (ws.ws_col as usize).max(60);
        let rows = (ws.ws_row as usize).max(18);
        (cols, rows)
    } else {
        (100, 30)
    }
}

fn poll_key(timeout_ms: i32) -> Option<Key> {
    let mut pfd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if ready <= 0 || (pfd.revents & libc::POLLIN) == 0 {
        return None;
    }
    let mut buf = [0u8; 32];
    let n = std::io::stdin().read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    parse_key_bytes(&buf[..n])
}

pub fn filtered_leases(leases: &[Lease], filter: Filter) -> Vec<&Lease> {
    let mut list: Vec<&Lease> = leases.iter().filter(|l| filter.matches(l)).collect();
    list.sort_by_key(|l| (l.terminal(), std::cmp::Reverse(l.enqueued_at)));
    list
}

pub fn render_frame(
    report: &Report,
    leases: &[Lease],
    state: &mut TuiState,
    now: i64,
    width: usize,
    height: usize,
) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(height);
    let inner_w = width.saturating_sub(2);
    let rule = format!("\x1b[38;2;64;75;94m{}\x1b[0m", "─".repeat(inner_w));

    let selected_host_idx = state.resolve_host_index(&report.hosts);
    let visible = filtered_leases(leases, state.filter);
    let selected_lease_idx = state.resolve_lease_index(&visible);

    let status_pill = if report.status == "ok" {
        "\x1b[1;38;2;16;185;129m● HEALTHY\x1b[0m"
    } else {
        "\x1b[1;38;2;239;68;68m● DEGRADED\x1b[0m"
    };
    let active_count = leases.iter().filter(|l| !l.terminal()).count();
    let warm_count: usize = report.warm_pool.values().sum();
    let sandbox_p50 = report
        .timings
        .get("sandbox_request_to_ready")
        .filter(|t| t.count > 0)
        .map_or_else(|| "-".to_owned(), |t| format_duration(t.p50_seconds as i64));
    let clock = chrono::DateTime::from_timestamp(now, 0)
        .map(|dt| dt.format("%H:%M:%S UTC").to_string())
        .unwrap_or_default();

    lines.push(format!(
        " \x1b[1;38;2;245;244;240mHUSKER FLEET\x1b[0m \x1b[38;2;148;163;184mtop\x1b[0m   {status_pill}   active:\x1b[1m{active_count}\x1b[0m  warm:\x1b[36m{warm_count}\x1b[0m  alerts:\x1b[1m{}\x1b[0m  ready-p50:{sandbox_p50}   \x1b[2m{clock}\x1b[0m",
        report.alerts.len(),
    ));
    lines.push(format!(" {rule}"));

    let host_heading = if state.focus_hosts {
        "\x1b[1;38;2;217;72;38m▸ HOSTS (Tab to switch)\x1b[0m"
    } else {
        "\x1b[1;38;2;148;163;184m  HOSTS\x1b[0m"
    };
    lines.push(format!(" {host_heading}"));

    if report.hosts.is_empty() {
        lines.push("   \x1b[2mNo hosts observed yet; start `husker-fleet run --live` or `husker-fleet up`.\x1b[0m".to_owned());
    } else {
        for (idx, host) in report.hosts.iter().enumerate() {
            let selected = state.focus_hosts && selected_host_idx == Some(idx);
            let prefix = if selected { "\x1b[7m" } else { "" };
            let suffix = if selected { "\x1b[0m" } else { "" };
            let state_tag = if host.quarantined {
                "\x1b[31mQUARANT \x1b[0m"
            } else if host.circuit_open {
                "\x1b[31mCIRCUIT \x1b[0m"
            } else if host.drained {
                "\x1b[33mDRAINED \x1b[0m"
            } else {
                match host.reachable {
                    Some(true) => "\x1b[32mONLINE  \x1b[0m",
                    Some(false) => "\x1b[31mOFFLINE \x1b[0m",
                    None => "\x1b[2mUNKNOWN \x1b[0m",
                }
            };
            let sbar = progress_bar(host.slots_used as u64, u64::from(host.slots_total), 8, true);
            let cbar = progress_bar(host.cpus_used, u64::from(host.cpus_total), 8, true);
            let mbar = progress_bar(
                host.memory_mib_used,
                u64::from(host.memory_mib_total),
                8,
                true,
            );
            lines.push(format!(
                " {prefix}  {:<15} {state_tag} slots {sbar} {:>2}/{:<2}  cpu {cbar} {:>2}/{:<2}  mem {mbar} {:>5}/{:<5}MiB{suffix}",
                trim_cell(&host.host, 15),
                host.slots_used,
                host.slots_total,
                host.cpus_used,
                host.cpus_total,
                host.memory_mib_used,
                host.memory_mib_total,
            ));
        }
    }

    if state.focus_hosts
        && let Some(host) = selected_host_idx.and_then(|index| report.hosts.get(index))
    {
        let labels = host
            .labels
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .chain(host.taints.iter().map(|taint| match &taint.value {
                Some(value) => format!("taint:{}={value}", taint.key),
                None => format!("taint:{}", taint.key),
            }))
            .collect::<Vec<_>>()
            .join(" ");
        let conditions = host
            .conditions
            .iter()
            .map(|condition| {
                format!(
                    "{}={}/{}",
                    condition.kind, condition.status, condition.reason
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        let deadline = host
            .drain_deadline
            .map(|at| format!(" drain_deadline={at}"))
            .unwrap_or_default();
        let details = format!(
            "labels/taints: {}  conditions: {conditions}{deadline}",
            if labels.is_empty() { "-" } else { &labels }
        );
        lines.push(format!(
            "   \x1b[2m{}\x1b[0m",
            trim_cell(&details, inner_w.saturating_sub(3))
        ));
    }

    lines.push(format!(" {rule}"));

    let lease_heading = if !state.focus_hosts {
        format!(
            "\x1b[1;38;2;217;72;38m▸ LEASES\x1b[0m \x1b[36m[{}]\x1b[0m \x1b[2m({} shown)\x1b[0m",
            state.filter.label(),
            visible.len()
        )
    } else {
        format!(
            "\x1b[1;38;2;148;163;184m  LEASES\x1b[0m \x1b[36m[{}]\x1b[0m \x1b[2m({} shown)\x1b[0m",
            state.filter.label(),
            visible.len()
        )
    };
    lines.push(format!(" {lease_heading}"));
    lines.push(format!(
        "   \x1b[2m{:<10} {:<8} {:<16} {:<13} {:<11} {:<9} {}\x1b[0m",
        "ID", "TYPE", "PROFILE", "HOST", "PHASE", "TTL", "DETAIL"
    ));

    let alert_rows = if report.alerts.is_empty() {
        0
    } else {
        (report.alerts.len().min(3)) + 2
    };
    let lease_detail_rows = usize::from(!state.focus_hosts && selected_lease_idx.is_some());
    let reserved_footer = 3 + alert_rows + lease_detail_rows;
    let max_lease_rows = height.saturating_sub(lines.len() + reserved_footer).max(3);

    if visible.is_empty() {
        lines.push("   \x1b[2mNo leases match this filter.\x1b[0m".to_owned());
    } else {
        let sel = selected_lease_idx.unwrap_or(0);
        let start = if sel >= max_lease_rows {
            sel + 1 - max_lease_rows
        } else {
            0
        };
        for (offset, lease) in visible.iter().skip(start).take(max_lease_rows).enumerate() {
            let idx = start + offset;
            let selected = !state.focus_hosts && selected_lease_idx == Some(idx);
            let prefix = if selected { "\x1b[7m" } else { "" };
            let suffix = if selected { "\x1b[0m" } else { "" };
            let host = lease.host.as_ref().map_or("-", |h| h.id.as_str());
            let ttl = if lease.terminal() {
                "-".to_owned()
            } else if let Some(end) = lease.ends_at() {
                format_duration(end.saturating_sub(now))
            } else {
                "wait".to_owned()
            };
            let detail = lease
                .issue
                .as_deref()
                .or(lease.failure.as_deref())
                .or(lease.outcome.as_deref())
                .or(lease.client.as_deref())
                .unwrap_or(&lease.key);
            lines.push(format!(
                " {prefix}  {:<10} {:<8} {:<16} {:<13} {:<11} {:<9} {}{suffix}",
                short_id(&lease.id),
                lease_kind(lease),
                trim_cell(&lease.profile.id, 16),
                trim_cell(host, 13),
                trim_cell(&lease.phase, 11),
                trim_cell(&ttl, 9),
                trim_cell(detail, inner_w.saturating_sub(74).max(12)),
            ));
        }
        if !state.focus_hosts
            && let Some(lease) = selected_lease_idx.and_then(|index| visible.get(index))
        {
            let conditions = crate::conditions::lease_conditions(lease, now)
                .iter()
                .map(|condition| {
                    format!(
                        "{}={}/{}",
                        condition.kind, condition.status, condition.reason
                    )
                })
                .collect::<Vec<_>>()
                .join(" ");
            let stop = lease
                .stop_reason
                .as_deref()
                .map(|reason| format!(" stop_reason={reason}"))
                .unwrap_or_default();
            lines.push(format!(
                "   \x1b[2m{}\x1b[0m",
                trim_cell(
                    &format!("conditions: {conditions}{stop}"),
                    inner_w.saturating_sub(3)
                )
            ));
        }
    }

    while lines.len() + reserved_footer < height {
        lines.push(String::new());
    }

    if !report.alerts.is_empty() {
        lines.push(format!(" {rule}"));
        lines.push(" \x1b[1;31mALERTS\x1b[0m".to_owned());
        for alert in report.alerts.iter().take(3) {
            lines.push(format!(
                "   \x1b[31m●\x1b[0m {}  \x1b[2m{}\x1b[0m",
                alert.code, alert.target
            ));
        }
    }

    lines.push(format!(" {rule}"));
    if let Some(pending) = &state.pending_confirm {
        let prompt = match pending {
            PendingConfirm::CancelLease(id) => format!(
                "Confirm cancel lease {}? Press [y] to confirm or any other key to abort.",
                short_id(id)
            ),
            PendingConfirm::DrainHost { host, drain } => format!(
                "Confirm {} host {host}? Press [y] to confirm or any other key to abort.",
                if *drain {
                    "drain"
                } else {
                    "resume (lifts drain, circuit and quarantine)"
                }
            ),
        };
        lines.push(format!(" \x1b[1;33m{prompt}\x1b[0m"));
    } else if let Some(msg) = &state.status_message {
        lines.push(format!(" \x1b[33m{msg}\x1b[0m"));
    } else {
        lines.push(
            " \x1b[2m[j/k] move  [Tab] hosts/leases  [f] filter  [d] drain/resume host  [c] cancel lease  [r] refresh  [q] quit\x1b[0m"
                .to_owned(),
        );
    }

    let mut frame = String::from("\x1b[H");
    for line in lines.iter().take(height) {
        frame.push_str(line);
        frame.push_str("\x1b[K\r\n");
    }
    frame.push_str("\x1b[J");
    frame
}

fn trim_cell(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn host_toggle(host: &health::Capacity) -> PendingConfirm {
    PendingConfirm::DrainHost {
        host: host.host.clone(),
        drain: !(host.drained || host.quarantined),
    }
}

fn record_audit(store: &Store, action: &str, detail: serde_json::Value) {
    let mut entry = serde_json::json!({
        "audit": action,
        "at": chrono::Utc::now().timestamp(),
        "actor": "tui",
    });
    if let (Some(target), serde_json::Value::Object(detail)) = (entry.as_object_mut(), detail) {
        target.extend(detail);
    }
    if store.record_audit(&entry).is_err() {
        eprintln!("audit_write_failed");
    }
}

fn apply_pending_confirm(state_dir: &Path, pending: PendingConfirm, key: Key) -> String {
    if !matches!(key, Key::Char(b'y' | b'Y')) {
        return "Action aborted.".to_owned();
    }
    match pending {
        PendingConfirm::CancelLease(pending_id) => match Store::open(state_dir) {
            Ok(mut rw) => {
                if let Err(err) = rw.cancel(&pending_id) {
                    format!("cancel failed: {err}")
                } else {
                    record_audit(&rw, "cancel", serde_json::json!({"lease": &pending_id}));
                    notify::wake(state_dir);
                    format!("Cancellation requested for {}", short_id(&pending_id))
                }
            }
            Err(err) => format!("read-only state: {err}"),
        },
        PendingConfirm::DrainHost { host, drain } => match Store::open(state_dir) {
            Ok(rw) => {
                let result = if drain {
                    rw.drain(&host, true)
                } else {
                    rw.resume(&host)
                };
                if let Err(err) = result {
                    format!("drain failed: {err}")
                } else {
                    record_audit(
                        &rw,
                        if drain { "drain" } else { "resume" },
                        serde_json::json!({"host": &host}),
                    );
                    notify::wake(state_dir);
                    format!("{} host {host}", if drain { "Drained" } else { "Resumed" })
                }
            }
            Err(err) => format!("read-only state: {err}"),
        },
    }
}

pub fn run(state_dir: &Path) -> Result<()> {
    let _ = Store::open_read_only(state_dir).context("open fleet ledger for top")?;
    let _guard = TerminalGuard::enter()?;
    let mut tui = TuiState::default();
    let mut last_draw = Instant::now() - Duration::from_secs(10);

    loop {
        if SIGNAL_STOP.load(Ordering::SeqCst) {
            break;
        }
        let now = chrono::Utc::now().timestamp();
        let store = Store::open_read_only(state_dir)?;
        let report = health::report(&store, now)?;
        let leases = store.all()?;
        drop(store);

        let visible = filtered_leases(&leases, tui.filter);
        let cur_lease_idx = tui.resolve_lease_index(&visible);
        let cur_host_idx = tui.resolve_host_index(&report.hosts);

        if last_draw.elapsed() >= Duration::from_millis(250) {
            let (w, h) = terminal_size();
            let frame = render_frame(&report, &leases, &mut tui, now, w, h);
            let mut stdout = std::io::stdout();
            stdout.write_all(frame.as_bytes())?;
            stdout.flush()?;
            last_draw = Instant::now();
        }

        if let Some(key) = poll_key(150) {
            // Handle two-step confirmation for lease cancel and host drain/resume first.
            if let Some(pending) = tui.pending_confirm.take() {
                tui.status_message = Some(apply_pending_confirm(state_dir, pending, key));
                last_draw = Instant::now() - Duration::from_secs(10);
                continue;
            }

            tui.status_message = None;
            match key {
                Key::Char(b'q' | b'Q') | Key::CtrlC => break,
                Key::Tab => {
                    tui.focus_hosts = !tui.focus_hosts;
                }
                Key::Char(b'j') | Key::Down => {
                    if tui.focus_hosts {
                        if let Some(idx) = cur_host_idx
                            && idx + 1 < report.hosts.len()
                        {
                            tui.selected_host_id = Some(report.hosts[idx + 1].host.clone());
                        }
                    } else if let Some(idx) = cur_lease_idx
                        && idx + 1 < visible.len()
                    {
                        tui.selected_lease_id = Some(visible[idx + 1].id.clone());
                    }
                }
                Key::Char(b'k') | Key::Up => {
                    if tui.focus_hosts {
                        if let Some(idx) = cur_host_idx
                            && idx > 0
                        {
                            tui.selected_host_id = Some(report.hosts[idx - 1].host.clone());
                        }
                    } else if let Some(idx) = cur_lease_idx
                        && idx > 0
                    {
                        tui.selected_lease_id = Some(visible[idx - 1].id.clone());
                    }
                }
                Key::Char(b'f' | b'F') => {
                    tui.filter = tui.filter.next();
                    tui.selected_lease_id = None;
                }
                Key::Char(b'd' | b'D') => {
                    if let Some(host) = cur_host_idx.and_then(|i| report.hosts.get(i)) {
                        tui.pending_confirm = Some(host_toggle(host));
                    }
                }
                Key::Char(b'c' | b'C') => {
                    if let Some(lease) = cur_lease_idx.and_then(|i| visible.get(i)) {
                        if lease.terminal() {
                            tui.status_message = Some("Lease is already finished.".to_owned());
                        } else {
                            tui.pending_confirm =
                                Some(PendingConfirm::CancelLease(lease.id.clone()));
                        }
                    }
                }
                Key::Char(b'r' | b'R') | Key::Escape | Key::Char(_) => {}
            }
            last_draw = Instant::now() - Duration::from_secs(10);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_empty_top_frame() -> Result<()> {
        let store = Store::memory()?;
        let report = health::report(&store, 1_700_000_000)?;
        let leases = store.all()?;
        let mut tui = TuiState::default();
        let frame = render_frame(&report, &leases, &mut tui, 1_700_000_000, 100, 24);
        assert!(frame.contains("HUSKER FLEET"));
        assert!(frame.contains("LEASES"));
        assert!(frame.contains("HOSTS"));
        Ok(())
    }

    #[test]
    fn drain_confirmation_requires_y_and_toggles_host_drain() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let state_dir = dir.path().join("state");
        let _store = Store::init(&state_dir)?;

        // Pressing 'n' aborts without draining.
        let msg = apply_pending_confirm(
            &state_dir,
            PendingConfirm::DrainHost {
                host: "h1".into(),
                drain: true,
            },
            Key::Char(b'n'),
        );
        assert_eq!(msg, "Action aborted.");
        assert!(!Store::open_read_only(&state_dir)?.drained("h1")?);
        assert!(Store::open_read_only(&state_dir)?.audit_log(10)?.is_empty());

        // Pressing 'y' drains the host.
        let msg = apply_pending_confirm(
            &state_dir,
            PendingConfirm::DrainHost {
                host: "h1".into(),
                drain: true,
            },
            Key::Char(b'y'),
        );
        assert!(msg.contains("Drained host h1"));
        assert!(Store::open_read_only(&state_dir)?.drained("h1")?);

        // Pressing 'y' on resume clears drain.
        let msg = apply_pending_confirm(
            &state_dir,
            PendingConfirm::DrainHost {
                host: "h1".into(),
                drain: false,
            },
            Key::Char(b'Y'),
        );
        assert!(msg.contains("Resumed host h1"));
        assert!(!Store::open_read_only(&state_dir)?.drained("h1")?);
        let config = crate::config::Config::parse(include_str!("../fleet.example.toml"))?;
        let lease = Store::open(&state_dir)?.enqueue(&config.profiles[0], "cancel-me")?;
        let msg = apply_pending_confirm(
            &state_dir,
            PendingConfirm::CancelLease(lease.id),
            Key::Char(b'y'),
        );
        assert!(msg.contains("Cancellation requested"));
        let entries = Store::open_read_only(&state_dir)?.audit_log(10)?;
        let actions: Vec<_> = entries
            .iter()
            .map(|entry| entry["audit"].as_str().expect("audit action"))
            .collect();
        assert_eq!(actions, ["drain", "resume", "cancel"]);
        assert!(entries.iter().all(|entry| entry["actor"] == "tui"));

        // Frame renders drain confirmation prompt clearly.
        let store = Store::open_read_only(&state_dir)?;
        let report = health::report(&store, 1_700_000_000)?;
        let mut tui = TuiState {
            pending_confirm: Some(PendingConfirm::DrainHost {
                host: "h1".into(),
                drain: true,
            }),
            ..Default::default()
        };
        let frame = render_frame(&report, &[], &mut tui, 1_700_000_000, 100, 24);
        assert!(frame.contains("Confirm drain host h1?"));
        Ok(())
    }

    #[test]
    fn quarantined_host_toggle_resumes_and_audits_resume() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let state_dir = dir.path().join("state");
        let store = Store::init(&state_dir)?;
        let config = crate::config::Config::parse(include_str!("../fleet.example.toml"))?;
        store.observation(
            "controller:last_valid_inventory",
            &serde_json::to_value(&config)?,
        )?;
        for n in 0..5 {
            let _ = store.record_host_failure(&config.hosts[0].id, 100 + n)?;
        }
        assert!(store.quarantined(&config.hosts[0].id)?);
        let report = health::report(&store, 1_700_000_000)?;
        let pending = host_toggle(&report.hosts[0]);
        let PendingConfirm::DrainHost { host, drain } = pending.clone() else {
            panic!("host toggle must produce a drain/resume confirmation");
        };
        assert_eq!(host, config.hosts[0].id);
        assert!(!drain, "a quarantined host must offer resume, not drain");
        drop(store);
        let msg = apply_pending_confirm(&state_dir, pending, Key::Char(b'y'));
        assert!(msg.contains("Resumed host"));
        let store = Store::open_read_only(&state_dir)?;
        assert!(!store.quarantined(&config.hosts[0].id)?);
        let entries = store.audit_log(10)?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["audit"], "resume");
        assert_eq!(entries[0]["actor"], "tui");
        Ok(())
    }

    #[test]
    fn frame_surfaces_quarantine_labels_and_lease_conditions() -> Result<()> {
        let mut config = crate::config::Config::parse(include_str!("../fleet.example.toml"))?;
        config.hosts[0].labels.insert("zone".into(), "east".into());
        config.hosts[0].taints.push(crate::config::Taint {
            key: "gpu".into(),
            value: Some("a100".into()),
        });
        let mut store = Store::memory()?;
        store.observation(
            "controller:last_valid_inventory",
            &serde_json::to_value(&config)?,
        )?;
        for n in 0..5 {
            let _ = store.record_host_failure(&config.hosts[0].id, 100 + n)?;
        }
        store.drain_with_deadline(&config.hosts[0].id, true, Some(500))?;
        store.enqueue(&config.profiles[0], "conditions")?;
        let report = health::report(&store, 1_700_000_000)?;
        let leases = store.all()?;
        let mut hosts = TuiState {
            focus_hosts: true,
            ..Default::default()
        };
        let frame = render_frame(&report, &leases, &mut hosts, 1_700_000_000, 160, 30);
        assert!(frame.contains("QUARANT"));
        assert!(frame.contains("zone=east"));
        assert!(frame.contains("taint:gpu=a100"));
        assert!(frame.contains("Schedulable=False/Quarantined"));
        assert!(frame.contains("drain_deadline=500"));
        let mut leases_view = TuiState::default();
        let frame = render_frame(&report, &leases, &mut leases_view, 1_700_000_000, 160, 30);
        assert!(frame.contains("conditions: Scheduled=False/Queued"));
        assert!(frame.contains("Ready=False/Queued"));
        Ok(())
    }

    #[test]
    fn parses_arrow_keys_without_leaking_escape_tails() {
        assert_eq!(parse_key_bytes(b"\x1b[A"), Some(Key::Up));
        assert_eq!(parse_key_bytes(b"\x1b[B"), Some(Key::Down));
        assert_eq!(parse_key_bytes(b"\x1b[5~"), None);
        assert_eq!(parse_key_bytes(b"\x03"), Some(Key::CtrlC));
        assert_eq!(parse_key_bytes(b"c"), Some(Key::Char(b'c')));
    }
}
