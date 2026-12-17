//! TTY-aware human-readable formatting for CLI commands.
//!
//! When stdout is not a terminal (or `--json` is passed), callers continue to emit
//! exact machine-readable JSON so scripts and contract tests stay untouched.

use crate::{
    health::{Capacity, Report, Timing},
    ports::ProbeReport,
    store::Lease,
};
use serde_json::Value;
use std::io::IsTerminal;

pub fn stdout_is_tty() -> bool {
    std::io::stdout().is_terminal()
}

pub fn use_color() -> bool {
    stdout_is_tty()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").ok().as_deref() != Some("dumb")
}

struct Ansi {
    color: bool,
}

impl Ansi {
    fn new(color: bool) -> Self {
        Self { color }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    fn green(&self, text: &str) -> String {
        self.paint("32", text)
    }

    fn yellow(&self, text: &str) -> String {
        self.paint("33", text)
    }

    fn red(&self, text: &str) -> String {
        self.paint("31", text)
    }

    fn cyan(&self, text: &str) -> String {
        self.paint("36", text)
    }

    fn blue(&self, text: &str) -> String {
        self.paint("34", text)
    }

    fn magenta(&self, text: &str) -> String {
        self.paint("35", text)
    }
}

pub fn format_duration(secs: i64) -> String {
    if secs < 0 {
        return format!("-{}", format_duration(secs.saturating_neg()));
    }
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if hours > 0 {
        format!("{hours}h {mins:02}m")
    } else if mins > 0 {
        format!("{mins}m {rem:02}s")
    } else {
        format!("{rem}s")
    }
}

pub fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

pub fn lease_kind(lease: &Lease) -> &'static str {
    if lease.key.starts_with("warm:") {
        "WARM"
    } else if lease.profile.sandbox {
        "SANDBOX"
    } else if lease.profile.direct {
        "DIRECT"
    } else if lease.profile.gitea.is_some() {
        "GITEA"
    } else {
        "CI"
    }
}

pub fn progress_bar(used: u64, total: u64, width: usize, color: bool) -> String {
    let a = Ansi::new(color);
    let ratio = if total == 0 {
        0.0
    } else {
        (used as f64 / total as f64).clamp(0.0, 1.0)
    };
    let filled = ((ratio * width as f64).round() as usize).min(width);
    let empty = width.saturating_sub(filled);
    let fill_str = "█".repeat(filled);
    let empty_str = "░".repeat(empty);
    let colored_fill = if ratio >= 0.90 {
        a.red(&fill_str)
    } else if ratio >= 0.70 {
        a.yellow(&fill_str)
    } else {
        a.green(&fill_str)
    };
    format!("{colored_fill}{}", a.dim(&empty_str))
}

fn phase_badge(a: &Ansi, phase: &str, cancelled: bool) -> String {
    if cancelled && phase != "finished" {
        return a.yellow("cancelling");
    }
    match phase {
        "running" | "ready" => a.green(phase),
        "queued" | "reserved" | "creating" | "booted" | "registering" | "starting" => a.cyan(phase),
        "cleaning" | "ending" => a.yellow(phase),
        "finished" | "ended" => a.dim(phase),
        other => other.to_owned(),
    }
}

fn kind_badge(a: &Ansi, kind: &str) -> String {
    match kind {
        "SANDBOX" => a.magenta("SANDBOX"),
        "WARM" => a.cyan("WARM   "),
        "DIRECT" => a.blue("DIRECT "),
        "GITEA" => a.green("GITEA  "),
        _ => a.dim("CI     "),
    }
}

pub fn render_status(leases: &[Lease], now: i64, color: bool) -> String {
    let a = Ansi::new(color);
    if leases.is_empty() {
        return format!(
            "{}\n  {}\n",
            a.bold("HUSKER FLEET · LEASES"),
            a.dim("No leases recorded yet. Submit a job or lease a sandbox to get started.")
        );
    }

    let active = leases.iter().filter(|l| !l.terminal()).count();
    let queued = leases
        .iter()
        .filter(|l| l.phase == "queued" && !l.cancelled)
        .count();
    let warm = leases
        .iter()
        .filter(|l| !l.terminal() && l.key.starts_with("warm:"))
        .count();
    let finished = leases.len().saturating_sub(active);

    let mut out = String::new();
    out.push_str(&format!(
        "{}  {} active · {} queued · {} warm · {} finished\n\n",
        a.bold("HUSKER FLEET · LEASES"),
        a.green(&active.to_string()),
        a.cyan(&queued.to_string()),
        a.cyan(&warm.to_string()),
        a.dim(&finished.to_string()),
    ));

    out.push_str(&format!(
        "{}\n",
        a.dim(&format!(
            "{:<10} {:<8} {:<18} {:<14} {:<12} {:<10} {}",
            "ID", "TYPE", "PROFILE", "HOST", "PHASE", "TTL", "DETAIL"
        ))
    ));
    out.push_str(&format!("{}\n", a.dim(&"─".repeat(92))));

    // Active leases first, newest first among finished.
    let mut ordered: Vec<&Lease> = leases.iter().collect();
    ordered.sort_by_key(|l| (l.terminal(), std::cmp::Reverse(l.enqueued_at)));

    for lease in ordered {
        let host = lease
            .host
            .as_ref()
            .map_or_else(|| "-".to_owned(), |h| h.id.clone());
        let ttl = if lease.terminal() {
            "-".to_owned()
        } else if let Some(end) = lease.ends_at() {
            let rem = end.saturating_sub(now);
            if rem <= 0 {
                a.red("expired")
            } else if rem < 60 {
                a.yellow(&format_duration(rem))
            } else {
                format_duration(rem)
            }
        } else {
            a.dim("pending")
        };

        let detail = if let Some(issue) = &lease.issue {
            a.yellow(issue)
        } else if let Some(failure) = &lease.failure {
            a.red(failure)
        } else if let Some(outcome) = &lease.outcome {
            if outcome == "completed" || outcome == "released" {
                a.green(outcome)
            } else {
                a.dim(outcome)
            }
        } else if let Some(client) = &lease.client {
            a.dim(&format!("client:{client}"))
        } else {
            a.dim(&lease.key)
        };

        let kind = lease_kind(lease);
        out.push_str(&format!(
            "{:<10} {} {:<18} {:<14} {:<12} {:<10} {}\n",
            short_id(&lease.id),
            kind_badge(&a, kind),
            truncate(&lease.profile.id, 18),
            truncate(&host, 14),
            pad_ansi(&phase_badge(&a, &lease.phase, lease.cancelled), 12, color),
            pad_ansi(&ttl, 10, color),
            detail,
        ));
    }
    out
}

pub fn render_health(report: &Report, color: bool) -> String {
    let a = Ansi::new(color);
    let mut out = String::new();

    let status_badge = if report.status == "ok" {
        a.green("HEALTHY")
    } else {
        a.red("DEGRADED")
    };

    out.push_str(&format!(
        "{}  {}  {} alerts · oldest queue {}\n\n",
        a.bold("HUSKER FLEET · HEALTH"),
        status_badge,
        if report.alerts.is_empty() {
            a.green("0")
        } else {
            a.red(&report.alerts.len().to_string())
        },
        format_duration(report.oldest_queue_seconds),
    ));

    // Hosts table
    out.push_str(&format!("{}\n", a.bold("HOSTS")));
    if report.hosts.is_empty() {
        out.push_str(&format!("  {}\n", a.dim("No host inventory observed yet.")));
    } else {
        for host in &report.hosts {
            out.push_str(&render_host_line(host, &a, color));
        }
    }
    out.push('\n');

    // Latencies
    out.push_str(&format!("{}\n", a.bold("LATENCY")));
    for (name, t) in &report.timings {
        out.push_str(&render_timing_line(name, t, &a));
    }
    out.push('\n');

    // Sandboxes summary
    if !report.sandboxes.is_empty() || !report.warm_pool.is_empty() {
        out.push_str(&format!("{}\n", a.bold("SANDBOXES")));
        let states: Vec<String> = report
            .sandboxes
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        if !states.is_empty() {
            out.push_str(&format!("  active: {}\n", states.join("  ")));
        }
        if !report.warm_pool.is_empty() {
            let warm: Vec<String> = report
                .warm_pool
                .iter()
                .map(|(profile, ready)| format!("{profile}={ready} ready"))
                .collect();
            out.push_str(&format!("  warm:   {}\n", a.cyan(&warm.join("  "))));
        }
        out.push('\n');
    }

    // Alerts
    if !report.alerts.is_empty() {
        out.push_str(&format!("{}\n", a.red("ALERTS")));
        for alert in &report.alerts {
            out.push_str(&format!(
                "  {} {:<30} {}\n",
                a.red("●"),
                alert.code,
                a.dim(&alert.target)
            ));
        }
    }

    out
}

fn render_host_line(host: &Capacity, a: &Ansi, color: bool) -> String {
    let state = if host.quarantined {
        a.red("QUARANT ")
    } else if host.circuit_open {
        a.red("CIRCUIT ")
    } else if host.drained {
        a.yellow("DRAINED ")
    } else {
        match host.reachable {
            Some(true) => a.green("ONLINE  "),
            Some(false) => a.red("OFFLINE "),
            None => a.dim("UNKNOWN "),
        }
    };
    let slot_bar = progress_bar(
        host.slots_used as u64,
        u64::from(host.slots_total),
        8,
        color,
    );
    let cpu_bar = progress_bar(host.cpus_used, u64::from(host.cpus_total), 8, color);
    let mem_bar = progress_bar(
        host.memory_mib_used,
        u64::from(host.memory_mib_total),
        8,
        color,
    );
    format!(
        "  {:<16} {}  slots {} {:>2}/{:<2}  cpu {} {:>2}/{:<2}  mem {} {:>5}/{:<5} MiB\n",
        truncate(&host.host, 16),
        state,
        slot_bar,
        host.slots_used,
        host.slots_total,
        cpu_bar,
        host.cpus_used,
        host.cpus_total,
        mem_bar,
        host.memory_mib_used,
        host.memory_mib_total,
    )
}

fn render_timing_line(name: &str, t: &Timing, a: &Ansi) -> String {
    if t.count == 0 {
        format!("  {:<26} {}\n", name, a.dim("no samples yet"))
    } else {
        format!(
            "  {:<26} n={:<4}  p50={:<6}  p95={:<6}  max={}\n",
            name,
            t.count,
            format_duration(t.p50_seconds as i64),
            format_duration(t.p95_seconds as i64),
            format_duration(t.max_seconds as i64),
        )
    }
}

pub fn render_probe(report: &ProbeReport, color: bool) -> String {
    let a = Ansi::new(color);
    let mut out = String::new();
    let overall = if report.passed() {
        a.green("ALL CHECKS PASSED")
    } else {
        a.red("CHECKS FAILED")
    };
    out.push_str(&format!(
        "{}  {}\n\n",
        a.bold("HUSKER FLEET · PROBE"),
        overall
    ));

    out.push_str(&format!("{}\n", a.bold("HOSTS")));
    for host in &report.hosts {
        let ok = host.healthy_backend
            && host.inventory_accessible
            && host.hard_expiry_api
            && host.session_submission_api
            && host.readiness_api
            && host.job_session_api != Some(false)
            && host.sandbox_api != Some(false);
        let mark = if ok { a.green("PASS") } else { a.red("FAIL") };
        let mut flags = Vec::new();
        if !host.healthy_backend {
            flags.push("backend");
        }
        if !host.inventory_accessible {
            flags.push("inventory");
        }
        if !host.hard_expiry_api {
            flags.push("hard_expiry");
        }
        if !host.session_submission_api {
            flags.push("sessions");
        }
        if !host.readiness_api {
            flags.push("readiness");
        }
        if host.job_session_api == Some(false) {
            flags.push("job_sessions");
        }
        if host.sandbox_api == Some(false) {
            flags.push("sandbox_api");
        }
        let detail = if flags.is_empty() {
            a.dim("all required capabilities verified")
        } else {
            a.red(&format!("missing: {}", flags.join(", ")))
        };
        out.push_str(&format!("  {}  {:<18} {}\n", mark, host.host, detail));
    }

    if !report.profiles.is_empty() {
        out.push('\n');
        out.push_str(&format!("{}\n", a.bold("PROFILES")));
        for p in &report.profiles {
            let ok = p.repository_private == Some(true)
                && p.gitea_actions_ready != Some(false)
                && p.runner_inventory_accessible;
            let mark = if ok { a.green("PASS") } else { a.red("FAIL") };
            out.push_str(&format!(
                "  {}  {:<18} private={:?}  runners={}\n",
                mark, p.profile, p.repository_private, p.runner_inventory_accessible
            ));
        }
    }
    out
}

pub fn render_sandboxes(sandboxes: &[Value], now: i64, color: bool) -> String {
    let a = Ansi::new(color);
    if sandboxes.is_empty() {
        return format!(
            "{}\n  {}\n",
            a.bold("SANDBOXES"),
            a.dim("No active sandboxes. Create one with `husker-fleet sandbox create <profile> --wait`.")
        );
    }
    let mut out = String::new();
    out.push_str(&format!(
        "{}\n{}\n",
        a.dim(&format!(
            "{:<10} {:<16} {:<10} {:<12} {:<24} {}",
            "ID", "PROFILE", "STATE", "EXPIRES", "KEY", "OUTCOME"
        )),
        a.dim(&"─".repeat(84))
    ));
    for s in sandboxes {
        let id = s["id"].as_str().unwrap_or("-");
        let profile = s["profile"].as_str().unwrap_or("-");
        let state = s["state"].as_str().unwrap_or("-");
        let key = s["key"].as_str().unwrap_or("-");
        let expires = s["expires_at"]
            .as_i64()
            .map(|e| format_duration(e.saturating_sub(now)))
            .unwrap_or_else(|| "-".to_owned());
        let outcome = s["failure"]
            .as_str()
            .or_else(|| s["outcome"].as_str())
            .unwrap_or("-");
        out.push_str(&format!(
            "{:<10} {:<16} {} {:<12} {:<24} {}\n",
            short_id(id),
            truncate(profile, 16),
            pad_ansi(&phase_badge(&a, state, false), 10, color),
            expires,
            truncate(key, 24),
            a.dim(outcome),
        ));
    }
    out
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn pad_ansi(styled: &str, width: usize, color: bool) -> String {
    let visible = if color {
        strip_ansi_len(styled)
    } else {
        styled.chars().count()
    };
    if visible >= width {
        styled.to_owned()
    } else {
        format!("{styled}{}", " ".repeat(width - visible))
    }
}

fn strip_ansi_len(s: &str) -> usize {
    let mut count = 0usize;
    let mut in_esc = false;
    for ch in s.chars() {
        if in_esc {
            if ch == 'm' {
                in_esc = false;
            }
        } else if ch == '\x1b' {
            in_esc = true;
        } else {
            count += 1;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_durations_cleanly() {
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(59), "59s");
        assert_eq!(format_duration(65), "1m 05s");
        assert_eq!(format_duration(3661), "1h 01m");
        assert_eq!(format_duration(-12), "-12s");
    }

    #[test]
    fn renders_progress_bar_without_color() {
        assert_eq!(progress_bar(4, 8, 8, false), "████░░░░");
        assert_eq!(progress_bar(0, 0, 4, false), "░░░░");
        assert_eq!(progress_bar(10, 4, 4, false), "████");
    }
}
