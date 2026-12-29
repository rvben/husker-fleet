//! Local operational reports. No network calls, credentials, or remote mutations.
use crate::{config::Config, store::Store};
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
pub struct Alert {
    pub code: &'static str,
    pub target: String,
}

#[derive(Serialize)]
pub struct Report {
    pub observed_at: i64,
    pub status: &'static str,
    pub alerts: Vec<Alert>,
    pub discovery: Value,
    pub monitor: Value,
    pub issues: Vec<crate::store::Lease>,
    pub phases: BTreeMap<String, usize>,
    pub outcomes: BTreeMap<String, usize>,
    pub oldest_queue_seconds: i64,
    /// Unfinished sandboxes by the state their clients see.
    pub sandboxes: BTreeMap<&'static str, usize>,
    /// Retained sandboxes that never became ready, by failure code.
    pub sandbox_failures: BTreeMap<String, usize>,
    /// Ready pre-warmed standby sandboxes by profile ID.
    #[serde(default)]
    pub warm_pool: BTreeMap<String, usize>,
    pub warm_pool_target: BTreeMap<String, usize>,
    pub hosts: Vec<Capacity>,
    pub timings: BTreeMap<&'static str, Timing>,
    #[serde(default)]
    pub images: Vec<ImageStatus>,
    #[serde(default)]
    pub image_pull_seconds: Timing,
}

#[derive(Clone, Serialize)]
pub struct ImageStatus {
    pub host: String,
    pub profile: String,
    pub digest: String,
    pub trust_policy: Option<String>,
    pub state: String,
    pub code: Option<String>,
    pub observed_at: i64,
}

#[derive(Serialize)]
pub struct Capacity {
    pub host: String,
    pub drained: bool,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default)]
    pub drain_deadline: Option<i64>,
    #[serde(default)]
    pub circuit_open: bool,
    pub reachable: Option<bool>,
    pub slots_used: usize,
    pub slots_total: u32,
    pub cpus_used: u64,
    pub cpus_total: u32,
    pub memory_mib_used: u64,
    pub memory_mib_total: u32,
    #[serde(default)]
    pub disk_mib_reserved: u64,
    pub disk_mib_budget: Option<u32>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub taints: Vec<crate::config::Taint>,
    pub conditions: Vec<crate::conditions::Condition>,
}

#[derive(Default, Serialize)]
pub struct Timing {
    pub count: usize,
    pub sum_seconds: u64,
    pub p50_seconds: u64,
    pub p95_seconds: u64,
    pub max_seconds: u64,
}

fn age(now: i64, timestamp: Option<i64>) -> Option<i64> {
    timestamp
        .filter(|t| *t > 0 && *t <= now.saturating_add(60))
        .map(|t| now.saturating_sub(t).max(0))
}

pub(crate) fn timing(mut samples: Vec<u64>) -> Timing {
    samples.sort_unstable();
    let n = samples.len();
    if n == 0 {
        return Timing::default();
    }
    Timing {
        count: n,
        sum_seconds: samples.iter().sum(),
        p50_seconds: samples[(n * 50).div_ceil(100) - 1],
        p95_seconds: samples[(n * 95).div_ceil(100) - 1],
        max_seconds: samples[n - 1],
    }
}

pub fn report(store: &Store, now: i64) -> Result<Report> {
    store.consistent_read(|store| build_report(store, now))
}

pub(crate) fn fresh_reachability_from(monitor: &Value, host: &str, now: i64) -> Option<bool> {
    let cadence = monitor["monitor:controller"]["interval_secs"]
        .as_i64()
        .unwrap_or(5)
        .clamp(1, 300);
    let observation = &monitor[format!("monitor:host:{host}")];
    let fresh = age(now, observation["observed_at"].as_i64())
        .is_some_and(|a| a <= 120.max(cadence * 2 + 30));
    fresh.then(|| observation["reachable"].as_bool()).flatten()
}

/// The latest fresh host reachability observation, using the same freshness
/// window as `health::report`.
pub fn fresh_reachability(store: &Store, host: &str, now: i64) -> Result<Option<bool>> {
    let monitor = store.observations_with_prefix("monitor:")?;
    Ok(fresh_reachability_from(&monitor, host, now))
}

fn build_report(store: &Store, now: i64) -> Result<Report> {
    let discovery = store.observations()?;
    let monitor = store.observations_with_prefix("monitor:")?;
    let inventory: Option<Config> = store
        .observation_value("controller:last_valid_inventory")?
        .map(serde_json::from_value)
        .transpose()?;
    let leases = store.all()?;
    let webhook_hints = store.webhook_hints()?;
    let mut alerts = Vec::new();
    let mut alert = |code, target: &str| {
        alerts.push(Alert {
            code,
            target: target.into(),
        })
    };
    if webhook_hints
        .iter()
        .any(|hint| now.saturating_sub(hint.pending_since) > 300)
    {
        alert("webhook_refresh_stale", "webhook");
    }
    let controller = &monitor["monitor:controller"];
    let cadence = controller["interval_secs"]
        .as_i64()
        .unwrap_or(5)
        .clamp(1, 300);
    if age(now, controller["observed_at"].as_i64()).is_none_or(|a| a > 300.max(cadence * 2 + 30)) {
        alert("controller_heartbeat_stale", "controller");
    }
    if controller["admissions_enabled"] == false {
        alert("admissions_disabled", "controller");
    }
    let automatic = controller["discover"].as_bool().unwrap_or_else(|| {
        inventory.as_ref().is_some_and(|c| {
            c.repository_discovery.is_some() || c.profiles.iter().any(|p| p.automatic)
        })
    });
    if inventory.is_none() {
        alert("inventory_not_observed", "controller");
    }
    if automatic && discovery["discovery:catalog"].is_null() {
        alert("discovery_not_observed", "catalog");
    }
    if automatic && let Some(ids) = discovery["discovery:catalog"]["profile_ids"].as_array() {
        for id in ids.iter().filter_map(Value::as_str) {
            if discovery[format!("discovery:{id}")].is_null() {
                alert("discovery_not_observed", id);
            }
        }
    }
    if let Some(observations) = discovery.as_object() {
        for (key, value) in observations {
            if !automatic && key != "discovery:configuration" {
                continue;
            }
            if key != "discovery:catalog"
                && key != "discovery:configuration"
                && let Some(ids) = discovery["discovery:catalog"]["profile_ids"].as_array()
                && !ids
                    .iter()
                    .any(|id| id.as_str() == key.strip_prefix("discovery:"))
            {
                continue;
            }
            if !value["issue"].is_null() {
                alert("discovery_issue", key);
            }
            if automatic
                && age(now, value["observed_at"].as_i64())
                    .is_none_or(|a| a > 600.max(cadence * 2 + 360))
            {
                alert("discovery_stale", key);
            }
        }
    }
    let mut phases = BTreeMap::new();
    let mut outcomes = BTreeMap::new();
    let mut oldest_queue_seconds = 0;
    let mut sandboxes = BTreeMap::new();
    let mut sandbox_failures = BTreeMap::new();
    let mut warm_pool_target = BTreeMap::new();
    let mut warm_pool: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(cfg) = &inventory {
        for p in cfg.profiles.iter().filter(|p| p.warm_pool > 0) {
            warm_pool.entry(p.id.clone()).or_insert(0);
            warm_pool_target.insert(
                p.id.clone(),
                crate::controller::warm_target(p, &leases, now),
            );
        }
    }
    for lease in &leases {
        let unclaimed_warm = lease.key.starts_with("warm:") && lease.client.is_none();
        if unclaimed_warm {
            let host_healthy = match &lease.host {
                Some(h) => !store.drained(&h.id)? && !store.host_circuit_open(&h.id, now)?,
                None => false,
            };
            let min_rem = Store::warm_min_remaining(&lease.profile);
            if lease.usable(now)
                && host_healthy
                && lease
                    .deadline
                    .is_some_and(|d| d >= now.saturating_add(min_rem))
            {
                *warm_pool.entry(lease.profile.id.clone()).or_default() += 1;
            }
        } else if lease.profile.sandbox {
            if !lease.terminal() {
                *sandboxes.entry(lease.sandbox_state(now)).or_default() += 1;
            } else if let Some(failure) = &lease.failure {
                *sandbox_failures.entry(failure.clone()).or_default() += 1;
            }
        }
        *phases.entry(lease.phase.clone()).or_default() += 1;
        if lease.terminal() {
            *outcomes
                .entry(lease.outcome.clone().unwrap_or_else(|| "unknown".into()))
                .or_default() += 1;
            if age(now, lease.finished_at).is_some_and(|a| a <= 900)
                && matches!(lease.outcome.as_deref(), Some("failed" | "runner_failed"))
            {
                alert("recent_runner_failure", &lease.id);
            }
            continue;
        }
        if lease.phase == "queued"
            && !lease.cancelled
            && !(lease.key.starts_with("warm:") && lease.client.is_none())
        {
            if let Some(waiting) = age(now, Some(lease.enqueued_at)) {
                oldest_queue_seconds = oldest_queue_seconds.max(waiting);
                if waiting > 900 {
                    alert("queue_wait_exceeded", &lease.id);
                }
            } else {
                alert("queue_age_unknown", &lease.id);
            }
        }
        if lease.deadline.is_some_and(|d| now > d.saturating_add(120)) {
            alert("expired_lease_not_cleaned", &lease.id);
        }
        if lease.phase == "cleaning"
            && age(
                now,
                lease
                    .phase_changed_at
                    .or(lease.failed_at)
                    .or(lease.deadline)
                    .or(Some(lease.enqueued_at)),
            )
            .is_some_and(|a| a > 120)
        {
            alert("cleanup_stalled", &lease.id);
        }
        let image_waiting = lease.profile.image.is_some()
            && lease.image_started_at.is_some_and(|started| {
                now.saturating_sub(started) <= i64::from(lease.profile.image_timeout_secs())
            });
        if lease.phase == "reserved"
            && !image_waiting
            && age(now, lease.reserved_at).is_some_and(|a| a > 120)
        {
            alert("reservation_stalled", &lease.id);
        }
        if lease.create_uncertain || lease.registration_uncertain {
            // Intent flags are normal briefly during remote I/O, but not for minutes.
            if age(now, lease.phase_changed_at).is_none_or(|a| a > 120) {
                alert("ambiguous_operation", &lease.id);
            }
        }
        if lease.issue.as_deref().is_some_and(|i| {
            !matches!(
                i,
                "guest_booting"
                    | "guest_readiness_unavailable"
                    | "demand_revalidation_pending"
                    | "image_pulling"
            )
        }) {
            alert("lease_issue", &lease.id);
        }
    }
    let mut hosts = Vec::new();
    let mut images = Vec::new();
    if let Some(config) = inventory {
        for profile in config.profiles.iter().filter(|p| p.image.is_some()) {
            let Some(digest) = profile.image_digest() else {
                continue;
            };
            for host in config
                .hosts
                .iter()
                .filter(|host| profile.hosts.contains(&host.id))
            {
                let Some(observation) =
                    store.observation_value(&format!("image:{}:{}", host.id, profile.id))?
                else {
                    continue;
                };
                if observation["digest"].as_str() != Some(digest) {
                    continue;
                }
                let Some(state) = observation["state"].as_str() else {
                    continue;
                };
                let observed_at = observation["observed_at"].as_i64().unwrap_or(0);
                let started_at = observation["started_at"].as_i64();
                let target = format!("{}:{}", host.id, profile.id);
                if state == "failed" {
                    alert("image_missing", &target);
                } else if state == "pulling"
                    && started_at.is_some_and(|started| {
                        age(now, Some(started))
                            .is_some_and(|age| age > i64::from(profile.image_timeout_secs() + 60))
                    })
                {
                    alert("image_pull_stuck", &target);
                }
                images.push(ImageStatus {
                    host: host.id.clone(),
                    profile: profile.id.clone(),
                    digest: digest.to_owned(),
                    trust_policy: profile.image_trust.clone(),
                    state: state.to_owned(),
                    code: observation["code"].as_str().map(str::to_owned),
                    observed_at,
                });
            }
        }
        for host in config.hosts {
            let reachable = fresh_reachability_from(&monitor, &host.id, now);
            let drained = store.drained(&host.id)?;
            let quarantined = store.quarantined(&host.id)?;
            let drain_deadline = store.drain_deadline(&host.id)?;
            let circuit_open = store.host_circuit_open(&host.id, now)?;
            if quarantined {
                alert("host_quarantined", &host.id);
            }
            if !drained && !quarantined {
                if circuit_open {
                    alert("host_circuit_open", &host.id);
                }
                match reachable {
                    None => alert("host_observation_stale", &host.id),
                    Some(false) => alert("host_unreachable", &host.id),
                    Some(true) => {}
                }
            }
            let held: Vec<_> = leases
                .iter()
                .filter(|l| !l.terminal() && l.host.as_ref().is_some_and(|h| h.id == host.id))
                .collect();
            let capacity = Capacity {
                host: host.id.clone(),
                drained,
                quarantined,
                drain_deadline,
                circuit_open,
                reachable,
                slots_used: held.len(),
                slots_total: host.slots,
                cpus_used: held.iter().map(|l| u64::from(l.profile.cpus)).sum(),
                cpus_total: host.cpus,
                memory_mib_used: held.iter().map(|l| u64::from(l.profile.memory_mib)).sum(),
                memory_mib_total: host.memory_mib,
                disk_mib_reserved: held
                    .iter()
                    .filter_map(|l| l.profile.disk_mib.map(u64::from))
                    .sum(),
                disk_mib_budget: host.disk_budget(),
                labels: host.labels.clone(),
                taints: host.taints.clone(),
                conditions: crate::conditions::host_conditions(
                    reachable,
                    drained,
                    quarantined,
                    circuit_open,
                ),
            };
            if capacity.slots_used > capacity.slots_total as usize
                || capacity.cpus_used > u64::from(capacity.cpus_total)
                || capacity.memory_mib_used > u64::from(capacity.memory_mib_total)
            {
                alert("host_budget_exceeded", &host.id);
            }
            hosts.push(capacity);
        }
    }
    let samples = |select: fn(&crate::store::Lease) -> Option<(i64, i64)>| {
        leases
            .iter()
            .filter_map(select)
            .filter_map(|(a, b)| (a > 0 && b >= a).then_some(b.saturating_sub(a) as u64))
            .collect()
    };
    let timings = BTreeMap::from([
        (
            "enqueue_to_reservation",
            timing(samples(|l| Some((l.enqueued_at, l.reserved_at?)))),
        ),
        (
            "vm_create_to_listener",
            timing(samples(|l| {
                Some((
                    l.deadline? - i64::from(l.profile.lifetime_secs),
                    l.running_since?,
                ))
            })),
        ),
        (
            "sandbox_request_to_ready",
            timing(samples(|l| {
                if !l.profile.sandbox || (l.key.starts_with("warm:") && l.client.is_none()) {
                    return None;
                }
                if let Some(claimed) = l.claimed_at {
                    Some((claimed, claimed))
                } else {
                    Some((l.enqueued_at, l.running_since?))
                }
            })),
        ),
    ]);
    let image_pull_seconds = timing(
        leases
            .iter()
            .filter_map(|lease| lease.image_pull_seconds)
            .collect(),
    );
    Ok(Report {
        observed_at: now,
        status: if alerts.is_empty() { "ok" } else { "degraded" },
        alerts,
        discovery,
        monitor,
        issues: leases
            .into_iter()
            .filter(|l| !l.terminal() && l.issue.is_some())
            .collect(),
        phases,
        outcomes,
        oldest_queue_seconds,
        sandboxes,
        sandbox_failures,
        warm_pool,
        warm_pool_target,
        hosts,
        timings,
        images,
        image_pull_seconds,
    })
}

fn label(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    )
}

pub fn metrics(report: &Report) -> String {
    // Group each metric family and declare its type for strict text parsers.
    let mut families: BTreeMap<&str, (&str, Vec<String>)> = BTreeMap::new();
    let mut add = |family, kind, sample| {
        families
            .entry(family)
            .or_insert_with(|| (kind, Vec::new()))
            .1
            .push(sample);
    };
    for (name, value) in [
        ("runner_fleet_healthy", i64::from(report.alerts.is_empty())),
        (
            "runner_fleet_snapshot_timestamp_seconds",
            report.observed_at,
        ),
        ("runner_fleet_alerts", report.alerts.len() as i64),
        (
            "runner_fleet_oldest_queue_seconds",
            report.oldest_queue_seconds,
        ),
    ] {
        add(name, "gauge", format!("{name} {value}"));
    }
    let mut phases = report.phases.clone();
    for phase in [
        "queued",
        "reserved",
        "creating",
        "booted",
        "registering",
        "starting",
        "running",
        "cleaning",
        "finished",
    ] {
        phases.entry(phase.into()).or_default();
    }
    for (phase, count) in phases {
        add(
            "runner_fleet_leases",
            "gauge",
            format!("runner_fleet_leases{{phase={}}} {count}", label(&phase)),
        );
    }
    for (outcome, count) in &report.outcomes {
        add(
            "runner_fleet_finished_leases",
            "gauge",
            format!(
                "runner_fleet_finished_leases{{outcome={}}} {count}",
                label(outcome)
            ),
        );
    }
    for state in ["queued", "starting", "ready", "ending"] {
        let count = report.sandboxes.get(state).copied().unwrap_or(0);
        add(
            "runner_fleet_sandboxes",
            "gauge",
            format!("runner_fleet_sandboxes{{state={}}} {count}", label(state)),
        );
    }
    for (failure, count) in &report.sandbox_failures {
        add(
            "runner_fleet_sandbox_failures",
            "gauge",
            format!(
                "runner_fleet_sandbox_failures{{failure={}}} {count}",
                label(failure)
            ),
        );
    }
    for (profile, target) in &report.warm_pool_target {
        add(
            "runner_fleet_warm_pool_target",
            "gauge",
            format!(
                "runner_fleet_warm_pool_target{{profile={}}} {target}",
                label(profile)
            ),
        );
    }
    for (profile, ready) in &report.warm_pool {
        add(
            "runner_fleet_warm_pool_ready",
            "gauge",
            format!(
                "runner_fleet_warm_pool_ready{{profile={}}} {ready}",
                label(profile)
            ),
        );
    }
    for host in &report.hosts {
        let labels = format!("host={}", label(&host.host));
        for (name, value) in [
            ("runner_fleet_host_slots_reserved", host.slots_used as u64),
            (
                "runner_fleet_host_slots_budget",
                u64::from(host.slots_total),
            ),
            ("runner_fleet_host_cpus_reserved", host.cpus_used),
            ("runner_fleet_host_cpus_budget", u64::from(host.cpus_total)),
            (
                "runner_fleet_host_memory_mib_reserved",
                host.memory_mib_used,
            ),
            (
                "runner_fleet_host_memory_mib_budget",
                u64::from(host.memory_mib_total),
            ),
            (
                "runner_fleet_host_disk_mib_reserved",
                host.disk_mib_reserved,
            ),
            ("runner_fleet_host_drained", u64::from(host.drained)),
            ("runner_fleet_host_quarantined", u64::from(host.quarantined)),
            (
                "runner_fleet_host_circuit_open",
                u64::from(host.circuit_open),
            ),
            (
                "runner_fleet_host_observation_fresh",
                u64::from(host.reachable.is_some()),
            ),
            (
                "runner_fleet_host_reachable",
                u64::from(host.reachable == Some(true)),
            ),
        ] {
            add(name, "gauge", format!("{name}{{{labels}}} {value}"));
        }
        if let Some(budget) = host.disk_mib_budget {
            add(
                "runner_fleet_host_disk_mib_budget",
                "gauge",
                format!("runner_fleet_host_disk_mib_budget{{{labels}}} {budget}"),
            );
        }
    }
    for image in &report.images {
        let present = u64::from(image.state == "present");
        let labels = format!(
            "host={},profile={},digest={}",
            label(&image.host),
            label(&image.profile),
            label(&image.digest)
        );
        add(
            "runner_fleet_image_present",
            "gauge",
            format!("runner_fleet_image_present{{{labels}}} {present}"),
        );
    }
    let image_pull = &report.image_pull_seconds;
    let family = "runner_fleet_image_pull_seconds";
    add(
        family,
        "summary",
        format!("{family}_count {}", image_pull.count),
    );
    add(
        family,
        "summary",
        format!("{family}_sum {}", image_pull.sum_seconds),
    );
    if image_pull.count > 0 {
        for (quantile, value) in [
            ("0.5", image_pull.p50_seconds),
            ("0.95", image_pull.p95_seconds),
        ] {
            add(
                family,
                "summary",
                format!("{family}{{quantile=\"{quantile}\"}} {value}"),
            );
        }
    }
    for (stage, timing) in &report.timings {
        let labels = format!("stage={}", label(stage));
        let family = "runner_fleet_lifecycle_seconds";
        add(
            family,
            "summary",
            format!("{family}_count{{{labels}}} {}", timing.count),
        );
        add(
            family,
            "summary",
            format!("{family}_sum{{{labels}}} {}", timing.sum_seconds),
        );
        if timing.count > 0 {
            for (quantile, value) in [("0.5", timing.p50_seconds), ("0.95", timing.p95_seconds)] {
                add(
                    family,
                    "summary",
                    format!("{family}{{{labels},quantile=\"{quantile}\"}} {value}"),
                );
            }
        }
    }
    let mut lines = Vec::new();
    for (name, (kind, samples)) in families {
        lines.push(format!(
            "# HELP {name} Local Husker Fleet operational snapshot."
        ));
        lines.push(format!("# TYPE {name} {kind}"));
        lines.extend(samples);
    }
    lines.push(String::new());
    lines.join("\n")
}
