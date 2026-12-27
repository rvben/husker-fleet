//! Ledger-based estimates and the controller's actual reservation decision.
use super::{Lease, Store, reservation_cmp};
use crate::config::{ApiClient, Architecture, Config, GuestOs, Host, Profile, valid_capabilities};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::Args)]
#[serde(default, deny_unknown_fields)]
pub struct Requirements {
    #[arg(long)]
    pub os: Option<GuestOs>,
    #[arg(long = "arch")]
    pub architecture: Option<Architecture>,
    /// Minimum vCPU count.
    #[arg(long)]
    pub cpus: Option<u32>,
    /// Minimum memory in MiB or with M/G suffix.
    #[arg(long = "memory", value_parser = memory)]
    pub memory_mib: Option<u32>,
    /// Minimum writable guest disk space in MiB or with M/G suffix.
    #[arg(long = "disk", value_parser = memory)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_mib: Option<u32>,
    /// Required image feature. Repeat for multiple features.
    #[arg(long = "capability")]
    pub capabilities: Vec<String>,
}

fn memory(input: &str) -> Result<u32, String> {
    let (n, factor) = match input.strip_suffix('G') {
        Some(n) => (n, 1024),
        None => (input.strip_suffix('M').unwrap_or(input), 1),
    };
    n.parse::<u32>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .filter(|&n| n > 0)
        .ok_or_else(|| "expected positive MiB or a size such as 2G".into())
}

impl Requirements {
    pub fn valid(&self) -> bool {
        self != &Self::default()
            && self.cpus != Some(0)
            && self.memory_mib != Some(0)
            && self.disk_mib != Some(0)
            && valid_capabilities(&self.capabilities)
    }

    pub(super) fn matches(&self, p: &Profile) -> bool {
        p.sandbox
            && p.egress_https.is_none()
            && p.public_egress_deny.is_none()
            && self.os.is_none_or(|os| p.os == os)
            && self.architecture.is_none_or(|a| p.architecture == a)
            && p.disk_mib >= self.disk_mib
            && self.cpus.is_none_or(|n| p.cpus >= n)
            && self.memory_mib.is_none_or(|n| p.memory_mib >= n)
            && self.capabilities.iter().all(|c| p.capabilities.contains(c))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub median_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_leases: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projected_load: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub image_cached: bool,
}

pub type Placement = BTreeMap<String, Candidate>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decision {
    pub at: i64,
    pub profile: String,
    pub priority: u8,
    pub placement: Placement,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alternatives: BTreeMap<String, Placement>,
}

impl Lease {
    pub(super) fn record_decision(
        &mut self,
        now: i64,
        alternatives: BTreeMap<String, Placement>,
    ) -> bool {
        if self.decisions.last().is_some_and(|last| {
            last.profile == self.profile.id
                && last.priority == self.profile.priority
                && last.placement == self.placement
                && last.alternatives == alternatives
        }) {
            return false;
        }
        if self.decisions.len() >= 32 {
            self.decisions.remove(0);
            self.decisions_truncated = true;
        }
        self.decisions.push(Decision {
            at: now,
            profile: self.profile.id.clone(),
            priority: self.profile.priority,
            placement: self.placement.clone(),
            alternatives,
        });
        true
    }
}

#[derive(Clone, Copy, Default, Serialize)]
pub(super) struct Usage {
    slots: u64,
    cpus: u64,
    memory_mib: u64,
    disk_mib: u64,
    macos: u64,
}

impl Usage {
    fn add(&mut self, p: &Profile) {
        self.slots += 1;
        self.cpus += u64::from(p.cpus);
        self.disk_mib += u64::from(p.disk_mib.unwrap_or_default());
        self.memory_mib += u64::from(p.memory_mib);
        self.macos += u64::from(p.os == GuestOs::Macos);
    }

    pub(super) fn fits(&self, h: &Host, p: &Profile) -> bool {
        self.slots < u64::from(h.slots)
            && self.cpus + u64::from(p.cpus) <= u64::from(h.cpus)
            && h.disk_fits(self.disk_mib, p)
            && self.memory_mib + u64::from(p.memory_mib) <= u64::from(h.memory_mib)
            && (p.os != GuestOs::Macos || self.macos < 2)
    }
}

pub(super) fn usage(leases: &[Lease], host: &Host) -> Usage {
    let mut used = Usage::default();
    for l in leases
        .iter()
        .filter(|l| !l.terminal() && l.host.as_ref().is_some_and(|h| h.id == host.id))
    {
        used.add(&l.profile);
    }
    used
}

pub(crate) fn cache_volume_busy(leases: &[Lease], host_id: &str, profile: &Profile) -> bool {
    profile.cache_volume.as_deref().is_some_and(|volume| {
        leases.iter().any(|lease| {
            !lease.terminal()
                && lease
                    .host
                    .as_ref()
                    .is_some_and(|assigned| assigned.id == host_id)
                && lease.profile.cache_volume.as_deref() == Some(volume)
        })
    })
}

fn image_cached(db: &Connection, host: &str, profile: &Profile) -> Result<bool> {
    let Some(digest) = profile.image_digest() else {
        return Ok(false);
    };
    let key = format!("image:{host}:{}", profile.id);
    let raw: Option<String> = db
        .query_row("SELECT value FROM meta WHERE key=?1", [key], |row| {
            row.get(0)
        })
        .optional()?;
    let Some(raw) = raw else {
        return Ok(false);
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return Ok(false);
    };
    Ok(value["digest"].as_str() == Some(digest) && value["state"].as_str() == Some("present"))
}

fn drained(db: &Connection, host: &str) -> Result<bool> {
    Ok(db
        .query_row("SELECT drained FROM drains WHERE host=?1", [host], |r| {
            r.get(0)
        })
        .optional()?
        .unwrap_or(false))
}

pub(super) fn evaluate<'a>(
    db: &Connection,
    config: &'a Config,
    leases: &[Lease],
    p: &Profile,
    now: i64,
    excluded: &BTreeMap<String, &'static str>,
    owner_key: Option<&str>,
) -> Result<(Option<&'a Host>, Placement)> {
    let spread = p.spread.then_some(owner_key).flatten();
    let mut decisions = Placement::new();
    let mut eligible: Vec<(&'a Host, (u64, u64), u32, bool)> = Vec::new();
    for id in &p.hosts {
        let host = config.hosts.iter().find(|h| h.id == *id);
        let mut projected_load = None;
        let mut owner_leases = None;
        let mut cached_image = false;
        let reason = if let Some(reason) = excluded.get(id) {
            *reason
        } else if let Some(h) = host {
            let used = usage(leases, h);
            let budget = h.disk_budget();
            let disk = used.disk_mib + u64::from(p.disk_mib.unwrap_or_default());
            let cpu = used.cpus + u64::from(p.cpus);
            let mem = used.memory_mib + u64::from(p.memory_mib);
            if !p.compatible_with(h) {
                "incompatible"
            } else if !h.labels_match(&p.host_selector) {
                "host_label_mismatch"
            } else if !h.taints_tolerated(p) {
                "tainted"
            } else if Store::quarantined_on(db, id)? {
                "quarantined"
            } else if drained(db, id)? {
                "drained"
            } else if Store::circuit_open_on(db, id, now)? {
                "circuit_open"
            } else if Store::memory_blocked(db, h, p.memory_mib, now)? {
                "memory_backoff"
            } else if cache_volume_busy(leases, &h.id, p) {
                "cache_volume_busy"
            } else if used.slots >= u64::from(h.slots) {
                "no_slots"
            } else if cpu > u64::from(h.cpus) {
                "insufficient_cpu"
            } else if mem > u64::from(h.memory_mib) {
                "insufficient_memory"
            } else if p.disk_mib.is_some() && budget.is_none() {
                "disk_unknown"
            } else if p.disk_mib.is_some() && budget.is_some_and(|n| disk > u64::from(n)) {
                "insufficient_disk"
            } else if p.os == GuestOs::Macos && used.macos >= 2 {
                "macos_limit"
            } else {
                // Minimize the largest projected resource fraction, then worker ID.
                let score = [
                    (used.slots + 1, u64::from(h.slots)),
                    (cpu, u64::from(h.cpus)),
                    (mem, u64::from(h.memory_mib)),
                ]
                .into_iter()
                .chain(
                    budget
                        .filter(|&n| n > 0 && p.disk_mib.is_some())
                        .map(|n| (disk, u64::from(n))),
                )
                .max_by(|a, b| reservation_cmp(*a, *b))
                .expect("three resource fractions");
                let conflicts = spread.map_or(0, |owner| {
                    leases
                        .iter()
                        .filter(|l| {
                            !l.terminal()
                                && !l.cancelled
                                && l.phase != "queued"
                                && l.host.as_ref().is_some_and(|assigned| assigned.id == h.id)
                                && Store::queue_owner_key(l) == owner
                        })
                        .count() as u32
                });
                if spread.is_some() {
                    owner_leases = Some(conflicts);
                }
                cached_image = image_cached(db, &h.id, p)?;
                projected_load = Some(score);
                eligible.push((h, score, conflicts, cached_image));
                "eligible"
            }
        } else {
            "unknown_host"
        };
        decisions.insert(
            id.clone(),
            Candidate {
                reason: reason.into(),
                precedence: None,
                selection: None,
                median_seconds: None,
                owner_leases,
                projected_load,
                image_cached: cached_image,
            },
        );
    }
    if spread.is_some()
        && let Some(min_conflicts) = eligible.iter().map(|(_, _, conflicts, _)| *conflicts).min()
        && min_conflicts == 0
    {
        for (host, _, conflicts, _) in &eligible {
            if *conflicts > 0
                && let Some(candidate) = decisions.get_mut(&host.id)
            {
                candidate.reason = "owner_spread".into();
                candidate.projected_load = None;
            }
        }
    }
    let best = eligible
        .into_iter()
        .filter(|(h, _, _, _)| {
            decisions
                .get(&h.id)
                .is_some_and(|d| d.projected_load.is_some())
        })
        .min_by(|(a, x, _, cached_a), (b, y, _, cached_b)| {
            (!*cached_a)
                .cmp(&!*cached_b)
                .then_with(|| reservation_cmp(*x, *y))
                .then_with(|| a.id.cmp(&b.id))
        })
        .map(|(h, _, _, cached)| (h, cached));
    if let Some((h, cached)) = best
        && let Some(candidate) = decisions.get_mut(&h.id)
    {
        candidate.reason = "selected".into();
        if cached {
            candidate.selection = Some("image_cached".into());
        }
    }
    Ok((best.map(|(h, _)| h), decisions))
}

/// Read once per admission pass. Bound work under the write lock regardless
/// of ledger size. Runner exit measures occupancy, not CI job success.
pub(super) fn recent_runs(db: &Connection, now: i64) -> Result<Vec<Lease>> {
    let mut stmt = db.prepare(
        "SELECT payload FROM (SELECT payload FROM leases ORDER BY seq DESC LIMIT 256)
        WHERE json_extract(payload,'$.outcome') IN ('job_succeeded','runner_exited')",
    )?;
    let mut runs = Vec::new();
    for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
        let l: Lease = serde_json::from_str(&row?)?;
        if l.terminal()
            && !l.cancelled
            && l.failed_at.is_none()
            && l.finished_at
                .is_some_and(|t| t <= now && t >= now.saturating_sub(30 * 86400))
        {
            runs.push(l);
        }
    }
    Ok(runs)
}

fn median(runs: &[Lease], p: &Profile, h: &Host) -> Option<i64> {
    let mut durations: Vec<_> = runs
        .iter()
        .filter_map(|l| {
            let old = l.host.as_ref()?;
            let (start, end) = (l.running_since?, l.finished_at?);
            (old.id == h.id
                && old.url == h.url
                && old.backend == h.backend
                && old.linux_vmm == h.linux_vmm
                && start > 0
                && end > start
                && l.profile.repository == p.repository
                && l.profile.guest_spec_matches(p))
            .then(|| end - start)
        })
        .collect();
    if durations.len() < 3 {
        return None;
    }
    durations.sort_unstable();
    Some(durations[(durations.len() - 1) / 2])
}

/// Keep a flexible reservation from consuming the last fit for another
/// queued job. Only compare workers that passed the ordinary admission checks.
pub(super) fn choose<'a, 'b>(
    config: &'a Config,
    active: &[Lease],
    p: &Profile,
    decisions: &mut Placement,
    runs: &[Lease],
    pinned: impl Iterator<Item = &'b Profile> + Clone,
) -> Option<&'a Host> {
    let mut options = Vec::new();
    for host in &config.hosts {
        let Some(candidate) = decisions.get(&host.id) else {
            continue;
        };
        let Some(load) = candidate.projected_load else {
            continue;
        };
        let cached = candidate.image_cached;
        let mut before = usage(active, host);
        let mut after = before;
        after.add(p);
        let mut blocked = 0;
        for other in pinned.clone() {
            if other.hosts.len() != 1
                || other.hosts[0] != host.id
                || !other.compatible_with(host)
                || !before.fits(host, other)
            {
                continue;
            }
            before.add(other);
            if after.fits(host, other) {
                after.add(other);
            } else {
                blocked += 1;
            }
        }
        options.push((host, blocked, load, cached));
    }
    options.sort_by(|(a, x, l, cached_a), (b, y, r, cached_b)| {
        x.cmp(y)
            .then_with(|| (!*cached_a).cmp(&!*cached_b))
            .then_with(|| reservation_cmp(*l, *r))
            .then_with(|| a.id.cmp(&b.id))
    });
    let &(first, cost, load, cached_first) = options.first()?;
    let tied: Vec<_> = options
        .iter()
        .take_while(|(_, n, l, cached)| {
            *n == cost && *cached == cached_first && reservation_cmp(*l, load).is_eq()
        })
        .map(|(h, _, _, _)| *h)
        .collect();
    // Incomplete comparisons fall back to deterministic host order.
    let mut chosen = first;
    let mut runtime = false;
    if tied.len() > 1
        && let Some(mut times) = tied
            .iter()
            .map(|&h| median(runs, p, h).map(|t| (t, h)))
            .collect::<Option<Vec<_>>>()
    {
        times.sort_by_key(|(t, _)| *t);
        chosen = times[0].1;
        runtime = times[0].0 != times.last()?.0;
        for (t, h) in times {
            decisions.get_mut(&h.id)?.median_seconds = Some(t);
        }
    }
    for (host, _, _, cached) in &options {
        if let Some(d) = decisions.get_mut(&host.id) {
            if host.id == chosen.id {
                d.reason = "selected".into();
                if runtime {
                    d.selection = Some("shorter_runtime".into());
                } else if options.iter().any(|(_, n, _, _)| *n > cost) {
                    d.selection = Some("preserve_capacity".into());
                } else if *cached {
                    d.selection = Some("image_cached".into());
                }
            } else {
                d.reason = "eligible".into();
                d.selection = None;
            }
        }
    }
    Some(chosen)
}

impl Lease {
    pub(crate) fn alternatives<'a>(&self, config: &'a Config) -> Vec<&'a Profile> {
        let (Some(req), Some(owner)) = (&self.requirements, &self.client) else {
            return Vec::new();
        };
        let Some(client) = config.api_clients.iter().find(|c| &c.id == owner) else {
            return Vec::new();
        };
        let mut alternatives: Vec<_> = config
            .profiles
            .iter()
            .filter(|p| {
                p.id != self.profile.id && client.profiles.contains(&p.id) && req.matches(p)
            })
            .collect();
        alternatives.sort_by_key(|p| (p.memory_mib, p.cpus, p.disk_mib, &p.id));
        alternatives
    }
}

pub(super) fn warm<'a>(
    db: &Connection,
    leases: &'a [Lease],
    p: &Profile,
    now: i64,
) -> Result<Option<&'a Lease>> {
    let minimum = now.saturating_add(Store::warm_min_remaining(p));
    for l in leases {
        if l.client.is_none()
            && l.key.starts_with("warm:")
            && l.profile.guest_spec_matches(p)
            && l.usable(now)
            && l.deadline.is_some_and(|d| d >= minimum)
            && let Some(host) = &l.host
            && !drained(db, &host.id)?
            && !Store::quarantined_on(db, &host.id)?
            && !Store::circuit_open_on(db, &host.id, now)?
        {
            return Ok(Some(l));
        }
    }
    Ok(None)
}

pub(super) fn warm_claim(profile: &Profile, host_id: &str) -> Placement {
    profile
        .hosts
        .iter()
        .map(|host| {
            (
                host.clone(),
                Candidate {
                    reason: if host == host_id {
                        "warm_claim".into()
                    } else {
                        "not_evaluated".into()
                    },
                    precedence: None,
                    selection: None,
                    median_seconds: None,
                    owner_leases: None,
                    projected_load: None,
                    image_cached: false,
                },
            )
        })
        .collect()
}

pub(super) fn owner_limit(profile: &Profile) -> Placement {
    profile
        .hosts
        .iter()
        .map(|host| {
            (
                host.clone(),
                Candidate {
                    reason: "owner_limit".into(),
                    precedence: None,
                    selection: None,
                    median_seconds: None,
                    owner_leases: None,
                    projected_load: None,
                    image_cached: false,
                },
            )
        })
        .collect()
}

pub(super) fn active(db: &Connection) -> Result<Vec<Lease>> {
    let mut stmt = db.prepare(super::UNFINISHED)?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub(super) enum Availability {
    Warm,
    Fits,
    Queued,
}

pub(super) fn availability(
    db: &Connection,
    config: &Config,
    leases: &[Lease],
    p: &Profile,
    now: i64,
) -> Result<(Availability, Placement)> {
    let (best, decisions) = evaluate(db, config, leases, p, now, &BTreeMap::new(), None)?;
    let status = if p.warm_pool > 0 && warm(db, leases, p, now)?.is_some() {
        Availability::Warm
    } else if best.is_some() {
        Availability::Fits
    } else {
        Availability::Queued
    };
    Ok((status, decisions))
}

impl Store {
    pub fn capacity(&self, config: &Config, client: Option<&ApiClient>, now: i64) -> Result<Value> {
        self.consistent_read(|store| {
            let db = &store.conn;
            let leases = active(db)?;
            let mut profiles = Vec::new();
            for p in &config.profiles {
                if client.is_some_and(|c| !p.sandbox || !c.profiles.contains(&p.id)) {
                    continue;
                }
                let (availability, decisions) = availability(db, config, &leases, p, now)?;
                let mut row = json!({
                    "profile": p.id, "os": p.os, "architecture": p.architecture,
                    "cpus": p.cpus, "memory_mib": p.memory_mib, "disk_mib": p.disk_mib, "capabilities": p.capabilities,
                    "lifetime_secs": p.lifetime_secs, "renew_secs": p.renew_secs,
                    "priority": p.priority, "spread": p.spread,
                    "availability": availability
                });
                if p.sandbox {
                    let network = if p.egress_https.is_some() {
                        "https"
                    } else if p.public_egress_deny.is_some() {
                        "public"
                    } else {
                        "offline"
                    };
                    row["network"] = json!(network);
                    row["enforcement"] = json!(p.enforcement());
                    row["destinations"] = json!(p.egress_https);
                    row["packages"] = json!(p.packages.keys().collect::<Vec<_>>());
                }
                if client.is_none() {
                    row["placement"] = json!(decisions);
                }
                profiles.push(row);
            }
            if client.is_some() {
                return Ok(json!(profiles));
            }
            let mut hosts = Vec::new();
            for h in &config.hosts {
                let drained = drained(db, &h.id)?;
                let quarantined = Store::quarantined_on(db, &h.id)?;
                let circuit_open = Self::circuit_open_on(db, &h.id, now)?;
                let reachable = crate::health::fresh_reachability(store, &h.id, now)?;
                hosts.push(json!({
                    "id": h.id, "architecture": h.architecture, "backend": h.backend,
                    "slots": h.slots, "cpus": h.cpus, "memory_mib": h.memory_mib, "disk_mib": h.disk_mib, "disk_budget_mib": h.disk_budget(),
                    "labels": h.labels, "taints": h.taints,
                    "used": usage(&leases,h), "drained": drained,
                    "quarantined": quarantined,
                    "drain_deadline": self.drain_deadline(&h.id)?,
                    "circuit_open": circuit_open,
                    "reachable": reachable,
                    "conditions": crate::conditions::host_conditions(reachable, drained, quarantined, circuit_open)
                }));
            }
            Ok(json!({"observed_at": now, "hosts": hosts, "profiles": profiles}))
        })
    }
}
