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
            && valid_capabilities(&self.capabilities)
    }

    pub(super) fn matches(&self, p: &Profile) -> bool {
        p.sandbox
            && p.egress_https.is_none()
            && p.public_egress_deny.is_none()
            && self.os.is_none_or(|os| p.os == os)
            && self.architecture.is_none_or(|a| p.architecture == a)
            && self.cpus.is_none_or(|n| p.cpus >= n)
            && self.memory_mib.is_none_or(|n| p.memory_mib >= n)
            && self.capabilities.iter().all(|c| p.capabilities.contains(c))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projected_load: Option<(u64, u64)>,
}

pub type Placement = BTreeMap<String, Candidate>;

#[derive(Default, Serialize)]
struct Usage {
    slots: u64,
    cpus: u64,
    memory_mib: u64,
    macos: u64,
}

fn usage(leases: &[Lease], host: &Host) -> Usage {
    let mut used = Usage::default();
    for l in leases
        .iter()
        .filter(|l| !l.terminal() && l.host.as_ref().is_some_and(|h| h.id == host.id))
    {
        used.slots += 1;
        used.cpus += u64::from(l.profile.cpus);
        used.memory_mib += u64::from(l.profile.memory_mib);
        used.macos += u64::from(l.profile.os == GuestOs::Macos);
    }
    used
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
) -> Result<(Option<&'a Host>, Placement)> {
    let mut best: Option<(&Host, (u64, u64))> = None;
    let mut decisions = Placement::new();
    for id in &p.hosts {
        let host = config.hosts.iter().find(|h| h.id == *id);
        let mut projected_load = None;
        let reason = if let Some(reason) = excluded.get(id) {
            *reason
        } else if let Some(h) = host {
            let used = usage(leases, h);
            let cpu = used.cpus + u64::from(p.cpus);
            let mem = used.memory_mib + u64::from(p.memory_mib);
            if !p.compatible_with(h) {
                "incompatible"
            } else if drained(db, id)? {
                "drained"
            } else if Store::circuit_open_on(db, id, now)? {
                "circuit_open"
            } else if Store::memory_blocked(db, h, p.memory_mib, now)? {
                "memory_backoff"
            } else if used.slots >= u64::from(h.slots) {
                "no_slots"
            } else if cpu > u64::from(h.cpus) {
                "insufficient_cpu"
            } else if mem > u64::from(h.memory_mib) {
                "insufficient_memory"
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
                .max_by(|a, b| reservation_cmp(*a, *b))
                .expect("three resource fractions");
                projected_load = Some(score);
                if best.is_none_or(|(current, other)| {
                    reservation_cmp(score, other)
                        .then_with(|| id.cmp(&current.id))
                        .is_lt()
                }) {
                    best = Some((h, score));
                }
                "eligible"
            }
        } else {
            "unknown_host"
        };
        decisions.insert(
            id.clone(),
            Candidate {
                reason: reason.into(),
                projected_load,
            },
        );
    }
    if let Some((h, _)) = best
        && let Some(candidate) = decisions.get_mut(&h.id)
    {
        candidate.reason = "selected".into();
    }
    Ok((best.map(|(h, _)| h), decisions))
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
        alternatives.sort_by_key(|p| (p.memory_mib, p.cpus, &p.id));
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
            && !Store::circuit_open_on(db, &host.id, now)?
        {
            return Ok(Some(l));
        }
    }
    Ok(None)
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
    let (best, decisions) = evaluate(db, config, leases, p, now, &BTreeMap::new())?;
    let status = if p.sandbox && warm(db, leases, p, now)?.is_some() {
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
                    "cpus": p.cpus, "memory_mib": p.memory_mib, "capabilities": p.capabilities,
                    "lifetime_secs": p.lifetime_secs, "renew_secs": p.renew_secs,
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
                hosts.push(json!({
                    "id": h.id, "architecture": h.architecture, "backend": h.backend,
                    "slots": h.slots, "cpus": h.cpus, "memory_mib": h.memory_mib,
                    "used": usage(&leases,h), "drained": drained(db,&h.id)?,
                    "circuit_open": Self::circuit_open_on(db,&h.id,now)?
                }));
            }
            Ok(json!({"observed_at": now, "hosts": hosts, "profiles": profiles}))
        })
    }
}
