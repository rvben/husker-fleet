//! Read-only capacity planning from saved reservations. A worker's budget
//! comes from each lease, so resizing it never rewrites older observations.
use crate::{
    config::{GuestOs, Host, Profile},
    health::{Timing, timing},
    store::Store,
};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::collections::BTreeMap;

pub fn window(value: &str) -> Result<i64, String> {
    let (number, unit) = if let Some(hours) = value.strip_suffix('h') {
        (hours, 3600)
    } else if let Some(days) = value.strip_suffix('d') {
        (days, 86400)
    } else {
        return Err("use hours or days, for example 24h or 7d".into());
    };
    number
        .parse::<i64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .filter(|s| (3600..=90 * 86400).contains(s))
        .ok_or_else(|| "choose a window between 1h and 90d".into())
}

#[derive(Default, Serialize, Clone, Copy)]
pub struct Wait {
    memory: u64,
    slots: u64,
    cpu: u64,
    macos_limit: u64,
    multiple: u64,
    unexplained: u64,
}

impl Wait {
    fn add(&mut self, other: Self) {
        self.memory += other.memory;
        self.slots += other.slots;
        self.cpu += other.cpu;
        self.macos_limit += other.macos_limit;
        self.multiple += other.multiple;
        self.unexplained += other.unexplained;
    }

    fn advice(&self) -> Option<&'static str> {
        [
            (self.memory, "Test a larger memory budget or stagger memory-heavy jobs."),
            (self.slots, "Check slot limits and physical headroom before adding concurrency."),
            (self.cpu, "Check vCPU requests or move compatible profiles to a less busy worker."),
            (self.macos_limit, "Consider another eligible Mac for concurrent macOS guests."),
            (self.multiple, "Several limits overlap. Check the full worker budget before tuning one limit."),
            (self.unexplained, "Check placement decisions, inventory health and queue priority before adding hardware."),
        ]
        .into_iter()
        .filter(|(secs, _)| *secs > 0)
        .max_by_key(|(secs, _)| *secs)
        .map(|(_, text)| text)
    }
}

#[derive(Default)]
struct Group {
    intervals: Vec<(i64, i64)>,
    samples: Vec<u64>,
    cpu_seconds: u64,
    memory_mib_seconds: u64,
    wait: Wait,
}

#[derive(Serialize)]
pub struct Row {
    pub name: String,
    pub busy_seconds: u64,
    pub slot_seconds: u64,
    pub cpu_seconds: u64,
    pub memory_mib_seconds: u64,
    pub queue: Option<Timing>,
    pub wait: Wait,
    pub recommendation: Option<&'static str>,
}

impl Group {
    fn finish(mut self, name: String) -> Row {
        self.intervals.sort_unstable();
        let mut busy_seconds = 0;
        let mut slot_seconds = 0;
        let mut last = 0;
        for (start, end) in self.intervals {
            slot_seconds += (end - start) as u64;
            if end > last {
                busy_seconds += (end - start.max(last)) as u64;
                last = end;
            }
        }
        Row {
            name,
            busy_seconds,
            slot_seconds,
            cpu_seconds: self.cpu_seconds,
            memory_mib_seconds: self.memory_mib_seconds,
            queue: (!self.samples.is_empty()).then(|| timing(self.samples)),
            wait: self.wait,
            recommendation: self.wait.advice(),
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Load {
    slots: i64,
    cpu: i64,
    memory: i64,
    macos: i64,
}

impl Load {
    fn change(&mut self, p: &Profile, d: i64) {
        self.slots += d;
        self.cpu += d * i64::from(p.cpus);
        self.memory += d * i64::from(p.memory_mib);
        self.macos += d * i64::from(p.os == GuestOs::Macos);
    }

    fn add(&mut self, x: Self) {
        self.slots += x.slots;
        self.cpu += x.cpu;
        self.memory += x.memory;
        self.macos += x.macos;
    }

    fn limits(self, p: &Profile, h: &Host, extra: u32) -> [bool; 4] {
        [
            self.memory + i64::from(p.memory_mib) > i64::from(h.memory_mib) + i64::from(extra),
            self.slots >= i64::from(h.slots),
            self.cpu + i64::from(p.cpus) > i64::from(h.cpus),
            p.os == GuestOs::Macos && self.macos >= 2,
        ]
    }
}

#[derive(Default)]
struct Segment {
    actual: Load,
    earlier: Load,
}

#[derive(Default)]
struct Timeline<'a> {
    segments: BTreeMap<i64, Segment>,
    demands: Vec<Demand<'a>>,
}

struct Demand<'a> {
    profile: &'a Profile,
    host: &'a Host,
    queued: i64,
    start: i64,
    sampled: bool,
}

#[derive(Serialize)]
pub struct Simulation {
    host: String,
    add_memory_mib: u32,
    earlier_reservations: usize,
    saved_seconds: u64,
    observed: Timing,
    estimated: Timing,
}

#[derive(Serialize)]
pub struct Report {
    pub since: i64,
    pub observed_at: i64,
    pub total: Row,
    pub hosts: Vec<Row>,
    pub profiles: Vec<Row>,
    pub architectures: Vec<Row>,
    pub pending: usize,
    pub unreserved: usize,
    pub incomplete: usize,
    pub simulation: Option<Simulation>,
}

fn rows(groups: BTreeMap<String, Group>) -> Vec<Row> {
    let mut result: Vec<_> = groups.into_iter().map(|(key, g)| g.finish(key)).collect();
    result.sort_by_key(|r| std::cmp::Reverse(r.queue.as_ref().map(|q| q.sum_seconds)));
    result
}

#[derive(Default)]
struct Groups {
    total: Group,
    hosts: BTreeMap<String, Group>,
    profiles: BTreeMap<String, Group>,
    architectures: BTreeMap<String, Group>,
}

impl Groups {
    fn groups(&mut self, p: &Profile, h: &Host) -> [&mut Group; 4] {
        let arch = match p.architecture {
            crate::config::Architecture::X64 => "x64",
            crate::config::Architecture::Arm64 => "arm64",
        };
        [
            &mut self.total,
            self.hosts.entry(h.id.clone()).or_default(),
            self.profiles.entry(p.id.clone()).or_default(),
            self.architectures.entry(arch.into()).or_default(),
        ]
    }
}

impl Timeline<'_> {
    fn measure(&mut self, groups: &mut Groups, extra: Option<u32>) -> Option<Simulation> {
        let mut load = Load::default();
        for segment in self.segments.values_mut() {
            load.add(segment.actual);
            segment.actual = load;
        }
        // Earlier reservations have first claim on the extra capacity.
        // Leave recorded finish times fixed, including cleanup. Only credit
        // contiguous memory-only blocking immediately before a reservation.
        self.demands.sort_by_key(|d| d.start);
        let mut baseline = Vec::new();
        let mut projected = Vec::new();
        let mut earlier = 0;
        let mut host = None;
        for &Demand {
            profile: p,
            host: h,
            queued,
            start,
            sampled,
        } in &self.demands
        {
            let mut end = start;
            let mut wait = Wait::default();
            let mut saved = 0;
            let mut extend = extra;
            for (&time, segment) in self.segments.range_mut(queued..start).rev() {
                let secs = (end - time) as u64;
                let limits = segment.actual.limits(p, h, 0);
                let memory_only = limits == [true, false, false, false];
                match limits {
                    [false, false, false, false] => wait.unexplained += secs,
                    [true, false, false, false] => wait.memory += secs,
                    [false, true, false, false] => wait.slots += secs,
                    [false, false, true, false] => wait.cpu += secs,
                    [false, false, false, true] => wait.macos_limit += secs,
                    _ => wait.multiple += secs,
                }
                let mut used = segment.actual;
                used.add(segment.earlier);
                if memory_only && extend.is_some_and(|m| used.limits(p, h, m) == [false; 4]) {
                    segment.earlier.change(p, 1);
                    saved += secs;
                } else {
                    extend = None;
                }
                end = time;
            }
            if !sampled {
                continue;
            }
            let delay = (start - queued) as u64;
            for group in groups.groups(p, h) {
                group.samples.push(delay);
                group.wait.add(wait);
            }
            if extra.is_some() {
                host = Some(&h.id);
                baseline.push(delay);
                projected.push(delay - saved);
                earlier += usize::from(saved > 0);
            }
        }
        let add_memory_mib = extra?;
        let host = host?.clone();
        let observed = timing(baseline);
        let estimated = timing(projected);
        Some(Simulation {
            host,
            add_memory_mib,
            earlier_reservations: earlier,
            saved_seconds: observed.sum_seconds - estimated.sum_seconds,
            observed,
            estimated,
        })
    }
}

#[derive(Debug)]
pub struct NoSamples;

impl std::fmt::Display for NoSamples {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no measured reservations for this worker in the selected window")
    }
}
impl std::error::Error for NoSamples {}

pub fn report(
    store: &Store,
    now: i64,
    seconds: i64,
    scenario: Option<(&str, u32)>,
) -> Result<Report> {
    ensure!(
        (3600..=90 * 86400).contains(&seconds) && now >= seconds,
        "invalid history window"
    );
    ensure!(
        scenario.is_none_or(|(id, extra)| !id.is_empty() && extra > 0),
        "a worker and positive memory increment in MiB are required"
    );
    let since = now - seconds;
    let leases = store.all()?;
    let mut groups = Groups::default();
    let mut timelines = BTreeMap::<&str, Timeline>::new();
    let (mut incomplete, mut pending, mut unreserved) = (0, 0, 0);
    for l in &leases {
        let p = &l.profile;
        let request = l.claimed_at.unwrap_or(l.enqueued_at);
        if l.terminal() && request < since && l.finished_at.is_some_and(|end| end <= since) {
            continue;
        }
        if request <= 0 || request > now {
            incomplete += 1;
            continue;
        }
        let demand = !l.key.starts_with("warm:");
        if l.reserved_at.is_none() && l.host.is_none() {
            if demand {
                if l.phase == "queued" && !l.cancelled {
                    pending += 1;
                } else if l.terminal() || l.cancelled {
                    unreserved += usize::from(request >= since);
                } else {
                    incomplete += 1;
                }
            }
            continue;
        }
        let (Some(h), Some(start)) = (&l.host, l.reserved_at) else {
            incomplete += 1;
            continue;
        };
        if start <= 0
            || start > now
            || start < l.enqueued_at
            || l.claimed_at.is_some_and(|c| c < start)
        {
            incomplete += 1;
            continue;
        }
        let end = if l.terminal() {
            l.finished_at
        } else {
            Some(now)
        };
        let line = timelines.entry(&h.id).or_default();
        if let Some(end) = end.filter(|&e| e >= start && e <= now && e >= request) {
            let begin = start.max(since);
            if end > begin {
                line.segments.entry(begin).or_default().actual.change(p, 1);
                line.segments.entry(end).or_default().actual.change(p, -1);
                let duration = (end - begin) as u64;
                for g in groups.groups(p, h) {
                    g.intervals.push((begin, end));
                    g.cpu_seconds += duration * u64::from(p.cpus);
                    g.memory_mib_seconds += duration * u64::from(p.memory_mib);
                }
            }
        } else {
            incomplete += 1;
            continue;
        }
        // Older waiters compete for extra capacity, but only requests made
        // inside the window contribute to queue statistics or savings.
        let sampled = request >= since;
        let replay = scenario.is_some_and(|(id, _)| id == h.id && start > since);
        if demand && (sampled || replay) {
            // A warm claim is immediately reserved for the client. Standby
            // occupancy still starts at the original reservation above.
            let queued = request.max(since);
            line.segments.entry(queued).or_default();
            line.demands.push(Demand {
                profile: p,
                host: h,
                queued,
                start: l.claimed_at.unwrap_or(start),
                sampled,
            });
        }
    }
    let mut simulation = None;
    for (id, mut line) in timelines {
        let extra = scenario.filter(|(target, _)| *target == id).map(|(_, m)| m);
        if let Some(result) = line.measure(&mut groups, extra) {
            simulation = Some(result);
        }
    }
    ensure!(scenario.is_none() || simulation.is_some(), NoSamples);
    Ok(Report {
        since,
        observed_at: now,
        total: groups.total.finish("fleet".into()),
        hosts: rows(groups.hosts),
        profiles: rows(groups.profiles),
        architectures: rows(groups.architectures),
        pending,
        unreserved,
        incomplete,
        simulation,
    })
}
