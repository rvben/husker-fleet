use crate::{
    config::Config,
    ports::{
        Backend, FailureKind, ImageCall, ImageCheckUnfinished, ImageCreateFailure, ProviderFailure,
        RemoteFailure, Session, Unprovisioned, Vm,
    },
    store::{JobResult, Lease, Store, Work},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    num::NonZeroU32,
    time::Duration,
};

/// Peak admitted client demand in any minute of the last fifteen minutes.
/// Count a claimed standby at claim time. Replenishment cannot feed itself.
pub(crate) fn warm_target(p: &crate::config::Profile, leases: &[Lease], now: i64) -> usize {
    let cap = p.warm_pool as usize;
    if !p.adaptive_warm_pool {
        return cap;
    }
    let mut times: Vec<_> = leases
        .iter()
        .filter(|l| {
            (l.client.is_some() || l.claimed_at.is_some())
                && l.reserved_at.is_some_and(|t| t > 0 && t <= now)
                && l.profile.guest_spec_matches(p)
        })
        .map(|l| l.claimed_at.unwrap_or(l.enqueued_at))
        .filter(|&t| t > 0 && t > now.saturating_sub(900) && t <= now)
        .collect();
    times.sort_unstable();
    let (mut start, mut peak) = (0, 0);
    for (i, &time) in times.iter().enumerate() {
        while time - times[start] >= 60 {
            start += 1;
        }
        peak = peak.max(i + 1 - start);
        if peak >= cap {
            return cap;
        }
    }
    peak
}

/// Whether the controller should tick again before its interval has passed,
/// so a sandbox or direct job does not wait out an idle interval at each step.
/// `before` and `settled` are the standalone work around the last tick,
/// `current` is that work now, `waited` the time since the tick.
pub fn tick_due(before: &Work, settled: &Work, current: &Work, waited: Duration) -> bool {
    // A client queued or released something since the tick.
    if current != settled {
        return true;
    }
    // The tick moved a lease on, or a guest is being created or booted: the
    // next step is due within seconds. The pause bounds the request rate
    // towards the hosts when a lease keeps changing without getting anywhere.
    let moving = before != settled
        || current.iter().any(|(_, phase, _)| {
            matches!(
                phase.as_str(),
                "reserved" | "creating" | "booted" | "starting"
            )
        });
    moving && waited >= Duration::from_millis(500)
}

#[derive(Default, Clone, Copy)]
struct HostUsage {
    slots: usize,
    cpus: u64,
    mem: u64,
    macos: usize,
}

impl HostUsage {
    fn add(&mut self, p: &crate::config::Profile) {
        self.slots += 1;
        self.cpus += u64::from(p.cpus);
        self.mem += u64::from(p.memory_mib);
        if p.os == crate::config::GuestOs::Macos {
            self.macos += 1;
        }
    }
    fn remove(&mut self, p: &crate::config::Profile) {
        self.slots = self.slots.saturating_sub(1);
        self.cpus = self.cpus.saturating_sub(u64::from(p.cpus));
        self.mem = self.mem.saturating_sub(u64::from(p.memory_mib));
        if p.os == crate::config::GuestOs::Macos {
            self.macos = self.macos.saturating_sub(1);
        }
    }
    fn fits(&self, h: &crate::config::Host, p: &crate::config::Profile) -> bool {
        self.slots < h.slots as usize
            && self.cpus + u64::from(p.cpus) <= u64::from(h.cpus)
            && self.mem + u64::from(p.memory_mib) <= u64::from(h.memory_mib)
            && (p.os != crate::config::GuestOs::Macos || self.macos < 2)
    }
}

type PreemptPlan<'a> = (
    &'a crate::config::Host,
    Vec<&'a Lease>,
    HostUsage,
    (usize, i64, String, String),
);

/// One controller owns this ledger; the CLI holds an OS lock for its entire lifetime.
/// Each non-idempotent external operation has a durable intent before it runs.
pub struct Controller<B> {
    pub store: Store,
    pub backend: B,
}

impl<B: Backend> Controller<B> {
    /// The caller must establish that delayed requests cannot still land. Fresh
    /// absence alone cannot establish that fact for a relative-expiry create.
    pub async fn resolve_ambiguity(&mut self, id: &str, now: i64) -> Result<()> {
        let mut lease = self
            .store
            .all()?
            .into_iter()
            .find(|l| l.id == id)
            .ok_or_else(|| anyhow::anyhow!("unknown lease"))?;
        ensure!(
            lease.phase == "cleaning" && (lease.create_uncertain || lease.registration_uncertain),
            "lease has no unresolved ambiguous operation"
        );
        ensure!(
            lease.deadline.is_some_and(|d| now >= d + 120),
            "wait until the lease deadline plus 120 seconds before resolution"
        );
        let host = lease
            .host
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing host"))?;
        ensure!(self.backend.vm(&lease).await?.is_none(), "VM still exists");
        ensure!(
            !self
                .backend
                .inventory(host)
                .await?
                .iter()
                .any(|v| v.name == lease.name || v.owner.as_deref() == Some(&lease.owner)),
            "VM still present in host inventory"
        );
        if !lease.profile.standalone() {
            ensure!(
                !self
                    .backend
                    .runners(&lease)
                    .await?
                    .iter()
                    .any(|r| r.name == lease.name),
                "runner still registered"
            );
        }
        if let Some(id) = lease.runner_id {
            ensure!(
                self.backend.runner(&lease, id).await?.is_none(),
                "runner ID still registered"
            );
        }
        self.store.observation(&format!("resolution:{}", lease.id), &serde_json::json!({"resolved_at":now,"remote_requests_settled":true,"create_uncertain":lease.create_uncertain,"registration_uncertain":lease.registration_uncertain}))?;
        lease.create_uncertain = false;
        lease.registration_uncertain = false;
        lease.phase = "finished".into();
        lease.issue = None;
        lease.outcome = Some("operator_resolved".into());
        self.store.save(&lease)
    }

    pub async fn tick(&mut self, config: &Config, now: i64) -> Result<()> {
        self.tick_with_admissions(config, now, true).await
    }

    pub async fn tick_with_admissions(
        &mut self,
        config: &Config,
        now: i64,
        admit: bool,
    ) -> Result<()> {
        self.reconcile(config, now, admit, &BTreeMap::new()).await
    }

    pub async fn reconcile(
        &mut self,
        config: &Config,
        now: i64,
        admit: bool,
        boot_timeouts: &BTreeMap<String, NonZeroU32>,
    ) -> Result<()> {
        let started = std::time::Instant::now();
        config.validate()?;
        self.store.check_host_origins(config)?;
        self.probe_quarantined_hosts(config, now).await?;
        let unfinished: Vec<String> = self
            .store
            .all()?
            .into_iter()
            .filter(|l| !l.terminal())
            .map(|l| l.id)
            .collect();
        for id in unfinished {
            let mut current = now + started.elapsed().as_secs() as i64;
            // Read each lease when its turn comes: an earlier lease's host
            // calls take time, and a client may have renewed or released this
            // one meanwhile.
            let Some(mut l) = self.store.lease(&id)? else {
                continue;
            };
            if l.terminal() {
                continue;
            }
            if !l.cancelled
                && let Some(host) = &l.host
                && self.store.drained(&host.id)?
                && self
                    .store
                    .drain_deadline(&host.id)?
                    .is_some_and(|deadline| current >= deadline)
            {
                let _ = self.store.stop_with_reason(&l.id, "drained")?;
                l.cancelled = true;
                l.stop_reason = Some("drained".into());
            }
            if l.key.starts_with("auto:")
                && matches!(l.phase.as_str(), "queued" | "reserved")
                && l.demand_valid_until.is_none_or(|until| current >= until)
            {
                self.store.cancel(&l.id)?;
                l.cancelled = true;
            }
            if let Some(ending) = self.store.end_if_due(&l.id, current)? {
                l = ending;
            }
            if l.image_started_at.is_some()
                && l.profile.image.is_some()
                && (l.phase != "reserved" || l.cancelled)
                && !l
                    .failure
                    .as_deref()
                    .is_some_and(|failure| failure.starts_with("image_"))
            {
                self.clear_image_observation(&l);
            }
            if l.needs_demand_revalidation(current) {
                // Discovery may have observed this job before another runner
                // claimed it. Never carry that snapshot through a slot wait.
                l.reserved_at.get_or_insert(current);
                l.issue = Some("demand_revalidation_pending".into());
                self.store.save(&l)?;
                continue;
            }
            if !admit && l.phase == "reserved" {
                continue;
            }
            if l.phase == "reserved" && l.profile.image.is_some() {
                if !self.advance_image(&mut l, current).await? {
                    continue;
                }
                // VM lifetime starts immediately before create, not before ensure.
                current = now + started.elapsed().as_secs() as i64;
            }
            let phase_before = l.phase.clone();
            let boot_timeout = l
                .host
                .as_ref()
                .and_then(|host| boot_timeouts.get(&host.id))
                .copied();
            if let Err(error) = self.step(&mut l, current, boot_timeout).await {
                // Detailed remote responses can contain secrets. Only bounded local codes enter state.
                l.issue = Some(
                    match l.phase.as_str() {
                        "running" => "observation_unavailable",
                        "cleaning" => "cleanup_pending",
                        _ => "provisioning_failed",
                    }
                    .into(),
                );
                if !matches!(l.phase.as_str(), "running" | "cleaning") {
                    let unprovisioned = error.downcast_ref::<Unprovisioned>().copied();
                    let remote_kind = error.downcast_ref::<RemoteFailure>().map(|f| f.0);
                    let is_provider_error = error.downcast_ref::<ProviderFailure>().is_some();
                    l.failure = Some(
                        match unprovisioned {
                            Some(Unprovisioned::ImageCheck) => "image_check_failed",
                            Some(Unprovisioned::EgressCheck) => "egress_unverified",
                            Some(Unprovisioned::BootTimeout) => "boot_timed_out",
                            None => "provisioning_failed",
                        }
                        .into(),
                    );
                    l.outcome = Some("failed".into());
                    l.failed_at = Some(current);
                    l.phase = "cleaning".into();
                    // Only count host-attributable VM-creation / daemon transport
                    // failures toward the host circuit breaker; profile image
                    // errors, slow guest boots, 4xx rejections, and CI provider
                    // (GitHub/Gitea) errors must never quarantine a healthy host.
                    let is_host_vm_phase =
                        matches!(phase_before.as_str(), "reserved" | "creating" | "booted");
                    let is_host_failure = unprovisioned.is_none()
                        && !is_provider_error
                        && !matches!(
                            remote_kind,
                            Some(FailureKind::Rejected | FailureKind::HostMemoryPressure)
                        )
                        && (phase_before != "booted"
                            || matches!(
                                remote_kind,
                                Some(FailureKind::NotSent | FailureKind::Ambiguous)
                            ));
                    if is_host_vm_phase
                        && is_host_failure
                        && let Some(host) = &l.host
                    {
                        let _ = self.store.record_host_failure(&host.id, current);
                    }
                }
            }
            self.store.save(&l)?;
        }
        if admit {
            self.reconcile_warm_pools(config, now + started.elapsed().as_secs() as i64)?;
        }
        // Refuse to allocate over foreign/forgotten fleet VMs after a ledger fork/restore.
        // This is a single-controller guard, not distributed leader election.
        let leases = self.store.all()?;
        if admit && leases.iter().any(|l| l.phase == "queued" && !l.cancelled) {
            let mut eligible = config.clone();
            eligible.hosts.clear();
            let mut excluded = BTreeMap::new();
            for host in &config.hosts {
                let known: Vec<_> = leases
                    .iter()
                    .filter(|l| !l.terminal() && l.host.as_ref().is_some_and(|h| h.id == host.id))
                    .map(|l| &l.owner)
                    .collect();
                let issue = match self.backend.inventory(host).await {
                    Err(_) => Some("host_inventory_unavailable"),
                    Ok(vms)
                        if vms.iter().any(|v| {
                            v.owner.as_ref().is_some_and(|o| {
                                o.starts_with("runner-fleet/") && !known.contains(&o)
                            })
                        }) =>
                    {
                        Some("untracked_fleet_vm")
                    }
                    Ok(_) => None,
                };
                if let Some(issue) = issue {
                    excluded.insert(host.id.clone(), issue);
                    for row in leases
                        .iter()
                        .filter(|l| l.phase == "queued" && l.profile.hosts.contains(&host.id))
                    {
                        let mut row = row.clone();
                        row.issue = Some(issue.into());
                        self.store.save(&row)?;
                    }
                } else {
                    eligible.hosts.push(host.clone());
                }
            }
            let admit_now = now + started.elapsed().as_secs() as i64;
            self.store
                .admit_with_exclusions(config, admit_now, &excluded)?;
            self.preempt_warm_for_demand(&eligible, admit_now)?;
            self.preempt_sandboxes_for_demand(&eligible, admit_now)?;
        }
        Ok(())
    }

    /// Probe hosts quarantined long enough according to inventory policy and
    /// clear quarantine/circuit state when the worker answers. Never lifts an
    /// operator drain.
    async fn probe_quarantined_hosts(&mut self, config: &Config, now: i64) -> Result<()> {
        let Some(cooldown) = config.auto_resume_quarantined_secs else {
            return Ok(());
        };
        let cooldown = i64::try_from(cooldown)?;
        for host in &config.hosts {
            if !self.store.quarantined(&host.id)? {
                continue;
            }
            let since = self.store.quarantine_since(&host.id)?.unwrap_or(now);
            if now < since.saturating_add(cooldown) {
                continue;
            }
            if self.backend.inventory(host).await.is_ok() {
                self.store.clear_quarantine(&host.id)?;
                self.store.clear_host_circuit(&host.id)?;
            }
        }
        Ok(())
    }

    fn requeue_for_memory(lease: &mut Lease) {
        lease.phase = "queued".into();
        lease.host = None;
        lease.reserved_at = None;
        lease.placement.clear();
        lease.deadline = None;
        lease.create_uncertain = false;
        lease.issue = Some("worker_memory_pressure".into());
    }

    /// Keep up to `profile.warm_pool` matching standby guests ready for
    /// instant leasing, rotate stale or guest-drifted warm VMs, back off after
    /// consecutive warm provisioning failures, and avoid blocking unrelated
    /// warm pools when another host is drained.
    fn reconcile_warm_pools(&mut self, config: &Config, now: i64) -> Result<()> {
        let leases = self.store.all()?;

        // Cancel warm leases that belong to removed profiles, guest-drifted
        // profiles, lowered targets, drained/circuit-open hosts, or running
        // warm VMs below the claimable remaining-lifetime threshold. Never mark
        // a still-booting VM as stale.
        for lease in &leases {
            if lease.terminal()
                || lease.cancelled
                || !lease.key.starts_with("warm:")
                || lease.client.is_some()
            {
                continue;
            }
            let current = config.profiles.iter().find(|p| p.id == lease.profile.id);
            let drifted_or_removed =
                current.is_none_or(|p| p.warm_pool == 0 || !lease.profile.guest_spec_matches(p));
            let host_unhealthy = match &lease.host {
                Some(h) => {
                    self.store.drained(&h.id)?
                        || self.store.quarantined(&h.id)?
                        || self.store.host_circuit_open(&h.id, now)?
                }
                None => false,
            };
            let min_rem = Store::warm_min_remaining(&lease.profile);
            let stale = lease.phase == "running"
                && lease
                    .deadline
                    .is_some_and(|d| d < now.saturating_add(min_rem));
            let real_volume_demand = lease.profile.cache_volume.as_deref().is_some_and(|volume| {
                leases.iter().any(|other| {
                    other.phase == "queued"
                        && !other.cancelled
                        && !other.key.starts_with("warm:")
                        && other.profile.cache_volume.as_deref() == Some(volume)
                })
            });
            if drifted_or_removed || host_unhealthy || stale || real_volume_demand {
                let _ = self.store.cancel_unclaimed_warm(&lease.id);
            }
        }

        // Re-read after cancellations so counts reflect only live matching warm VMs.
        let leases = self.store.all()?;
        for profile in config.profiles.iter().filter(|p| p.warm_pool > 0) {
            // Pause warm replenishment for THIS profile only if real queued
            // work targets an overlapping healthy (non-drained, non-circuit) host.
            let mut overlapping_demand = false;
            for l in leases
                .iter()
                .filter(|l| l.phase == "queued" && !l.cancelled && !l.key.starts_with("warm:"))
            {
                let choices = std::iter::once(&l.profile).chain(l.alternatives(config));
                for h_id in choices.flat_map(|p| &p.hosts) {
                    if profile.hosts.contains(h_id)
                        && !self.store.drained(h_id)?
                        && !self.store.host_circuit_open(h_id, now)?
                    {
                        overlapping_demand = true;
                        break;
                    }
                }
                if overlapping_demand {
                    break;
                }
            }
            if overlapping_demand {
                continue;
            }
            // Exponential backoff if recent warm attempts for this exact guest
            // spec failed OR became ready already past the claimable lifetime
            // floor (slow boot > half lifetime). Resets immediately on any
            // claimable warm VM (whether still unclaimed OR already claimed by
            // a client) or on a guest-spec change.
            let min_rem = Store::warm_min_remaining(profile);
            let mut consecutive_failures = 0u32;
            let mut last_failed_at: Option<i64> = None;
            for lease in leases.iter().rev() {
                let is_warm_origin = lease.key.starts_with("warm:") || lease.claimed_at.is_some();
                if !is_warm_origin || lease.profile.id != profile.id {
                    continue;
                }
                if !lease.profile.guest_spec_matches(profile) {
                    break;
                }
                let became_ready_already_stale = lease.running_since.is_some_and(|ready| {
                    lease
                        .deadline
                        .is_some_and(|d| d < ready.saturating_add(min_rem))
                });
                let warm_crashed_unclaimed = lease.claimed_at.is_none()
                    && matches!(
                        lease.outcome.as_deref(),
                        Some(
                            "failed"
                                | "sandbox_vm_stopped"
                                | "job_vm_stopped"
                                | "runner_failed"
                                | "vm_disappeared"
                                | "sandbox_vm_replaced"
                        )
                    );
                let is_warm_failure = lease.outcome.as_deref() == Some("failed")
                    || became_ready_already_stale
                    || warm_crashed_unclaimed;
                if lease.running_since.is_some() && !is_warm_failure {
                    break;
                }
                if is_warm_failure {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    if last_failed_at.is_none() {
                        last_failed_at = lease
                            .failed_at
                            .or(lease.running_since)
                            .or(lease.finished_at);
                    }
                }
            }
            if consecutive_failures > 0
                && let Some(failed_at) = last_failed_at
            {
                let shift = (consecutive_failures - 1).min(5);
                let backoff = (30i64.saturating_mul(1i64 << shift)).min(600);
                if now < failed_at.saturating_add(backoff) {
                    continue;
                }
            }

            let mut matching_warm: Vec<&Lease> = Vec::new();
            for l in &leases {
                if l.terminal()
                    || l.cancelled
                    || l.phase == "cleaning"
                    || l.client.is_some()
                    || !l.key.starts_with("warm:")
                    || !l.profile.guest_spec_matches(profile)
                {
                    continue;
                }
                if let Some(h) = &l.host
                    && (self.store.drained(&h.id)?
                        || self.store.quarantined(&h.id)?
                        || self.store.host_circuit_open(&h.id, now)?)
                {
                    continue;
                }
                if l.phase == "running"
                    && l.deadline.is_some_and(|d| d < now.saturating_add(min_rem))
                {
                    continue;
                }
                matching_warm.push(l);
            }
            let target = warm_target(profile, &leases, now);
            if matching_warm.len() < target {
                for _ in matching_warm.len()..target {
                    self.store.enqueue_warm(profile)?;
                }
            } else if matching_warm.len() > target {
                for excess in matching_warm.iter().skip(target) {
                    let _ = self.store.cancel_unclaimed_warm(&excess.id);
                }
            }
        }
        Ok(())
    }

    /// If any real (non-warm) lease remained queued after `admit`, preempt the
    /// smallest set of unclaimed idle warm VMs on a healthy eligible host that
    /// allows the blocked workload to fit (slots, CPUs, memory, macOS cap),
    /// ordering queued demand by `admit`'s priority and fair-share key,
    /// respecting memory-refusal blocks and non-stuck in-flight cleanups, and
    /// never cancelling anything if no set of warm VMs can make the demand fit.
    fn preempt_warm_for_demand(&mut self, eligible: &Config, now: i64) -> Result<()> {
        let leases = self.store.all()?;
        let mut remaining: Vec<usize> = (0..leases.len())
            .filter(|&i| {
                leases[i].phase == "queued"
                    && !leases[i].cancelled
                    && !leases[i].key.starts_with("warm:")
            })
            .collect();
        if remaining.is_empty() {
            return Ok(());
        }
        let mut active_by_owner: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for lease in &leases {
            if !lease.terminal() && lease.phase != "queued" {
                *active_by_owner
                    .entry(Store::queue_owner_key(lease).to_owned())
                    .or_default() += 1;
            }
        }
        // Track per-host resources that will remain held AFTER healthy in-flight
        // warm cleanups finish (excluding stuck/uncertain/overdue cleanups).
        // Also track a virtual reservation for already-accounted blocked demand
        // so two queued jobs don't double-count the same freeing slot.
        #[derive(Default, Clone, Copy)]
        struct Usage {
            slots: usize,
            cpus: u64,
            mem: u64,
            macos: usize,
        }
        impl Usage {
            fn add_profile(&mut self, p: &crate::config::Profile) {
                self.slots += 1;
                self.cpus += u64::from(p.cpus);
                self.mem += u64::from(p.memory_mib);
                if p.os == crate::config::GuestOs::Macos {
                    self.macos += 1;
                }
            }
            fn sub_profile(&mut self, p: &crate::config::Profile) {
                self.slots = self.slots.saturating_sub(1);
                self.cpus = self.cpus.saturating_sub(u64::from(p.cpus));
                self.mem = self.mem.saturating_sub(u64::from(p.memory_mib));
                if p.os == crate::config::GuestOs::Macos {
                    self.macos = self.macos.saturating_sub(1);
                }
            }
        }
        let mut projected: std::collections::HashMap<&str, Usage> =
            std::collections::HashMap::new();
        for l in &leases {
            if l.terminal() {
                continue;
            }
            let Some(h) = &l.host else {
                continue;
            };
            // A healthy cancelling/cleaning warm VM is about to free its resources.
            // Only treat a lease as stuck if it has uncertain state OR has actually
            // been sitting in `cleaning` for over 60 seconds (not a long-running
            // warm VM that was just cancelled a moment ago).
            let stuck_cleanup = l.create_uncertain
                || l.registration_uncertain
                || (l.phase == "cleaning"
                    && l.phase_changed_at
                        .is_some_and(|changed| now.saturating_sub(changed) > 60));
            let healthy_freeing_warm = l.key.starts_with("warm:")
                && l.client.is_none()
                && (l.cancelled || l.phase == "cleaning")
                && !stuck_cleanup;
            if healthy_freeing_warm {
                continue;
            }
            projected
                .entry(h.id.as_str())
                .or_default()
                .add_profile(&l.profile);
        }

        let fits = |host: &crate::config::Host, u: Usage, p: &crate::config::Profile| -> bool {
            u.slots < host.slots as usize
                && u.cpus + u64::from(p.cpus) <= u64::from(host.cpus)
                && u.mem + u64::from(p.memory_mib) <= u64::from(host.memory_mib)
                && (p.os != crate::config::GuestOs::Macos || u.macos < 2)
        };

        let mut preempted_ids = std::collections::HashSet::new();
        while !remaining.is_empty() {
            // Plan cleanup in saved queue order. Admission rechecks capacity
            // and applies an alternative profile's priority before reserving.
            remaining.sort_by_key(|&i| {
                let l = &leases[i];
                let owner_active = active_by_owner
                    .get(Store::queue_owner_key(l))
                    .copied()
                    .unwrap_or(0);
                (std::cmp::Reverse(l.profile.priority), owner_active, i)
            });
            let demand = &leases[remaining.remove(0)];
            let owner = Store::queue_owner_key(demand);
            if eligible.owner_limits.get(owner).is_some_and(|limit| {
                active_by_owner.get(owner).copied().unwrap_or(0) >= limit.max_active as usize
            }) {
                continue;
            }

            let mut eligible_hosts = Vec::new();
            for p in std::iter::once(&demand.profile).chain(demand.alternatives(eligible)) {
                for h in &eligible.hosts {
                    if p.hosts.contains(&h.id)
                        && p.compatible_with(h)
                        && h.labels_match(&p.host_selector)
                        && h.taints_tolerated(p)
                        && !self.store.drained(&h.id)?
                        && !self.store.quarantined(&h.id)?
                        && !self.store.host_circuit_open(&h.id, now)?
                        && !self.store.worker_memory_blocked(h, p.memory_mib, now)?
                        && !crate::store::placement::cache_volume_busy(&leases, &h.id, p)
                    {
                        eligible_hosts.push((h, p));
                    }
                }
            }
            if eligible_hosts.is_empty() {
                continue;
            }
            // If an eligible host will ALREADY fit `demand` once its in-flight
            // cleanups finish, reserve that projected capacity and do not kill more VMs.
            if let Some((host, profile)) = eligible_hosts.iter().find(|(h, profile)| {
                let u = projected.get(h.id.as_str()).copied().unwrap_or_default();
                fits(h, u, profile)
            }) {
                projected
                    .entry(host.id.as_str())
                    .or_default()
                    .add_profile(profile);
                *active_by_owner
                    .entry(Store::queue_owner_key(demand).to_owned())
                    .or_default() += 1;
                continue;
            }

            // Otherwise, find the eligible host where cancelling the smallest
            // set of idle warm VMs makes `demand` fit cleanly. Try deficit-weighted,
            // memory-first, and CPU-first orderings, pruning any redundant victims.
            let mut best_plan: Option<(&crate::config::Host, Vec<&Lease>, Usage)> = None;
            for (host, profile) in eligible_hosts {
                let u_base = projected.get(host.id.as_str()).copied().unwrap_or_default();
                let base_candidates: Vec<&Lease> = leases
                    .iter()
                    .filter(|l| {
                        !l.terminal()
                            && !l.cancelled
                            && l.phase != "cleaning"
                            && l.client.is_none()
                            && l.key.starts_with("warm:")
                            && !preempted_ids.contains(&l.id)
                            && l.host.as_ref().is_some_and(|vh| vh.id == host.id)
                    })
                    .collect();
                if base_candidates.is_empty() {
                    continue;
                }
                let need_slots = (u_base.slots + 1).saturating_sub(host.slots as usize);
                let need_cpus =
                    (u_base.cpus + u64::from(profile.cpus)).saturating_sub(u64::from(host.cpus));
                let need_mem = (u_base.mem + u64::from(profile.memory_mib))
                    .saturating_sub(u64::from(host.memory_mib));
                let need_macos = if profile.os == crate::config::GuestOs::Macos {
                    (u_base.macos + 1).saturating_sub(2)
                } else {
                    0
                };

                for strategy in 0..3 {
                    let mut candidates = base_candidates.clone();
                    match strategy {
                        0 => {
                            // Deficit-weighted score: prioritize VMs that relieve the active bottleneck(s).
                            candidates.sort_by_key(|l| {
                                let mut score = 0u64;
                                if need_slots > 0 {
                                    score += 1000;
                                }
                                if let Some(part) = (u64::from(l.profile.cpus).min(need_cpus)
                                    * 1000)
                                    .checked_div(need_cpus)
                                {
                                    score += part;
                                }
                                if let Some(part) = (u64::from(l.profile.memory_mib).min(need_mem)
                                    * 1000)
                                    .checked_div(need_mem)
                                {
                                    score += part;
                                }
                                if need_macos > 0 && l.profile.os == crate::config::GuestOs::Macos {
                                    score += 1000;
                                }
                                (
                                    std::cmp::Reverse(score),
                                    std::cmp::Reverse(l.profile.memory_mib),
                                    std::cmp::Reverse(l.profile.cpus),
                                )
                            });
                        }
                        1 => {
                            candidates.sort_by_key(|l| {
                                (
                                    std::cmp::Reverse(l.profile.memory_mib),
                                    std::cmp::Reverse(l.profile.cpus),
                                )
                            });
                        }
                        _ => {
                            candidates.sort_by_key(|l| {
                                (
                                    std::cmp::Reverse(l.profile.cpus),
                                    std::cmp::Reverse(l.profile.memory_mib),
                                )
                            });
                        }
                    }

                    let mut u = u_base;
                    let mut chosen: Vec<&Lease> = Vec::new();
                    for cand in candidates {
                        chosen.push(cand);
                        u.sub_profile(&cand.profile);
                        if fits(host, u, profile) {
                            // Prune any redundant victim whose resources aren't actually needed.
                            let mut idx = 0;
                            while idx < chosen.len() {
                                let mut trial = u;
                                trial.add_profile(&chosen[idx].profile);
                                if fits(host, trial, profile) {
                                    chosen.remove(idx);
                                    u = trial;
                                } else {
                                    idx += 1;
                                }
                            }
                            let replace = best_plan
                                .as_ref()
                                .is_none_or(|(_, prev, _)| chosen.len() < prev.len());
                            if replace {
                                u.add_profile(profile);
                                best_plan = Some((host, chosen, u));
                            }
                            break;
                        }
                    }
                }
            }

            if let Some((host, victims, u_after)) = best_plan {
                let mut all_cancelled = true;
                for victim in &victims {
                    if self.store.cancel_unclaimed_warm(&victim.id)? {
                        preempted_ids.insert(victim.id.clone());
                    } else {
                        all_cancelled = false;
                    }
                }
                if all_cancelled {
                    projected.insert(host.id.as_str(), u_after);
                    *active_by_owner
                        .entry(Store::queue_owner_key(demand).to_owned())
                        .or_default() += 1;
                }
            }
        }
        Ok(())
    }

    fn fail_image(lease: &mut Lease, failure: &str, now: i64) {
        lease.outcome = Some("failed".into());
        lease.failure = Some(failure.into());
        lease.failed_at = Some(now);
        lease.phase = "cleaning".into();
        lease.issue = Some("provisioning_failed".into());
        lease.image_retry_at = None;
        lease.image_polling = false;
        lease.image_retry_requested = false;
    }

    fn observe_image(&self, lease: &Lease, state: &str, code: Option<&str>, now: i64) {
        self.observe_image_with_started(lease, state, code, now, lease.image_started_at);
    }

    fn observe_image_with_started(
        &self,
        lease: &Lease,
        state: &str,
        code: Option<&str>,
        now: i64,
        started_at: Option<i64>,
    ) {
        let (Some(host), Some(digest)) = (lease.host.as_ref(), lease.profile.image_digest()) else {
            return;
        };
        let value = serde_json::json!({
            "lease": lease.id,
            "host": host.id,
            "profile": lease.profile.id,
            "digest": digest,
            "trust_policy": lease.profile.image_trust,
            "state": state,
            "code": code,
            "started_at": started_at,
            "observed_at": now,
        });
        let _ = self
            .store
            .observation(&format!("image:{}:{}", host.id, lease.profile.id), &value);
    }

    fn clear_image_observation(&self, lease: &Lease) {
        let (Some(host), Some(_)) = (lease.host.as_ref(), lease.profile.image_digest()) else {
            return;
        };
        let key = format!("image:{}:{}", host.id, lease.profile.id);
        let Ok(Some(observation)) = self.store.observation_value(&key) else {
            return;
        };
        if observation["lease"].as_str() != Some(lease.id.as_str())
            || observation["state"].as_str() == Some("present")
        {
            return;
        }
        let _ = self.store.clear_observation(&key);
    }

    /// Ensure a profile image is present and policy-verified before creating its
    /// VM. Returns true when the lease may proceed to VM creation in this tick.
    async fn advance_image(&mut self, lease: &mut Lease, now: i64) -> Result<bool> {
        let Some(host) = lease.host.clone() else {
            Self::fail_image(lease, "image_unavailable", now);
            self.observe_image(lease, "failed", Some("image_unavailable"), now);
            self.store.save(lease)?;
            return Ok(false);
        };
        if lease.profile.image_digest().is_none() {
            return Ok(true);
        }
        if let Some(started) = lease.image_started_at
            && now.saturating_sub(started) > i64::from(lease.profile.image_timeout_secs())
        {
            Self::fail_image(lease, "image_pull_timed_out", now);
            self.observe_image(lease, "failed", Some("image_pull_timed_out"), now);
            self.store.save(lease)?;
            return Ok(false);
        }
        if let Some(retry_at) = lease.image_retry_at {
            if now < retry_at {
                return Ok(false);
            }
            lease.image_retry_at = None;
        }
        let polling_call = lease.image_polling;
        let retry_requested = lease.image_retry_requested;
        lease.image_retry_requested = false;
        let call = if polling_call {
            self.backend.image_status(lease).await
        } else {
            self.backend.image_ensure(lease, retry_requested).await
        };
        match call {
            ImageCall::Verified => {
                let started_at = lease.image_started_at;
                if let Some(started) = started_at {
                    lease.image_pull_seconds = Some(now.saturating_sub(started).max(0) as u64);
                }
                lease.image_started_at = None;
                lease.image_retry_at = None;
                lease.image_retries = 0;
                lease.image_missing_polls = 0;
                lease.image_polling = false;
                lease.image_retry_requested = false;
                lease.issue = None;
                self.observe_image_with_started(lease, "present", None, now, started_at);
                self.store.save(lease)?;
                Ok(true)
            }
            ImageCall::Pending => {
                lease.image_started_at.get_or_insert(now);
                lease.issue = Some("image_pulling".into());
                lease.image_polling = true;
                lease.image_retry_at = Some(now.saturating_add(1));
                if polling_call {
                    lease.image_missing_polls = 0;
                }
                self.observe_image(lease, "pulling", None, now);
                self.store.save(lease)?;
                Ok(false)
            }
            ImageCall::Reensure => {
                lease.image_started_at.get_or_insert(now);
                lease.issue = Some("image_pulling".into());
                lease.image_polling = false;
                lease.image_retry_requested = false;
                lease.image_retry_at = Some(now.saturating_add(1));
                lease.image_missing_polls = 0;
                self.observe_image(lease, "pulling", None, now);
                self.store.save(lease)?;
                Ok(false)
            }
            ImageCall::MissingRecord => {
                lease.image_started_at.get_or_insert(now);
                lease.image_missing_polls = lease.image_missing_polls.saturating_add(1);
                if lease.image_missing_polls >= 2 {
                    Self::fail_image(lease, "image_unavailable", now);
                    self.observe_image(lease, "failed", Some("image_unavailable"), now);
                    self.store.save(lease)?;
                    return Ok(false);
                }
                lease.issue = Some("image_pulling".into());
                lease.image_polling = false;
                lease.image_retry_at = None;
                lease.image_retry_requested = false;
                self.observe_image(lease, "pulling", None, now);
                self.store.save(lease)?;
                Ok(false)
            }
            ImageCall::Retryable { code } => {
                lease.image_started_at.get_or_insert(now);
                let delay = (5i64 << lease.image_retries.min(4)).min(60);
                lease.image_retry_at = Some(now.saturating_add(delay));
                lease.image_retries = lease.image_retries.saturating_add(1);
                if polling_call {
                    lease.image_missing_polls = 0;
                }
                lease.image_polling = false;
                lease.image_retry_requested = true;
                lease.issue = Some("image_pulling".into());
                self.observe_image(lease, "pulling", Some(&code), now);
                self.store.save(lease)?;
                Ok(false)
            }
            ImageCall::Terminal { code } => {
                lease.image_started_at.get_or_insert(now);
                let failure = crate::ports::image_failure_code(&code);
                Self::fail_image(lease, failure, now);
                self.observe_image(lease, "failed", Some(failure), now);
                self.store.save(lease)?;
                Ok(false)
            }
            ImageCall::Unavailable => {
                Self::fail_image(lease, "image_unavailable", now);
                self.observe_image(lease, "failed", Some("image_unavailable"), now);
                self.store.save(lease)?;
                Ok(false)
            }
            ImageCall::Transport => {
                lease.image_started_at.get_or_insert(now);
                let _ = self.store.record_host_failure(&host.id, now);
                let delay = (5i64 << lease.image_retries.min(4)).min(60);
                lease.image_retry_at = Some(now.saturating_add(delay));
                lease.image_retries = lease.image_retries.saturating_add(1);
                lease.image_retry_requested = false;
                lease.issue = Some("image_pulling".into());
                self.observe_image(lease, "pulling", Some("transport"), now);
                self.store.save(lease)?;
                Ok(false)
            }
        }
    }

    /// Plan priority preemption for queued real requests that still do not fit
    /// after standby preemption. Victims are cancelled now; admission places the
    /// waiting request on a later tick after cleanup frees the host.
    fn preempt_sandboxes_for_demand(&mut self, eligible: &Config, now: i64) -> Result<()> {
        let leases = self.store.all()?;
        let mut remaining: Vec<usize> = (0..leases.len())
            .filter(|&i| {
                let l = &leases[i];
                l.phase == "queued" && !l.cancelled && !l.key.starts_with("warm:")
            })
            .collect();
        if remaining.is_empty() {
            return Ok(());
        }
        let mut active_by_owner: HashMap<String, usize> = HashMap::new();
        for lease in &leases {
            if !lease.terminal() && lease.phase != "queued" {
                *active_by_owner
                    .entry(Store::queue_owner_key(lease).to_owned())
                    .or_default() += 1;
            }
        }
        let mut projected: HashMap<&str, HostUsage> = HashMap::new();
        for l in &leases {
            if l.terminal() {
                continue;
            }
            let Some(h) = &l.host else {
                continue;
            };
            let stuck_cleanup = l.create_uncertain
                || l.registration_uncertain
                || (l.phase == "cleaning"
                    && l.phase_changed_at
                        .is_some_and(|changed| now.saturating_sub(changed) > 60));
            if l.cancelled && !stuck_cleanup {
                continue;
            }
            projected.entry(h.id.as_str()).or_default().add(&l.profile);
        }

        let mut preempted_ids: HashSet<String> = HashSet::new();
        while !remaining.is_empty() {
            remaining.sort_by_key(|&i| {
                let l = &leases[i];
                let owner_active = active_by_owner
                    .get(Store::queue_owner_key(l))
                    .copied()
                    .unwrap_or(0);
                (std::cmp::Reverse(l.profile.priority), owner_active, i)
            });
            let demand = &leases[remaining.remove(0)];
            let owner = Store::queue_owner_key(demand);
            if eligible.owner_limits.get(owner).is_some_and(|limit| {
                active_by_owner.get(owner).copied().unwrap_or(0) >= limit.max_active as usize
            }) {
                continue;
            }

            let mut candidates: Vec<(&crate::config::Host, &crate::config::Profile)> = Vec::new();
            for p in std::iter::once(&demand.profile).chain(demand.alternatives(eligible)) {
                for h in &eligible.hosts {
                    if p.hosts.contains(&h.id)
                        && p.compatible_with(h)
                        && h.labels_match(&p.host_selector)
                        && h.taints_tolerated(p)
                        && !self.store.drained(&h.id)?
                        && !self.store.quarantined(&h.id)?
                        && !self.store.host_circuit_open(&h.id, now)?
                        && !self.store.worker_memory_blocked(h, p.memory_mib, now)?
                        && !crate::store::placement::cache_volume_busy(&leases, &h.id, p)
                    {
                        candidates.push((h, p));
                    }
                }
            }
            if candidates.is_empty() {
                continue;
            }
            if let Some((host, profile)) = candidates.iter().find(|(h, p)| {
                projected
                    .get(h.id.as_str())
                    .copied()
                    .unwrap_or_default()
                    .fits(h, p)
            }) {
                projected.entry(host.id.as_str()).or_default().add(profile);
                *active_by_owner
                    .entry(Store::queue_owner_key(demand).to_owned())
                    .or_default() += 1;
                continue;
            }

            let mut best: Option<PreemptPlan<'_>> = None;
            for (host, profile) in &candidates {
                let base = projected.get(host.id.as_str()).copied().unwrap_or_default();
                let victim_candidates: Vec<&Lease> = leases
                    .iter()
                    .filter(|l| {
                        !l.terminal()
                            && !l.cancelled
                            && l.phase == "running"
                            && l.profile.sandbox
                            && l.client.is_some()
                            && l.profile.priority < demand.profile.priority
                            && l.host
                                .as_ref()
                                .is_some_and(|assigned| assigned.id == host.id)
                            && !preempted_ids.contains(&l.id)
                    })
                    .collect();
                if victim_candidates.is_empty() {
                    continue;
                }
                for strategy in 0..2 {
                    let mut sorted = victim_candidates.clone();
                    if strategy == 0 {
                        sorted.sort_by_key(|l| {
                            (
                                std::cmp::Reverse(l.profile.memory_mib),
                                std::cmp::Reverse(l.profile.cpus),
                                l.profile.priority,
                                l.id.clone(),
                            )
                        });
                    } else {
                        sorted.sort_by_key(|l| {
                            (
                                std::cmp::Reverse(l.profile.cpus),
                                std::cmp::Reverse(l.profile.memory_mib),
                                l.profile.priority,
                                l.id.clone(),
                            )
                        });
                    }
                    let mut usage = base;
                    let mut chosen: Vec<&Lease> = Vec::new();
                    for victim in sorted {
                        chosen.push(victim);
                        usage.remove(&victim.profile);
                        if usage.fits(host, profile) {
                            let mut idx = 0;
                            while idx < chosen.len() {
                                let mut trial = usage;
                                trial.add(&chosen[idx].profile);
                                if trial.fits(host, profile) {
                                    chosen.remove(idx);
                                    usage = trial;
                                } else {
                                    idx += 1;
                                }
                            }
                            usage.add(profile);
                            let priority_sum: i64 = chosen
                                .iter()
                                .map(|victim| i64::from(victim.profile.priority))
                                .sum();
                            let key = (
                                chosen.len(),
                                priority_sum,
                                host.id.clone(),
                                profile.id.clone(),
                            );
                            let better = best
                                .as_ref()
                                .is_none_or(|(_, _, _, best_key)| key.cmp(best_key).is_lt());
                            if better {
                                best = Some((host, chosen, usage, key));
                            }
                            break;
                        }
                    }
                }
            }
            if let Some((host, victims, usage_after, _)) = best {
                for victim in &victims {
                    let _ = self.store.stop_with_reason(&victim.id, "preempted")?;
                    preempted_ids.insert(victim.id.clone());
                }
                projected.insert(host.id.as_str(), usage_after);
                *active_by_owner
                    .entry(Store::queue_owner_key(demand).to_owned())
                    .or_default() += 1;
            }
        }
        Ok(())
    }

    async fn step(
        &mut self,
        l: &mut Lease,
        now: i64,
        boot_timeout: Option<NonZeroU32>,
    ) -> Result<()> {
        let started = std::time::Instant::now();
        // A running lease saved before egress observations existed has no
        // client baseline. Revalidate it without extending its expiry.
        if l.phase == "running" && l.profile.egress_https.is_some() && l.egress.is_none() {
            l.phase = "booted".into();
        }
        match l.phase.as_str() {
            "queued" => {}
            "reserved" => {
                let host = l.host.clone().context("missing reserved worker")?;
                if self
                    .store
                    .worker_memory_blocked(&host, l.profile.memory_mib, now)?
                {
                    Self::requeue_for_memory(l);
                    return Ok(());
                }
                l.deadline = Some(now + i64::from(l.profile.lifetime_secs));
                // Persist before POST. An interrupted/ambiguous POST is never blindly repeated.
                l.phase = "creating".into();
                l.create_uncertain = true;
                self.store.save(l)?;
                let vm = match self.backend.create_vm(l).await {
                    Ok(vm) => vm,
                    Err(error) => {
                        if let Some(failure) = error.downcast_ref::<ImageCreateFailure>() {
                            l.create_uncertain = false;
                            l.phase = "finished".into();
                            l.outcome = Some("failed".into());
                            l.failure = Some(failure.0.into());
                            l.failed_at = Some(now);
                            l.issue = None;
                            self.observe_image(l, "failed", Some(failure.0), now);
                            return Ok(());
                        }
                        if error
                            .downcast_ref::<RemoteFailure>()
                            .is_some_and(|failure| failure.0 == FailureKind::HostMemoryPressure)
                        {
                            Self::requeue_for_memory(l);
                            self.store.save_memory_refusal(
                                l,
                                &host,
                                now.saturating_add(started.elapsed().as_secs() as i64),
                            )?;
                            return Ok(());
                        }
                        if crate::ports::definitely_not_applied(&error) {
                            if error
                                .downcast_ref::<RemoteFailure>()
                                .is_some_and(|failure| failure.0 == FailureKind::NotSent)
                            {
                                let _ = self.store.record_host_failure(&host.id, now);
                            }
                            l.create_uncertain = false;
                            l.phase = "finished".into();
                            l.outcome = Some("failed".into());
                            l.failure = Some("create_rejected".into());
                            l.failed_at = Some(now);
                            l.issue = Some("create_not_applied".into());
                            return Ok(());
                        }
                        return Err(error);
                    }
                };
                verify_vm(l, &vm, now)?;
                l.vm_id = Some(vm.id);
                l.create_uncertain = false;
                l.phase = "booted".into();
                l.issue = None;
            }
            "booted" => {
                let vm = self
                    .backend
                    .vm(l)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("VM missing before registration"))?;
                verify_vm(l, &vm, now)?;
                match self.backend.ready(l).await {
                    Ok(true) => {}
                    Ok(false) => return keep_booting(l, now, boot_timeout, "guest_booting"),
                    Err(_) => {
                        return keep_booting(l, now, boot_timeout, "guest_readiness_unavailable");
                    }
                }
                if l.image_check_retry_at.is_some_and(|at| now < at) {
                    return keep_booting(l, now, boot_timeout, "guest_booting");
                }
                match self.backend.preflight(l).await {
                    Err(error) if error.is::<ImageCheckUnfinished>() => {
                        let now = now + started.elapsed().as_secs() as i64;
                        l.image_check_retry_at = Some(now + IMAGE_CHECK_PAUSE_SECS);
                        return keep_booting(l, now, boot_timeout, "guest_booting");
                    }
                    checked => checked?,
                }
                if l.profile.egress_https.is_some() {
                    let report = match self.backend.egress(l).await {
                        Ok(report) => report,
                        Err(err)
                            if l.issue.as_deref() != Some("egress_observation_unavailable")
                                && matches!(
                                    err.downcast_ref::<RemoteFailure>(),
                                    Some(RemoteFailure(
                                        FailureKind::Ambiguous | FailureKind::NotSent
                                    ))
                                ) =>
                        {
                            // A transient read failure gets one more controller tick.
                            l.issue = Some("egress_observation_unavailable".into());
                            return Ok(());
                        }
                        Err(_) => return Err(Unprovisioned::EgressCheck.into()),
                    };
                    report.verify(l).map_err(|_| Unprovisioned::EgressCheck)?;
                    l.egress = Some(report);
                }
                l.image_verified_at = Some(now + started.elapsed().as_secs() as i64);
                l.image_check_retry_at = None;
                if let Some(host) = &l.host {
                    let _ = self.store.clear_host_circuit(&host.id);
                }
                if l.profile.sandbox {
                    // A sandbox has no command of its own. It is ready for its
                    // client as soon as the image passes preflight.
                    let ready = now + started.elapsed().as_secs() as i64;
                    l.running_since.get_or_insert(ready);
                    // Unclaimed warm standby VMs are bounded by hard lifetime_secs
                    // and only start their renewal window once claimed by a client.
                    l.renew_by = if l.key.starts_with("warm:") && l.client.is_none() {
                        None
                    } else {
                        l.renew_by.or_else(|| {
                            l.profile.renew_secs.map(|window| ready + i64::from(window))
                        })
                    };
                    l.phase = "running".into();
                    l.issue = None;
                    return Ok(());
                }
                if l.key.starts_with("warm:") && l.client.is_none() {
                    // A pre-warmed CI/direct guest stops after preflight; the
                    // command or runner registration begins only after a real
                    // request claims this lease.
                    let ready = now + started.elapsed().as_secs() as i64;
                    l.running_since = Some(ready);
                    l.renew_by = None;
                    l.phase = "running".into();
                    l.issue = None;
                    return Ok(());
                }
                if l.profile.direct {
                    l.phase = "starting".into();
                    l.issue = None;
                    return Ok(());
                }
                l.phase = "registering".into();
                l.registration_uncertain = true;
                self.store.save(l)?;
                let jit = match self.backend.jit(l).await {
                    Ok(jit) => jit,
                    Err(error) => {
                        if crate::ports::definitely_not_applied(&error) {
                            l.registration_uncertain = false;
                        }
                        return Err(error);
                    }
                };
                ensure!(
                    jit.runner.name == l.name
                        && jit.runner.id > 0
                        && !jit.encoded_jit_config.is_empty(),
                    "invalid JIT registration"
                );
                l.runner_id = Some(jit.runner.id);
                l.registration_uncertain = false;
                l.phase = "starting".into();
                self.store.save(l)?;
                let session = self.backend.launch(l, &jit.encoded_jit_config).await?;
                uuid::Uuid::parse_str(&session.id)?;
                l.session_id = Some(session.id);
                l.running_since = Some(now + started.elapsed().as_secs() as i64);
                l.phase = "running".into();
                l.issue = None;
            }
            "starting" if l.profile.direct => {
                let vm = match self.backend.vm(l).await {
                    Ok(vm) => vm.context("VM missing before job launch")?,
                    Err(_) => {
                        l.issue = Some("job_vm_observation_unavailable".into());
                        return Ok(());
                    }
                };
                verify_vm(l, &vm, now)?;
                ensure!(vm.state.as_deref() != Some("stopped"), "job VM stopped");
                let Some(session) = self
                    .start_job(l, now + started.elapsed().as_secs() as i64)
                    .await?
                else {
                    return Ok(());
                };
                uuid::Uuid::parse_str(&session.id)?;
                l.session_id = Some(session.id);
                l.running_since = Some(now + started.elapsed().as_secs() as i64);
                l.phase = "running".into();
                l.issue = None;
            }
            // These runner intents are only visible here following an interrupted tick.
            "creating" | "registering" | "starting" => {
                l.outcome = Some("interrupted".into());
                l.phase = "cleaning".into();
                l.issue = Some("recovering_interrupted_provisioning".into());
            }
            "running" => {
                let Some(vm) = self.backend.vm(l).await? else {
                    l.outcome.get_or_insert_with(|| "vm_disappeared".into());
                    if l.profile.sandbox {
                        l.failed_at.get_or_insert(now);
                    }
                    l.phase = "cleaning".into();
                    return Ok(());
                };
                if l.profile.sandbox && verify_vm_identity(l, &vm).is_err() {
                    // Another guest answers to this sandbox's name. The client
                    // must not reach it, and cleanup never deletes a guest
                    // that is not this lease's, so it stays for the operator.
                    l.outcome
                        .get_or_insert_with(|| "sandbox_vm_replaced".into());
                    l.failed_at.get_or_insert(now);
                    l.phase = "cleaning".into();
                    return Ok(());
                }
                verify_vm(l, &vm, now)?;
                if vm.state.as_deref() == Some("stopped") {
                    // A stopped VM cannot answer session status requests.
                    l.outcome.get_or_insert_with(|| {
                        if l.profile.sandbox {
                            "sandbox_vm_stopped"
                        } else if l.profile.direct {
                            "job_vm_stopped"
                        } else {
                            "runner_failed"
                        }
                        .into()
                    });
                    if l.outcome.as_deref() != Some("job_succeeded") {
                        l.failed_at.get_or_insert(now);
                    }
                    l.phase = "cleaning".into();
                    l.issue = None;
                    return Ok(());
                }
                if l.profile.sandbox {
                    // The client owns the sessions; the lease ends on release or expiry.
                    l.issue = None;
                    return Ok(());
                }
                if l.key.starts_with("warm:") && l.client.is_none() {
                    // Unclaimed pre-warmed CI/direct guest: stay ready without a
                    // session until a real request claims this lease.
                    l.issue = None;
                    return Ok(());
                }
                let session = self.backend.session(l).await?;
                ensure!(
                    Some(&session.id) == l.session_id.as_ref(),
                    "session identity mismatch"
                );
                l.issue = None;
                match session.state.as_str() {
                    "running" => {}
                    "completed" | "cancelled" | "timed_out" | "interrupted" if l.profile.direct => {
                        self.finish_job(l, &session, now).await?;
                    }
                    "completed" | "cancelled" | "timed_out" | "interrupted" => {
                        // A listener exit is not a workflow conclusion; GitHub owns job outcomes.
                        l.outcome = Some(
                            if session.state == "completed" && session.exit_code == Some(0) {
                                "runner_exited"
                            } else {
                                "runner_failed"
                            }
                            .into(),
                        );
                        if l.outcome.as_deref() == Some("runner_failed") {
                            l.failed_at = Some(now);
                            // The guest and its log are gone by the time anyone looks.
                            if l.profile.gitea.is_none()
                                && session.exit_code == Some(crate::ports::RUNNER_VERSION_REFUSED)
                            {
                                l.failure = Some("runner_version_refused".into());
                            }
                        }
                        l.phase = "cleaning".into();
                    }
                    _ => anyhow::bail!("unknown session state"),
                }
            }
            "cleaning" => self.cleanup(l).await?,
            _ => anyhow::bail!("invalid durable phase"),
        }
        Ok(())
    }

    async fn start_job(&self, lease: &mut Lease, now: i64) -> Result<Option<Session>> {
        // Leave a reconciliation interval and time to connect and collect the logs.
        let result_margin = i64::from(lease.profile.lifetime_secs / 4) + 15;
        let remaining = lease.deadline.context("missing VM deadline")? - now - result_margin;
        let timeout = match lease.command_timeout_secs {
            Some(timeout) => timeout,
            None => {
                const REPLAY_WINDOW_SECS: i64 = 15;
                let budget = remaining - REPLAY_WINDOW_SECS;
                ensure!(
                    budget > 0,
                    "job lease has no time left for execution and logs"
                );
                let timeout = u32::try_from(budget)?;
                lease.command_timeout_secs = Some(timeout);
                self.store.save(lease)?;
                timeout
            }
        };
        if remaining < i64::from(timeout) {
            // A replay could still create the first session. Once the command
            // can no longer fit, recover only an already accepted session.
            let issue = match self.backend.find_job_session(lease).await {
                Ok(Some(session)) => return Ok(Some(session)),
                Ok(None) => "job_session_not_observed",
                Err(_) => "job_session_lookup_unavailable",
            };
            lease.issue = Some(issue.into());
            return Ok(None);
        }
        match self.backend.launch_job(lease).await {
            Ok(session) => Ok(Some(session)),
            Err(error)
                if error
                    .downcast_ref::<RemoteFailure>()
                    .is_some_and(|e| e.0 == FailureKind::Rejected) =>
            {
                Err(error)
            }
            Err(_) => {
                lease.issue = Some("job_submission_unavailable".into());
                Ok(None)
            }
        }
    }

    async fn finish_job(&self, lease: &mut Lease, session: &Session, now: i64) -> Result<()> {
        if lease.outcome.is_none() {
            let succeeded = session.state == "completed" && session.exit_code == Some(0);
            let mut observed = lease.clone();
            observed.outcome = Some(
                if succeeded {
                    "job_succeeded"
                } else {
                    "job_failed"
                }
                .into(),
            );
            observed.failed_at = (!succeeded).then_some(now);
            let summary = JobResult {
                state: session.state.clone(),
                exit_code: session.exit_code,
                output_truncated: None,
                events: Vec::new(),
            };
            // The hard VM deadline may arrive before the event API recovers.
            self.store.save_job_result(&observed, &summary, now)?;
            *lease = observed;
        }
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.backend.collect_job(lease, session),
        )
        .await??;
        let mut finished = lease.clone();
        finished.phase = "cleaning".into();
        // Commit logs with the cleanup intent before deleting the guest.
        self.store.save_job_result(&finished, &result, now)?;
        *lease = finished;
        Ok(())
    }

    async fn cleanup(&self, l: &mut Lease) -> Result<()> {
        let Some(host) = l.host.clone() else {
            // Queued cancellation never contacted an external system.
            l.phase = "finished".into();
            return Ok(());
        };
        if let Some(vm) = self.backend.vm(l).await? {
            verify_vm_identity(l, &vm)?;
            if l.create_uncertain {
                l.vm_id = Some(vm.id);
                l.create_uncertain = false;
                self.store.save(l)?;
            }
            self.backend.destroy_vm(l).await?;
            // Acknowledgement alone does not release hardware capacity.
            ensure!(
                self.backend.vm(l).await?.is_none(),
                "VM still present after destroy"
            );
            self.store.clear_memory_refusal(&host)?;
        } else if l.create_uncertain {
            // A delayed create may still materialize after a 404. Require observation/operator
            // investigation rather than claiming absence, releasing a slot, and overcommitting.
            l.issue = Some("ambiguous_create_requires_inspection".into());
            return Ok(());
        }
        if l.runner_id.is_none() && !l.registration_uncertain {
            // No registration was ever accepted or remains ambiguous. A GitHub outage
            // must not prevent release after an image preflight failure.
            l.phase = "finished".into();
            l.issue = None;
            return Ok(());
        }
        if l.runner_id.is_none() {
            let matches: Vec<_> = self
                .backend
                .runners(l)
                .await?
                .into_iter()
                .filter(|r| r.name == l.name)
                .collect();
            if matches.is_empty() {
                l.issue = Some("ambiguous_registration_requires_inspection".into());
                return Ok(());
            }
            ensure!(matches.len() == 1, "runner name collision");
            l.runner_id = Some(matches[0].id);
            l.registration_uncertain = false;
            self.store.save(l)?;
        }
        let id = l
            .runner_id
            .ok_or_else(|| anyhow::anyhow!("missing runner ID"))?;
        if let Some(runner) = self.backend.runner(l, id).await? {
            ensure!(
                runner.id == id && runner.name == l.name,
                "runner identity changed"
            );
            self.backend.delete_runner(l, id).await?;
        }
        ensure!(
            self.backend.runner(l, id).await?.is_none(),
            "runner ID still registered after deletion"
        );
        ensure!(
            !self
                .backend
                .runners(l)
                .await?
                .iter()
                .any(|r| r.name == l.name),
            "runner name still registered after deletion"
        );
        l.phase = "finished".into();
        l.issue = None;
        // Retain snapshots and outcomes for CLI/API consumers; never persist JIT credentials.
        Ok(())
    }
}

/// An image check holds up every other lease for as long as it runs, so leave
/// them this much time before repeating one that ran out of time.
const IMAGE_CHECK_PAUSE_SECS: i64 = 30;

/// Leave a guest that is not ready yet to a later tick instead of blocking the
/// whole fleet on it, until its boot budget is spent. The persisted lifetime
/// anchors that budget across controller restarts, so failures cannot extend it.
fn keep_booting(
    l: &mut Lease,
    now: i64,
    linux_budget: Option<NonZeroU32>,
    issue: &str,
) -> Result<()> {
    let budget = match l.profile.os {
        crate::config::GuestOs::Macos => 480,
        crate::config::GuestOs::Windows => 600,
        crate::config::GuestOs::Linux => linux_budget.map_or(120, NonZeroU32::get),
    };
    let created_at = l
        .claimed_at
        .unwrap_or(l.deadline.context("missing VM deadline")? - i64::from(l.profile.lifetime_secs));
    if now >= created_at + i64::from(budget) {
        return Err(Unprovisioned::BootTimeout.into());
    }
    l.issue = Some(issue.into());
    Ok(())
}

fn verify_vm_identity(l: &Lease, vm: &Vm) -> Result<()> {
    ensure!(
        vm.name == l.name && vm.owner.as_deref() == Some(&l.owner),
        "VM ownership mismatch"
    );
    ensure!(
        l.vm_id.as_ref().is_none_or(|id| *id == vm.id),
        "VM generation mismatch"
    );
    ensure!(!vm.id.is_empty(), "empty VM ID");
    Ok(())
}

fn verify_vm(l: &Lease, vm: &Vm, now: i64) -> Result<()> {
    verify_vm_identity(l, vm)?;
    if let Some(expected) = &l.profile.public_egress_deny {
        ensure!(
            vm.public_egress_deny.as_ref() == Some(expected),
            "Husker did not confirm the requested public egress policy"
        );
    }
    let expires = chrono::DateTime::parse_from_rfc3339(
        vm.expires_at
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("Husker did not attach a hard expiry"))?,
    )?
    .timestamp();
    ensure!(
        expires > now
            && expires
                <= l.deadline
                    .ok_or_else(|| anyhow::anyhow!("missing lease deadline"))?
                    + 120,
        "VM hard expiry outside reserved lifetime"
    );
    Ok(())
}
