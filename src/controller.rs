use crate::{
    config::Config,
    ports::{Backend, FailureKind, RemoteFailure, Session, Unprovisioned, Vm},
    store::{JobResult, Lease, Store, Work},
};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, num::NonZeroU32, time::Duration};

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
        let unfinished: Vec<String> = self
            .store
            .all()?
            .into_iter()
            .filter(|l| !l.terminal())
            .map(|l| l.id)
            .collect();
        for id in unfinished {
            let current = now + started.elapsed().as_secs() as i64;
            // Read each lease when its turn comes: an earlier lease's host
            // calls take time, and a client may have renewed or released this
            // one meanwhile.
            let Some(mut l) = self.store.lease(&id)? else {
                continue;
            };
            if l.terminal() {
                continue;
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
                    l.failure = Some(
                        match error.downcast_ref::<Unprovisioned>() {
                            Some(Unprovisioned::ImageCheck) => "image_check_failed",
                            Some(Unprovisioned::BootTimeout) => "boot_timed_out",
                            None => "provisioning_failed",
                        }
                        .into(),
                    );
                    l.outcome = Some("failed".into());
                    l.failed_at = Some(current);
                    l.phase = "cleaning".into();
                }
            }
            self.store.save(&l)?;
        }
        // Refuse to allocate over foreign/forgotten fleet VMs after a ledger fork/restore.
        // This is a single-controller guard, not distributed leader election.
        let leases = self.store.all()?;
        if admit && leases.iter().any(|l| l.phase == "queued" && !l.cancelled) {
            let mut eligible = config.clone();
            eligible.hosts.clear();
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
            self.store
                .admit(&eligible, now + started.elapsed().as_secs() as i64)?;
        }
        Ok(())
    }

    fn requeue_for_memory(lease: &mut Lease) {
        lease.phase = "queued".into();
        lease.host = None;
        lease.reserved_at = None;
        lease.deadline = None;
        lease.create_uncertain = false;
        lease.issue = Some("worker_memory_pressure".into());
    }

    async fn step(
        &mut self,
        l: &mut Lease,
        now: i64,
        boot_timeout: Option<NonZeroU32>,
    ) -> Result<()> {
        let started = std::time::Instant::now();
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
                // Probe across ticks instead of blocking the whole fleet on a
                // slow guest boot. The persisted lifetime anchors this deadline
                // across controller restarts, so failures cannot extend it.
                let readiness = self.backend.ready(l).await;
                if !matches!(readiness, Ok(true)) {
                    let budget = match l.profile.os {
                        crate::config::GuestOs::Macos => 480,
                        crate::config::GuestOs::Windows => 600,
                        crate::config::GuestOs::Linux => boot_timeout.map_or(120, NonZeroU32::get),
                    };
                    let created_at = l.deadline.context("missing VM deadline")?
                        - i64::from(l.profile.lifetime_secs);
                    if now >= created_at + i64::from(budget) {
                        return Err(Unprovisioned::BootTimeout.into());
                    }
                    l.issue = Some(
                        if readiness.is_err() {
                            "guest_readiness_unavailable"
                        } else {
                            "guest_booting"
                        }
                        .into(),
                    );
                    return Ok(());
                }
                self.backend.preflight(l).await?;
                if l.profile.sandbox {
                    // A sandbox has no command of its own. It is ready for its
                    // client as soon as the image passes preflight.
                    let ready = now + started.elapsed().as_secs() as i64;
                    l.running_since = Some(ready);
                    l.renew_by = l.profile.renew_secs.map(|window| ready + i64::from(window));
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
