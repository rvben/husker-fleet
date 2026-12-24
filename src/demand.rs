//! Observe provider demand independently of reconciliation; no remote writes here.
use crate::{
    config::{Config, Profile},
    ports::{HttpBackend, runner_labels},
    store::Store,
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use futures_util::{StreamExt, stream};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    time::Duration,
};

#[derive(Clone, Debug, Deserialize)]
pub struct Job {
    pub id: u64,
    pub labels: Vec<String>,
}

#[derive(Clone, Default)]
pub struct Snapshot {
    pub jobs: Vec<Job>,
    pub busy_runner_ids: HashSet<u64>,
    pub idle_runner_ids: HashSet<u64>,
}

#[async_trait]
pub trait DemandSource: Sync {
    async fn snapshot(&self, profile: &Profile) -> Result<Snapshot>;
}

pub struct Observation {
    pub profile: Profile,
    pub observed_at: i64,
    pub snapshot: Option<Snapshot>,
    /// Why the snapshot is missing.
    pub failure: Option<String>,
}

const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(20);

/// Pauses before rereading a list that contradicts its own count. Together they leave
/// most of the snapshot time for the reads themselves.
const REREAD_DELAYS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(3)];

/// Bound concurrency and each repository's request budget. The caller runs this
/// in a background task so GitHub latency never blocks VM expiry or cleanup.
pub async fn observe<S: DemandSource>(config: &Config, source: &S) -> Vec<Observation> {
    // A repository snapshot contains jobs for every platform. Share the read
    // across its profiles with the same credentials and workflow trust policy.
    let mut groups = BTreeMap::<_, Vec<Profile>>::new();
    for p in config.profiles.iter().filter(|p| p.automatic) {
        groups.entry(p.demand_scope()).or_default().push(p.clone());
    }
    let batches: Vec<Vec<Observation>> = stream::iter(groups.into_values())
        .map(|profiles| async move {
            // A request started before reservation cannot authorize creation,
            // even if GitHub only completes its response after the slot opens.
            let observed_at = chrono::Utc::now().timestamp();
            let (snapshot, failure) =
                match tokio::time::timeout(SNAPSHOT_TIMEOUT, source.snapshot(&profiles[0])).await {
                    Ok(Ok(snapshot)) => (Some(snapshot), None),
                    Ok(Err(error)) => (None, Some(format!("{error:#}"))),
                    Err(_) => (
                        None,
                        Some(format!(
                            "discovery exceeded {} seconds",
                            SNAPSHOT_TIMEOUT.as_secs()
                        )),
                    ),
                };
            profiles
                .into_iter()
                .map(|p| Observation {
                    profile: p,
                    observed_at,
                    snapshot: snapshot.clone(),
                    failure: failure.clone(),
                })
                .collect()
        })
        .buffer_unordered(8)
        .collect()
        .await;
    batches.into_iter().flatten().collect()
}

/// Refresh only credential scopes waiting at admission, while returning the
/// full current catalog so configuration changes still cancel obsolete leases.
pub async fn revalidate(
    config: &Config,
    source: &HttpBackend,
    targets: &[String],
) -> Result<(Config, Vec<Observation>)> {
    let expanded = source.expand_config(config).await?;
    let scopes: HashSet<_> = expanded
        .profiles
        .iter()
        .filter(|p| targets.contains(&p.id))
        .map(Profile::demand_scope)
        .collect();
    let mut selected = expanded.clone();
    selected
        .profiles
        .retain(|p| scopes.contains(&p.demand_scope()));
    let observations = observe(&selected, source).await;
    Ok((expanded, observations))
}

/// Expand the authorized catalog, then read only scopes mentioned by signed hints.
/// The complete catalog is retained so unrelated live requests are not cancelled.
pub async fn notification_refresh(
    config: &Config,
    source: &HttpBackend,
    hints: &[crate::webhook::Hint],
) -> Result<(Config, Vec<Observation>)> {
    let expanded = source.expand_config(config).await?;
    let mut selected = expanded.clone();
    selected.profiles.retain(|p| {
        hints
            .iter()
            .any(|h| p.notification_scope().eq_ignore_ascii_case(&h.repository))
    });
    let observations = observe(&selected, source).await;
    Ok((expanded, observations))
}

/// Only successful authoritative reads acknowledge hints. Failures retry later.
pub fn apply_notification_refresh(
    store: &mut Store,
    config: &Config,
    observations: Vec<Observation>,
    hints: &[crate::webhook::Hint],
    now: i64,
) -> Result<Vec<Report>> {
    let completed: Vec<_> = hints
        .iter()
        .filter(|hint| {
            observations
                .iter()
                .filter(|o| {
                    o.profile
                        .notification_scope()
                        .eq_ignore_ascii_case(&hint.repository)
                })
                .all(|o| o.snapshot.is_some() && config.profiles.contains(&o.profile))
        })
        .collect();
    let reports = apply(store, config, observations, now)?;
    for hint in completed {
        store.acknowledge_webhook(hint)?;
    }
    Ok(reports)
}

#[derive(Serialize)]
pub struct Report {
    pub profile: String,
    pub repository: String,
    pub observed_at: i64,
    pub queued_jobs: usize,
    pub supplied: usize,
    pub added: usize,
    pub cancelled: usize,
    pub issue: Option<&'static str>,
    /// The cause of a `discovery_unavailable` issue.
    pub reason: Option<String>,
}

/// Reconcile desired idle capacity, not job-to-runner assignments: providers may
/// assign any eligible repository job to a runner. Never count a busy runner as
/// spare capacity, and never cancel an executing runner on a stale queue sample.
pub fn apply(
    store: &mut Store,
    config: &Config,
    observations: Vec<Observation>,
    now: i64,
) -> Result<Vec<Report>> {
    let mut reports = Vec::new();
    let mut assigned = HashSet::new();
    // Disabling an automatic profile must not leave an old queued request able
    // to allocate on a later controller tick.
    for lease in store.all()?.iter().filter(|l| {
        !l.cancelled
            && l.key.starts_with("auto:")
            && matches!(l.phase.as_str(), "queued" | "reserved")
    }) {
        if !config.profiles.contains(&lease.profile) {
            store.cancel(&lease.id)?;
        }
    }
    // Deterministic configuration order prevents overlapping profiles from
    // independently allocating for the same job.
    for p in config.profiles.iter().filter(|p| p.automatic) {
        let Some(o) = observations.iter().find(|o| o.profile.id == p.id) else {
            continue;
        };
        // A periodic scan and an admission refresh can finish out of order.
        if store
            .observation_value(&format!("discovery:{}", p.id))?
            .and_then(|v| v["observed_at"].as_i64())
            .is_some_and(|previous| previous > o.observed_at)
        {
            continue;
        }
        let mut report = Report {
            profile: p.id.clone(),
            repository: p.repository.clone(),
            observed_at: o.observed_at,
            queued_jobs: 0,
            supplied: 0,
            added: 0,
            cancelled: 0,
            issue: None,
            reason: None,
        };
        if let Some(snapshot) = &o.snapshot {
            if &o.profile != p {
                report.issue = Some("discovery_configuration_changed");
            } else if now.saturating_sub(o.observed_at) > 180 {
                report.issue = Some("discovery_stale");
            } else {
                report.queued_jobs = snapshot
                    .jobs
                    .iter()
                    .filter(|job| {
                        matches(p, job)
                            && assigned.insert((p.demand_scope().0, p.demand_scope().1, job.id))
                    })
                    .count();
                let leases = store.all()?;
                let held: Vec<_> = leases
                    .iter()
                    .filter(|l| !l.terminal() && !l.cancelled && l.profile.id == p.id)
                    .collect();
                // Only a complete, fresh observation renews permission for an
                // unsent automatic request to allocate hardware.
                for lease in held.iter().filter(|l| {
                    l.key.starts_with("auto:") && matches!(l.phase.as_str(), "queued" | "reserved")
                }) {
                    let mut renewed = (*lease).clone();
                    renewed.demand_valid_until = Some(o.observed_at + 360);
                    renewed.demand_observed_at = Some(o.observed_at);
                    store.save(&renewed)?;
                }
                report.supplied = held
                    .iter()
                    .filter(|l| match l.phase.as_str() {
                        "queued" | "reserved" | "creating" | "booted" | "registering"
                        | "starting" => true,
                        "running" => l.runner_id.is_some_and(|id| {
                            !snapshot.busy_runner_ids.contains(&id)
                                && (snapshot.idle_runner_ids.contains(&id)
                                    || l.running_since
                                        .is_some_and(|since| now.saturating_sub(since) < 120))
                        }),
                        _ => false,
                    })
                    .count();
                let mut excess = report.supplied.saturating_sub(report.queued_jobs);
                for lease in held.iter().rev().filter(|l| {
                    l.key.starts_with("auto:") && matches!(l.phase.as_str(), "queued" | "reserved")
                }) {
                    if excess == 0 {
                        break;
                    }
                    store.cancel(&lease.id)?;
                    excess -= 1;
                    report.cancelled += 1;
                }
                let backoff = leases.iter().any(|l| {
                    l.profile.id == p.id
                        && l.key.starts_with("auto:")
                        && matches!(l.outcome.as_deref(), Some("failed" | "runner_failed"))
                        && now.saturating_sub(l.failed_at.unwrap_or(l.enqueued_at)) < 300
                });
                if backoff {
                    report.issue = Some("provisioning_backoff");
                } else {
                    let cap = config
                        .hosts
                        .iter()
                        .filter(|h| p.hosts.contains(&h.id))
                        .map(|h| h.slots as usize)
                        .sum::<usize>()
                        .min(64);
                    let needed = report.queued_jobs.min(cap).saturating_sub(report.supplied);
                    for _ in 0..needed {
                        let mut lease = store.enqueue_with_config(
                            config,
                            p,
                            &format!("auto:{}", uuid::Uuid::new_v4()),
                        )?;
                        lease.demand_valid_until = Some(o.observed_at + 360);
                        lease.demand_observed_at = Some(o.observed_at);
                        store.save(&lease)?;
                        report.added += 1;
                    }
                }
            }
        } else {
            // Incomplete observations cannot prove that demand disappeared.
            report.issue = Some("discovery_unavailable");
            report.reason = o.failure.clone();
        }
        store.observation(
            &format!("discovery:{}", p.id),
            &serde_json::to_value(&report)?,
        )?;
        reports.push(report);
    }
    Ok(reports)
}

fn matches(profile: &Profile, job: &Job) -> bool {
    let labels = runner_labels(&profile.labels);
    job.id > 0
        && !job.labels.is_empty()
        && job.labels.iter().all(|required| {
            labels
                .iter()
                .any(|available| required.eq_ignore_ascii_case(available))
        })
}

impl HttpBackend {
    async fn github_page(&self, p: &Profile, path: &str) -> Result<Value> {
        self.request(
            Method::GET,
            &self.github_origin,
            &p.github_token_env,
            &format!("/repos/{}{path}", p.repository),
            None,
            false,
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("empty GitHub response"))
    }

    /// Read a whole list. While runs change state GitHub can count a row that it does not
    /// list, or repeat a row across pages. A row could be missing from such an answer, so
    /// it is read again and never accepted. Request failures are returned at once.
    async fn pages(&self, p: &Profile, path: &str, field: &str) -> Result<Vec<Value>> {
        let mut delays = REREAD_DELAYS.iter();
        loop {
            match self.read_pages(p, path, field).await? {
                Ok(rows) => return Ok(rows),
                Err(contradiction) => match delays.next() {
                    Some(delay) => tokio::time::sleep(*delay).await,
                    None => anyhow::bail!(contradiction),
                },
            }
        }
    }

    /// The inner error describes a list that contradicts itself.
    async fn read_pages(
        &self,
        p: &Profile,
        path: &str,
        field: &str,
    ) -> Result<std::result::Result<Vec<Value>, String>> {
        let mut rows = Vec::new();
        let mut ids = HashSet::new();
        for page in 1..=10 {
            let sep = if path.contains('?') { '&' } else { '?' };
            let value = self
                .github_page(p, &format!("{path}{sep}per_page=100&page={page}"))
                .await?;
            let total = value["total_count"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("missing total count"))?;
            ensure!(total <= 1000, "discovery pagination limit exceeded");
            let items = value[field]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("invalid collection"))?;
            for item in items {
                let id = item["id"]
                    .as_u64()
                    .filter(|id| *id > 0)
                    .ok_or_else(|| anyhow::anyhow!("invalid remote ID"))?;
                if !ids.insert(id) {
                    return Ok(Err("unstable discovery pagination".into()));
                }
                rows.push(item.clone());
            }
            if rows.len() as u64 >= total {
                return Ok(Ok(rows));
            }
            if items.is_empty() {
                return Ok(Err(format!(
                    "incomplete discovery pagination: {} of {total} listed",
                    rows.len()
                )));
            }
        }
        anyhow::bail!("discovery pagination limit exceeded")
    }
}

#[async_trait]
impl DemandSource for HttpBackend {
    async fn snapshot(&self, p: &Profile) -> Result<Snapshot> {
        if p.gitea.is_some() {
            return self.gitea_snapshot(p).await;
        }
        let repo = self.github_page(p, "").await.context("repository")?;
        ensure!(
            repo["private"] == true,
            "automatic runners require a private repository"
        );
        let repo_id = repo["id"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("missing repository ID"))?;
        let mut runs = Vec::new();
        // A run can stay pending after its concurrency group is released while its
        // job is already queued, so pending runs are read too.
        for status in ["queued", "in_progress", "pending"] {
            runs.extend(
                self.pages(
                    p,
                    &format!("/actions/runs?status={status}"),
                    "workflow_runs",
                )
                .await
                .with_context(|| format!("{status} workflow runs"))?,
            );
        }
        // The status-filtered lists can temporarily omit a newly queued run.
        // Check one recent page without the status filter. The paginated queries
        // above still find older active runs beyond this page.
        let recent = self
            .github_page(p, "/actions/runs?per_page=20")
            .await
            .context("recent workflow runs")?;
        let recent_runs = recent["workflow_runs"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("invalid recent workflow runs"))?;
        let mut jobs = Vec::new();
        let mut seen_runs = HashSet::new();
        for run in runs.iter().chain(recent_runs.iter().filter(|run| {
            matches!(
                run["status"].as_str(),
                Some("queued" | "in_progress" | "pending")
            )
        })) {
            let id = run["id"]
                .as_u64()
                .filter(|id| *id > 0)
                .ok_or_else(|| anyhow::anyhow!("invalid workflow ID"))?;
            if !seen_runs.insert(id) {
                continue;
            }
            let trusted = match run["event"].as_str() {
                Some(
                    "push" | "workflow_dispatch" | "schedule" | "repository_dispatch" | "release",
                ) => run["head_repository"]["id"].as_u64() == Some(repo_id),
                Some("workflow_run") => p.github_workflow_run.is_some_and(|id| {
                    run["workflow_id"].as_u64() == Some(id)
                        && run["head_repository"]["id"].as_u64() == Some(repo_id)
                        && repo["default_branch"].as_str().is_some_and(|branch| {
                            !branch.is_empty() && run["head_branch"].as_str() == Some(branch)
                        })
                }),
                Some("pull_request") => run["pull_requests"].as_array().is_some_and(|prs| {
                    !prs.is_empty()
                        && prs
                            .iter()
                            .all(|pr| pr["head"]["repo"]["id"].as_u64() == Some(repo_id))
                }),
                _ => false,
            };
            if !trusted {
                continue;
            }
            for job in self
                .pages(p, &format!("/actions/runs/{id}/jobs?filter=latest"), "jobs")
                .await
                .with_context(|| format!("jobs of workflow run {id}"))?
            {
                if job["status"] == "queued" {
                    jobs.push(
                        serde_json::from_value::<Job>(job)
                            .map_err(|_| anyhow::anyhow!("invalid queued job"))?,
                    );
                }
            }
        }
        // Avoid an extra request for each inactive repository.
        let runners = if jobs.is_empty() {
            Vec::new()
        } else {
            self.pages(p, "/actions/runners", "runners")
                .await
                .context("runners")?
        };
        Ok(Snapshot {
            jobs,
            busy_runner_ids: runners
                .iter()
                .filter(|r| r["busy"] == true)
                .filter_map(|r| r["id"].as_u64())
                .collect(),
            idle_runner_ids: runners
                .iter()
                .filter(|r| r["busy"] == false && r["status"] == "online")
                .filter_map(|r| r["id"].as_u64())
                .collect(),
        })
    }
}
