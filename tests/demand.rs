#![allow(clippy::unwrap_used)]
use axum::{
    Json, Router,
    extract::State,
    http::{Method, Uri},
};
use husker_fleet::{
    config::Config,
    demand::{self, DemandSource, Job, Observation, Snapshot},
    ports::HttpBackend,
    store::Store,
};
use serde_json::{Value, json};
use std::collections::HashSet;

const NOW: i64 = 2_000_000_000;
fn config() -> Config {
    let mut c: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    c.profiles[0].automatic = true;
    c.hosts[0].slots = 2;
    c.hosts[0].cpus = 4;
    c.hosts[0].memory_mib = 6144;
    c
}
fn job(id: u64) -> Job {
    Job {
        id,
        labels: vec!["fleet-pilot-linux".into()],
    }
}
fn observation(c: &Config, jobs: Vec<Job>) -> Observation {
    Observation {
        profile: c.profiles[0].clone(),
        observed_at: NOW,
        failure: None,
        snapshot: Some(Snapshot {
            jobs,
            ..Snapshot::default()
        }),
    }
}

#[test]
fn repeated_snapshots_do_not_duplicate_capacity_and_backlogs_are_bounded() {
    let c = config();
    let mut s = Store::memory().unwrap();
    let report = demand::apply(
        &mut s,
        &c,
        vec![observation(&c, vec![job(1), job(2), job(3)])],
        NOW,
    )
    .unwrap();
    assert_eq!(report[0].added, 2);
    demand::apply(
        &mut s,
        &c,
        vec![observation(&c, vec![job(1), job(2), job(3)])],
        NOW,
    )
    .unwrap();
    assert_eq!(s.all().unwrap().len(), 2);
}

#[test]
fn busy_runners_are_not_counted_as_available_capacity() {
    let c = config();
    let mut s = Store::memory().unwrap();
    let mut busy = s.enqueue(&c.profiles[0], "auto:busy").unwrap();
    busy.phase = "running".into();
    busy.runner_id = Some(42);
    s.save(&busy).unwrap();
    let mut observed_busy = observation(&c, vec![job(1)]);
    observed_busy.snapshot.as_mut().unwrap().busy_runner_ids = HashSet::from([42]);
    let report = demand::apply(&mut s, &c, vec![observed_busy], NOW).unwrap();
    assert_eq!(report[0].added, 1);
    let mut o = observation(&c, vec![job(1), job(2)]);
    o.snapshot.as_mut().unwrap().busy_runner_ids = HashSet::new();
    o.snapshot.as_mut().unwrap().idle_runner_ids = HashSet::from([42]);
    let report = demand::apply(&mut s, &c, vec![o], NOW).unwrap();
    assert_eq!(report[0].added, 0);
}

#[test]
fn disappearing_demand_only_cancels_unsent_automatic_requests() {
    let c = config();
    let mut s = Store::memory().unwrap();
    let manual = s.enqueue(&c.profiles[0], "manual").unwrap();
    let pending = s.enqueue(&c.profiles[0], "auto:pending").unwrap();
    let mut busy = s.enqueue(&c.profiles[0], "auto:busy").unwrap();
    busy.phase = "running".into();
    busy.runner_id = Some(42);
    s.save(&busy).unwrap();
    demand::apply(&mut s, &c, vec![observation(&c, vec![])], NOW).unwrap();
    let rows = s.all().unwrap();
    assert!(!rows.iter().find(|l| l.id == manual.id).unwrap().cancelled);
    assert!(rows.iter().find(|l| l.id == pending.id).unwrap().cancelled);
    assert!(!rows.iter().find(|l| l.id == busy.id).unwrap().cancelled);
}

#[test]
fn outages_and_stale_observations_cannot_cancel_or_allocate() {
    let c = config();
    let mut s = Store::memory().unwrap();
    s.enqueue(&c.profiles[0], "auto:pending").unwrap();
    let mut o = observation(&c, vec![]);
    o.snapshot = None;
    o.failure = Some("queued workflow runs: HTTP 502".into());
    let report = demand::apply(&mut s, &c, vec![o], NOW).unwrap();
    assert_eq!(report[0].issue, Some("discovery_unavailable"));
    let stored = s
        .observation_value(&format!("discovery:{}", c.profiles[0].id))
        .unwrap()
        .unwrap();
    assert_eq!(stored["issue"], "discovery_unavailable");
    assert_eq!(stored["reason"], "queued workflow runs: HTTP 502");
    assert_eq!(
        demand::apply(&mut s, &c, vec![observation(&c, vec![])], NOW + 181).unwrap()[0].issue,
        Some("discovery_stale")
    );
    assert!(!s.all().unwrap()[0].cancelled);
}

#[test]
fn failed_provisioning_backs_off_across_restart() {
    let c = config();
    let mut s = Store::memory().unwrap();
    let mut l = s.enqueue(&c.profiles[0], "auto:failed").unwrap();
    l.phase = "finished".into();
    l.outcome = Some("failed".into());
    l.enqueued_at = NOW;
    s.save(&l).unwrap();
    let report = demand::apply(&mut s, &c, vec![observation(&c, vec![job(1)])], NOW + 10).unwrap();
    assert_eq!(report[0].issue, Some("provisioning_backoff"));
    assert_eq!(s.all().unwrap().len(), 1);
    let mut o = observation(&c, vec![job(1)]);
    o.observed_at = NOW + 301;
    assert_eq!(
        demand::apply(&mut s, &c, vec![o], NOW + 301).unwrap()[0].added,
        1
    );
}

#[test]
fn overlapping_profiles_cannot_claim_the_same_job_twice() {
    let mut c = config();
    let mut other = c.profiles[0].clone();
    other.id = "other".into();
    c.profiles.push(other);
    let mut second = observation(&c, vec![job(1)]);
    second.profile = c.profiles[1].clone();
    let mut s = Store::memory().unwrap();
    demand::apply(&mut s, &c, vec![observation(&c, vec![job(1)]), second], NOW).unwrap();
    assert_eq!(s.all().unwrap().len(), 1);
}

#[test]
fn every_required_label_must_be_supported_and_matching_ignores_case() {
    let c = config();
    let mut s = Store::memory().unwrap();
    let jobs = vec![
        Job {
            id: 1,
            labels: vec!["fleet-pilot-linux".into(), "ARM64".into()],
        },
        Job {
            id: 2,
            labels: vec!["FLEET-PILOT-LINUX".into()],
        },
        Job {
            id: 3,
            labels: vec!["self-hosted".into()],
        },
    ];
    let report = demand::apply(&mut s, &c, vec![observation(&c, jobs)], NOW).unwrap();
    assert_eq!(report[0].queued_jobs, 1);
}

#[test]
fn new_runner_has_a_bounded_connection_grace_period() {
    let c = config();
    let mut s = Store::memory().unwrap();
    let mut lease = s.enqueue(&c.profiles[0], "auto:connecting").unwrap();
    lease.phase = "running".into();
    lease.runner_id = Some(42);
    lease.running_since = Some(NOW);
    s.save(&lease).unwrap();
    let report = demand::apply(&mut s, &c, vec![observation(&c, vec![job(1)])], NOW).unwrap();
    assert_eq!(report[0].supplied, 1);
    assert_eq!(report[0].added, 0);
    let mut o = observation(&c, vec![job(1)]);
    o.observed_at = NOW + 121;
    let report = demand::apply(&mut s, &c, vec![o], NOW + 121).unwrap();
    assert_eq!(report[0].supplied, 0);
    assert_eq!(report[0].added, 1);
}

#[test]
fn disabling_or_changing_a_profile_cancels_old_automatic_queue_entries() {
    let mut c = config();
    let mut s = Store::memory().unwrap();
    s.enqueue(&c.profiles[0], "auto:old").unwrap();
    c.profiles[0].automatic = false;
    demand::apply(&mut s, &c, vec![], NOW).unwrap();
    assert!(s.all().unwrap()[0].cancelled);
}

#[tokio::test]
async fn platform_profiles_share_repository_reads_and_only_matching_jobs_create_demand() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Source(AtomicUsize);
    #[async_trait::async_trait]
    impl DemandSource for Source {
        async fn snapshot(&self, _: &husker_fleet::config::Profile) -> anyhow::Result<Snapshot> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Snapshot {
                jobs: vec![Job {
                    id: 1,
                    labels: vec!["fleet-macos-arm64".into()],
                }],
                ..Snapshot::default()
            })
        }
    }
    let mut c = config();
    let mac: Config = toml::from_str(include_str!("../deploy/fleet.macos.example.toml")).unwrap();
    c.hosts.extend(mac.hosts);
    let mut p = mac.profiles[0].clone();
    p.repository = c.profiles[0].repository.clone();
    c.profiles.push(p);
    c.validate().unwrap();
    let source = Source(AtomicUsize::new(0));
    let observed = demand::observe(&c, &source).await;
    assert_eq!(source.0.load(Ordering::SeqCst), 1);
    assert_eq!(observed.len(), 2);
    let mut s = Store::memory().unwrap();
    let reports = demand::apply(&mut s, &c, observed, chrono::Utc::now().timestamp()).unwrap();
    assert_eq!(reports[0].added, 0);
    assert_eq!(reports[1].added, 1);
    assert_eq!(s.all().unwrap()[0].profile.id, "macos-arm64");
}

async fn remote(State(mode): State<&'static str>, method: Method, uri: Uri) -> Json<Value> {
    assert_eq!(method, Method::GET);
    let path = uri.path();
    if path == "/repos/example/pilot" {
        return Json(json!({"id":1,"private":mode!="public","default_branch":"main"}));
    }
    if path.ends_with("/actions/runs") {
        let query = uri.query().unwrap();
        if !query.contains("status=") {
            assert_eq!(query, "per_page=20");
            let mut runs = Vec::new();
            if mode == "missing-from-filter" {
                runs = vec![
                    json!({"id":10,"status":"in_progress","event":"push","head_repository":{"id":1}}),
                    json!({"id":20,"status":"queued","event":"workflow_dispatch","head_repository":{"id":1}}),
                    json!({"id":30,"status":"completed","event":"push","head_repository":{"id":1}}),
                    json!({"id":40,"status":"queued","event":"pull_request","head_repository":{"id":2},"pull_requests":[{"head":{"repo":{"id":2}}}]}),
                    json!({"id":60,"status":"pending","event":"push","head_repository":{"id":1}}),
                ];
            }
            return Json(json!({"total_count":runs.len(),"workflow_runs":runs}));
        }
        if query.contains("status=pending") && mode == "pending-run" {
            return Json(json!({"total_count":1,"workflow_runs":[
                {"id":50,"status":"pending","event":"push","head_repository":{"id":1}}
            ]}));
        }
        if query.contains("status=queued") || query.contains("status=pending") {
            return Json(json!({"total_count":0,"workflow_runs":[]}));
        }
        if mode.starts_with("workflow-run") {
            return Json(json!({"total_count":4,"workflow_runs":[
                {"id":10,"event":"workflow_run","workflow_id":123,"head_branch":"main","head_repository":{"id":1}},
                {"id":20,"event":"workflow_run","workflow_id":124,"head_branch":"main","head_repository":{"id":1}},
                {"id":30,"event":"workflow_run","workflow_id":123,"head_branch":"topic","head_repository":{"id":1}},
                {"id":40,"event":"workflow_run","workflow_id":123,"head_branch":"main","head_repository":{"id":2}}
            ]}));
        }
        return Json(
            json!({"total_count":1,"workflow_runs":[{"id":10,"event":if mode=="fork"{"pull_request"}else{"push"},"head_repository":{"id":1},"pull_requests":[{"head":{"repo":{"id":2}}}]}]}),
        );
    }
    if path.ends_with("/20/jobs") && mode == "missing-from-filter" {
        return Json(
            json!({"total_count":1,"jobs":[{"id":21,"status":"queued","labels":["fleet-pilot-linux"]}]}),
        );
    }
    // GitHub can leave a run pending after its job is queued.
    if path.ends_with("/50/jobs") && mode == "pending-run" {
        return Json(
            json!({"total_count":1,"jobs":[{"id":51,"status":"queued","labels":["fleet-pilot-linux"]}]}),
        );
    }
    if path.ends_with("/60/jobs") && mode == "missing-from-filter" {
        return Json(
            json!({"total_count":1,"jobs":[{"id":61,"status":"queued","labels":["fleet-pilot-linux"]}]}),
        );
    }
    if path.ends_with("/10/jobs") {
        if mode == "partial" {
            return Json(json!({"total_count":2,"jobs":[]}));
        }
        return Json(
            json!({"total_count":3,"jobs":[{"id":11,"status":"completed"},{"id":12,"status":"in_progress"},{"id":13,"status":"queued","labels":["fleet-pilot-linux"]}]}),
        );
    }
    if path.ends_with("/runners") {
        return Json(
            json!({"total_count":2,"runners":[{"id":42,"busy":false,"status":"online"},{"id":43,"busy":true,"status":"online"}]}),
        );
    }
    panic!("unexpected path {path}");
}

#[tokio::test]
async fn real_http_discovery_finds_queued_jobs_in_running_workflows_and_fails_closed() {
    for mode in [
        "normal",
        "missing-from-filter",
        "pending-run",
        "fork",
        "public",
        "partial",
        "workflow-run-enabled",
        "workflow-run-disabled",
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(remote).with_state(mode);
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let backend = HttpBackend::with_secret_source(&origin, |_| Ok("fake".into())).unwrap();
        let mut config = config();
        if mode == "workflow-run-enabled" {
            config.profiles[0].github_workflow_run = Some(123);
        }
        let result = backend.snapshot(&config.profiles[0]).await;
        match mode {
            "normal" | "missing-from-filter" | "pending-run" | "workflow-run-enabled" => {
                let s = result.unwrap();
                let expected = match mode {
                    "missing-from-filter" => vec![13, 21, 61],
                    "pending-run" => vec![13, 51],
                    _ => vec![13],
                };
                assert_eq!(
                    s.jobs.iter().map(|job| job.id).collect::<Vec<_>>(),
                    expected
                );
                assert_eq!(s.busy_runner_ids, HashSet::from([43]));
            }
            "fork" | "workflow-run-disabled" => assert!(result.unwrap().jobs.is_empty()),
            _ => assert!(result.is_err()),
        }
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn workflow_run_jobs_are_not_shared_with_profiles_without_opt_in() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .fallback(remote)
        .with_state("workflow-run-enabled");
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let backend = HttpBackend::with_secret_source(&origin, |_| Ok("fake".into())).unwrap();
    let mut config = config();
    let mut opted_in = config.profiles[0].clone();
    opted_in.id = "workflow-run-pilot".into();
    opted_in.github_workflow_run = Some(123);
    config.profiles.push(opted_in);
    config.validate().unwrap();

    let observed = demand::observe(&config, &backend).await;
    assert_eq!(observed.len(), 2);
    for observation in observed {
        let jobs = observation.snapshot.unwrap().jobs;
        if observation.profile.id == "workflow-run-pilot" {
            assert_eq!(jobs.iter().map(|job| job.id).collect::<Vec<_>>(), [13]);
        } else {
            assert!(jobs.is_empty());
        }
    }
    server.abort();
    let _ = server.await;
}

#[test]
fn slower_periodic_scan_cannot_overwrite_newer_admission_observation() {
    let c = config();
    let mut s = Store::memory().unwrap();
    let mut fresh = observation(&c, vec![]);
    fresh.observed_at = NOW + 2;
    demand::apply(&mut s, &c, vec![fresh], NOW + 2).unwrap();
    demand::apply(&mut s, &c, vec![observation(&c, vec![job(1)])], NOW + 3).unwrap();
    assert!(s.all().unwrap().is_empty());
    assert_eq!(
        s.observation_value(&format!("discovery:{}", c.profiles[0].id))
            .unwrap()
            .unwrap()["observed_at"],
        NOW + 2
    );
}

#[tokio::test]
async fn snapshot_age_starts_before_the_remote_read_not_when_it_completes() {
    struct Slow(
        std::sync::Arc<tokio::sync::Notify>,
        tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<i64>>>,
    );
    #[async_trait::async_trait]
    impl DemandSource for Slow {
        async fn snapshot(&self, _: &husker_fleet::config::Profile) -> anyhow::Result<Snapshot> {
            self.1
                .lock()
                .await
                .take()
                .unwrap()
                .send(chrono::Utc::now().timestamp())
                .unwrap();
            self.0.notified().await;
            Ok(Snapshot::default())
        }
    }
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let (send, recv) = tokio::sync::oneshot::channel();
    let source = Slow(release.clone(), tokio::sync::Mutex::new(Some(send)));
    let task = tokio::spawn(async move { demand::observe(&config(), &source).await });
    let started = recv.await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    release.notify_one();
    let rows = task.await.unwrap();
    assert!(rows[0].observed_at <= started);
    assert!(rows[0].observed_at < chrono::Utc::now().timestamp());
}

#[tokio::test]
async fn admission_refresh_reads_only_waiting_repositories_and_shares_platform_reads() {
    let mut c = config();
    let repo = c.profiles[0].repository.clone();
    let target = c.profiles[0].id.clone();
    let mut sibling = c.profiles[0].clone();
    sibling.id = "sibling".into();
    c.profiles.push(sibling);
    let mut unrelated = c.profiles[0].clone();
    unrelated.id = "unrelated".into();
    unrelated.repository = "other/unrelated".into();
    c.profiles.push(unrelated);
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let app = Router::new().fallback({
        let calls = calls.clone();
        move |uri: Uri| {
            let calls = calls.clone();
            async move {
                calls.lock().unwrap().push(uri.to_string());
                Json(if uri.path().ends_with("/actions/runs") {
                    json!({"total_count":0,"workflow_runs":[]})
                } else {
                    json!({"id":123,"private":true})
                })
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let source = HttpBackend::with_secret_source(&origin, |_| Ok("test".into())).unwrap();
    let (expanded, observations) = demand::revalidate(&c, &source, &[target]).await.unwrap();
    assert_eq!(expanded.profiles.len(), 3);
    assert_eq!(observations.len(), 2);
    assert!(
        observations
            .iter()
            .all(|o| o.profile.repository == repo && o.snapshot.is_some())
    );
    let paths = calls.lock().unwrap();
    assert_eq!(
        *paths,
        [
            format!("/repos/{repo}"),
            format!("/repos/{repo}/actions/runs?status=queued&per_page=100&page=1"),
            format!("/repos/{repo}/actions/runs?status=in_progress&per_page=100&page=1"),
            format!("/repos/{repo}/actions/runs?status=pending&per_page=100&page=1"),
            format!("/repos/{repo}/actions/runs?per_page=20"),
        ]
    );
    server.abort();
}

#[test]
fn dedicated_linux_arm64_profile_only_supplies_jobs_requesting_its_label() {
    let mut c: Config = toml::from_str(include_str!("../deploy/fleet.pi.example.toml")).unwrap();
    let label = "fleet-linux-arm64-release-build";
    c.profiles[0].labels = vec![label.into()];
    c.profiles[0].automatic = true;
    c.validate().unwrap();

    let mut s = Store::memory().unwrap();
    let jobs = [
        vec!["fleet-linux-arm64".into()],
        vec!["fleet-linux".into()],
        vec!["fleet-linux-arm64-other".into()],
        vec!["fleet-linux-arm64".into(), label.into()],
    ]
    .into_iter()
    .enumerate()
    .map(|(i, labels)| Job {
        id: i as u64 + 1,
        labels,
    })
    .collect();
    let report = demand::apply(&mut s, &c, vec![observation(&c, jobs)], NOW).unwrap();
    assert_eq!(report[0].queued_jobs, 0);
    assert_eq!(report[0].added, 0);
    assert!(s.all().unwrap().is_empty());

    let job = Job {
        id: 5,
        labels: vec![label.into()],
    };
    let report = demand::apply(&mut s, &c, vec![observation(&c, vec![job])], NOW).unwrap();
    assert_eq!(report[0].added, 1);
    assert_eq!(s.all().unwrap()[0].profile.labels, [label]);
}

#[tokio::test]
async fn failed_discovery_reports_which_read_failed_and_why() {
    use axum::{
        http::StatusCode,
        response::{IntoResponse, Response},
    };
    async fn failing(State(mode): State<&'static str>, uri: Uri) -> Response {
        let query = uri.query().unwrap_or_default();
        if !uri.path().ends_with("/actions/runs") {
            return Json(json!({"id":1,"private":true})).into_response();
        }
        if query.contains("status=in_progress") {
            match mode {
                "outage" => {
                    return (StatusCode::BAD_GATEWAY, "secret-response-body").into_response();
                }
                "limited" => {
                    return (
                        StatusCode::FORBIDDEN,
                        [("x-ratelimit-remaining", "0")],
                        "secret-response-body",
                    )
                        .into_response();
                }
                "forbidden" => {
                    return (
                        StatusCode::FORBIDDEN,
                        [("x-ratelimit-remaining", "4000")],
                        "secret-response-body",
                    )
                        .into_response();
                }
                "malformed" => return "secret-response-body".into_response(),
                "shifted" => {
                    return Json(json!({"total_count":2,"workflow_runs":[{"id":7},{"id":7}]}))
                        .into_response();
                }
                "short" => {
                    return Json(json!({"total_count":1,"workflow_runs":[]})).into_response();
                }
                _ => panic!("unexpected mode {mode}"),
            }
        }
        Json(json!({"total_count":0,"workflow_runs":[]})).into_response()
    }
    for (mode, expected) in [
        (
            "outage",
            "in_progress workflow runs: remote request outcome is ambiguous: HTTP 502",
        ),
        (
            "limited",
            "in_progress workflow runs: remote request was rejected: HTTP 403, rate limited",
        ),
        (
            "forbidden",
            "in_progress workflow runs: remote request was rejected: HTTP 403",
        ),
        (
            "malformed",
            "in_progress workflow runs: invalid remote JSON response: unexpected content",
        ),
        (
            "shifted",
            "in_progress workflow runs: unstable discovery pagination",
        ),
        (
            "short",
            "in_progress workflow runs: incomplete discovery pagination: 0 of 1 listed",
        ),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(failing).with_state(mode);
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let backend =
            HttpBackend::with_secret_source(&origin, |_| Ok("secret-token".into())).unwrap();
        let observed = demand::observe(&config(), &backend).await;
        assert!(observed[0].snapshot.is_none());
        assert_eq!(observed[0].failure.as_deref(), Some(expected), "{mode}");
        // Retry and cleanup decisions depend on the failure class underneath.
        let error = backend.snapshot(&config().profiles[0]).await.err().unwrap();
        assert_eq!(
            husker_fleet::ports::definitely_not_applied(
                &husker_fleet::ports::ProviderFailure::wrap(error)
            ),
            matches!(mode, "limited" | "forbidden"),
            "{mode}"
        );
        server.abort();
        let _ = server.await;
    }

    // Port 1 refuses the connection. The reason must not contain the address.
    let backend =
        HttpBackend::with_secret_source("http://127.0.0.1:1", |_| Ok("secret-token".into()))
            .unwrap();
    assert_eq!(
        demand::observe(&config(), &backend).await[0]
            .failure
            .as_deref(),
        Some("repository: remote request was not sent: connection failed")
    );
    let backend = HttpBackend::with_secret_source("http://127.0.0.1:1", |name| {
        anyhow::bail!("no value for {name}")
    })
    .unwrap();
    assert_eq!(
        demand::observe(&config(), &backend).await[0]
            .failure
            .as_deref(),
        Some("repository: remote request was not sent: credential unavailable")
    );
}

/// GitHub can count a run that its list leaves out, or repeat a run across pages, while
/// runs change state. The next read settles it, so the jobs must still be discovered.
#[tokio::test]
async fn discovery_rereads_a_list_that_disagrees_with_its_own_count() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    for stale in [
        json!({"total_count":1,"workflow_runs":[]}),
        json!({"total_count":2,"workflow_runs":[{"id":10},{"id":10}]}),
    ] {
        let reads = std::sync::Arc::new(AtomicUsize::new(0));
        let app = Router::new().fallback({
            let reads = reads.clone();
            move |uri: Uri| {
                let (reads, stale) = (reads.clone(), stale.clone());
                async move {
                    let query = uri.query().unwrap_or_default();
                    Json(if query.contains("status=queued") {
                        if reads.fetch_add(1, Ordering::SeqCst) == 0 {
                            stale
                        } else {
                            json!({"total_count":1,"workflow_runs":[
                                {"id":10,"status":"queued","event":"push","head_repository":{"id":1}}
                            ]})
                        }
                    } else if uri.path().ends_with("/actions/runs") {
                        json!({"total_count":0,"workflow_runs":[]})
                    } else if uri.path().ends_with("/jobs") {
                        json!({"total_count":1,"jobs":[
                            {"id":11,"status":"queued","labels":["fleet-pilot-linux"]}
                        ]})
                    } else if uri.path().ends_with("/runners") {
                        json!({"total_count":0,"runners":[]})
                    } else {
                        json!({"id":1,"private":true})
                    })
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let backend = HttpBackend::with_secret_source(&origin, |_| Ok("fake".into())).unwrap();
        let observed = demand::observe(&config(), &backend).await;
        assert_eq!(observed[0].failure, None);
        let jobs = &observed[0].snapshot.as_ref().unwrap().jobs;
        assert_eq!(jobs.iter().map(|job| job.id).collect::<Vec<_>>(), [11]);
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test(start_paused = true)]
async fn discovery_that_never_answers_reports_the_time_limit() {
    struct Silent;
    #[async_trait::async_trait]
    impl DemandSource for Silent {
        async fn snapshot(&self, _: &husker_fleet::config::Profile) -> anyhow::Result<Snapshot> {
            std::future::pending().await
        }
    }
    let observed = demand::observe(&config(), &Silent).await;
    assert!(observed[0].snapshot.is_none());
    assert_eq!(
        observed[0].failure.as_deref(),
        Some("discovery exceeded 20 seconds")
    );
}
