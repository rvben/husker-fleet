#![allow(clippy::unwrap_used)]
use async_trait::async_trait;
use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use husker_fleet::{
    config::{ApiClient, Config},
    controller::Controller,
    health, ops,
    ports::{Backend, HttpBackend, ImageCall, Jit, Runner, Session, Vm},
    store::{Lease, Store},
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    path::Path,
    process::{Command, Output},
    sync::{Arc, Mutex},
};

const NOW: i64 = 2_000_000_000;
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn image_ref() -> String {
    format!("oci://registry.example/fleet/agent@{DIGEST}")
}

fn image_config(trust: bool, timeout: Option<u32>) -> Config {
    let mut config = Config::parse(include_str!("../fleet.example.toml")).unwrap();
    let mut profile = config.profiles[0].clone();
    profile.direct = false;
    profile.sandbox = true;
    profile.repository.clear();
    profile.github_token_env.clear();
    profile.gitea = None;
    profile.labels.clear();
    profile.automatic = false;
    profile.rootfs.clear();
    profile.kernel.clear();
    profile.initrd = None;
    profile.image = Some(image_ref());
    profile.image_trust = trust.then_some("production".into());
    profile.image_pull_timeout_secs = timeout;
    profile.hosts = vec!["linux-pilot".into()];
    profile.warm_pool = 0;
    profile.renew_secs = None;
    profile.egress_https = None;
    profile.public_egress_deny = None;
    profile.capabilities.clear();
    config.profiles = vec![profile];
    config.validate().unwrap();
    config
}

fn client(profiles: Vec<&str>) -> ApiClient {
    ApiClient {
        id: "agents".into(),
        token_env: "TOK".into(),
        profiles: profiles.into_iter().map(str::to_owned).collect(),
        max_sandboxes: 8,
        max_cpus: None,
        max_memory_mib: None,
    }
}

#[derive(Default)]
struct Scripted {
    ensure: VecDeque<ImageCall>,
    status: VecDeque<ImageCall>,
    ensure_retries: Vec<bool>,
    status_calls: usize,
    creates: usize,
    ensure_delay_ms: u64,
    vm: Option<Vm>,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Scripted>>);

impl Fake {
    fn push_ensure(&self, calls: impl IntoIterator<Item = ImageCall>) {
        self.0.lock().unwrap().ensure.extend(calls);
    }
    fn push_status(&self, calls: impl IntoIterator<Item = ImageCall>) {
        self.0.lock().unwrap().status.extend(calls);
    }
    fn ensure_retries(&self) -> Vec<bool> {
        self.0.lock().unwrap().ensure_retries.clone()
    }
    fn status_calls(&self) -> usize {
        self.0.lock().unwrap().status_calls
    }
    fn creates(&self) -> usize {
        self.0.lock().unwrap().creates
    }
    fn set_ensure_delay_ms(&self, delay: u64) {
        self.0.lock().unwrap().ensure_delay_ms = delay;
    }
}

#[async_trait]
impl Backend for Fake {
    async fn inventory(&self, _: &husker_fleet::config::Host) -> anyhow::Result<Vec<Vm>> {
        Ok(self.0.lock().unwrap().vm.clone().into_iter().collect())
    }
    async fn create_vm(&self, lease: &Lease) -> anyhow::Result<Vm> {
        let mut state = self.0.lock().unwrap();
        state.creates += 1;
        assert!(
            lease.profile.image_digest().is_some(),
            "image profile create must carry a digest"
        );
        let vm = Vm {
            id: "vm-image-1".into(),
            name: lease.name.clone(),
            owner: Some(lease.owner.clone()),
            expires_at: lease.deadline.map(|deadline| {
                chrono::DateTime::from_timestamp(deadline, 0)
                    .unwrap()
                    .to_rfc3339()
            }),
            state: Some("running".into()),
            public_egress_deny: None,
        };
        state.vm = Some(vm.clone());
        Ok(vm)
    }
    async fn image_ensure(&self, _: &Lease, retry: bool) -> ImageCall {
        let (call, delay) = {
            let mut state = self.0.lock().unwrap();
            state.ensure_retries.push(retry);
            (
                state.ensure.pop_front().unwrap_or(ImageCall::Unavailable),
                state.ensure_delay_ms,
            )
        };
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        call
    }
    async fn image_status(&self, _: &Lease) -> ImageCall {
        let mut state = self.0.lock().unwrap();
        state.status_calls += 1;
        state.status.pop_front().unwrap_or(ImageCall::Unavailable)
    }
    async fn vm(&self, lease: &Lease) -> anyhow::Result<Option<Vm>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .vm
            .clone()
            .filter(|vm| vm.name == lease.name))
    }
    async fn preflight(&self, _: &Lease) -> anyhow::Result<()> {
        Ok(())
    }
    async fn jit(&self, _: &Lease) -> anyhow::Result<Jit> {
        anyhow::bail!("jit unavailable")
    }
    async fn launch(&self, _: &Lease, _: &str) -> anyhow::Result<Session> {
        anyhow::bail!("launch unavailable")
    }
    async fn session(&self, _: &Lease) -> anyhow::Result<Session> {
        anyhow::bail!("session unavailable")
    }
    async fn destroy_vm(&self, _: &Lease) -> anyhow::Result<()> {
        self.0.lock().unwrap().vm = None;
        Ok(())
    }
    async fn runners(&self, _: &Lease) -> anyhow::Result<Vec<Runner>> {
        Ok(Vec::new())
    }
    async fn runner(&self, _: &Lease, _: u64) -> anyhow::Result<Option<Runner>> {
        Ok(None)
    }
    async fn delete_runner(&self, _: &Lease, _: u64) -> anyhow::Result<()> {
        Ok(())
    }
}

fn setup(trust: bool, timeout: Option<u32>) -> (Config, Controller<Fake>, Fake) {
    let config = image_config(trust, timeout);
    let mut store = Store::memory().unwrap();
    store
        .observation("controller:last_valid_inventory", &json!(config))
        .unwrap();
    let profile = config.profiles[0].clone();
    store
        .sandbox(&profile, &client(vec!["linux-smoke"]), "img")
        .unwrap();
    let fake = Fake::default();
    (
        config,
        Controller {
            store,
            backend: fake.clone(),
        },
        fake,
    )
}

fn lease(controller: &Controller<Fake>) -> Lease {
    controller.store.all().unwrap().into_iter().next().unwrap()
}

#[tokio::test]
async fn ensure_polls_policy_reensures_and_creates_once() {
    let (config, mut controller, fake) = setup(true, None);
    fake.push_ensure([ImageCall::Pending, ImageCall::Verified]);
    fake.push_status([ImageCall::Pending, ImageCall::Reensure]);
    controller.tick(&config, NOW).await.unwrap();
    assert_eq!(lease(&controller).phase, "reserved");
    assert!(fake.ensure_retries().is_empty());

    controller.tick(&config, NOW + 1).await.unwrap();
    let waiting = lease(&controller);
    assert_eq!(waiting.phase, "reserved");
    assert_eq!(waiting.issue.as_deref(), Some("image_pulling"));
    assert!(waiting.image_polling);
    assert_eq!(waiting.image_started_at, Some(NOW + 1));
    assert_eq!(waiting.image_retry_at, Some(NOW + 2));
    assert_eq!(fake.ensure_retries(), [false]);
    assert_eq!(fake.status_calls(), 0);

    controller.tick(&config, NOW + 1).await.unwrap();
    assert_eq!(fake.status_calls(), 0, "poll is not repeated before due");
    controller.tick(&config, NOW + 2).await.unwrap();
    assert_eq!(fake.status_calls(), 1);
    assert!(lease(&controller).image_polling);
    controller.tick(&config, NOW + 3).await.unwrap();
    assert_eq!(fake.status_calls(), 2);
    let reensure = lease(&controller);
    assert!(!reensure.image_polling);
    assert_eq!(reensure.issue.as_deref(), Some("image_pulling"));
    assert_eq!(reensure.image_missing_polls, 0);

    controller.tick(&config, NOW + 4).await.unwrap();
    assert_eq!(fake.ensure_retries(), [false, false]);
    assert_eq!(fake.creates(), 1);
    let booted = lease(&controller);
    assert_eq!(booted.phase, "booted");
    assert!(booted.image_started_at.is_none());
    assert!(booted.image_retry_at.is_none());
    assert_eq!(booted.image_retries, 0);
    assert!(!booted.image_polling);

    controller.tick(&config, NOW + 5).await.unwrap();
    assert_eq!(lease(&controller).phase, "running");
    let report = health::report(&controller.store, NOW + 5).unwrap();
    assert_eq!(report.images.len(), 1);
    assert_eq!(report.images[0].state, "present");
    assert!(health::metrics(&report).contains(
        "runner_fleet_image_present{host=\"linux-pilot\",profile=\"linux-smoke\",digest=\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"} 1"
    ));
    assert_eq!(report.image_pull_seconds.count, 1);
    assert_eq!(report.image_pull_seconds.max_seconds, 3);
    assert_eq!(lease(&controller).image_pull_seconds, Some(3));
    let metrics = health::metrics(&report);
    assert!(metrics.contains("runner_fleet_image_pull_seconds_count 1"));
    assert!(metrics.contains("runner_fleet_image_pull_seconds_sum 3"));
    assert!(!report.alerts.iter().any(|a| a.code == "image_missing"));
    // An observation for an older digest is treated as unknown for the new digest.
    let mut changed = config.clone();
    changed.profiles[0].image = Some(format!(
        "oci://registry.example/fleet/agent@{SECOND_DIGEST}"
    ));
    controller
        .store
        .observation("controller:last_valid_inventory", &json!(changed))
        .unwrap();
    let report = health::report(&controller.store, NOW + 5).unwrap();
    assert!(report.images.is_empty());
}

#[tokio::test]
async fn retryable_failure_backs_off_with_retry_true_and_no_host_failure() {
    let (config, mut controller, fake) = setup(false, None);
    fake.push_ensure([
        ImageCall::Retryable {
            code: "store_full".into(),
        },
        ImageCall::Retryable {
            code: "store_full".into(),
        },
        ImageCall::Verified,
    ]);
    controller.tick(&config, NOW).await.unwrap();
    controller.tick(&config, NOW + 1).await.unwrap();
    let waiting = lease(&controller);
    assert_eq!(waiting.phase, "reserved");
    assert_eq!(waiting.image_retry_at, Some(NOW + 6));
    assert_eq!(waiting.image_started_at, Some(NOW + 1));
    assert_eq!(waiting.image_retries, 1);
    assert!(!waiting.image_polling);
    assert!(waiting.image_retry_requested);
    assert_eq!(
        controller
            .store
            .host_circuit_failures("linux-pilot")
            .unwrap(),
        0
    );

    controller.tick(&config, NOW + 5).await.unwrap();
    assert_eq!(fake.ensure_retries(), [false]);
    controller.tick(&config, NOW + 6).await.unwrap();
    let second = lease(&controller);
    assert_eq!(second.image_retries, 2);
    assert_eq!(second.image_retry_at, Some(NOW + 16));
    assert_eq!(fake.ensure_retries(), [false, true]);

    controller.tick(&config, NOW + 15).await.unwrap();
    assert_eq!(fake.ensure_retries(), [false, true]);
    controller.tick(&config, NOW + 16).await.unwrap();
    assert_eq!(fake.ensure_retries(), [false, true, true]);
    assert_eq!(fake.creates(), 1);
    assert_eq!(lease(&controller).phase, "booted");
    assert_eq!(
        controller
            .store
            .host_circuit_failures("linux-pilot")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn terminal_and_unavailable_failures_map_to_bounded_codes() {
    let cases = [
        ("digest_mismatch", "image_digest_mismatch"),
        ("manifest_invalid", "image_manifest_invalid"),
        ("trust_denied", "image_trust_denied"),
        ("trust_policy_unavailable", "image_trust_denied"),
        ("registry_auth", "image_pull_failed"),
        ("registry_not_found", "image_pull_failed"),
        ("pull_failed", "image_pull_failed"),
        ("invalid_reference", "image_unavailable"),
    ];
    for (code, expected) in cases {
        let (config, mut controller, fake) = setup(true, None);
        fake.push_ensure([ImageCall::Terminal { code: code.into() }]);
        controller.tick(&config, NOW).await.unwrap();
        controller.tick(&config, NOW + 1).await.unwrap();
        let failed = lease(&controller);
        assert_eq!(failed.phase, "cleaning", "{code}");
        assert_eq!(failed.outcome.as_deref(), Some("failed"), "{code}");
        assert_eq!(failed.failure.as_deref(), Some(expected), "{code}");
        assert_eq!(fake.creates(), 0, "{code}");
        assert_eq!(
            controller
                .store
                .host_circuit_failures("linux-pilot")
                .unwrap(),
            0,
            "{code}"
        );
        if code == "digest_mismatch" {
            let report = health::report(&controller.store, NOW + 1).unwrap();
            assert!(
                report
                    .alerts
                    .iter()
                    .any(|alert| alert.code == "image_missing")
            );
            assert!(health::metrics(&report).contains("runner_fleet_image_present"));
            assert!(health::metrics(&report).contains("} 0\n"));
        }
        controller.tick(&config, NOW + 2).await.unwrap();
        let finished = lease(&controller);
        assert!(finished.terminal(), "{code}");
        assert_eq!(finished.outcome.as_deref(), Some("failed"), "{code}");
    }

    let (config, mut controller, fake) = setup(false, None);
    fake.push_ensure([ImageCall::Unavailable]);
    controller.tick(&config, NOW).await.unwrap();
    controller.tick(&config, NOW + 1).await.unwrap();
    assert_eq!(
        lease(&controller).failure.as_deref(),
        Some("image_unavailable")
    );
    assert_eq!(
        controller
            .store
            .host_circuit_failures("linux-pilot")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn transport_failure_counts_toward_host_and_retries_without_retry_true() {
    let (config, mut controller, fake) = setup(false, None);
    fake.push_ensure([ImageCall::Transport, ImageCall::Verified]);
    controller.tick(&config, NOW).await.unwrap();
    controller.tick(&config, NOW + 1).await.unwrap();
    let waiting = lease(&controller);
    assert_eq!(waiting.phase, "reserved");
    assert_eq!(waiting.failure, None);
    assert_eq!(waiting.image_retry_at, Some(NOW + 6));
    assert_eq!(waiting.image_started_at, Some(NOW + 1));
    assert!(!waiting.image_retry_requested);
    assert_eq!(
        controller
            .store
            .host_circuit_failures("linux-pilot")
            .unwrap(),
        1
    );
    controller.tick(&config, NOW + 6).await.unwrap();
    assert_eq!(fake.ensure_retries(), [false, false]);
    assert_eq!(fake.creates(), 1);
}

#[tokio::test]
async fn missing_poll_404_reensures_once_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let config = image_config(false, None);
    let profile = config.profiles[0].clone();
    let mut store = Store::init(&path).unwrap();
    store
        .observation("controller:last_valid_inventory", &json!(config))
        .unwrap();
    store
        .sandbox(&profile, &client(vec!["linux-smoke"]), "img")
        .unwrap();
    let fake = Fake::default();
    fake.push_ensure([ImageCall::Pending, ImageCall::Pending]);
    fake.push_status([ImageCall::MissingRecord, ImageCall::MissingRecord]);
    {
        let mut controller = Controller {
            store,
            backend: fake.clone(),
        };
        controller.tick(&config, NOW).await.unwrap();
        controller.tick(&config, NOW + 1).await.unwrap();
        assert!(controller.store.all().unwrap()[0].image_polling);
    }
    {
        let mut controller = Controller {
            store: Store::open(&path).unwrap(),
            backend: fake.clone(),
        };
        controller.tick(&config, NOW + 2).await.unwrap();
        let first_404 = controller.store.all().unwrap().remove(0);
        assert_eq!(first_404.phase, "reserved");
        assert_eq!(first_404.image_missing_polls, 1);
        assert!(!first_404.image_polling);
        assert_eq!(first_404.image_retry_at, None);
        assert_eq!(fake.status_calls(), 1);
    }
    {
        let mut controller = Controller {
            store: Store::open(&path).unwrap(),
            backend: fake.clone(),
        };
        controller.tick(&config, NOW + 3).await.unwrap();
        let second_ensure = controller.store.all().unwrap().remove(0);
        assert_eq!(second_ensure.phase, "reserved");
        assert_eq!(second_ensure.image_missing_polls, 1);
        assert!(second_ensure.image_polling);
        assert_eq!(fake.ensure_retries(), [false, false]);
        controller.tick(&config, NOW + 4).await.unwrap();
        let failed = controller.store.all().unwrap().remove(0);
        assert_eq!(failed.phase, "cleaning");
        assert_eq!(failed.failure.as_deref(), Some("image_unavailable"));
        assert_eq!(failed.image_missing_polls, 2);
        assert_eq!(
            controller
                .store
                .host_circuit_failures("linux-pilot")
                .unwrap(),
            0
        );
        assert_eq!(fake.status_calls(), 2);
    }
}

#[tokio::test]
async fn retryable_status_poll_after_reensure_resets_missing_poll_count() {
    let (config, mut controller, fake) = setup(false, None);
    fake.push_ensure([
        ImageCall::Pending,
        ImageCall::Pending,
        ImageCall::Pending,
        ImageCall::Verified,
    ]);
    fake.push_status([
        ImageCall::MissingRecord,
        ImageCall::Retryable {
            code: "pull_failed".into(),
        },
        ImageCall::MissingRecord,
    ]);
    controller.tick(&config, NOW).await.unwrap();
    controller.tick(&config, NOW + 1).await.unwrap();
    controller.tick(&config, NOW + 2).await.unwrap();
    assert_eq!(lease(&controller).image_missing_polls, 1);
    controller.tick(&config, NOW + 3).await.unwrap();
    assert!(lease(&controller).image_polling);
    assert_eq!(lease(&controller).image_missing_polls, 1);
    controller.tick(&config, NOW + 4).await.unwrap();
    let retrying = lease(&controller);
    assert_eq!(retrying.phase, "reserved");
    assert_eq!(retrying.image_missing_polls, 0);
    assert_eq!(retrying.image_retry_at, Some(NOW + 9));
    assert!(retrying.image_retry_requested);
    controller.tick(&config, NOW + 9).await.unwrap();
    assert_eq!(fake.ensure_retries(), [false, false, true]);
    controller.tick(&config, NOW + 10).await.unwrap();
    let still_waiting = lease(&controller);
    assert_eq!(still_waiting.phase, "reserved");
    assert_eq!(still_waiting.failure, None);
    assert_eq!(still_waiting.image_missing_polls, 1);
    controller.tick(&config, NOW + 11).await.unwrap();
    assert_eq!(fake.ensure_retries(), [false, false, true, false]);
    assert_eq!(lease(&controller).phase, "booted");
    controller.tick(&config, NOW + 12).await.unwrap();
    assert_eq!(lease(&controller).phase, "running");
}

#[tokio::test]
async fn slow_ensure_does_not_consume_vm_lifetime_deadline() {
    let (config, mut controller, fake) = setup(true, None);
    fake.push_ensure([ImageCall::Verified]);
    fake.set_ensure_delay_ms(1_100);
    controller.tick(&config, NOW).await.unwrap();
    controller.tick(&config, NOW + 1).await.unwrap();
    let booted = lease(&controller);
    assert_eq!(booted.phase, "booted");
    assert_eq!(fake.creates(), 1);
    assert!(
        booted.deadline.unwrap() > NOW + 1 + 1800,
        "deadline must be measured after ensure returned, not before it"
    );
    assert_eq!(
        controller
            .store
            .host_circuit_failures("linux-pilot")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn image_wait_timeout_fails_without_extra_worker_calls() {
    let (config, mut controller, fake) = setup(false, Some(30));
    fake.push_ensure([ImageCall::Pending]);
    controller.tick(&config, NOW).await.unwrap();
    controller.tick(&config, NOW + 1).await.unwrap();
    assert_eq!(lease(&controller).image_started_at, Some(NOW + 1));
    controller.tick(&config, NOW + 32).await.unwrap();
    let failed = lease(&controller);
    assert_eq!(failed.phase, "cleaning");
    assert_eq!(failed.failure.as_deref(), Some("image_pull_timed_out"));
    assert_eq!(fake.ensure_retries(), [false]);
    assert_eq!(fake.status_calls(), 0);
    controller.tick(&config, NOW + 33).await.unwrap();
    assert!(lease(&controller).terminal());
}

#[tokio::test]
async fn image_wait_avoids_lease_alerts_and_cancel_clears_stuck_state() {
    let (config, mut controller, fake) = setup(false, Some(300));
    fake.push_ensure([ImageCall::Pending]);
    fake.push_status([ImageCall::Pending]);
    controller.tick(&config, NOW).await.unwrap();
    controller.tick(&config, NOW + 1).await.unwrap();
    controller.tick(&config, NOW + 200).await.unwrap();
    let waiting = lease(&controller);
    assert_eq!(waiting.phase, "reserved");
    assert_eq!(waiting.issue.as_deref(), Some("image_pulling"));
    let report = health::report(&controller.store, NOW + 200).unwrap();
    assert!(
        !report.alerts.iter().any(|alert| matches!(
            alert.code,
            "lease_issue" | "reservation_stalled" | "image_pull_stuck"
        )),
        "{:?}",
        report.alerts
    );
    assert_eq!(report.images.len(), 1);
    assert_eq!(report.images[0].state, "pulling");

    controller.store.cancel(&waiting.id).unwrap();
    controller.tick(&config, NOW + 201).await.unwrap();
    assert!(lease(&controller).terminal());
    assert!(
        controller
            .store
            .observation_value("image:linux-pilot:linux-smoke")
            .unwrap()
            .is_none()
    );
    let report = health::report(&controller.store, NOW + 1000).unwrap();
    assert!(!report.alerts.iter().any(|a| a.code == "image_pull_stuck"));
    assert!(report.images.is_empty());

    // Stuck detection uses started_at, not the refreshed observed_at timestamp.
    controller
        .store
        .observation(
            "image:linux-pilot:linux-smoke",
            &json!({
                "host": "linux-pilot", "profile": "linux-smoke", "digest": DIGEST,
                "state": "pulling", "started_at": NOW, "observed_at": NOW + 990
            }),
        )
        .unwrap();
    let stuck = health::report(&controller.store, NOW + 1000).unwrap();
    assert!(stuck.alerts.iter().any(|a| a.code == "image_pull_stuck"));
    controller
        .store
        .clear_observation("image:linux-pilot:linux-smoke")
        .unwrap();
}

#[tokio::test]
async fn create_image_errors_fail_lease_without_host_failure() {
    for (status, code, expected) in [
        (409, "image_not_present", "image_unavailable"),
        (422, "image_policy_unverified", "image_trust_denied"),
    ] {
        let state = HttpState {
            create_status: status,
            create_body: Some(json!({"error": {"code": code, "retryable": false}})),
            ..Default::default()
        };
        let (origin, _fake, server) = start_http_fake(state).await;
        let mut config = image_config(true, None);
        config.hosts[0].url = origin.clone();
        config.hosts[0].token_env = "FLEET_HUSKER_TOKEN".into();
        let profile = config.profiles[0].clone();
        let mut store = Store::memory().unwrap();
        store
            .observation("controller:last_valid_inventory", &json!(config))
            .unwrap();
        store
            .sandbox(&profile, &client(vec!["linux-smoke"]), "img")
            .unwrap();
        let mut controller = Controller {
            store,
            backend: http_backend(),
        };
        controller.tick(&config, NOW).await.unwrap();
        controller.tick(&config, NOW + 1).await.unwrap();
        let failed = lease_http(&controller);
        assert!(failed.terminal(), "{code}");
        assert_eq!(failed.outcome.as_deref(), Some("failed"), "{code}");
        assert_eq!(failed.failure.as_deref(), Some(expected), "{code}");
        assert!(!failed.create_uncertain, "{code}");
        assert_eq!(
            controller
                .store
                .host_circuit_failures("linux-pilot")
                .unwrap(),
            0,
            "{code}"
        );
        let report = health::report(&controller.store, NOW + 1).unwrap();
        assert!(
            report
                .alerts
                .iter()
                .any(|alert| alert.code == "image_missing")
        );
        server.abort();
    }
}

fn lease_http(controller: &Controller<HttpBackend>) -> Lease {
    controller.store.all().unwrap().into_iter().next().unwrap()
}

#[tokio::test]
async fn create_memory_pressure_requeues_image_lease_without_host_failure() {
    let state = HttpState {
        create_status: 429,
        create_body: Some(json!({"kind": "host_memory_reserve"})),
        ..Default::default()
    };
    let (origin, _fake, server) = start_http_fake(state).await;
    let mut config = image_config(true, None);
    config.hosts[0].url = origin;
    config.hosts[0].token_env = "FLEET_HUSKER_TOKEN".into();
    let profile = config.profiles[0].clone();
    let mut store = Store::memory().unwrap();
    store
        .observation("controller:last_valid_inventory", &json!(config))
        .unwrap();
    store
        .sandbox(&profile, &client(vec!["linux-smoke"]), "img")
        .unwrap();
    let mut controller = Controller {
        store,
        backend: http_backend(),
    };
    controller.tick(&config, NOW).await.unwrap();
    controller.tick(&config, NOW + 1).await.unwrap();
    let requeued = lease_http(&controller);
    assert_eq!(requeued.phase, "queued");
    assert_eq!(requeued.issue.as_deref(), Some("worker_memory_pressure"));
    assert_eq!(requeued.outcome, None);
    assert!(requeued.host.is_none());
    assert!(requeued.deadline.is_none());
    assert!(!requeued.create_uncertain);
    assert_eq!(
        controller
            .store
            .host_circuit_failures("linux-pilot")
            .unwrap(),
        0
    );
    assert!(
        controller
            .store
            .observation_value("admission:memory:linux-pilot")
            .unwrap()
            .is_some()
    );
    server.abort();
}

#[test]
fn image_pull_metric_persists_after_cached_pulls_and_observation_overwrites() {
    let config = image_config(true, None);
    let profile = config.profiles[0].clone();
    let mut store = Store::memory().unwrap();
    store
        .observation("controller:last_valid_inventory", &json!(config))
        .unwrap();
    let client = client(vec!["linux-smoke"]);
    let mut pulled = store.sandbox(&profile, &client, "pulled").unwrap();
    pulled.image_pull_seconds = Some(40);
    store.save(&pulled).unwrap();
    // A later cache hit has no new sample and overwrites the shared observation.
    store.sandbox(&profile, &client, "cached").unwrap();
    store
        .observation(
            "image:linux-pilot:linux-smoke",
            &json!({
                "host": "linux-pilot", "profile": "linux-smoke", "digest": DIGEST,
                "state": "present", "started_at": null, "observed_at": NOW
            }),
        )
        .unwrap();
    let report = health::report(&store, NOW).unwrap();
    assert_eq!(report.image_pull_seconds.count, 1);
    assert_eq!(report.image_pull_seconds.sum_seconds, 40);
    assert!(health::metrics(&report).contains("runner_fleet_image_pull_seconds_count 1"));
}

#[tokio::test]
async fn cancelling_one_waiting_lease_keeps_the_other_leases_present_observation() {
    let mut config = image_config(true, None);
    config.hosts[0].slots = 2;
    config.hosts[0].cpus = 4;
    config.hosts[0].memory_mib = 8192;
    config.validate().unwrap();
    let profile = config.profiles[0].clone();
    let mut store = Store::memory().unwrap();
    store
        .observation("controller:last_valid_inventory", &json!(config))
        .unwrap();
    let client = client(vec!["linux-smoke"]);
    store.sandbox(&profile, &client, "img-a").unwrap();
    store.sandbox(&profile, &client, "img-b").unwrap();
    let fake = Fake::default();
    fake.push_ensure([ImageCall::Pending, ImageCall::Verified]);
    let mut controller = Controller {
        store,
        backend: fake.clone(),
    };
    controller.tick(&config, NOW).await.unwrap();
    controller.tick(&config, NOW + 1).await.unwrap();
    let leases = controller.store.all().unwrap();
    assert_eq!(leases.len(), 2);
    assert_eq!(leases[1].phase, "booted");
    let observation = controller
        .store
        .observation_value("image:linux-pilot:linux-smoke")
        .unwrap()
        .unwrap();
    assert_eq!(observation["state"], "present");
    assert_eq!(observation["lease"], leases[1].id);

    controller.store.cancel(&leases[0].id).unwrap();
    controller.tick(&config, NOW + 2).await.unwrap();
    let after = controller.store.all().unwrap();
    assert!(after[0].terminal());
    assert_eq!(after[1].phase, "running");
    let observation = controller
        .store
        .observation_value("image:linux-pilot:linux-smoke")
        .unwrap()
        .unwrap();
    assert_eq!(observation["state"], "present");
    let report = health::report(&controller.store, NOW + 2).unwrap();
    assert_eq!(report.images.len(), 1);
    assert_eq!(report.images[0].state, "present");
    assert!(!report.alerts.iter().any(|a| a.code == "image_missing"));
}

#[tokio::test]
async fn warm_pool_waits_for_image_without_duplicate_standby() {
    let mut config = image_config(true, None);
    config.profiles[0].warm_pool = 1;
    config.validate().unwrap();
    let fake = Fake::default();
    fake.push_ensure([ImageCall::Pending]);
    fake.push_status([ImageCall::Pending, ImageCall::Verified]);
    let store = Store::memory().unwrap();
    store
        .observation("controller:last_valid_inventory", &json!(config))
        .unwrap();
    let mut controller = Controller {
        store,
        backend: fake.clone(),
    };
    controller.tick(&config, NOW).await.unwrap();
    let leases = controller.store.all().unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].phase, "reserved");
    controller.tick(&config, NOW + 1).await.unwrap();
    let waiting = controller.store.all().unwrap();
    assert_eq!(waiting.len(), 1, "waiting warm lease is not duplicated");
    assert_eq!(waiting[0].issue.as_deref(), Some("image_pulling"));
    assert_eq!(fake.ensure_retries(), [false]);
    controller.tick(&config, NOW + 2).await.unwrap();
    assert_eq!(fake.status_calls(), 1);
    controller.tick(&config, NOW + 3).await.unwrap();
    assert_eq!(fake.ensure_retries(), [false]);
    assert_eq!(fake.creates(), 1);
    for step in 4..7 {
        controller.tick(&config, NOW + step).await.unwrap();
    }
    let ready = controller.store.all().unwrap().remove(0);
    assert_eq!(ready.phase, "running");
    let report = health::report(&controller.store, NOW + 7).unwrap();
    assert_eq!(report.warm_pool.get("linux-smoke"), Some(&1));
}

#[test]
fn image_reference_validation_covers_digest_trust_and_timeout() {
    assert!(husker_fleet::config::valid_image_reference(&image_ref()));
    for bad in [
        "oci://registry/repo:latest",
        "docker://registry/repo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://registry/repo@sha256:ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
        "oci://registry/repo@sha256:short",
        "oci://registry/repo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@x",
        "https://registry-only@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://agent-box@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://ghcr.io/Registry@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://registry.example//repo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://registry.example/../x@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://registry.example/./x@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://registry.example/a:b/c@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://registry.example/-lead@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://registry.example/trail-@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "ftp://registry/repo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert!(!husker_fleet::config::valid_image_reference(bad), "{bad}");
    }
    let https = image_ref().replace("oci://", "https://");
    assert!(husker_fleet::config::valid_image_reference(&https));
    let mut config: Config = toml::from_str(
        &include_str!("../fleet.example.toml").replace(
            "rootfs = \"/var/lib/husker/images/fleet-pilot.ext4\"\nkernel = \"/var/lib/husker/kernels/vmlinux\"\n# Pin the matching initramfs when the kernel has modular network/vsock drivers.\ninitrd = \"/var/lib/husker/kernels/initramfs-x86_64-virt.gz\"\n",
            &format!("image = \"{}\"\n", image_ref()),
        ),
    )
    .unwrap();
    assert!(config.validate().is_ok());
    assert_eq!(config.profiles[0].image_digest(), Some(DIGEST));
    config.profiles[0].image_trust = Some("production".into());
    assert!(config.validate().is_ok());
    config.profiles[0].rootfs = "/still/here.ext4".into();
    assert!(config.validate().is_err());
    config.profiles[0].rootfs.clear();
    config.profiles[0].image_pull_timeout_secs = Some(10);
    assert!(config.validate().is_err());
    config.profiles[0].image_pull_timeout_secs = Some(30);
    config.profiles[0].image_trust = None;
    config.profiles[0].image = Some(https);
    assert!(config.validate().is_ok());
    config.profiles[0].image_trust = Some("production".into());
    assert!(config.validate().is_err());
}

// ---- Fake HTTP worker for probe, backend parsing, CLI and bundle tests ----

#[derive(Clone)]
struct HttpFake(Arc<Mutex<HttpState>>);

struct HttpState {
    capability_images: bool,
    openapi_paths: bool,
    create_image_fields: bool,
    create_requires_paths: bool,
    policies_available: bool,
    policies: Vec<String>,
    ensure_status: u16,
    ensure_body: Value,
    status_status: u16,
    status_body: Value,
    create_status: u16,
    create_body: Option<Value>,
    list_pages: bool,
    prune_body: Value,
    requests: Vec<(String, String, Value)>,
}

impl Default for HttpState {
    fn default() -> Self {
        Self {
            capability_images: true,
            openapi_paths: true,
            create_image_fields: true,
            create_requires_paths: false,
            policies_available: true,
            policies: vec!["production".into()],
            ensure_status: 200,
            ensure_body: json!({
                "state": "present",
                "image": {"digest": DIGEST, "state": "present", "policy_checks": {
                    "production": {"state": "verified", "policy_fingerprint": "sha256:f"}
                }}
            }),
            status_status: 200,
            status_body: json!({
                "digest": DIGEST, "state": "present", "policy_checks": {
                    "production": {"state": "verified", "policy_fingerprint": "sha256:f"}
                }
            }),
            create_status: 200,
            create_body: None,
            list_pages: false,
            prune_body: json!({"dry_run": true, "removed": [], "freed_bytes": 0, "skipped_in_use": []}),
            requests: Vec::new(),
        }
    }
}

async fn dispatch(
    State(fake): State<HttpFake>,
    method: Method,
    uri: Uri,
    _headers: HeaderMap,
    body: Option<Json<Value>>,
) -> Response {
    let body = body.map(|value| value.0).unwrap_or(Value::Null);
    let mut state = fake.0.lock().unwrap();
    let path = uri.path().to_owned();
    state
        .requests
        .push((method.to_string(), uri.to_string(), body.clone()));
    match (method, path.as_str()) {
        (Method::GET, "/v1/health") => Json(json!({
            "status": "ok",
            "backend": "firecracker",
            "capabilities": {
                "images": if state.capability_images { json!(1) } else { Value::Null },
                "oci_import": true
            }
        }))
        .into_response(),
        (Method::GET, "/api-docs/openapi.json") => {
            let mut paths = json!({
                "/v1/vms": {"post": {}, "get": {}},
                "/v1/vms/{name}/session-submissions": {"post": {}},
                "/v1/vms/{name}/ready": {"get": {}},
                "/v1/vms/{name}/sessions": {"get": {}},
                "/v1/vms/{name}/sessions/{id}/events": {"get": {}},
                "/v1/vms/{name}/sessions/{id}/cancel": {"post": {}},
                "/v1/vms/{name}/files/read": {"post": {}},
                "/v1/vms/{name}/files/write": {"post": {}}
            });
            if state.openapi_paths {
                paths["/v1/images"] = json!({"get": {}});
                paths["/v1/images/ensure"] = json!({"post": {}});
                paths["/v1/images/{digest}"] = json!({"get": {}});
                paths["/v1/images/prune"] = json!({"post": {}});
                paths["/v1/image-policies"] = json!({"get": {}});
            }
            let mut create_properties = json!({"name": {}, "rootfs_path": {}});
            if state.create_image_fields {
                create_properties["image_digest"] = json!({});
                create_properties["trust_policy"] = json!({});
            }
            let mut create_schema = json!({"properties": create_properties});
            if state.create_requires_paths {
                create_schema["required"] = json!(["rootfs_path", "kernel_path"]);
            }
            Json(json!({
                "info": {"version": "1.4.0"},
                "paths": paths,
                "components": {"schemas": {
                    "CreateVmApiRequest": {"allOf": [
                        {"$ref": "#/components/schemas/CreateVmRequest"},
                        {"properties": {"expires_after_secs": {}, "owner": {}}}
                    ]},
                    "CreateVmRequest": create_schema
                }}
            }))
            .into_response()
        }
        (Method::GET, "/v1/image-policies") => {
            if state.policies_available {
                Json(json!({"policies": state.policies})).into_response()
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }
        (Method::POST, "/v1/images/ensure") => (
            StatusCode::from_u16(state.ensure_status).unwrap(),
            Json(state.ensure_body.clone()),
        )
            .into_response(),
        (Method::POST, "/v1/images/prune") => {
            let mut result = state.prune_body.clone();
            if let Some(object) = result.as_object_mut() {
                object.insert("dry_run".into(), body["dry_run"].clone());
            }
            Json(result).into_response()
        }
        (Method::GET, "/v1/images") => {
            if state.list_pages {
                if uri.query().is_some_and(|q| q.contains("cursor=")) {
                    Json(json!({
                        "images": [{"digest": SECOND_DIGEST, "state": "present"}],
                        "next_cursor": null,
                        "total": 2
                    }))
                    .into_response()
                } else {
                    Json(json!({
                        "images": [{"digest": DIGEST, "state": "present"}],
                        "next_cursor": SECOND_DIGEST,
                        "total": 2
                    }))
                    .into_response()
                }
            } else {
                Json(json!({
                    "images": [{"digest": DIGEST, "state": "present"}],
                    "next_cursor": null,
                    "total": 1
                }))
                .into_response()
            }
        }
        (Method::GET, "/v1/vms") => Json(Vec::<Value>::new()).into_response(),
        (Method::GET, path) if path.starts_with("/v1/images/") => (
            StatusCode::from_u16(state.status_status).unwrap(),
            Json(state.status_body.clone()),
        )
            .into_response(),
        (Method::POST, "/v1/vms") => {
            if state.create_status != 200 {
                return (
                    StatusCode::from_u16(state.create_status).unwrap(),
                    Json(state.create_body.clone().unwrap_or(Value::Null)),
                )
                    .into_response();
            }
            let expires =
                chrono::Utc::now().timestamp() + body["expires_after_secs"].as_i64().unwrap_or(600);
            Json(json!({
                "id": "vm-http-1",
                "name": body["name"],
                "owner": body["owner"],
                "expires_at": chrono::DateTime::from_timestamp(expires, 0).unwrap().to_rfc3339(),
                "state": null,
                "public_egress_deny": null
            }))
            .into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn start_http_fake(state: HttpState) -> (String, HttpFake, tokio::task::JoinHandle<()>) {
    let fake = HttpFake(Arc::new(Mutex::new(state)));
    let app = Router::new().fallback(dispatch).with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (origin, fake, handle)
}

fn http_backend() -> HttpBackend {
    HttpBackend::with_secret_source("https://api.github.com", |_| Ok("token".into())).unwrap()
}

fn host_for(origin: &str) -> husker_fleet::config::Host {
    let mut config = image_config(true, None);
    config.hosts[0].url = origin.into();
    config.hosts[0].token_env = "FLEET_HUSKER_TOKEN".into();
    config.hosts[0].clone()
}

fn image_lease(config: &Config, host: &husker_fleet::config::Host) -> Lease {
    let profile = config.profiles[0].clone();
    let mut store = Store::memory().unwrap();
    let mut lease = store
        .sandbox(&profile, &client(vec!["linux-smoke"]), "img")
        .unwrap();
    lease.host = Some(host.clone());
    lease.deadline = Some(chrono::Utc::now().timestamp() + 600);
    lease
}

#[tokio::test]
async fn probe_checks_image_capability_paths_policies_and_create_fields() {
    let (origin, fake, server) = start_http_fake(HttpState::default()).await;
    let mut config = image_config(true, None);
    config.hosts[0].url = origin.clone();
    config.hosts[0].token_env = "FLEET_HUSKER_TOKEN".into();
    let backend = http_backend();
    let report = backend.probe(&config).await.unwrap();
    assert!(
        report.passed(),
        "{}",
        serde_json::to_string(&report).unwrap()
    );
    assert_eq!(report.hosts[0].image_api, Some(true));
    assert_eq!(
        report.hosts[0].image_policies,
        Some(vec!["production".into()])
    );
    assert_eq!(report.hosts[0].image_policy_missing, Some(Vec::new()));
    let plan = backend
        .onboard(
            husker_fleet::ports::Onboard {
                id: "linux-new".into(),
                url: origin.clone(),
                token_env: "FLEET_HUSKER_TOKEN".into(),
                arch: Some(husker_fleet::config::Architecture::X64),
                slots: std::num::NonZeroU32::new(2).unwrap(),
                cpus: std::num::NonZeroU32::new(4).unwrap(),
                memory_mib: std::num::NonZeroU32::new(4096).unwrap(),
            },
            &[],
        )
        .await
        .unwrap();
    assert_eq!(plan["api"]["image_api"], true);
    assert_eq!(plan["api"]["image_policies"], json!(["production"]));

    // Missing required policy fails the probe.
    {
        let mut state = fake.0.lock().unwrap();
        state.policies = vec!["staging".into()];
    }
    let report = backend.probe(&config).await.unwrap();
    assert!(!report.passed());
    assert_eq!(
        report.hosts[0].image_policy_missing,
        Some(vec!["production".into()])
    );

    // No trust policy skips required-policy checks.
    let mut untrusted = image_config(false, None);
    untrusted.hosts[0].url = origin.clone();
    untrusted.hosts[0].token_env = "FLEET_HUSKER_TOKEN".into();
    let report = backend.probe(&untrusted).await.unwrap();
    assert!(report.passed());
    assert_eq!(report.hosts[0].image_policy_missing, None);

    // Missing image routes or CreateVmRequest image fields fail an image profile.
    {
        let mut state = fake.0.lock().unwrap();
        state.policies = vec!["production".into()];
        state.openapi_paths = false;
    }
    let report = backend.probe(&config).await.unwrap();
    assert_eq!(report.hosts[0].image_api, Some(false));
    assert!(!report.passed());
    {
        let mut state = fake.0.lock().unwrap();
        state.openapi_paths = true;
        state.capability_images = false;
    }
    let report = backend.probe(&config).await.unwrap();
    assert_eq!(report.hosts[0].image_api, Some(false));
    assert!(!report.passed());
    {
        let mut state = fake.0.lock().unwrap();
        state.capability_images = true;
        state.create_image_fields = false;
    }
    let report = backend.probe(&config).await.unwrap();
    assert_eq!(report.hosts[0].image_api, Some(false));
    assert!(!report.passed());
    {
        let mut state = fake.0.lock().unwrap();
        state.create_image_fields = true;
        state.create_requires_paths = true;
    }
    let report = backend.probe(&config).await.unwrap();
    assert_eq!(report.hosts[0].image_api, Some(false));
    assert!(!report.passed());
    {
        let mut state = fake.0.lock().unwrap();
        state.create_requires_paths = false;
    }

    // Legacy path profiles ignore image advertisement and route mismatches.
    {
        let mut state = fake.0.lock().unwrap();
        state.openapi_paths = false;
        state.capability_images = false;
    }
    let mut legacy = image_config(false, None);
    legacy.profiles[0].image = None;
    legacy.profiles[0].rootfs = "/var/lib/husker/images/fleet-pilot.ext4".into();
    legacy.profiles[0].kernel = "/var/lib/husker/kernels/vmlinux".into();
    legacy.hosts[0].url = origin;
    legacy.hosts[0].token_env = "FLEET_HUSKER_TOKEN".into();
    legacy.validate().unwrap();
    let report = backend.probe(&legacy).await.unwrap();
    assert!(
        report.passed(),
        "{}",
        serde_json::to_string(&report).unwrap()
    );
    assert_eq!(report.hosts[0].image_api, None);
    server.abort();
}

#[tokio::test]
async fn image_http_calls_parse_success_poll_policy_and_error_outcomes() {
    let (origin, fake, server) = start_http_fake(HttpState::default()).await;
    let config = image_config(true, None);
    let host = host_for(&origin);
    let backend = http_backend();
    let profile = &config.profiles[0];
    let ensure = proto_ensure_call(&backend, &host, profile, false).await;
    assert_eq!(ensure, ImageCall::Verified);
    let last = fake.0.lock().unwrap().requests.last().unwrap().clone();
    assert_eq!(last.0, "POST");
    assert_eq!(last.1, "/v1/images/ensure");
    assert_eq!(last.2["reference"], image_ref());
    assert_eq!(last.2["trust_policy"], "production");
    assert_eq!(last.2["retry"], false);
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, true).await,
        ImageCall::Verified
    );
    assert_eq!(
        fake.0.lock().unwrap().requests.last().unwrap().2["retry"],
        true
    );

    let set_ensure = |status: u16, body: Value| {
        let mut state = fake.0.lock().unwrap();
        state.ensure_status = status;
        state.ensure_body = body;
        state.requests.clear();
    };
    set_ensure(
        202,
        json!({"state": "pulling", "image": {"digest": DIGEST, "state": "pulling"}}),
    );
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Pending
    );
    set_ensure(
        200,
        json!({"state": "present", "image": {"digest": DIGEST, "state": "present", "policy_checks": {"production": {"state": "pending"}}}}),
    );
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Pending
    );
    set_ensure(
        200,
        json!({"state": "present", "image": {"digest": DIGEST, "state": "present", "policy_checks": {"production": {"state": "failed", "code": "trust_denied"}}}}),
    );
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Terminal {
            code: "trust_denied".into()
        }
    );
    set_ensure(
        422,
        json!({"error": {"code": "trust_denied", "retryable": false}, "state": "present", "image": {"digest": DIGEST, "state": "present"}}),
    );
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Terminal {
            code: "trust_denied".into()
        }
    );
    set_ensure(
        422,
        json!({"error": {"code": "unknown_secret_code", "retryable": true}}),
    );
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Unavailable
    );
    set_ensure(
        200,
        json!({"state": "present", "image": {"digest": DIGEST, "state": "failed", "error": {"code": "leak-me", "retryable": true}}}),
    );
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Unavailable
    );
    set_ensure(
        422,
        json!({"error": {"code": "store_full", "retryable": true}}),
    );
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Retryable {
            code: "store_full".into()
        }
    );
    set_ensure(507, Value::Null);
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Retryable {
            code: "store_full".into()
        }
    );
    set_ensure(
        429,
        json!({"error": {"code": "retry_rate_limited", "retryable": true}}),
    );
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Retryable {
            code: "retry_rate_limited".into()
        }
    );
    set_ensure(
        400,
        json!({"error": {"code": "invalid_reference", "retryable": false}}),
    );
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Terminal {
            code: "invalid_reference".into()
        }
    );
    for status in [401, 403, 404] {
        set_ensure(status, json!({"error": "ignored"}));
        assert_eq!(
            proto_ensure_call(&backend, &host, profile, false).await,
            ImageCall::Unavailable,
            "{status}"
        );
    }
    set_ensure(500, json!({"secret": "never"}));
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Transport
    );
    set_ensure(503, Value::Null);
    assert_eq!(
        proto_ensure_call(&backend, &host, profile, false).await,
        ImageCall::Transport
    );
    for (status, code) in [(500, "internal"), (502, "trust_denied")] {
        set_ensure(status, json!({"error": {"code": code, "retryable": false}}));
        assert_eq!(
            proto_ensure_call(&backend, &host, profile, false).await,
            ImageCall::Transport,
            "{status} with an envelope is a transport failure"
        );
    }

    let no_trust = image_config(false, None);
    let no_trust_profile = &no_trust.profiles[0];
    set_ensure(
        200,
        json!({"state": "present", "image": {"digest": DIGEST, "state": "present"}}),
    );
    assert_eq!(
        proto_ensure_call(&backend, &host, no_trust_profile, false).await,
        ImageCall::Verified
    );

    let set_status = |status: u16, body: Value| {
        let mut state = fake.0.lock().unwrap();
        state.status_status = status;
        state.status_body = body;
    };
    set_status(
        200,
        json!({"digest": DIGEST, "state": "present", "policy_checks": {"production": {"state": "pending"}}}),
    );
    assert_eq!(
        proto_status_call(&backend, &host, profile).await,
        ImageCall::Reensure
    );
    set_status(
        200,
        json!({"digest": DIGEST, "state": "present", "policy_checks": {"production": {"state": "verified"}}}),
    );
    assert_eq!(
        proto_status_call(&backend, &host, profile).await,
        ImageCall::Verified
    );
    set_status(
        200,
        json!({"digest": DIGEST, "state": "present", "policy_checks": {"production": {"state": "failed", "code": "trust_denied"}}}),
    );
    assert_eq!(
        proto_status_call(&backend, &host, profile).await,
        ImageCall::Terminal {
            code: "trust_denied".into()
        }
    );
    set_status(
        200,
        json!({"digest": DIGEST, "state": "failed", "error": {"code": "pull_failed", "retryable": true}}),
    );
    assert_eq!(
        proto_status_call(&backend, &host, profile).await,
        ImageCall::Retryable {
            code: "pull_failed".into()
        }
    );
    set_status(
        404,
        json!({"error": {"code": "not_found", "retryable": false}}),
    );
    assert_eq!(
        proto_status_call(&backend, &host, profile).await,
        ImageCall::MissingRecord
    );
    set_status(500, Value::Null);
    assert_eq!(
        proto_status_call(&backend, &host, profile).await,
        ImageCall::Transport
    );
    set_status(401, Value::Null);
    assert_eq!(
        proto_status_call(&backend, &host, profile).await,
        ImageCall::Unavailable
    );
    server.abort();
}

async fn proto_ensure_call(
    backend: &HttpBackend,
    host: &husker_fleet::config::Host,
    profile: &husker_fleet::config::Profile,
    retry: bool,
) -> ImageCall {
    backend.image_ensure_profile(host, profile, retry).await
}

async fn proto_status_call(
    backend: &HttpBackend,
    host: &husker_fleet::config::Host,
    profile: &husker_fleet::config::Profile,
) -> ImageCall {
    backend.image_status_profile(host, profile).await
}

#[tokio::test]
async fn create_vm_http_body_uses_image_digest_instead_of_host_paths() {
    let (origin, fake, server) = start_http_fake(HttpState::default()).await;
    let config = image_config(true, None);
    let host = host_for(&origin);
    let backend = http_backend();
    let lease = image_lease(&config, &host);
    let vm = backend.create_vm(&lease).await.unwrap();
    assert_eq!(vm.id, "vm-http-1");
    let recorded = fake.0.lock().unwrap().requests.clone();
    let body = &recorded
        .iter()
        .find(|(method, path, _)| method == "POST" && path == "/v1/vms")
        .unwrap()
        .2;
    assert_eq!(body["image_digest"], DIGEST);
    assert_eq!(body["trust_policy"], "production");
    assert!(body.get("rootfs_path").is_none());
    assert!(body.get("kernel_path").is_none());
    assert!(body.get("initrd_path").is_none());

    let mut legacy = Config::parse(include_str!("../fleet.example.toml")).unwrap();
    legacy.hosts[0].url = origin;
    legacy.hosts[0].token_env = "FLEET_HUSKER_TOKEN".into();
    legacy.profiles[0].cache_volume = Some("fleet-cache".into());
    legacy.validate().unwrap();
    let mut legacy_store = Store::memory().unwrap();
    let legacy_profile = legacy.profiles[0].clone();
    let mut legacy_lease = legacy_store.enqueue(&legacy_profile, "legacy").unwrap();
    legacy_lease.host = Some(legacy.hosts[0].clone());
    legacy_lease.deadline = Some(chrono::Utc::now().timestamp() + 600);
    legacy_lease.name = "rf-legacy".into();
    backend.create_vm(&legacy_lease).await.unwrap();
    let recorded = fake.0.lock().unwrap().requests.clone();
    let body = &recorded.last().unwrap().2;
    assert_eq!(body["rootfs_path"], legacy_profile.rootfs);
    assert_eq!(body["kernel_path"], legacy_profile.kernel);
    assert_eq!(body["volume"], "fleet-cache");
    assert!(body.get("image_digest").is_none());
    server.abort();
}

#[tokio::test]
async fn backend_lists_paginated_images_policies_and_prunes() {
    let state = HttpState {
        list_pages: true,
        ..Default::default()
    };
    let (origin, fake, server) = start_http_fake(state).await;
    let host = host_for(&origin);
    let backend = http_backend();
    assert_eq!(
        backend.image_policies(&host).await.unwrap(),
        ["production".to_owned()]
    );
    let listed = backend.list_images(&host).await.unwrap();
    assert_eq!(listed["total"], 2);
    assert_eq!(listed["images"].as_array().unwrap().len(), 2);
    assert_eq!(listed["images"][0]["digest"], DIGEST);
    assert_eq!(listed["images"][1]["digest"], SECOND_DIGEST);
    assert!(
        fake.0
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|(_, path, _)| path.contains("/v1/images?limit=1000&cursor="))
    );
    let pruned = backend
        .prune_images(&host, vec![DIGEST.into()], 300, true)
        .await
        .unwrap();
    assert_eq!(pruned["dry_run"], true);
    let last = fake.0.lock().unwrap().requests.last().unwrap().clone();
    assert_eq!(last.1, "/v1/images/prune");
    assert_eq!(last.2["keep"], json!([DIGEST]));
    assert_eq!(last.2["min_age_secs"], 300);
    server.abort();
}

fn run_cli(binary_args: &[&str], state: &Path, config: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_husker-fleet"));
    command.current_dir(state.parent().unwrap());
    command.args(binary_args);
    command
        .arg("--state")
        .arg(state)
        .arg("--config")
        .arg(config)
        .args(args)
        .env("FLEET_HUSKER_TOKEN", "token")
        .env_remove("FLEET_GITHUB_TOKEN");
    command.output().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_image_status_ensure_and_prune_use_contract_and_audit() {
    let (origin, fake, server) = start_http_fake(HttpState::default()).await;
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config_path = dir.path().join("fleet.toml");
    let mut config = image_config(true, None);
    config.hosts[0].url = origin.clone();
    config.hosts[0].token_env = "FLEET_HUSKER_TOKEN".into();
    std::fs::write(&config_path, toml::to_string_pretty(&config).unwrap()).unwrap();
    Store::init(&state).unwrap();
    let status = run_cli(&[], &state, &config_path, &["image", "status"]);
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let body: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(body["hosts"][0]["host"], "linux-pilot");
    assert_eq!(body["hosts"][0]["images"][0]["digest"], DIGEST);

    let refused = run_cli(
        &[],
        &state,
        &config_path,
        &["image", "ensure", "--profile", "linux-smoke"],
    );
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--live"));
    let ensured = run_cli(
        &[],
        &state,
        &config_path,
        &[
            "image",
            "ensure",
            "--profile",
            "linux-smoke",
            "--host",
            "linux-pilot",
            "--retry",
            "--live",
        ],
    );
    assert!(
        ensured.status.success(),
        "{}",
        String::from_utf8_lossy(&ensured.stderr)
    );
    let ensured_body: Value = serde_json::from_slice(&ensured.stdout).unwrap();
    assert_eq!(ensured_body[0]["state"], "present");
    let ensure_request = fake.0.lock().unwrap().requests.last().unwrap().clone();
    assert_eq!(ensure_request.1, "/v1/images/ensure");
    assert_eq!(ensure_request.2["retry"], true);
    {
        let store = Store::open_read_only(&state).unwrap();
        let audit = store.audit_log(10).unwrap();
        let last = audit.last().unwrap();
        assert_eq!(last["audit"], "image_ensure");
        assert_eq!(last["host"], "linux-pilot");
        assert_eq!(last["result"], "present");
        let observation = store
            .observation_value("image:linux-pilot:linux-smoke")
            .unwrap()
            .unwrap();
        assert_eq!(observation["state"], "present");
        assert_eq!(observation["digest"], DIGEST);
    }
    // A transport failure does not overwrite a good present observation.
    {
        let mut state = fake.0.lock().unwrap();
        state.ensure_status = 500;
        state.ensure_body = Value::Null;
    }
    let transport = run_cli(
        &[],
        &state,
        &config_path,
        &["image", "ensure", "--profile", "linux-smoke", "--live"],
    );
    assert!(!transport.status.success());
    let observation = Store::open_read_only(&state)
        .unwrap()
        .observation_value("image:linux-pilot:linux-smoke")
        .unwrap()
        .unwrap();
    assert_eq!(observation["state"], "present");
    // A failed ensure records a failed observation; a successful --retry clears it.
    {
        let mut state = fake.0.lock().unwrap();
        state.ensure_status = 422;
        state.ensure_body = json!({"error": {"code": "trust_denied", "retryable": false}});
    }
    let failed = run_cli(
        &[],
        &state,
        &config_path,
        &["image", "ensure", "--profile", "linux-smoke", "--live"],
    );
    assert!(!failed.status.success());
    {
        let observation = Store::open_read_only(&state)
            .unwrap()
            .observation_value("image:linux-pilot:linux-smoke")
            .unwrap()
            .unwrap();
        assert_eq!(observation["state"], "failed");
        assert_eq!(observation["code"], "image_trust_denied");
    }
    {
        let mut state = fake.0.lock().unwrap();
        state.ensure_status = 200;
        state.ensure_body = json!({
            "state": "present",
            "image": {"digest": DIGEST, "state": "present", "policy_checks": {
                "production": {"state": "verified", "policy_fingerprint": "sha256:f"}
            }}
        });
    }
    let recovered = run_cli(
        &[],
        &state,
        &config_path,
        &[
            "image",
            "ensure",
            "--profile",
            "linux-smoke",
            "--retry",
            "--live",
        ],
    );
    assert!(recovered.status.success());
    let recovered_observation = Store::open_read_only(&state)
        .unwrap()
        .observation_value("image:linux-pilot:linux-smoke")
        .unwrap()
        .unwrap();
    assert_eq!(recovered_observation["state"], "present");

    // A 202 ensure is polled to completion; the CLI records the final present state
    // and does not leave a stuck pulling observation behind.
    {
        let mut fake_state = fake.0.lock().unwrap();
        fake_state.ensure_status = 202;
        fake_state.ensure_body = json!({
            "state": "pulling",
            "image": {"digest": DIGEST, "state": "pulling"}
        });
        fake_state.requests.clear();
    }
    let poll_started = std::time::Instant::now();
    let polled = run_cli(
        &[],
        &state,
        &config_path,
        &["image", "ensure", "--profile", "linux-smoke", "--live"],
    );
    assert!(
        polled.status.success(),
        "{}",
        String::from_utf8_lossy(&polled.stderr)
    );
    assert!(
        poll_started.elapsed() >= std::time::Duration::from_millis(900),
        "first status poll must wait about a second after 202"
    );
    let polled_body: Value = serde_json::from_slice(&polled.stdout).unwrap();
    assert_eq!(polled_body[0]["state"], "present");
    assert!(
        fake.0
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|(method, path, _)| method == "GET" && path.contains("/v1/images/sha256:"))
    );
    let polled_observation = Store::open_read_only(&state)
        .unwrap()
        .observation_value("image:linux-pilot:linux-smoke")
        .unwrap()
        .unwrap();
    assert_eq!(polled_observation["state"], "present");
    {
        let store = Store::open(&state).unwrap();
        store
            .observation("controller:last_valid_inventory", &json!(config))
            .unwrap();
        let report = health::report(&store, chrono::Utc::now().timestamp() + 361).unwrap();
        assert!(
            !report
                .alerts
                .iter()
                .any(|alert| alert.code == "image_pull_stuck")
        );
    }

    // A live lease with an older digest is kept even after the profile moved to a new image.
    let old_lease_id;
    {
        let mut store = Store::open(&state).unwrap();
        let old_profile = config.profiles[0].clone();
        let mut lease = store
            .sandbox(&old_profile, &client(vec!["linux-smoke"]), "old")
            .unwrap();
        lease.host = Some(config.hosts[0].clone());
        lease.phase = "running".into();
        old_lease_id = lease.id.clone();
        store.save(&lease).unwrap();
    }
    let explained: Value = serde_json::from_slice(
        &run_cli(&[], &state, &config_path, &["explain", &old_lease_id]).stdout,
    )
    .unwrap();
    assert_eq!(explained["image"]["state"], "present");
    let described: Value = serde_json::from_slice(
        &run_cli(&[], &state, &config_path, &["describe", &old_lease_id]).stdout,
    )
    .unwrap();
    assert_eq!(described["image_observation"]["state"], "present");
    let host_described: Value = serde_json::from_slice(
        &run_cli(
            &[],
            &state,
            &config_path,
            &["describe", "linux-pilot", "--host"],
        )
        .stdout,
    )
    .unwrap();
    assert_eq!(
        host_described["image_observations"]["image:linux-pilot:linux-smoke"]["state"],
        "present"
    );
    config.profiles[0].image = Some(format!(
        "oci://registry.example/fleet/agent@{SECOND_DIGEST}"
    ));
    std::fs::write(&config_path, toml::to_string_pretty(&config).unwrap()).unwrap();
    let dry = run_cli(
        &[],
        &state,
        &config_path,
        &["image", "prune", "--host", "linux-pilot"],
    );
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let pruned: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(pruned["dry_run"], true);
    let prune_request = fake.0.lock().unwrap().requests.last().unwrap().clone();
    assert_eq!(prune_request.1, "/v1/images/prune");
    let keep = prune_request.2["keep"].as_array().unwrap();
    assert!(keep.contains(&json!(DIGEST)));
    assert!(keep.contains(&json!(SECOND_DIGEST)));
    assert_eq!(prune_request.2["dry_run"], true);
    let live = run_cli(
        &[],
        &state,
        &config_path,
        &["image", "prune", "--host", "linux-pilot", "--live"],
    );
    assert!(live.status.success());
    let live_request = fake.0.lock().unwrap().requests.last().unwrap().clone();
    assert_eq!(live_request.2["dry_run"], false);
    let audit = Store::open_read_only(&state)
        .unwrap()
        .audit_log(10)
        .unwrap();
    let last = audit.last().unwrap();
    assert_eq!(last["audit"], "image_prune");
    assert_eq!(last["host"], "linux-pilot");
    server.abort();
}

#[tokio::test]
async fn image_bundle_builds_deterministic_manifest_and_valid_profile_field() {
    let dir = tempfile::tempdir().unwrap();
    let rootfs = dir.path().join("rootfs.ext4");
    let kernel = dir.path().join("vmlinux");
    let initrd = dir.path().join("initramfs");
    std::fs::write(&rootfs, b"rootfs-bytes").unwrap();
    std::fs::write(&kernel, b"kernel-bytes").unwrap();
    std::fs::write(&initrd, b"initrd-bytes").unwrap();
    let output = dir.path().join("bundle.tar");
    let oci_manifest = dir.path().join("bundle.oci.json");
    let summary = ops::image_bundle(&ops::ImageBundleArgs {
        rootfs: rootfs.clone(),
        kernel: kernel.clone(),
        initrd: Some(initrd.clone()),
        marker: "agent-box-v1".into(),
        arch: husker_fleet::config::Architecture::X64,
        output: output.clone(),
        oci_manifest: oci_manifest.clone(),
        reference: "registry.example/fleet/agent-box".into(),
    })
    .unwrap();
    assert!(summary.contains("manifest digest:"));
    let layer_digest = format!("sha256:{}", ops::sha256_file(&output).unwrap());
    let oci_bytes = std::fs::read(&oci_manifest).unwrap();
    let oci: Value = serde_json::from_slice(&oci_bytes).unwrap();
    assert_eq!(oci["schemaVersion"], 2);
    assert_eq!(
        oci["artifactType"],
        "application/vnd.husker.boot-bundle.v1+json"
    );
    assert_eq!(oci["layers"][0]["digest"], layer_digest);
    assert_eq!(
        oci["config"]["mediaType"],
        "application/vnd.oci.empty.v1+json"
    );
    let manifest_digest = format!(
        "sha256:{}",
        ring::digest::digest(&ring::digest::SHA256, &oci_bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    assert!(summary.contains(&format!("sha256:{}", &manifest_digest[7..])));
    let expected_image = format!("oci://registry.example/fleet/agent-box@{manifest_digest}");
    assert!(summary.contains(&format!("image = \"{expected_image}\"")));
    let mut config = image_config(true, None);
    config.profiles[0].image = Some(expected_image);
    config.validate().unwrap();

    // The layer is a deterministic tar containing manifest.json and the boot files.
    let tar = std::fs::read(&output).unwrap();
    assert_eq!(tar.len() % 512, 0);
    let first_name = &tar[..100];
    let name_len = first_name.iter().position(|b| *b == 0).unwrap_or(100);
    assert_eq!(&first_name[..name_len], b"manifest.json");
    let size_field = std::str::from_utf8(&tar[124..135]).unwrap();
    let manifest_len = usize::from_str_radix(size_field, 8).unwrap();
    let manifest: Value = serde_json::from_slice(&tar[512..512 + manifest_len]).unwrap();
    assert_eq!(manifest["schema"], 1);
    assert_eq!(manifest["os"], "linux");
    assert_eq!(manifest["architecture"], "x64");
    assert_eq!(manifest["marker"], "agent-box-v1");
    assert_eq!(manifest["rootfs"]["path"], "disk/rootfs.ext4");
    assert_eq!(manifest["rootfs"]["size_bytes"], 12);
    assert_eq!(
        manifest["kernel"]["digest"],
        format!("sha256:{}", ops::sha256_file(&kernel).unwrap())
    );
    assert_eq!(manifest["initrd"]["path"], "boot/initramfs");
    // Existing outputs and digest-bearing references are refused.
    assert!(
        ops::image_bundle(&ops::ImageBundleArgs {
            rootfs,
            kernel,
            initrd: Some(initrd),
            marker: "agent-box-v1".into(),
            arch: husker_fleet::config::Architecture::X64,
            output: output.clone(),
            oci_manifest: dir.path().join("second.oci.json"),
            reference: "registry.example/fleet/agent-box".into(),
        })
        .is_err()
    );
    assert!(
        ops::image_bundle(&ops::ImageBundleArgs {
            rootfs: dir.path().join("rootfs.ext4"),
            kernel: dir.path().join("vmlinux"),
            initrd: None,
            marker: "agent-box-v1".into(),
            arch: husker_fleet::config::Architecture::X64,
            output: dir.path().join("third.tar"),
            oci_manifest: dir.path().join("third.oci.json"),
            reference: format!("registry.example/fleet/agent-box@{manifest_digest}"),
        })
        .is_err()
    );
    for bad_reference in [
        "oci://registry.example/fleet/agent-box",
        "https://registry.example/fleet/agent-box",
        "registry.example:abc/fleet/agent-box",
        "ghcr.io",
        "registry.example/fleet/Agent-Box",
        "registry.example/fleet/a:b",
        "registry.example/fleet/..",
        "registry.example//fleet/agent-box",
    ] {
        assert!(
            ops::image_bundle(&ops::ImageBundleArgs {
                rootfs: dir.path().join("rootfs.ext4"),
                kernel: dir.path().join("vmlinux"),
                initrd: None,
                marker: "agent-box-v1".into(),
                arch: husker_fleet::config::Architecture::X64,
                output: dir.path().join("bad.tar"),
                oci_manifest: dir.path().join("bad.oci.json"),
                reference: bad_reference.into(),
            })
            .is_err(),
            "{bad_reference}"
        );
    }
    // Bare relative output paths resolve in the current working directory.
    let relative_dir = tempfile::tempdir().unwrap();
    std::fs::write(relative_dir.path().join("rootfs.ext4"), b"rootfs").unwrap();
    std::fs::write(relative_dir.path().join("vmlinux"), b"kernel").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .current_dir(relative_dir.path())
        .args([
            "image",
            "bundle",
            "--rootfs",
            "rootfs.ext4",
            "--kernel",
            "vmlinux",
            "--marker",
            "agent-box-v1",
            "--output",
            "bundle.tar",
            "--oci-manifest",
            "bundle.oci.json",
            "--reference",
            "registry.example/fleet/agent-box",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(relative_dir.path().join("bundle.tar").is_file());
    assert!(relative_dir.path().join("bundle.oci.json").is_file());
}

#[derive(Clone, Default)]
struct PushRegistry {
    blobs: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    manifests: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
}

async fn push_registry_handler(
    State(state): State<PushRegistry>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path();
    if path == "/token" {
        return Json(json!({"token": "push-token"})).into_response();
    }
    if headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        != Some("Bearer push-token")
    {
        let host = headers
            .get("host")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("127.0.0.1");
        let challenge = format!(
            "Bearer realm=\"http://{host}/token\",service=\"registry\",scope=\"repository:fleet/agent:pull,push\""
        );
        return (StatusCode::UNAUTHORIZED, [("www-authenticate", challenge)]).into_response();
    }
    if method == Method::GET && path == "/v2/" {
        return StatusCode::OK.into_response();
    }
    if method == Method::POST && path.ends_with("/blobs/uploads/") {
        return (
            StatusCode::ACCEPTED,
            [("location", format!("{path}upload-1"))],
        )
            .into_response();
    }
    if method == Method::PUT
        && path.contains("/blobs/uploads/")
        && let Some(digest) = uri
            .query()
            .unwrap_or("")
            .split('&')
            .find_map(|pair| pair.strip_prefix("digest="))
    {
        let digest = digest.replace("%3A", ":");
        state.blobs.lock().unwrap().insert(digest, body.to_vec());
        return StatusCode::CREATED.into_response();
    }
    if method == Method::PUT
        && let Some((_, reference)) = path.rsplit_once("/manifests/")
    {
        state
            .manifests
            .lock()
            .unwrap()
            .insert(reference.to_owned(), body.to_vec());
        return StatusCode::CREATED.into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

#[tokio::test]
async fn image_publish_pushes_config_layer_manifest_and_cosign_signature() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use husker_fleet::publish::{ImagePublishArgs, SignAlgorithm, image_publish};
    use ring::rand::SystemRandom;
    use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};

    let state = PushRegistry::default();
    let app = Router::new()
        .fallback(push_registry_handler)
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let reference = format!("127.0.0.1:{}/fleet/agent", addr.port());

    let dir = tempfile::tempdir().unwrap();
    let rootfs = dir.path().join("rootfs.ext4");
    let kernel = dir.path().join("vmlinux");
    let layer = dir.path().join("bundle.tar");
    let manifest = dir.path().join("bundle.oci.json");
    std::fs::write(&rootfs, b"rootfs-bytes").unwrap();
    std::fs::write(&kernel, b"kernel-bytes").unwrap();
    ops::image_bundle(&ops::ImageBundleArgs {
        rootfs,
        kernel,
        initrd: None,
        marker: "agent-box-v1".into(),
        arch: husker_fleet::config::Architecture::X64,
        output: layer.clone(),
        oci_manifest: manifest.clone(),
        reference: reference.clone(),
    })
    .unwrap();

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let public_key = keypair.public_key().as_ref().to_vec();
    let key_path = dir.path().join("signing.pem");
    std::fs::write(
        &key_path,
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(pkcs8.as_ref())
        ),
    )
    .unwrap();
    let summary = image_publish(&ImagePublishArgs {
        oci_manifest: manifest.clone(),
        layer: layer.clone(),
        reference: reference.clone(),
        sign_key: key_path,
        sign_algorithm: SignAlgorithm::Ed25519,
        registry_token: None,
        registry_username: None,
        registry_password: None,
    })
    .await
    .unwrap();

    let manifest_bytes = std::fs::read(&manifest).unwrap();
    let manifest_digest = format!(
        "sha256:{}",
        ring::digest::digest(&ring::digest::SHA256, &manifest_bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    assert_eq!(summary.manifest_digest, manifest_digest);
    assert_eq!(
        summary.image,
        format!("oci://{reference}@{manifest_digest}")
    );
    assert_eq!(
        summary.signature_tag,
        format!(
            "sha256-{}.sig",
            manifest_digest.strip_prefix("sha256:").unwrap()
        )
    );

    {
        let blobs = state.blobs.lock().unwrap();
        assert_eq!(
            blobs["sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"],
            b"{}"
        );
        let layer_digest = format!("sha256:{}", ops::sha256_file(&layer).unwrap());
        assert_eq!(blobs[&layer_digest], std::fs::read(&layer).unwrap());
    }
    let manifests = state.manifests.lock().unwrap().clone();
    assert_eq!(manifests[&manifest_digest], manifest_bytes);
    let signature_manifest: Value =
        serde_json::from_slice(&manifests[&summary.signature_tag]).unwrap();
    let layer = &signature_manifest["layers"][0];
    let payload_digest = layer["digest"].as_str().unwrap().to_owned();
    let signature_b64 = layer["annotations"]["dev.cosignproject.cosign/signature"]
        .as_str()
        .unwrap();
    let payload = state.blobs.lock().unwrap()[&payload_digest].clone();
    let payload_json: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(
        payload_json["critical"]["image"]["docker-manifest-digest"],
        manifest_digest
    );
    let signature = STANDARD.decode(signature_b64).unwrap();
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&payload, &signature)
        .expect("published signature verifies over the payload");

    // A mismatched layer is refused before any registry request.
    let wrong_layer = dir.path().join("wrong.tar");
    std::fs::write(&wrong_layer, b"not-the-layer").unwrap();
    let err = image_publish(&ImagePublishArgs {
        oci_manifest: manifest,
        layer: wrong_layer,
        reference,
        sign_key: dir.path().join("signing.pem"),
        sign_algorithm: SignAlgorithm::Ed25519,
        registry_token: None,
        registry_username: None,
        registry_password: None,
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("layer"), "{err}");
    server.abort();
}
