#![allow(clippy::unwrap_used)]
//! End-to-end & regression tests for Mission Control UI security/metrics/actions,
//! warm pools (claim race, remaining lifetime, profile drift, preemption, isolation),
//! priority & live fair-share scheduling, host circuit-breaker scoping, TUI selection
//! stability, MCP JSON-RPC compliance, safe tar extraction, `up` port conflicts,
//! `doctor`, and `image build`.

use axum::http::StatusCode;
use husker_fleet::{
    config::{ApiClient, Config, Host, Profile},
    controller::Controller,
    display, health, mcp, ops,
    ports::{
        Backend, FailureKind, Jit, ProviderFailure, RemoteFailure, Runner, Session, Unprovisioned,
        Vm,
    },
    store::{Lease, Store},
    tui, ui,
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

fn sandbox_profile(id: &str, hosts: Vec<&str>, warm_pool: u32, priority: u8) -> Profile {
    let mut cfg: Config = toml::from_str(&format!(
        r#"
[[hosts]]
id = "h1"
url = "http://127.0.0.1:17777"
token_env = "H_TOK"
slots = 4
cpus = 8
memory_mib = 8192

[[profiles]]
id = "{id}"
sandbox = true
hosts = ["h1"]
rootfs = "/var/lib/husker/images/box.ext4"
kernel = "/var/lib/husker/kernels/vmlinux"
cpus = 1
memory_mib = 1024
lifetime_secs = 600
renew_secs = 120
warm_pool = {warm_pool}
priority = {priority}
runner_user = "agent"
image_marker = "box-v1"
"#
    ))
    .unwrap();
    let mut p = cfg.profiles.pop().unwrap();
    p.hosts = hosts.into_iter().map(str::to_owned).collect();
    p
}

fn direct_profile(id: &str, hosts: Vec<&str>, warm_pool: u32) -> Profile {
    let mut p = sandbox_profile(id, hosts, warm_pool, 50);
    p.sandbox = false;
    p.direct = true;
    p.renew_secs = None;
    p
}

fn two_host_config(profiles: Vec<Profile>) -> Config {
    let host = |id: &str, port: u16, slots: u32| Host {
        id: id.into(),
        url: format!("http://127.0.0.1:{port}"),
        token_env: "H_TOK".into(),
        slots,
        cpus: slots * 2,
        memory_mib: slots * 2048,
        disk_mib: None,
        disk_report: None,
        backend: Default::default(),
        architecture: Default::default(),
        linux_vmm: Default::default(),
        labels: Default::default(),
        taints: Default::default(),
    };
    Config {
        hosts: vec![host("h1", 17777, 2), host("h2", 17778, 2)],
        profiles,
        github_app: None,
        repository_discovery: None,
        api_clients: vec![],
        priority_classes: Default::default(),
        owner_limits: Default::default(),
        auto_resume_quarantined_secs: None,
    }
}

#[derive(Clone, Default)]
struct FakeBackend {
    vms: Arc<Mutex<Vec<(String, Vm)>>>,
    preflight_error: Arc<Mutex<Option<String>>>,
    create_error: Arc<Mutex<Option<FailureKind>>>,
    memory_refuse_host: Arc<Mutex<Option<String>>>,
    fail_destroy: Arc<Mutex<bool>>,
    inventory_fails: Arc<Mutex<bool>>,
}

#[async_trait::async_trait]
impl Backend for FakeBackend {
    async fn inventory(&self, host: &Host) -> anyhow::Result<Vec<Vm>> {
        if *self.inventory_fails.lock().unwrap() {
            anyhow::bail!("inventory unavailable");
        }
        Ok(self
            .vms
            .lock()
            .unwrap()
            .iter()
            .filter(|(h, _)| h == &host.id)
            .map(|(_, vm)| vm.clone())
            .collect())
    }
    async fn create_vm(&self, lease: &Lease) -> anyhow::Result<Vm> {
        if let Some(refuse_host) = self.memory_refuse_host.lock().unwrap().as_deref()
            && lease.host.as_ref().is_some_and(|h| h.id == refuse_host)
        {
            return Err(RemoteFailure(FailureKind::HostMemoryPressure).into());
        }
        if let Some(kind) = *self.create_error.lock().unwrap() {
            return Err(RemoteFailure(kind).into());
        }
        let vm = Vm {
            id: format!("vm-{}", lease.id),
            name: lease.name.clone(),
            owner: Some(lease.owner.clone()),
            expires_at: lease
                .deadline
                .map(|d| chrono::DateTime::from_timestamp(d, 0).unwrap().to_rfc3339()),
            state: Some("running".into()),
            public_egress_deny: None,
        };
        let host_id = lease
            .host
            .as_ref()
            .map(|h| h.id.clone())
            .unwrap_or_default();
        self.vms.lock().unwrap().push((host_id, vm.clone()));
        Ok(vm)
    }
    async fn vm(&self, lease: &Lease) -> anyhow::Result<Option<Vm>> {
        let host_id = lease.host.as_ref().map(|h| h.id.as_str());
        Ok(self
            .vms
            .lock()
            .unwrap()
            .iter()
            .find(|(h, v)| {
                v.name == lease.name && host_id.is_none_or(|expected| h.as_str() == expected)
            })
            .map(|(_, v)| v.clone()))
    }
    async fn preflight(&self, _lease: &Lease) -> anyhow::Result<()> {
        match self.preflight_error.lock().unwrap().as_deref() {
            Some("image") => Err(Unprovisioned::ImageCheck.into()),
            Some("provider") => Err(ProviderFailure::wrap(anyhow::Error::from(RemoteFailure(
                FailureKind::NotSent,
            )))),
            Some("host") => Err(RemoteFailure(FailureKind::NotSent).into()),
            _ => Ok(()),
        }
    }
    async fn jit(&self, _lease: &Lease) -> anyhow::Result<Jit> {
        unreachable!()
    }
    async fn launch(&self, _lease: &Lease, _jit: &str) -> anyhow::Result<Session> {
        unreachable!()
    }
    async fn session(&self, _lease: &Lease) -> anyhow::Result<Session> {
        unreachable!()
    }
    async fn destroy_vm(&self, lease: &Lease) -> anyhow::Result<()> {
        if *self.fail_destroy.lock().unwrap() {
            anyhow::bail!("simulated destroy delay");
        }
        self.vms
            .lock()
            .unwrap()
            .retain(|(_, v)| v.name != lease.name);
        Ok(())
    }
    async fn runners(&self, _lease: &Lease) -> anyhow::Result<Vec<Runner>> {
        Ok(vec![])
    }
    async fn runner(&self, _lease: &Lease, _id: u64) -> anyhow::Result<Option<Runner>> {
        Ok(None)
    }
    async fn delete_runner(&self, _lease: &Lease, _id: u64) -> anyhow::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn warm_pool_boots_claims_instantly_and_survives_stale_controller_save() {
    let profile = sandbox_profile("agent-box", vec!["h1"], 1, 80);
    let config = two_host_config(vec![profile.clone()]);
    let backend = FakeBackend::default();
    let mut controller = Controller {
        store: Store::memory().unwrap(),
        backend,
    };
    let now = chrono::Utc::now().timestamp();

    // Tick 1: enqueue warm + admit -> reserved
    controller.tick(&config, now).await.unwrap();
    // Tick 2: create_vm -> booted
    controller.tick(&config, now + 1).await.unwrap();
    // Tick 3: ready + preflight -> running (warm standby ready)
    controller.tick(&config, now + 2).await.unwrap();

    let report = health::report(&controller.store, now + 2).unwrap();
    assert_eq!(report.warm_pool.get("agent-box"), Some(&1));
    let prom = health::metrics(&report);
    assert!(prom.contains("runner_fleet_warm_pool_ready{profile=\"agent-box\"} 1"));

    // Simulate the controller reading the unclaimed warm lease right before a client claims it.
    let stale_warm = controller
        .store
        .all()
        .unwrap()
        .into_iter()
        .find(|l| l.key.starts_with("warm:"))
        .unwrap();
    assert_eq!(json!(stale_warm)["image_verified_at"], now + 2);
    let orig_enqueued = stale_warm.enqueued_at;
    let orig_running = stale_warm.running_since;

    // Client claims the warm VM atomically with an updated `renew_secs` (MED-4).
    let mut updated_profile = profile.clone();
    updated_profile.renew_secs = Some(240);
    let client = ApiClient {
        id: "agents".into(),
        token_env: "TOK".into(),
        profiles: vec!["agent-box".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let leased = controller
        .store
        .sandbox(&updated_profile, &client, "instant-1")
        .unwrap();
    assert_eq!(leased.id, stale_warm.id);
    assert_eq!(leased.sandbox_state(now + 3), "ready");
    assert_eq!(leased.client.as_deref(), Some("agents"));
    assert_eq!(leased.profile.renew_secs, Some(240));
    assert!(leased.claimed_at.is_some());
    // Original boot timestamps are preserved for truthful boot telemetry.
    assert_eq!(leased.enqueued_at, orig_enqueued);
    assert_eq!(leased.running_since, orig_running);

    // Controller now saves its stale unclaimed copy: MUST NOT revert claim OR profile!
    controller.store.save(&stale_warm).unwrap();
    let after = controller.store.lease(&leased.id).unwrap().unwrap();
    assert_eq!(after.client.as_deref(), Some("agents"));
    assert_eq!(after.key, "api:agents:instant-1");
    assert_eq!(after.profile.renew_secs, Some(240));
    assert!(after.claimed_at.is_some());

    // Warm-pool cleanup MUST NOT cancel a lease that was just claimed.
    assert!(!controller.store.cancel_unclaimed_warm(&leased.id).unwrap());
    assert!(
        !controller
            .store
            .lease(&leased.id)
            .unwrap()
            .unwrap()
            .cancelled
    );
}

#[tokio::test]
async fn warm_pool_prewarms_direct_jobs_and_resumes_them_on_claim() {
    let profile = direct_profile("direct-box", vec!["h1"], 1);
    let config = two_host_config(vec![profile.clone()]);
    let mut controller = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    controller.tick(&config, now).await.unwrap();
    controller.tick(&config, now + 1).await.unwrap();
    controller.tick(&config, now + 2).await.unwrap();

    let warm = controller
        .store
        .all()
        .unwrap()
        .into_iter()
        .find(|l| l.key.starts_with("warm:"))
        .unwrap();
    assert_eq!(warm.phase, "running");
    assert!(warm.command.is_none());
    let report = health::report(&controller.store, now + 2).unwrap();
    assert_eq!(report.warm_pool.get("direct-box"), Some(&1));
    assert!(
        health::metrics(&report).contains("runner_fleet_warm_pool_ready{profile=\"direct-box\"} 1")
    );

    let claimed = controller
        .store
        .submit_with_config(&config, &profile, "direct-1", &["/bin/true".into()])
        .unwrap();
    assert_eq!(claimed.id, warm.id);
    assert_eq!(claimed.phase, "booted");
    assert_eq!(claimed.key, "direct-1");
    assert_eq!(
        claimed.command.as_deref(),
        Some(&["/bin/true".to_string()][..])
    );
    assert!(claimed.claimed_at.is_some());

    // A stale controller save of the unclaimed standby must not undo the claim.
    controller.store.save(&warm).unwrap();
    let after = controller.store.lease(&claimed.id).unwrap().unwrap();
    assert_eq!(after.key, "direct-1");
    assert_eq!(after.phase, "booted");
    assert_eq!(
        after.command.as_deref(),
        Some(&["/bin/true".to_string()][..])
    );
    assert!(after.claimed_at.is_some());

    controller.tick(&config, now + 3).await.unwrap();
    let after = controller.store.lease(&claimed.id).unwrap().unwrap();
    assert_eq!(after.phase, "starting");
    assert!(after.image_verified_at.is_some());
    assert!(
        controller
            .store
            .all()
            .unwrap()
            .iter()
            .any(|l| l.key.starts_with("warm:") && l.id != warm.id),
        "claiming a standby should replenish the warm target"
    );
}

#[tokio::test]
async fn warm_pool_enforces_remaining_lifetime_handles_drift_and_preempts_for_demand() {
    let mut profile = sandbox_profile("agent-box", vec!["h1"], 1, 80);
    let mut config = two_host_config(vec![profile.clone()]);
    // Single-slot host h1 so warm VM occupies the only slot.
    config.hosts.retain(|h| h.id == "h1");
    config.hosts[0].slots = 1;

    let mut controller = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    controller.tick(&config, now).await.unwrap();
    controller.tick(&config, now + 1).await.unwrap();
    controller.tick(&config, now + 2).await.unwrap();

    // 1. Remaining lifetime floor: simulate aging the warm VM below half of lifetime (300s).
    let mut warm = controller.store.all().unwrap().pop().unwrap();
    warm.deadline = Some(now + 100); // 100s left on a 600s profile (< 300s floor)
    controller.store.save(&warm).unwrap();

    let client = ApiClient {
        id: "agents".into(),
        token_env: "TOK".into(),
        profiles: vec!["agent-box".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let cold = controller
        .store
        .sandbox(&profile, &client, "needs-full-life")
        .unwrap();
    // Must NOT have claimed the stale warm VM; gets a fresh queued lease instead.
    assert_ne!(cold.id, warm.id);
    assert_eq!(cold.phase, "queued");

    // Next tick: stale warm VM is cancelled AND preempted so real demand takes the slot.
    controller.tick(&config, now + 3).await.unwrap();
    assert!(controller.store.lease(&warm.id).unwrap().unwrap().cancelled);

    // 2. Profile drift: spin up a fresh warm VM, then change `image_marker`.
    let mut c2 = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    c2.tick(&config, now).await.unwrap();
    c2.tick(&config, now + 1).await.unwrap();
    c2.tick(&config, now + 2).await.unwrap();
    let warm_v1 = c2.store.all().unwrap().pop().unwrap();
    assert_eq!(warm_v1.phase, "running");

    profile.image_marker = "box-v2".into();
    config.profiles = vec![profile.clone()];
    c2.tick(&config, now + 3).await.unwrap();
    assert!(c2.store.lease(&warm_v1.id).unwrap().unwrap().cancelled);
    // A replacement warm VM with the new marker is queued.
    let all = c2.store.all().unwrap();
    assert!(
        all.iter()
            .any(|l| l.id != warm_v1.id && l.profile.image_marker == "box-v2")
    );

    // 3. Preemption on 1-slot host when a fresh warm VM holds the slot and real demand arrives.
    let mut c3 = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let p_fresh = sandbox_profile("agent-box", vec!["h1"], 1, 50);
    let p_other = sandbox_profile("other-box", vec!["h1"], 0, 50);
    let mut cfg3 = two_host_config(vec![p_fresh.clone(), p_other.clone()]);
    cfg3.hosts.retain(|h| h.id == "h1");
    cfg3.hosts[0].slots = 1;
    c3.tick(&cfg3, now).await.unwrap();
    c3.tick(&cfg3, now + 1).await.unwrap();
    c3.tick(&cfg3, now + 2).await.unwrap();
    let fresh_warm = c3.store.all().unwrap().pop().unwrap();
    assert_eq!(fresh_warm.phase, "running");

    // Enqueue real demand for `other-box` which cannot claim `agent-box`'s warm VM.
    let c_other = ApiClient {
        id: "other".into(),
        token_env: "TOK".into(),
        profiles: vec!["other-box".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let _demand = c3.store.sandbox(&p_other, &c_other, "real-job").unwrap();
    c3.tick(&cfg3, now + 3).await.unwrap();
    assert!(
        c3.store.lease(&fresh_warm.id).unwrap().unwrap().cancelled,
        "idle warm VM must be preempted when real demand cannot be placed"
    );
}

#[test]
fn priority_and_live_fair_share_ordering_in_admit() {
    let low = sandbox_profile("batch", vec!["h1"], 0, 20);
    let high = sandbox_profile("interactive", vec!["h1"], 0, 90);
    let mut cfg = two_host_config(vec![low.clone(), high.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");
    cfg.hosts[0].slots = 1;

    let mut store = Store::memory().unwrap();
    let client_a = ApiClient {
        id: "alpha".into(),
        token_env: "TOK".into(),
        profiles: vec!["batch".into(), "interactive".into()],
        max_sandboxes: 10,
        max_cpus: None,
        max_memory_mib: None,
    };
    let low_lease = store.sandbox(&low, &client_a, "low-first").unwrap();
    let high_lease = store.sandbox(&high, &client_a, "high-second").unwrap();
    store.admit(&cfg, 1000).unwrap();

    assert_eq!(
        store.lease(&high_lease.id).unwrap().unwrap().phase,
        "reserved"
    );
    assert_eq!(store.lease(&low_lease.id).unwrap().unwrap().phase, "queued");

    // Live fair-share within a single admission pass: alpha queues 2 equal-priority
    // leases first, beta queues 1 on a 2-slot host -> alpha gets 1, beta gets 1!
    let equal = sandbox_profile("shared", vec!["h1"], 0, 50);
    let mut cfg2 = two_host_config(vec![equal.clone()]);
    cfg2.hosts.retain(|h| h.id == "h1");
    cfg2.hosts[0].slots = 2;
    let mut store2 = Store::memory().unwrap();
    let client_b = ApiClient {
        id: "beta".into(),
        token_env: "TOK".into(),
        profiles: vec!["shared".into()],
        max_sandboxes: 10,
        max_cpus: None,
        max_memory_mib: None,
    };
    let a1 = store2.sandbox(&equal, &client_a, "a1").unwrap();
    let a2 = store2.sandbox(&equal, &client_a, "a2").unwrap();
    let b1 = store2.sandbox(&equal, &client_b, "b1").unwrap();
    store2.admit(&cfg2, 1000).unwrap();

    assert_eq!(store2.lease(&a1.id).unwrap().unwrap().phase, "reserved");
    assert_eq!(store2.lease(&b1.id).unwrap().unwrap().phase, "reserved");
    assert_eq!(store2.lease(&a2.id).unwrap().unwrap().phase, "queued");
}

#[tokio::test]
async fn circuit_breaker_ignores_image_errors_but_opens_on_host_failures() {
    let p = sandbox_profile("agent-box", vec!["h1"], 0, 50);
    let mut cfg = two_host_config(vec![p.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");

    // 3 consecutive `ImageCheck` failures MUST NOT open the host circuit.
    let backend = FakeBackend {
        preflight_error: Arc::new(Mutex::new(Some("image".into()))),
        ..Default::default()
    };
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend,
    };
    let client = ApiClient {
        id: "c1".into(),
        token_env: "TOK".into(),
        profiles: vec!["agent-box".into()],
        max_sandboxes: 10,
        max_cpus: None,
        max_memory_mib: None,
    };
    let now = 2_000_000_000i64;
    for i in 0..3 {
        let _ = ctrl
            .store
            .sandbox(&p, &client, &format!("img-{i}"))
            .unwrap();
        ctrl.tick(&cfg, now + i * 10).await.unwrap();
        ctrl.tick(&cfg, now + i * 10 + 1).await.unwrap();
        ctrl.tick(&cfg, now + i * 10 + 2).await.unwrap();
        ctrl.tick(&cfg, now + i * 10 + 3).await.unwrap();
    }
    assert!(
        !ctrl.store.host_circuit_open("h1", now + 40).unwrap(),
        "profile image_check_failed must not open host circuit breaker"
    );
    let failed = ctrl.store.all().unwrap();
    assert_eq!(failed.len(), 3);
    for l in failed {
        assert_eq!(l.failure.as_deref(), Some("image_check_failed"));
        assert!(json!(l)["image_verified_at"].is_null());
    }

    // 3 host-attributable failures DO open the host circuit and route around h1.
    let p2 = sandbox_profile("agent-box", vec!["h1", "h2"], 0, 50);
    let cfg2 = two_host_config(vec![p2.clone()]);
    let mut store = Store::memory().unwrap();
    store
        .observation(
            "controller:last_valid_inventory",
            &serde_json::to_value(&cfg2).unwrap(),
        )
        .unwrap();

    assert!(!store.record_host_failure("h1", 1000).unwrap());
    assert!(!store.record_host_failure("h1", 1005).unwrap());
    assert!(store.record_host_failure("h1", 1010).unwrap());
    assert!(store.host_circuit_open("h1", 1020).unwrap());

    let report = health::report(&store, 1020).unwrap();
    assert!(
        report
            .alerts
            .iter()
            .any(|a| a.code == "host_circuit_open" && a.target == "h1")
    );
    assert!(health::metrics(&report).contains("runner_fleet_host_circuit_open{host=\"h1\"} 1"));

    let lease = store.sandbox(&p2, &client, "routed").unwrap();
    store.admit(&cfg2, 1020).unwrap();
    let placed = store.lease(&lease.id).unwrap().unwrap();
    assert_eq!(placed.host.as_ref().unwrap().id, "h2");

    store.clear_host_circuit("h1").unwrap();
    assert!(!store.host_circuit_open("h1", 1020).unwrap());
}

#[tokio::test]
async fn mission_control_ui_enforces_host_origin_csrf_and_serves_actions() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let mut store = Store::init(&state_dir).unwrap();
    let p = sandbox_profile("agent-box", vec!["h1"], 0, 75);
    let mut cfg = two_host_config(vec![p.clone()]);
    cfg.hosts[0].labels.insert("zone".into(), "east".into());
    cfg.hosts[0].taints.push(husker_fleet::config::Taint {
        key: "gpu".into(),
        value: Some("a100".into()),
    });
    store
        .observation(
            "controller:last_valid_inventory",
            &serde_json::to_value(&cfg).unwrap(),
        )
        .unwrap();
    let client = ApiClient {
        id: "agents".into(),
        token_env: "TOK".into(),
        profiles: vec!["agent-box".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let lease = store.sandbox(&p, &client, "ui-test").unwrap();
    drop(store);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = ui::router(state_dir.clone(), None);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{addr}");

    // 1. Foreign Host header (DNS rebinding) MUST be rejected with 403.
    let res = http
        .get(format!("{base}/api/snapshot"))
        .header("host", format!("attacker.example:{}", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 2. HTML shell serves security headers (anti-clickjacking CSP + X-Frame-Options)
    //    and per-process CSRF token.
    let home_resp = http.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(home_resp.status(), StatusCode::OK);
    assert_eq!(home_resp.headers()["x-frame-options"], "DENY");
    assert_eq!(home_resp.headers()["x-content-type-options"], "nosniff");
    assert_eq!(home_resp.headers()["referrer-policy"], "no-referrer");
    assert!(
        home_resp.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    let html = home_resp.text().await.unwrap();
    assert!(html.contains("Husker Fleet"));
    let csrf = html
        .split(r#"<meta name="husker-csrf" content=""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    assert!(csrf.len() >= 32);

    // 3. POST without CSRF / X-Husker-UI header MUST be rejected with 403.
    let res = http
        .post(format!("{base}/api/hosts/h1/drain"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 4. POST with foreign Origin MUST be rejected with 403 even with headers.
    let res = http
        .post(format!("{base}/api/hosts/h1/drain"))
        .header("origin", "https://evil.example")
        .header("x-husker-ui", "1")
        .header("x-husker-csrf", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 5. Unknown host ID returns 404.
    let res = http
        .post(format!("{base}/api/hosts/ghost-host/drain"))
        .header("x-husker-ui", "1")
        .header("x-husker-csrf", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // 6. Snapshot and live Prometheus /metrics succeed with loopback Host.
    let snap: Value = http
        .get(format!("{base}/api/snapshot"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap["leases"].as_array().unwrap().len(), 1);
    assert_eq!(snap["leases"][0]["conditions"][0]["type"], "Scheduled");
    assert_eq!(snap["leases"][0]["conditions"][1]["reason"], "Queued");
    assert_eq!(snap["hosts"].as_array().unwrap().len(), 2);
    assert_eq!(snap["hosts"][0]["labels"]["zone"], "east");
    assert_eq!(snap["hosts"][0]["taints"][0]["key"], "gpu");
    assert!(snap["audit"].is_array());

    let metrics = http
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("runner_fleet_healthy"));

    // 7. Authenticated same-origin drain, resume, and cancel succeed.
    let res = http
        .post(format!("{base}/api/hosts/h1/drain"))
        .header("origin", &base)
        .header("x-husker-ui", "1")
        .header("x-husker-csrf", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        Store::open_read_only(&state_dir)
            .unwrap()
            .drained("h1")
            .unwrap()
    );
    {
        let store = Store::open(&state_dir).unwrap();
        store
            .drain_with_deadline("h1", true, Some(1_800_000_000))
            .unwrap();
        let report = health::report(&store, 1_700_000_000).unwrap();
        assert_eq!(report.hosts[0].drain_deadline, Some(1_800_000_000));
        for n in 0..5 {
            let _ = store.record_host_failure("h1", 1000 + n).unwrap();
        }
        assert!(store.quarantined("h1").unwrap());
        assert!(store.host_circuit_open("h1", 1010).unwrap());
    }
    let quarantined: Value = http
        .get(format!("{base}/api/snapshot"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(quarantined["health"]["hosts"][0]["quarantined"], true);
    assert_eq!(
        quarantined["health"]["hosts"][0]["conditions"][1]["reason"],
        "Quarantined"
    );

    let res = http
        .post(format!("{base}/api/hosts/h1/resume"))
        .header("origin", &base)
        .header("x-husker-ui", "1")
        .header("x-husker-csrf", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    {
        let store = Store::open_read_only(&state_dir).unwrap();
        assert!(!store.drained("h1").unwrap());
        assert!(!store.quarantined("h1").unwrap());
        assert!(!store.host_circuit_open("h1", 1010).unwrap());
    }

    let res = http
        .post(format!("{base}/api/leases/{}/cancel", lease.id))
        .header("origin", &base)
        .header("x-husker-ui", "1")
        .header("x-husker-csrf", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        Store::open_read_only(&state_dir)
            .unwrap()
            .lease(&lease.id)
            .unwrap()
            .unwrap()
            .cancelled
    );
    {
        let store = Store::open_read_only(&state_dir).unwrap();
        let entries = store.audit_log(10).unwrap();
        let actions: Vec<_> = entries
            .iter()
            .map(|entry| entry["audit"].as_str().unwrap())
            .collect();
        assert_eq!(actions, ["drain", "resume", "cancel"]);
        assert!(entries.iter().all(|entry| entry["actor"] == "ui"));
    }
    let after: Value = http
        .get(format!("{base}/api/snapshot"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let snapshot_actions: Vec<_> = after["audit"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["audit"].as_str().unwrap())
        .collect();
    assert!(snapshot_actions.contains(&"resume"));
    assert!(snapshot_actions.contains(&"cancel"));

    server.abort();
}

#[tokio::test]
async fn up_fails_immediately_when_ui_port_is_already_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let config = dir.path().join("fleet.toml");
    std::fs::write(&config, include_str!("../fleet.example.toml")).unwrap();

    // Occupy a loopback port before running `up`.
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_addr = occupied.local_addr().unwrap();

    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .args([
            "--state",
            state_dir.to_str().unwrap(),
            "--config",
            config.to_str().unwrap(),
            "up",
            "--live",
            "--init",
            "--no-api",
            "--ui-listen",
            &occupied_addr.to_string(),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !out.status.success(),
        "`up` must exit non-zero when UI port is already in use"
    );
    drop(occupied);
}

#[tokio::test]
async fn tui_selection_tracks_lease_id_across_list_changes_and_display_smoke() {
    let mut store = Store::memory().unwrap();
    let p = sandbox_profile("agent-box", vec!["h1"], 0, 50);
    let client = ApiClient {
        id: "agents".into(),
        token_env: "TOK".into(),
        profiles: vec!["agent-box".into()],
        max_sandboxes: 10,
        max_cpus: None,
        max_memory_mib: None,
    };
    let l1 = store.sandbox(&p, &client, "first").unwrap();
    let l2 = store.sandbox(&p, &client, "second").unwrap();

    let leases = store.all().unwrap();
    let visible = tui::filtered_leases(&leases, tui::Filter::Active);
    let mut state = tui::TuiState {
        selected_lease_id: Some(l1.id.clone()),
        ..Default::default()
    };
    let idx_before = state.resolve_lease_index(&visible).unwrap();
    assert_eq!(visible[idx_before].id, l1.id);

    // Now finish l2 (above/beside l1); selection MUST stay pinned to l1's ID.
    let mut l2_done = store.lease(&l2.id).unwrap().unwrap();
    l2_done.phase = "finished".into();
    store.save(&l2_done).unwrap();
    let leases_after = store.all().unwrap();
    let visible_after = tui::filtered_leases(&leases_after, tui::Filter::Active);
    let idx_after = state.resolve_lease_index(&visible_after).unwrap();
    assert_eq!(visible_after[idx_after].id, l1.id);

    let now = 1_700_000_000;
    let report = health::report(&store, now).unwrap();
    let status_text = display::render_status(&leases_after, now, false);
    assert!(status_text.contains("HUSKER FLEET"));
    let health_text = display::render_health(&report, false);
    assert!(health_text.contains("HUSKER FLEET · HEALTH"));

    let frame = tui::render_frame(&report, &leases_after, &mut state, now, 110, 28);
    assert!(frame.contains("HUSKER FLEET"));

    let c = husker_fleet::client::Client::new("http://127.0.0.1:1", "tok".into()).unwrap();
    let unknown = mcp::handle_request(
        &c,
        &json!({"jsonrpc": "2.0", "id": 9, "method": "nope/method"}),
    )
    .await
    .unwrap();
    assert_eq!(unknown["error"]["code"], -32601);

    let dir = tempfile::tempdir().unwrap();
    let doc = ops::doctor(&dir.path().join("nope.toml"), None).await;
    assert!(!doc.passed);
    let doc_text = ops::render_doctor(&doc, false);
    assert!(doc_text.contains("ACTION REQUIRED"));
}

#[tokio::test]
async fn ui_shuts_down_promptly_with_active_sse_stream() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let _store = Store::init(&state_dir).unwrap();

    let listener = ui::bind_listener(&state_dir, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn({
        let state_dir = state_dir.clone();
        async move { ui::serve_on_listener(listener, &state_dir, None, Some(shutdown_rx)).await }
    });

    // Open a live SSE connection and verify it receives the initial frame.
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut sse = http
        .get(format!("http://{addr}/api/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse.status(), StatusCode::OK);
    let first_chunk = tokio::time::timeout(std::time::Duration::from_secs(2), sse.chunk())
        .await
        .unwrap()
        .unwrap();
    assert!(first_chunk.is_some());

    // Signal shutdown WHILE the SSE client is still connected: server MUST exit promptly.
    shutdown_tx.send(true).unwrap();
    let finished = tokio::time::timeout(std::time::Duration::from_secs(3), server)
        .await
        .expect("UI server must shut down cleanly even with open SSE tabs")
        .unwrap();
    assert!(finished.is_ok());
}

#[tokio::test]
async fn warm_pool_metadata_edits_preserve_vms_and_failures_back_off() {
    let mut profile = sandbox_profile("agent-box", vec!["h1"], 1, 50);
    let mut config = two_host_config(vec![profile.clone()]);
    config.hosts.retain(|h| h.id == "h1");

    // 1. Editing non-guest metadata (`priority`, `renew_secs`) must NOT recycle healthy warm VMs.
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    ctrl.tick(&config, now).await.unwrap();
    ctrl.tick(&config, now + 1).await.unwrap();
    ctrl.tick(&config, now + 2).await.unwrap();
    let warm_id = ctrl.store.all().unwrap().pop().unwrap().id;

    profile.priority = 95;
    profile.renew_secs = Some(240);
    config.profiles = vec![profile.clone()];
    ctrl.tick(&config, now + 10).await.unwrap();
    let still_warm = ctrl.store.lease(&warm_id).unwrap().unwrap();
    assert!(
        !still_warm.cancelled && still_warm.phase == "running",
        "editing priority/renew_secs must not recycle healthy warm VMs"
    );

    // 2. Repeated warm failures must back off instead of retrying every tick,
    //    and fixing `image_marker` resets backoff immediately.
    let failing_backend = FakeBackend {
        preflight_error: Arc::new(Mutex::new(Some("image".into()))),
        ..Default::default()
    };
    let mut ctrl2 = Controller {
        store: Store::memory().unwrap(),
        backend: failing_backend,
    };
    // Boot & fail one warm VM
    ctrl2.tick(&config, now).await.unwrap();
    ctrl2.tick(&config, now + 1).await.unwrap();
    ctrl2.tick(&config, now + 2).await.unwrap();
    ctrl2.tick(&config, now + 3).await.unwrap();
    assert_eq!(ctrl2.store.all().unwrap().len(), 1);
    assert_eq!(
        ctrl2.store.all().unwrap()[0].outcome.as_deref(),
        Some("failed")
    );

    // 5 seconds later (< 30s backoff): must NOT enqueue a retry yet.
    ctrl2.tick(&config, now + 8).await.unwrap();
    assert_eq!(
        ctrl2.store.all().unwrap().len(),
        1,
        "warm pool must back off after failure"
    );

    // Fix the image marker: backoff resets immediately!
    profile.image_marker = "box-fixed-v2".into();
    config.profiles = vec![profile];
    ctrl2.tick(&config, now + 9).await.unwrap();
    assert_eq!(
        ctrl2.store.all().unwrap().len(),
        2,
        "fixing guest spec must reset warm pool backoff immediately"
    );
}

#[tokio::test]
async fn preemption_deduplicates_while_cleaning_and_skips_drained_hosts() {
    let warm_p = sandbox_profile("warm-box", vec!["h1"], 2, 50);
    let real_p = sandbox_profile("real-box", vec!["h1"], 0, 50);
    let mut cfg = two_host_config(vec![warm_p.clone(), real_p.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");
    cfg.hosts[0].slots = 2;

    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    // Boot 2 warm VMs filling both slots on h1.
    ctrl.tick(&cfg, now).await.unwrap();
    ctrl.tick(&cfg, now + 1).await.unwrap();
    ctrl.tick(&cfg, now + 2).await.unwrap();
    assert_eq!(
        ctrl.store
            .all()
            .unwrap()
            .iter()
            .filter(|l| l.phase == "running")
            .count(),
        2
    );

    // Queue 1 real job: should preempt ONLY 1 warm VM.
    let client = ApiClient {
        id: "c1".into(),
        token_env: "TOK".into(),
        profiles: vec!["real-box".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let _real = ctrl.store.sandbox(&real_p, &client, "need-one").unwrap();
    ctrl.tick(&cfg, now + 3).await.unwrap();
    let cancelled_after_first = ctrl
        .store
        .all()
        .unwrap()
        .iter()
        .filter(|l| l.key.starts_with("warm:") && (l.cancelled || l.phase == "cleaning"))
        .count();
    assert_eq!(cancelled_after_first, 1);

    // Hold `destroy_vm` in flight so the first victim stays in `cleaning` across
    // the next tick: preemption MUST NOT cancel the second warm VM while the
    // first victim is already freeing its slot.
    *ctrl.backend.fail_destroy.lock().unwrap() = true;
    ctrl.tick(&cfg, now + 4).await.unwrap();
    let warm_still_running = ctrl
        .store
        .all()
        .unwrap()
        .iter()
        .filter(|l| l.key.starts_with("warm:") && !l.cancelled && l.phase == "running")
        .count();
    assert_eq!(
        warm_still_running, 1,
        "must not preempt a second warm VM while first victim is still cleaning"
    );

    // Queue a 4-vCPU demand that still cannot fit on h1 (2 vCPUs total) even if
    // the remaining 1-vCPU warm VM were killed: preemption MUST NOT wastefully kill it!
    let mut big_p = sandbox_profile("big-box", vec!["h1"], 0, 50);
    big_p.cpus = 4;
    let client_big = ApiClient {
        id: "c_big".into(),
        token_env: "TOK".into(),
        profiles: vec!["big-box".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let _big = ctrl.store.sandbox(&big_p, &client_big, "too-big").unwrap();
    ctrl.tick(&cfg, now + 5).await.unwrap();
    let warm_preserved = ctrl
        .store
        .all()
        .unwrap()
        .iter()
        .filter(|l| l.key.starts_with("warm:") && !l.cancelled && l.phase == "running")
        .count();
    assert_eq!(
        warm_preserved, 1,
        "must not wastefully preempt a warm VM when freeing it still cannot fit the demand"
    );
}

#[tokio::test]
async fn ui_token_allows_shell_and_unlocks_via_cookie_and_bearer() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let _store = Store::init(&state_dir).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let app = ui::router_with_options(
        state_dir,
        None,
        rx,
        Some("super-secret-ui-token-0123456789".into()),
    );
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{addr}");

    // Static shell HTML is accessible so the browser can load & prompt for token.
    let html = http
        .get(format!("{base}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf = html
        .split(r#"<meta name="husker-csrf" content=""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();

    // Unauthenticated API & metrics calls get 401.
    assert_eq!(
        http.get(format!("{base}/api/snapshot"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http.get(format!("{base}/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Bearer header works for curl/Prometheus.
    assert_eq!(
        http.get(format!("{base}/metrics"))
            .bearer_auth("super-secret-ui-token-0123456789")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // POST /api/auth exchanges token for HttpOnly SameSite=Strict session cookie.
    let auth_resp = http
        .post(format!("{base}/api/auth"))
        .header("x-husker-ui", "1")
        .header("x-husker-csrf", &csrf)
        .json(&json!({"token": "super-secret-ui-token-0123456789"}))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let set_cookie = auth_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie.split(';').next().unwrap();

    // Cookie unlocks both /api/snapshot and SSE /api/events for the browser.
    assert_eq!(
        http.get(format!("{base}/api/snapshot"))
            .header("cookie", cookie_pair)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    server.abort();
}

#[test]
fn warm_pool_requires_minimum_lifetime_in_config_validation() {
    let bad: Config = toml::from_str(
        r#"
[[hosts]]
id = "h1"
url = "http://127.0.0.1:17777"
token_env = "H_TOK"
slots = 2
cpus = 4
memory_mib = 4096

[[profiles]]
id = "too-short"
sandbox = true
hosts = ["h1"]
rootfs = "/var/lib/husker/images/box.ext4"
kernel = "/var/lib/husker/kernels/vmlinux"
cpus = 1
memory_mib = 1024
lifetime_secs = 120
warm_pool = 1
runner_user = "agent"
image_marker = "box-v1"
"#,
    )
    .unwrap();
    assert!(bad.validate().is_err());
}

#[tokio::test]
async fn provider_outage_does_not_open_host_circuit_while_host_transport_failure_does() {
    let p = sandbox_profile("agent-box", vec!["h1"], 0, 50);
    let mut cfg = two_host_config(vec![p.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");
    let client = ApiClient {
        id: "c1".into(),
        token_env: "TOK".into(),
        profiles: vec!["agent-box".into()],
        max_sandboxes: 10,
        max_cpus: None,
        max_memory_mib: None,
    };

    // 1. Three ProviderFailure errors during preflight MUST NOT open the host circuit (MED-1).
    let mut ctrl_provider = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend {
            preflight_error: Arc::new(Mutex::new(Some("provider".into()))),
            ..Default::default()
        },
    };
    let now = 2_000_000_000i64;
    for i in 0..3 {
        let _ = ctrl_provider
            .store
            .sandbox(&p, &client, &format!("prov-{i}"))
            .unwrap();
        for step in 0..4 {
            ctrl_provider.tick(&cfg, now + i * 10 + step).await.unwrap();
        }
    }
    assert!(
        !ctrl_provider
            .store
            .host_circuit_open("h1", now + 40)
            .unwrap(),
        "CI provider failures must never open the host circuit breaker"
    );

    // 2. Three host connection failures (`NotSent`) during create_vm DO open the host circuit,
    //    whereas three 4xx rejections (`Rejected`) do NOT.
    let mut ctrl_rej = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend {
            create_error: Arc::new(Mutex::new(Some(FailureKind::Rejected))),
            ..Default::default()
        },
    };
    for i in 0..3 {
        let _ = ctrl_rej
            .store
            .sandbox(&p, &client, &format!("rej-{i}"))
            .unwrap();
        ctrl_rej.tick(&cfg, now + i * 10).await.unwrap();
        ctrl_rej.tick(&cfg, now + i * 10 + 1).await.unwrap();
    }
    assert!(
        !ctrl_rej.store.host_circuit_open("h1", now + 35).unwrap(),
        "4xx create rejections must not open the host circuit"
    );

    let mut ctrl_host = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend {
            create_error: Arc::new(Mutex::new(Some(FailureKind::NotSent))),
            ..Default::default()
        },
    };
    for i in 0..3 {
        let _ = ctrl_host
            .store
            .sandbox(&p, &client, &format!("host-{i}"))
            .unwrap();
        ctrl_host.tick(&cfg, now + i * 10).await.unwrap();
        ctrl_host.tick(&cfg, now + i * 10 + 1).await.unwrap();
    }
    assert!(
        ctrl_host.store.host_circuit_open("h1", now + 35).unwrap(),
        "three host connection failures during VM creation must open the host circuit"
    );
}

#[tokio::test]
async fn slow_boot_warm_vm_triggers_backoff_instead_of_churning() {
    let profile = sandbox_profile("agent-box", vec!["h1"], 1, 50);
    let mut cfg = two_host_config(vec![profile.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    // Tick 1: queue + admit warm VM
    ctrl.tick(&cfg, now).await.unwrap();
    // Tick 2: create_vm (sets deadline = now + 1 + 600)
    ctrl.tick(&cfg, now + 1).await.unwrap();
    // Tick 3: guest becomes ready 320s later (> half of 600s lifetime -> already stale!)
    ctrl.tick(&cfg, now + 321).await.unwrap();
    // Tick 4: reconcile_warm_pools retires it as stale AND backs off instead of enqueuing a second VM immediately.
    ctrl.tick(&cfg, now + 322).await.unwrap();
    assert_eq!(
        ctrl.store.all().unwrap().len(),
        1,
        "a warm VM that booted already stale must trigger backoff instead of churning"
    );
}

#[tokio::test]
async fn stuck_cleanup_on_h1_does_not_block_preemption_on_h2() {
    let warm_p = sandbox_profile("warm-box", vec!["h1", "h2"], 2, 50);
    let real_p = sandbox_profile("real-box", vec!["h1", "h2"], 0, 50);
    let mut cfg = two_host_config(vec![warm_p.clone(), real_p.clone()]);
    cfg.hosts[0].slots = 1;
    cfg.hosts[1].slots = 1;

    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    // Boot 2 warm VMs: one on h1, one on h2.
    ctrl.tick(&cfg, now).await.unwrap();
    ctrl.tick(&cfg, now + 1).await.unwrap();
    ctrl.tick(&cfg, now + 2).await.unwrap();

    // Mark h1's warm lease as stuck in cleaning with `create_uncertain = true`
    // AND remove h1's VM from the host so `cleanup` hits the ambiguous-create
    // guard and stays genuinely stuck in `cleaning` across the next tick.
    let mut h1_lease = ctrl
        .store
        .all()
        .unwrap()
        .into_iter()
        .find(|l| l.host.as_ref().is_some_and(|h| h.id == "h1"))
        .unwrap();
    ctrl.backend
        .vms
        .lock()
        .unwrap()
        .retain(|(_, vm)| vm.name != h1_lease.name);
    h1_lease.phase = "cleaning".into();
    h1_lease.create_uncertain = true;
    ctrl.store.save(&h1_lease).unwrap();

    let h2_warm_id = ctrl
        .store
        .all()
        .unwrap()
        .into_iter()
        .find(|l| l.host.as_ref().is_some_and(|h| h.id == "h2"))
        .unwrap()
        .id;

    // Queue real demand that can run on h1 or h2 -> MUST preempt h2's idle warm VM!
    let client = ApiClient {
        id: "c1".into(),
        token_env: "TOK".into(),
        profiles: vec!["real-box".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let demand = ctrl.store.sandbox(&real_p, &client, "blocked").unwrap();
    ctrl.tick(&cfg, now + 3).await.unwrap();

    // Prove h1 stayed genuinely stuck in `cleaning` (did NOT finish freeing its slot).
    let h1_after = ctrl.store.lease(&h1_lease.id).unwrap().unwrap();
    assert_eq!(h1_after.phase, "cleaning");
    assert_eq!(
        h1_after.issue.as_deref(),
        Some("ambiguous_create_requires_inspection")
    );
    assert!(
        ctrl.store.lease(&h2_warm_id).unwrap().unwrap().cancelled,
        "stuck uncertain cleanup on h1 must not block preempting idle warm VM on h2"
    );

    // Next tick finishes h2's warm cleanup and places the demand on h2.
    ctrl.tick(&cfg, now + 4).await.unwrap();
    let placed = ctrl.store.lease(&demand.id).unwrap().unwrap();
    assert_eq!(placed.phase, "reserved");
    assert_eq!(placed.host.as_ref().unwrap().id, "h2");
}

#[tokio::test]
async fn warm_claim_skips_drained_and_circuit_open_hosts_and_retires_them() {
    let profile = sandbox_profile("agent-box", vec!["h1", "h2"], 1, 50);
    let cfg = two_host_config(vec![profile.clone()]);
    let client = ApiClient {
        id: "agents".into(),
        token_env: "TOK".into(),
        profiles: vec!["agent-box".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let now = chrono::Utc::now().timestamp();

    // 1. Drained host: refuse claim and retire on next tick.
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    ctrl.tick(&cfg, now).await.unwrap();
    ctrl.tick(&cfg, now + 1).await.unwrap();
    ctrl.tick(&cfg, now + 2).await.unwrap();

    let warm = ctrl.store.all().unwrap().pop().unwrap();
    let warm_host = warm.host.as_ref().unwrap().id.clone();
    ctrl.store.drain(&warm_host, true).unwrap();

    let leased = ctrl
        .store
        .sandbox(&profile, &client, "skip-drained")
        .unwrap();
    assert_ne!(
        leased.id, warm.id,
        "warm claim must refuse idle warm VMs on drained hosts"
    );
    assert_eq!(leased.phase, "queued");

    ctrl.tick(&cfg, now + 3).await.unwrap();
    assert!(
        ctrl.store.lease(&warm.id).unwrap().unwrap().cancelled,
        "idle warm VM on drained host must be retired"
    );

    // 2. Circuit-open host: refuse claim and retire on next tick.
    let mut ctrl_cb = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    ctrl_cb.tick(&cfg, now).await.unwrap();
    ctrl_cb.tick(&cfg, now + 1).await.unwrap();
    ctrl_cb.tick(&cfg, now + 2).await.unwrap();

    let warm_cb = ctrl_cb.store.all().unwrap().pop().unwrap();
    let cb_host = warm_cb.host.as_ref().unwrap().id.clone();
    assert!(!ctrl_cb.store.record_host_failure(&cb_host, now).unwrap());
    assert!(
        !ctrl_cb
            .store
            .record_host_failure(&cb_host, now + 1)
            .unwrap()
    );
    assert!(
        ctrl_cb
            .store
            .record_host_failure(&cb_host, now + 2)
            .unwrap()
    );
    assert!(ctrl_cb.store.host_circuit_open(&cb_host, now + 2).unwrap());

    let leased_cb = ctrl_cb
        .store
        .sandbox(&profile, &client, "skip-circuit-open")
        .unwrap();
    assert_ne!(
        leased_cb.id, warm_cb.id,
        "warm claim must refuse idle warm VMs on circuit-open hosts"
    );
    assert_eq!(leased_cb.phase, "queued");

    ctrl_cb.tick(&cfg, now + 3).await.unwrap();
    assert!(
        ctrl_cb.store.lease(&warm_cb.id).unwrap().unwrap().cancelled,
        "idle warm VM on circuit-open host must be retired"
    );
}

#[tokio::test]
async fn multi_vm_preemption_frees_enough_resources_for_larger_demand() {
    let mut warm_p = sandbox_profile("warm-1cpu", vec!["h1"], 4, 50);
    warm_p.cpus = 1;
    warm_p.memory_mib = 512;

    let mut two_cpu_p = sandbox_profile("work-2cpu", vec!["h1"], 0, 50);
    two_cpu_p.cpus = 2;
    two_cpu_p.memory_mib = 1024;

    let mut four_cpu_p = sandbox_profile("work-4cpu", vec!["h1"], 0, 50);
    four_cpu_p.cpus = 4;
    four_cpu_p.memory_mib = 2048;

    let mut cfg = two_host_config(vec![warm_p.clone(), two_cpu_p.clone(), four_cpu_p.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");
    cfg.hosts[0].slots = 4;
    cfg.hosts[0].cpus = 4;
    cfg.hosts[0].memory_mib = 4096;

    let client = ApiClient {
        id: "c1".into(),
        token_env: "TOK".into(),
        profiles: vec!["work-2cpu".into(), "work-4cpu".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let now = chrono::Utc::now().timestamp();

    // Case A: 2-CPU demand on a 4-CPU host full of four 1-CPU warm VMs preempts
    // exactly 2 warm VMs and gets placed on the following tick.
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    ctrl.tick(&cfg, now).await.unwrap();
    ctrl.tick(&cfg, now + 1).await.unwrap();
    ctrl.tick(&cfg, now + 2).await.unwrap();
    assert_eq!(
        ctrl.store
            .all()
            .unwrap()
            .iter()
            .filter(|l| l.phase == "running")
            .count(),
        4
    );

    let d2 = ctrl
        .store
        .sandbox(&two_cpu_p, &client, "need-2cpu")
        .unwrap();
    ctrl.tick(&cfg, now + 3).await.unwrap();
    let cancelled_2 = ctrl
        .store
        .all()
        .unwrap()
        .iter()
        .filter(|l| l.key.starts_with("warm:") && (l.cancelled || l.phase == "cleaning"))
        .count();
    assert_eq!(
        cancelled_2, 2,
        "2-CPU demand must preempt exactly 2 of the four 1-CPU warm VMs"
    );

    // Next tick cleans the 2 preempted warm VMs and places the 2-CPU demand.
    ctrl.tick(&cfg, now + 4).await.unwrap();
    assert_eq!(
        ctrl.store.lease(&d2.id).unwrap().unwrap().phase,
        "reserved",
        "2-CPU demand must be placed after the 2 preempted warm VMs clean up"
    );

    // Case B: 4-CPU demand on a 4-CPU host full of four 1-CPU warm VMs preempts
    // all 4 warm VMs and gets placed on the following tick.
    let mut ctrl4 = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    ctrl4.tick(&cfg, now).await.unwrap();
    ctrl4.tick(&cfg, now + 1).await.unwrap();
    ctrl4.tick(&cfg, now + 2).await.unwrap();

    let d4 = ctrl4
        .store
        .sandbox(&four_cpu_p, &client, "need-4cpu")
        .unwrap();
    ctrl4.tick(&cfg, now + 3).await.unwrap();
    let cancelled_4 = ctrl4
        .store
        .all()
        .unwrap()
        .iter()
        .filter(|l| l.key.starts_with("warm:") && (l.cancelled || l.phase == "cleaning"))
        .count();
    assert_eq!(
        cancelled_4, 4,
        "4-CPU demand must preempt all 4 of the 1-CPU warm VMs"
    );
    ctrl4.tick(&cfg, now + 4).await.unwrap();
    assert_eq!(
        ctrl4.store.lease(&d4.id).unwrap().unwrap().phase,
        "reserved",
        "4-CPU demand must be placed after all 4 preempted warm VMs clean up"
    );
}

#[tokio::test]
async fn claimed_warm_vm_resets_warm_pool_failure_backoff() {
    let profile = sandbox_profile("agent-box", vec!["h1"], 1, 50);
    let mut cfg = two_host_config(vec![profile.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");
    cfg.hosts[0].slots = 4;
    let client = ApiClient {
        id: "agents".into(),
        token_env: "TOK".into(),
        profiles: vec!["agent-box".into()],
        max_sandboxes: 10,
        max_cpus: None,
        max_memory_mib: None,
    };

    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let mut now = chrono::Utc::now().timestamp();

    // Alternate: 1 healthy warm VM claimed by a client + 1 failed warm VM across 4 cycles.
    // Because each claimed warm VM resets the failure streak, backoff must stay at 30s
    // (never escalating to 60s/120s/240s).
    for cycle in 0..4 {
        // Boot a healthy warm VM and claim it so `claimed_at` is set.
        *ctrl.backend.preflight_error.lock().unwrap() = None;
        ctrl.tick(&cfg, now).await.unwrap();
        ctrl.tick(&cfg, now + 1).await.unwrap();
        ctrl.tick(&cfg, now + 2).await.unwrap();
        let claimed = ctrl
            .store
            .sandbox(&profile, &client, &format!("claim-{cycle}"))
            .unwrap();
        assert!(
            claimed.claimed_at.is_some(),
            "cycle {cycle}: expected instant claim from warm pool"
        );
        // Release claimed lease cleanly so slots stay available.
        ctrl.store.cancel(&claimed.id).unwrap();
        ctrl.tick(&cfg, now + 3).await.unwrap();

        // Now trigger 1 warm failure.
        *ctrl.backend.preflight_error.lock().unwrap() = Some("image".into());
        let before_fail = ctrl.store.all().unwrap().len();
        // Replacement warm VM may already have been enqueued on `now + 3`, or on `now + 4`.
        for step in 4..9 {
            ctrl.tick(&cfg, now + step).await.unwrap();
        }
        let after_fail = ctrl.store.all().unwrap();
        assert!(
            after_fail.len() >= before_fail,
            "cycle {cycle}: warm replacement should have been attempted"
        );
        assert_eq!(
            after_fail.last().unwrap().outcome.as_deref(),
            Some("failed"),
            "cycle {cycle}: latest warm attempt should have failed"
        );
        let count_after_fail = after_fail.len();

        // 10s later (< 30s): still backed off.
        ctrl.tick(&cfg, now + 18).await.unwrap();
        assert_eq!(
            ctrl.store.all().unwrap().len(),
            count_after_fail,
            "cycle {cycle}: must still be backed off at 10s"
        );

        // 35s after failure (> 30s, < 60s): MUST retry if backoff stayed at 30s!
        *ctrl.backend.preflight_error.lock().unwrap() = None;
        now += 45;
        ctrl.tick(&cfg, now).await.unwrap();
        assert!(
            ctrl.store.all().unwrap().len() > count_after_fail,
            "cycle {cycle}: backoff must stay at 30s after claimed warm VM reset (must not escalate to 60s+)"
        );
        // Advance past the freshly enqueued warm VM so the next cycle starts cleanly.
        ctrl.tick(&cfg, now + 1).await.unwrap();
        ctrl.tick(&cfg, now + 2).await.unwrap();
        // Claim or leave ready for next cycle's claim step:
        now += 3;
    }
}

#[test]
fn warm_prefix_is_reserved_on_enqueue_and_submit() {
    let mut store = Store::memory().unwrap();
    let cfg: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    assert!(store.enqueue(&cfg.profiles[0], "warm:spoof").is_err());

    let mut direct = cfg.profiles[0].clone();
    direct.id = "direct-job".into();
    direct.direct = true;
    direct.repository.clear();
    direct.github_token_env.clear();
    direct.labels.clear();
    assert!(
        store
            .submit(&direct, "warm:spoof", &["/bin/true".into()])
            .is_err()
    );
}

#[tokio::test]
async fn preemption_skips_memory_blocked_host_and_preempts_healthy_host() {
    let warm_p = sandbox_profile("warm-h2", vec!["h2"], 1, 50);
    let real_p = sandbox_profile("real-any", vec!["h1", "h2"], 0, 50);
    let mut cfg = two_host_config(vec![warm_p.clone(), real_p.clone()]);
    cfg.hosts[0].slots = 1;
    cfg.hosts[1].slots = 1;

    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend {
            memory_refuse_host: Arc::new(Mutex::new(Some("h1".into()))),
            ..Default::default()
        },
    };
    let now = chrono::Utc::now().timestamp();
    // Boot 1 warm VM filling h2's only slot.
    ctrl.tick(&cfg, now).await.unwrap();
    ctrl.tick(&cfg, now + 1).await.unwrap();
    ctrl.tick(&cfg, now + 2).await.unwrap();
    let h2_warm_id = ctrl.store.all().unwrap().pop().unwrap().id;

    // Queue real demand eligible on h1 or h2.
    // Tick 1 places it on h1 (which is empty); Tick 2 tries create_vm on h1,
    // gets HostMemoryPressure, requeues it, and records a 60s memory refusal on h1.
    let client = ApiClient {
        id: "c1".into(),
        token_env: "TOK".into(),
        profiles: vec!["real-any".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let demand = ctrl.store.sandbox(&real_p, &client, "mem-block").unwrap();
    ctrl.tick(&cfg, now + 3).await.unwrap(); // reserved on h1
    ctrl.tick(&cfg, now + 4).await.unwrap(); // h1 refuses for memory -> requeued + preempts h2!

    assert!(
        ctrl.store.lease(&h2_warm_id).unwrap().unwrap().cancelled,
        "preemption must skip memory-blocked h1 and preempt idle warm VM on h2"
    );

    // Next tick cleans h2's warm VM and places demand on h2.
    ctrl.tick(&cfg, now + 5).await.unwrap();
    let placed = ctrl.store.lease(&demand.id).unwrap().unwrap();
    assert_eq!(placed.phase, "reserved");
    assert_eq!(placed.host.as_ref().unwrap().id, "h2");
}

#[tokio::test]
async fn preemption_prioritizes_higher_priority_demand_over_older_low_priority() {
    let mut warm_p = sandbox_profile("warm-1cpu", vec!["h1"], 2, 50);
    warm_p.cpus = 1;
    warm_p.memory_mib = 512;

    let mut low_p = sandbox_profile("low-1cpu", vec!["h1"], 0, 1);
    low_p.cpus = 1;
    low_p.memory_mib = 512;

    let mut high_p = sandbox_profile("high-2cpu", vec!["h1"], 0, 99);
    high_p.cpus = 2;
    high_p.memory_mib = 1024;

    let mut cfg = two_host_config(vec![warm_p.clone(), low_p.clone(), high_p.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");
    cfg.hosts[0].slots = 2;
    cfg.hosts[0].cpus = 2;
    cfg.hosts[0].memory_mib = 2048;

    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    // Fill h1 with two 1-CPU warm VMs.
    ctrl.tick(&cfg, now).await.unwrap();
    ctrl.tick(&cfg, now + 1).await.unwrap();
    ctrl.tick(&cfg, now + 2).await.unwrap();

    // Queue older low-priority 1-CPU job FIRST, then high-priority 2-CPU job SECOND.
    let client = ApiClient {
        id: "c1".into(),
        token_env: "TOK".into(),
        profiles: vec!["low-1cpu".into(), "high-2cpu".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let low_job = ctrl.store.sandbox(&low_p, &client, "older-low").unwrap();
    let high_job = ctrl.store.sandbox(&high_p, &client, "newer-high").unwrap();

    ctrl.tick(&cfg, now + 3).await.unwrap();
    let cancelled_warm = ctrl
        .store
        .all()
        .unwrap()
        .iter()
        .filter(|l| l.key.starts_with("warm:") && (l.cancelled || l.phase == "cleaning"))
        .count();
    assert_eq!(
        cancelled_warm, 2,
        "preemption must serve priority-99 2-CPU job first and free both 1-CPU warm VMs"
    );

    ctrl.tick(&cfg, now + 4).await.unwrap();
    assert_eq!(
        ctrl.store.lease(&high_job.id).unwrap().unwrap().phase,
        "reserved",
        "high-priority job must be placed ahead of older low-priority job"
    );
    assert_eq!(
        ctrl.store.lease(&low_job.id).unwrap().unwrap().phase,
        "queued"
    );
}

#[tokio::test]
async fn preemption_chooses_minimal_set_when_memory_bound() {
    let mut cpu_warm = sandbox_profile("warm-cpu", vec!["h1"], 3, 50);
    cpu_warm.cpus = 2;
    cpu_warm.memory_mib = 512;

    let mut mem_warm = sandbox_profile("warm-mem", vec!["h1"], 1, 50);
    mem_warm.cpus = 1;
    mem_warm.memory_mib = 2048;

    let mut demand_p = sandbox_profile("work-mem", vec!["h1"], 0, 50);
    demand_p.cpus = 1;
    demand_p.memory_mib = 2048;

    let mut cfg = two_host_config(vec![cpu_warm.clone(), mem_warm.clone(), demand_p.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");
    cfg.hosts[0].slots = 4;
    cfg.hosts[0].cpus = 8;
    cfg.hosts[0].memory_mib = 4096;

    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    // Boot three (2 vCPU, 512 MiB) warm VMs + one (1 vCPU, 2048 MiB) warm VM.
    ctrl.tick(&cfg, now).await.unwrap();
    ctrl.tick(&cfg, now + 1).await.unwrap();
    ctrl.tick(&cfg, now + 2).await.unwrap();

    let client = ApiClient {
        id: "c1".into(),
        token_env: "TOK".into(),
        profiles: vec!["work-mem".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let demand = ctrl.store.sandbox(&demand_p, &client, "mem-need").unwrap();
    ctrl.tick(&cfg, now + 3).await.unwrap();

    let cancelled: Vec<_> = ctrl
        .store
        .all()
        .unwrap()
        .into_iter()
        .filter(|l| l.key.starts_with("warm:") && (l.cancelled || l.phase == "cleaning"))
        .collect();
    assert_eq!(
        cancelled.len(),
        1,
        "memory-bound preemption must cancel only the 1 large-memory warm VM instead of 3 CPU-heavy ones"
    );
    assert_eq!(cancelled[0].profile.id, "warm-mem");

    ctrl.tick(&cfg, now + 4).await.unwrap();
    assert_eq!(
        ctrl.store.lease(&demand.id).unwrap().unwrap().phase,
        "reserved"
    );
}

#[tokio::test]
async fn overdue_cleanup_on_h1_does_not_block_preemption_on_h2() {
    let warm_p = sandbox_profile("warm-box", vec!["h1", "h2"], 2, 50);
    let real_p = sandbox_profile("real-box", vec!["h1", "h2"], 0, 50);
    let mut cfg = two_host_config(vec![warm_p.clone(), real_p.clone()]);
    cfg.hosts[0].slots = 1;
    cfg.hosts[1].slots = 1;

    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    ctrl.tick(&cfg, now).await.unwrap();
    ctrl.tick(&cfg, now + 1).await.unwrap();
    ctrl.tick(&cfg, now + 2).await.unwrap();

    // Put h1's warm VM in `cleaning` (WITHOUT `create_uncertain`), fail destroy,
    // and age `phase_changed_at` past the 60s stuck-cleanup threshold.
    let mut h1_lease = ctrl
        .store
        .all()
        .unwrap()
        .into_iter()
        .find(|l| l.host.as_ref().is_some_and(|h| h.id == "h1"))
        .unwrap();
    h1_lease.phase = "cleaning".into();
    h1_lease.cancelled = true;
    ctrl.store.save(&h1_lease).unwrap();
    // Overwrite phase_changed_at to `now - 61` (simulate >60s stuck in cleaning)
    // while keeping `fail_destroy = true` so h1 stays in `cleaning`.
    *ctrl.backend.fail_destroy.lock().unwrap() = true;

    let h2_warm_id = ctrl
        .store
        .all()
        .unwrap()
        .into_iter()
        .find(|l| l.host.as_ref().is_some_and(|h| h.id == "h2"))
        .unwrap()
        .id;

    let client = ApiClient {
        id: "c1".into(),
        token_env: "TOK".into(),
        profiles: vec!["real-box".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let _demand = ctrl
        .store
        .sandbox(&real_p, &client, "blocked-overdue")
        .unwrap();
    // Tick at `now + 65` (> 60s after phase_changed_at): h1 is treated as stuck, so h2 MUST be preempted!
    ctrl.tick(&cfg, now + 65).await.unwrap();
    assert!(
        ctrl.store.lease(&h2_warm_id).unwrap().unwrap().cancelled,
        "cleanup stuck >60s on h1 must not block preempting idle warm VM on h2"
    );
}

#[tokio::test]
async fn warm_vm_crashing_after_ready_triggers_backoff() {
    let profile = sandbox_profile("agent-box", vec!["h1"], 1, 50);
    let mut cfg = two_host_config(vec![profile.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");

    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    // Boot warm VM to ready.
    ctrl.tick(&cfg, now).await.unwrap();
    ctrl.tick(&cfg, now + 1).await.unwrap();
    ctrl.tick(&cfg, now + 2).await.unwrap();
    let warm_id = ctrl.store.all().unwrap()[0].id.clone();

    // Simulate the guest crashing/disappearing right after becoming ready.
    ctrl.backend.vms.lock().unwrap().clear();
    ctrl.tick(&cfg, now + 3).await.unwrap(); // observes vm_disappeared -> cleaning
    ctrl.tick(&cfg, now + 4).await.unwrap(); // finishes cleanup
    let dead = ctrl.store.lease(&warm_id).unwrap().unwrap();
    assert_eq!(dead.outcome.as_deref(), Some("vm_disappeared"));

    // 10s later (< 30s backoff): must NOT immediately rebuild the crashing image!
    ctrl.tick(&cfg, now + 13).await.unwrap();
    assert_eq!(
        ctrl.store.all().unwrap().len(),
        1,
        "unclaimed warm VM dying after ready must trigger exponential backoff"
    );

    // 35s after failure (> 30s backoff): replacement IS enqueued.
    ctrl.tick(&cfg, now + 38).await.unwrap();
    assert_eq!(ctrl.store.all().unwrap().len(), 2);
}

#[test]
fn unclaimed_warm_leases_do_not_trigger_queue_wait_exceeded_alert() {
    let mut store = Store::memory().unwrap();
    let p = sandbox_profile("agent-box", vec!["h1"], 1, 50);
    let mut warm = store.enqueue_warm(&p).unwrap();
    let now = chrono::Utc::now().timestamp();
    warm.enqueued_at = now - 600; // 10 minutes queued
    store.save(&warm).unwrap();

    let report = health::report(&store, now).unwrap();
    assert_eq!(
        report.oldest_queue_seconds, 0,
        "unclaimed warm leases must not count toward oldest_queue_seconds"
    );
    assert!(
        !report
            .alerts
            .iter()
            .any(|a| a.code == "queue_wait_exceeded"),
        "unclaimed warm leases must not trigger queue_wait_exceeded alerts"
    );
}

#[tokio::test]
async fn sandbox_run_and_mcp_clean_up_on_wait_api_error_ctrl_c_and_cancel() {
    use axum::{
        Json, Router,
        extract::{Path as AxumPath, State},
        routing::{delete, get, post},
    };
    use husker_fleet::client::{Action, Client};

    #[derive(Clone, Default)]
    struct MockApi {
        created: Arc<Mutex<Vec<String>>>,
        deleted: Arc<Mutex<Vec<String>>>,
        get_503: Arc<Mutex<bool>>,
    }

    let state = MockApi::default();
    let app = Router::new()
        .route(
            "/v1/sandboxes",
            post(|State(st): State<MockApi>| async move {
                let id = uuid::Uuid::new_v4().to_string();
                st.created.lock().unwrap().push(id.clone());
                Json(json!({"id": id, "state": "starting"}))
            }),
        )
        .route(
            "/v1/sandboxes/{id}/events",
            get(|| async { StatusCode::NOT_FOUND }),
        )
        .route(
            "/v1/sandboxes/{id}",
            get(
                |State(st): State<MockApi>, AxumPath(id): AxumPath<String>| async move {
                    if *st.get_503.lock().unwrap() {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": "internal"})),
                        );
                    }
                    (StatusCode::OK, Json(json!({"id": id, "state": "starting"})))
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}",
            delete(
                |State(st): State<MockApi>, AxumPath(id): AxumPath<String>| async move {
                    st.deleted.lock().unwrap().push(id.clone());
                    Json(json!({"id": id, "state": "ending"}))
                },
            ),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = Client::new(&base, "tok".into()).unwrap();

    // 1. L4: `sandbox run --sync <regular-file>` fails upfront without leasing a sandbox.
    let tmp = tempfile::tempdir().unwrap();
    let file_path = tmp.path().join("not-a-dir.txt");
    std::fs::write(&file_path, b"hi").unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let sync_code = client
        .run(
            Action::Run {
                profile: Some("box".into()),
                requirements: Default::default(),
                push: vec![],
                transfer_delay_ms: 0,
                sync: Some(file_path.to_string_lossy().into_owned()),
                dest: "/tmp/work".into(),
                pull: vec![],
                cwd: None,
                env: vec![],
                timeout_secs: None,
                wait_secs: 5,
                keep: false,
                command: vec!["/bin/true".into()],
            },
            &mut out,
            &mut err,
        )
        .await;
    assert_eq!(sync_code, 125);
    assert!(String::from_utf8_lossy(&err).contains("invalid_request"));
    assert!(
        state.created.lock().unwrap().is_empty(),
        "--sync with a regular file must fail before leasing a VM"
    );

    // 2. M4: `sandbox run` hitting API 503 during boot wait MUST delete the leaked sandbox.
    *state.get_503.lock().unwrap() = true;
    err.clear();
    let run_code = client
        .run(
            Action::Run {
                profile: Some("box".into()),
                requirements: Default::default(),
                push: vec![],
                transfer_delay_ms: 0,
                sync: None,
                dest: "/tmp/work".into(),
                pull: vec![],
                cwd: None,
                env: vec![],
                timeout_secs: None,
                wait_secs: 5,
                keep: false,
                command: vec!["/bin/true".into()],
            },
            &mut out,
            &mut err,
        )
        .await;
    assert_eq!(run_code, 125);
    assert!(String::from_utf8_lossy(&err).contains("503"));
    assert_eq!(state.created.lock().unwrap().len(), 1);
    assert_eq!(
        *state.deleted.lock().unwrap(),
        *state.created.lock().unwrap(),
        "`sandbox run` must release the sandbox when polling returns 503"
    );

    // 3. M4 (MCP): `sandbox_create` hitting API 503 during boot wait MUST delete the sandbox.
    let mcp_reply = mcp::handle_request(
        &client,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "sandbox_create", "arguments": {"profile": "box", "wait": true, "wait_secs": 5}}
        }),
    )
    .await
    .unwrap();
    assert_eq!(mcp_reply["result"]["isError"], true);
    assert_eq!(state.created.lock().unwrap().len(), 2);
    assert_eq!(
        *state.deleted.lock().unwrap(),
        *state.created.lock().unwrap(),
        "MCP sandbox_create must release the sandbox when polling returns 503"
    );

    // 4. L5: `sandbox run --keep` prints kept sandbox ID on stderr even when wait times out.
    *state.get_503.lock().unwrap() = false;
    err.clear();
    let keep_code = client
        .run(
            Action::Run {
                profile: Some("box".into()),
                requirements: Default::default(),
                push: vec![],
                transfer_delay_ms: 0,
                sync: None,
                dest: "/tmp/work".into(),
                pull: vec![],
                cwd: None,
                env: vec![],
                timeout_secs: None,
                wait_secs: 1,
                keep: true,
                command: vec!["/bin/true".into()],
            },
            &mut out,
            &mut err,
        )
        .await;
    assert_eq!(keep_code, 125);
    let kept_id = state.created.lock().unwrap().last().unwrap().clone();
    let stderr_str = String::from_utf8_lossy(&err);
    assert!(
        stderr_str.contains("wait_timed_out")
            && stderr_str.contains(&kept_id)
            && stderr_str.contains("\"kept\":true"),
        "`sandbox run --keep` must print the sandbox ID on wait timeout; got: {stderr_str}"
    );
    assert!(
        !state.deleted.lock().unwrap().contains(&kept_id),
        "`sandbox run --keep` must NOT delete the kept sandbox"
    );

    // 5. M4 (MCP cancel): `notifications/cancelled` during wait releases the sandbox cleanly.
    let created_before_cancel = state.created.lock().unwrap().len();
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let client_c = Client::new(&base, "tok".into()).unwrap();
    let cancel_task = tokio::spawn(async move {
        mcp::handle_request_cancellable(
            &client_c,
            &json!({
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {"name": "sandbox_create", "arguments": {"profile": "box", "wait": true, "wait_secs": 30}}
            }),
            cancel_rx,
        )
        .await
    });
    // Wait until POST /v1/sandboxes has happened, then cancel.
    for _ in 0..50 {
        if state.created.lock().unwrap().len() > created_before_cancel {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let cancelled_id = state.created.lock().unwrap().last().unwrap().clone();
    cancel_tx.send(true).unwrap();
    let res = tokio::time::timeout(std::time::Duration::from_secs(3), cancel_task)
        .await
        .unwrap()
        .unwrap();
    assert!(res.is_none(), "cancelled MCP request must suppress reply");
    assert!(
        state.deleted.lock().unwrap().contains(&cancelled_id),
        "cancelling MCP sandbox_create during boot wait must release the sandbox"
    );

    // 6. M4 (CLI Ctrl-C): SIGINT to real binary during boot wait MUST delete the sandbox.
    let created_before_sigint = state.created.lock().unwrap().len();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args([
            "sandbox",
            "run",
            "box",
            "--wait-secs",
            "30",
            "--",
            "/bin/true",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if state.created.lock().unwrap().len() > created_before_sigint {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        state.created.lock().unwrap().len() > created_before_sigint,
        "child binary must have sent POST /v1/sandboxes"
    );
    let sigint_id = state.created.lock().unwrap().last().unwrap().clone();
    let pid = child.id().unwrap() as libc::pid_t;
    // Allow a brief moment for the binary to enter `tokio::select!` and install the SIGINT handler.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
        .await
        .expect("binary must exit promptly on SIGINT")
        .unwrap();
    assert_eq!(status.code(), Some(130));
    assert!(
        state.deleted.lock().unwrap().contains(&sigint_id),
        "SIGINT during `sandbox run` boot wait must release the sandbox"
    );

    server.abort();
}

#[tokio::test]
async fn mcp_cancel_and_eof_stop_guest_exec_and_sigterm_and_ui_cookie_hold() {
    use axum::{
        Json, Router,
        body::Body,
        extract::{Path as AxumPath, State},
        response::IntoResponse,
        routing::{delete, get, post},
    };
    use husker_fleet::client::{Action, Client};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use tokio::io::AsyncWriteExt;

    #[derive(Clone, Default)]
    struct ExecMock {
        created_sandboxes: Arc<Mutex<Vec<String>>>,
        deleted_sandboxes: Arc<Mutex<Vec<String>>>,
        started_execs: Arc<Mutex<Vec<(String, String)>>>,
        streaming_execs: Arc<Mutex<Vec<(String, String)>>>,
        cancelled_execs: Arc<Mutex<Vec<(String, String)>>>,
        exec_post_delay_ms: Arc<AtomicU64>,
        delete_503: Arc<AtomicBool>,
    }

    let state = ExecMock::default();
    let app =
        Router::new()
            .route(
                "/v1/sandboxes",
                post(|State(st): State<ExecMock>| async move {
                    let id = uuid::Uuid::new_v4().to_string();
                    st.created_sandboxes.lock().unwrap().push(id.clone());
                    Json(json!({"id": id, "state": "starting"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}/events",
                get(|| async { StatusCode::NOT_FOUND }),
            )
            .route(
                "/v1/sandboxes/{id}",
                get(|AxumPath(id): AxumPath<String>| async move {
                    Json(json!({"id": id, "state": "starting"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}",
                delete(
                    |State(st): State<ExecMock>, AxumPath(id): AxumPath<String>| async move {
                        if st.delete_503.load(Ordering::SeqCst) {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({"error": "unavailable"})),
                            )
                                .into_response();
                        }
                        st.deleted_sandboxes.lock().unwrap().push(id.clone());
                        Json(json!({"id": id, "state": "ending"})).into_response()
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec",
                post(
                    |State(st): State<ExecMock>, AxumPath(id): AxumPath<String>| async move {
                        let delay = st.exec_post_delay_ms.load(Ordering::SeqCst);
                        if delay > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        }
                        let exec_id = uuid::Uuid::new_v4().to_string();
                        st.started_execs.lock().unwrap().push((id, exec_id.clone()));
                        Json(json!({"id": exec_id, "state": "running"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/stream",
                get(
                    |State(st): State<ExecMock>,
                     AxumPath((id, exec)): AxumPath<(String, String)>| async move {
                        st.streaming_execs.lock().unwrap().push((id, exec));
                        // Keep stream open indefinitely until cancelled by client.
                        let stream = futures_util::stream::pending::<
                            Result<axum::body::Bytes, std::io::Error>,
                        >();
                        Body::from_stream(stream)
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/cancel",
                post(
                    |State(st): State<ExecMock>,
                     AxumPath((id, exec)): AxumPath<(String, String)>| async move {
                        st.cancelled_execs.lock().unwrap().push((id, exec));
                        Json(json!({"cancelled": true}))
                    },
                ),
            )
            .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let sandbox_uuid = uuid::Uuid::new_v4().to_string();

    // 1. M1 (real binary): MCP `notifications/cancelled` during `sandbox_exec`
    //    MUST send `POST /v1/sandboxes/{id}/exec/{exec}/cancel` to stop the guest command.
    let mut mcp_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["mcp"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = mcp_child.stdin.take().unwrap();
    let exec_req = json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": {
            "name": "sandbox_exec",
            "arguments": {"id": sandbox_uuid, "command": ["/bin/sleep", "300"]}
        }
    });
    stdin
        .write_all(format!("{exec_req}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    for _ in 0..100 {
        if !state.streaming_execs.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        !state.streaming_execs.lock().unwrap().is_empty(),
        "MCP sandbox_exec must open the exec stream"
    );
    let cancel_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": 77}
    });
    stdin
        .write_all(format!("{cancel_notif}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    for _ in 0..100 {
        if !state.cancelled_execs.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(
        state.cancelled_execs.lock().unwrap().len(),
        1,
        "MCP notifications/cancelled on sandbox_exec MUST send POST .../exec/{{id}}/cancel"
    );

    // 2. L3 (real binary): MCP stdin EOF cancels in-flight `sandbox_create` and
    //    deletes the leased sandbox before exiting promptly.
    let create_req = json!({
        "jsonrpc": "2.0",
        "id": 88,
        "method": "tools/call",
        "params": {
            "name": "sandbox_create",
            "arguments": {"profile": "box", "wait": true, "wait_secs": 30}
        }
    });
    stdin
        .write_all(format!("{create_req}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    for _ in 0..100 {
        if !state.created_sandboxes.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(!state.created_sandboxes.lock().unwrap().is_empty());
    let eof_sandbox_id = state.created_sandboxes.lock().unwrap()[0].clone();
    // Close stdin (EOF): MCP server must cancel in-flight work, send DELETE, and exit cleanly.
    drop(stdin);
    let mcp_status = tokio::time::timeout(std::time::Duration::from_secs(4), mcp_child.wait())
        .await
        .expect("MCP server must exit promptly on stdin EOF")
        .unwrap();
    assert!(mcp_status.success());
    assert!(
        state
            .deleted_sandboxes
            .lock()
            .unwrap()
            .contains(&eof_sandbox_id),
        "MCP stdin EOF must cancel in-flight sandbox_create and release the sandbox"
    );

    // 3. M1 (in-flight POST race): cancel arriving while `POST .../exec` is still
    //    in flight MUST still send `POST .../exec/{exec}/cancel` once POST returns.
    state.exec_post_delay_ms.store(150, Ordering::SeqCst);
    let cancel_count_before = state.cancelled_execs.lock().unwrap().len();
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let client_c = Client::new(&base, "tok".into()).unwrap();
    let sb_c = sandbox_uuid.clone();
    let inflight_task = tokio::spawn(async move {
        mcp::handle_request_cancellable(
            &client_c,
            &json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "sandbox_exec", "arguments": {"id": sb_c, "command": ["/bin/sleep", "300"]}}
            }),
            cancel_rx,
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    cancel_tx.send(true).unwrap();
    let res = tokio::time::timeout(std::time::Duration::from_secs(3), inflight_task)
        .await
        .unwrap()
        .unwrap();
    assert!(res.is_none());
    assert_eq!(
        state.cancelled_execs.lock().unwrap().len(),
        cancel_count_before + 1,
        "cancel arriving while POST .../exec is in flight must still cancel the accepted exec"
    );
    state.exec_post_delay_ms.store(0, Ordering::SeqCst);

    // 4. L9: MCP `sandbox_create` with caller-supplied `key` MUST NOT delete on wait
    //    failure and must surface the sandbox ID.
    let client = Client::new(&base, "tok".into()).unwrap();
    let del_before_keyed = state.deleted_sandboxes.lock().unwrap().len();
    let keyed_reply = mcp::handle_request(
        &client,
        &json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {"name": "sandbox_create", "arguments": {"profile": "box", "key": "caller-owned", "wait": true, "wait_secs": 1}}
        }),
    )
    .await
    .unwrap();
    assert_eq!(keyed_reply["result"]["isError"], true);
    let keyed_id = state
        .created_sandboxes
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert!(
        keyed_reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(&keyed_id),
        "caller-keyed sandbox_create wait failure must include the sandbox ID"
    );
    assert_eq!(
        state.deleted_sandboxes.lock().unwrap().len(),
        del_before_keyed,
        "caller-keyed sandbox_create must NOT delete a potentially pre-existing sandbox"
    );

    // 5. L2 (real binary): SIGTERM during `sandbox run` boot wait MUST release the sandbox.
    let created_before_term = state.created_sandboxes.lock().unwrap().len();
    let mut term_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args([
            "sandbox",
            "run",
            "box",
            "--wait-secs",
            "30",
            "--",
            "/bin/true",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if state.created_sandboxes.lock().unwrap().len() > created_before_term {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let term_id = state
        .created_sandboxes
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let pid = term_child.id().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let term_status = tokio::time::timeout(std::time::Duration::from_secs(5), term_child.wait())
        .await
        .expect("sandbox run must exit promptly on SIGTERM")
        .unwrap();
    assert_eq!(term_status.code(), Some(143));
    assert!(
        state.deleted_sandboxes.lock().unwrap().contains(&term_id),
        "SIGTERM during `sandbox run` must release the sandbox"
    );

    // 6. L1: When DELETE fails with 503, `sandbox run` prints a cleanup_failed warning with the sandbox ID.
    state.delete_503.store(true, Ordering::SeqCst);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let _ = client
        .run(
            Action::Run {
                profile: Some("box".into()),
                requirements: Default::default(),
                push: vec![],
                transfer_delay_ms: 0,
                sync: None,
                dest: "/tmp/work".into(),
                pull: vec![],
                cwd: None,
                env: vec![],
                timeout_secs: None,
                wait_secs: 1,
                keep: false,
                command: vec!["/bin/true".into()],
            },
            &mut out,
            &mut err,
        )
        .await;
    let leaked_id = state
        .created_sandboxes
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let err_str = String::from_utf8_lossy(&err);
    assert!(
        err_str.contains("cleanup_failed") && err_str.contains(&leaked_id),
        "failed cleanup must warn with the leaked sandbox ID; got: {err_str}"
    );
    state.delete_503.store(false, Ordering::SeqCst);

    // 7. L5: UI session cookie derived from HUSKER_FLEET_UI_TOKEN survives UI restart
    //    with the same token, and is invalidated when the token rotates.
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let _store = Store::init(&state_dir).unwrap();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    let (_tx1, rx1) = tokio::sync::watch::channel(false);
    let app1 = ui::router_with_options(state_dir.clone(), None, rx1, Some("stable-token".into()));
    let s1 = tokio::spawn(async move {
        let _ = axum::serve(l1, app1).await;
    });
    let html1 = http
        .get(format!("http://{a1}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf1 = html1
        .split(r#"<meta name="husker-csrf" content=""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    let auth1 = http
        .post(format!("http://{a1}/api/auth"))
        .header("x-husker-ui", "1")
        .header("x-husker-csrf", &csrf1)
        .json(&json!({"token": "stable-token"}))
        .send()
        .await
        .unwrap();
    assert_eq!(auth1.status(), StatusCode::OK);
    let cookie = auth1
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    s1.abort();

    // Restarted UI with the SAME token accepts the existing session cookie.
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    let (_tx2, rx2) = tokio::sync::watch::channel(false);
    let app2 = ui::router_with_options(state_dir.clone(), None, rx2, Some("stable-token".into()));
    let s2 = tokio::spawn(async move {
        let _ = axum::serve(l2, app2).await;
    });
    assert_eq!(
        http.get(format!("http://{a2}/api/snapshot"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    s2.abort();

    // Restarted UI with a ROTATED token rejects the old cookie with 401.
    let l3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a3 = l3.local_addr().unwrap();
    let (_tx3, rx3) = tokio::sync::watch::channel(false);
    let app3 = ui::router_with_options(state_dir, None, rx3, Some("rotated-token".into()));
    let s3 = tokio::spawn(async move {
        let _ = axum::serve(l3, app3).await;
    });
    assert_eq!(
        http.get(format!("http://{a3}/api/snapshot"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    s3.abort();
    server.abort();
}

#[tokio::test]
async fn shell_sigint_survives_command_cancel_and_exits_at_idle_prompt() {
    use axum::{
        Json, Router,
        body::Body,
        extract::{Path as AxumPath, State},
        routing::{get, post},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Default)]
    struct ShellMock {
        show_hits: Arc<AtomicUsize>,
        exec_commands: Arc<Mutex<Vec<String>>>,
        streaming_execs: Arc<Mutex<Vec<String>>>,
        cancelled_execs: Arc<Mutex<Vec<String>>>,
        exec_kinds: Arc<Mutex<std::collections::HashMap<String, String>>>,
    }

    let state = ShellMock::default();
    let app =
        Router::new()
            .route(
                "/v1/sandboxes/{id}",
                get(
                    |State(st): State<ShellMock>, AxumPath(id): AxumPath<String>| async move {
                        st.show_hits.fetch_add(1, Ordering::SeqCst);
                        Json(json!({"id": id, "state": "ready"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec",
                post(
                    |State(st): State<ShellMock>, Json(body): Json<Value>| async move {
                        let exec_id = uuid::Uuid::new_v4().to_string();
                        let cmd_str = body["command"]
                            .as_array()
                            .and_then(|a| a.last())
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        st.exec_commands.lock().unwrap().push(cmd_str.clone());
                        st.exec_kinds
                            .lock()
                            .unwrap()
                            .insert(exec_id.clone(), cmd_str);
                        Json(json!({"id": exec_id, "state": "running"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/stream",
                get(
                    |State(st): State<ShellMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        let cmd = st
                            .exec_kinds
                            .lock()
                            .unwrap()
                            .get(&exec)
                            .cloned()
                            .unwrap_or_default();
                        st.streaming_execs.lock().unwrap().push(exec);
                        if cmd.contains("sleep") {
                            let stream = futures_util::stream::pending::<
                                Result<axum::body::Bytes, std::io::Error>,
                            >();
                            Body::from_stream(stream)
                        } else {
                            let line1 = json!({
                                "sequence": 1,
                                "stream": "stdout",
                                "data": STANDARD.encode(b"alive\n"),
                            });
                            let line2 = json!({"state": "completed", "exit_code": 0});
                            Body::from(format!("{line1}\n{line2}\n"))
                        }
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/cancel",
                post(
                    |State(st): State<ShellMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        st.cancelled_execs.lock().unwrap().push(exec);
                        Json(json!({"cancelled": true}))
                    },
                ),
            )
            .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let sb_id = uuid::Uuid::new_v4().to_string();

    // 1. SIGINT during a running shell command cancels ONLY that command;
    //    the shell stays alive, runs a second command, and exits 0.
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "shell", &sb_id])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    stdin.write_all(b"sleep 100\n").await.unwrap();
    stdin.flush().await.unwrap();

    for _ in 0..100 {
        if !state.streaming_execs.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(state.streaming_execs.lock().unwrap().len(), 1);

    let pid = child.id().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    for _ in 0..100 {
        if !state.cancelled_execs.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(state.cancelled_execs.lock().unwrap().len(), 1);
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        child.try_wait().unwrap().is_none(),
        "shell must remain alive after SIGINT cancels a running command"
    );

    stdin.write_all(b"echo alive\nexit\n").await.unwrap();
    stdin.flush().await.unwrap();
    drop(stdin);

    let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
        .await
        .expect("shell must exit cleanly after `exit`")
        .unwrap();
    assert_eq!(status.code(), Some(0));
    let mut out_buf = String::new();
    stdout.read_to_string(&mut out_buf).await.unwrap();
    assert!(
        out_buf.contains("alive"),
        "shell must execute subsequent commands after command cancel; got: {out_buf}"
    );

    // 2. SIGINT at the idle shell prompt exits promptly with code 130.
    let hits_before = state.show_hits.load(Ordering::SeqCst);
    let mut idle_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "shell", &sb_id])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _keep_stdin_open = idle_child.stdin.take().unwrap();
    for _ in 0..100 {
        if state.show_hits.load(Ordering::SeqCst) > hits_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let idle_pid = idle_child.id().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(idle_pid, libc::SIGINT);
    }
    let idle_status = tokio::time::timeout(std::time::Duration::from_secs(5), idle_child.wait())
        .await
        .expect("idle shell must exit promptly on SIGINT")
        .unwrap();
    assert_eq!(idle_status.code(), Some(130));

    server.abort();
}

#[tokio::test]
async fn mcp_batches_cancel_on_notification_and_eof_and_hung_cancel_exits_within_budget() {
    use axum::{
        Json, Router,
        body::Body,
        extract::{Path as AxumPath, State},
        routing::{delete, get, post},
    };
    use husker_fleet::client::Client;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Default)]
    struct BatchMock {
        created: Arc<Mutex<Vec<String>>>,
        deleted: Arc<Mutex<Vec<String>>>,
        streaming: Arc<Mutex<Vec<String>>>,
        cancelled: Arc<Mutex<Vec<String>>>,
        hang_cancel: Arc<AtomicBool>,
        create_ready: Arc<AtomicBool>,
    }

    let state = BatchMock::default();
    let app =
        Router::new()
            .route(
                "/v1/sandboxes",
                post(|State(st): State<BatchMock>| async move {
                    let id = uuid::Uuid::new_v4().to_string();
                    st.created.lock().unwrap().push(id.clone());
                    let sb_state = if st.create_ready.load(Ordering::SeqCst) {
                        "ready"
                    } else {
                        "starting"
                    };
                    Json(json!({"id": id, "state": sb_state}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}/events",
                get(|| async { StatusCode::NOT_FOUND }),
            )
            .route(
                "/v1/sandboxes/{id}",
                get(|AxumPath(id): AxumPath<String>| async move {
                    Json(json!({"id": id, "state": "starting"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}",
                delete(
                    |State(st): State<BatchMock>, AxumPath(id): AxumPath<String>| async move {
                        st.deleted.lock().unwrap().push(id.clone());
                        Json(json!({"id": id, "state": "ending"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec",
                post(|| async move {
                    let exec_id = uuid::Uuid::new_v4().to_string();
                    Json(json!({"id": exec_id, "state": "running"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/stream",
                get(
                    |State(st): State<BatchMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        st.streaming.lock().unwrap().push(exec);
                        let stream = futures_util::stream::pending::<
                            Result<axum::body::Bytes, std::io::Error>,
                        >();
                        Body::from_stream(stream)
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/cancel",
                post(
                    |State(st): State<BatchMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        st.cancelled.lock().unwrap().push(exec);
                        if st.hang_cancel.load(Ordering::SeqCst) {
                            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        }
                        Json(json!({"cancelled": true}))
                    },
                ),
            )
            .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let sb_uuid = uuid::Uuid::new_v4().to_string();

    // 1. Batched `sandbox_exec` + `notifications/cancelled` stops the guest command.
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["mcp"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let batch_exec = json!([{
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "sandbox_exec",
            "arguments": {"id": sb_uuid, "command": ["/bin/sleep", "100"]}
        }
    }]);
    stdin
        .write_all(format!("{batch_exec}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    for _ in 0..100 {
        if !state.streaming.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(state.streaming.lock().unwrap().len(), 1);
    let cancel = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": 11}
    });
    stdin
        .write_all(format!("{cancel}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    for _ in 0..100 {
        if !state.cancelled.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(
        state.cancelled.lock().unwrap().len(),
        1,
        "notifications/cancelled must cancel a batched sandbox_exec"
    );

    // 2. Batched `sandbox_exec` + batched `sandbox_create` on stdin EOF both clean up promptly.
    let batch_both = json!([
        {
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "sandbox_exec",
                "arguments": {"id": sb_uuid, "command": ["/bin/sleep", "100"]}
            }
        },
        {
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "sandbox_create",
                "arguments": {"profile": "box", "wait": true, "wait_secs": 30}
            }
        }
    ]);
    stdin
        .write_all(format!("{batch_both}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() >= 2 && !state.created.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    drop(stdin);
    let status = tokio::time::timeout(std::time::Duration::from_secs(4), child.wait())
        .await
        .expect("MCP process must exit promptly on EOF with batched work")
        .unwrap();
    assert!(status.success());
    assert_eq!(
        state.cancelled.lock().unwrap().len(),
        2,
        "EOF must send cancel for batched sandbox_exec"
    );
    assert_eq!(
        state.deleted.lock().unwrap().len(),
        1,
        "EOF must send DELETE for batched sandbox_create"
    );

    // 3. Hung cancel endpoint on stdin EOF MUST still exit within the 5s shutdown budget.
    state.hang_cancel.store(true, Ordering::SeqCst);
    let streams_before_hang = state.streaming.lock().unwrap().len();
    let mut hung_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["mcp"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut h_stdin = hung_child.stdin.take().unwrap();
    let single_exec = json!({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "tools/call",
        "params": {
            "name": "sandbox_exec",
            "arguments": {"id": sb_uuid, "command": ["/bin/sleep", "100"]}
        }
    });
    h_stdin
        .write_all(format!("{single_exec}\n").as_bytes())
        .await
        .unwrap();
    h_stdin.flush().await.unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before_hang {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let eof_started = std::time::Instant::now();
    drop(h_stdin);
    let hung_status = tokio::time::timeout(std::time::Duration::from_secs(8), hung_child.wait())
        .await
        .expect("MCP process must enforce 5s shutdown timeout even when cancel endpoint hangs")
        .unwrap();
    assert!(hung_status.success());
    assert!(
        eof_started.elapsed() < std::time::Duration::from_secs(8),
        "bounded shutdown must abort hung cleanup tasks instead of waiting 90s"
    );
    state.hang_cancel.store(false, Ordering::SeqCst);

    // 4. L1: `sandbox run --keep` cancels the guest command on SIGINT without deleting the sandbox.
    state.create_ready.store(true, Ordering::SeqCst);
    let streams_before_keep = state.streaming.lock().unwrap().len();
    let cancels_before_keep = state.cancelled.lock().unwrap().len();
    let dels_before_keep = state.deleted.lock().unwrap().len();
    let mut keep_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "box", "--keep", "--", "/bin/sleep", "100"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut keep_stderr = keep_child.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before_keep {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let keep_pid = keep_child.id().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(keep_pid, libc::SIGINT);
    }
    let keep_status = tokio::time::timeout(std::time::Duration::from_secs(5), keep_child.wait())
        .await
        .expect("run --keep must exit promptly on SIGINT")
        .unwrap();
    assert_eq!(keep_status.code(), Some(130));
    let mut keep_err_text = String::new();
    keep_stderr
        .read_to_string(&mut keep_err_text)
        .await
        .unwrap();
    assert!(keep_err_text.contains("\"kept\":true"));
    assert_eq!(
        state.cancelled.lock().unwrap().len(),
        cancels_before_keep + 1,
        "run --keep must cancel the running guest command on SIGINT"
    );
    assert_eq!(
        state.deleted.lock().unwrap().len(),
        dels_before_keep,
        "run --keep must not delete the kept sandbox"
    );

    // 5. L4: MCP rejects malformed env, timeout_secs, encoding, and mode arguments.
    let client = Client::new(&base, "tok".into()).unwrap();
    for (req, expected_err) in [
        (
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_exec","arguments":{"id":sb_uuid,"command":["/bin/true"],"env":{"A":123}}}}),
            "invalid_env",
        ),
        (
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_exec","arguments":{"id":sb_uuid,"command":["/bin/true"],"timeout_secs":0}}}),
            "invalid_timeout_secs",
        ),
        (
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_write_file","arguments":{"id":sb_uuid,"path":"/tmp/x","content":"hi","encoding":"latin1"}}}),
            "invalid_encoding",
        ),
        (
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_write_file","arguments":{"id":sb_uuid,"path":"/tmp/x","content":"hi","mode":99999}}}),
            "invalid_mode",
        ),
    ] {
        let rep = mcp::handle_request(&client, &req).await.unwrap();
        assert_eq!(rep["result"]["isError"], true);
        assert!(
            rep["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(expected_err),
            "expected {expected_err}; got {rep}"
        );
    }

    server.abort();
}

#[tokio::test]
async fn mcp_signals_clean_up_in_flight_work_and_survives_invalid_utf8_and_batch_cancel() {
    use axum::{
        Json, Router,
        body::Body,
        extract::{Path as AxumPath, State},
        routing::{delete, get, post},
    };
    use husker_fleet::client::Client;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[derive(Clone, Default)]
    struct SigMock {
        created: Arc<Mutex<Vec<String>>>,
        deleted: Arc<Mutex<Vec<String>>>,
        streaming: Arc<Mutex<Vec<String>>>,
        cancelled: Arc<Mutex<Vec<String>>>,
    }

    let state = SigMock::default();
    let app =
        Router::new()
            .route(
                "/v1/sandboxes",
                post(|State(st): State<SigMock>| async move {
                    let id = uuid::Uuid::new_v4().to_string();
                    st.created.lock().unwrap().push(id.clone());
                    Json(json!({"id": id, "state": "starting"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}/events",
                get(|| async { StatusCode::NOT_FOUND }),
            )
            .route(
                "/v1/sandboxes/{id}",
                get(|AxumPath(id): AxumPath<String>| async move {
                    Json(json!({"id": id, "state": "starting"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}",
                delete(
                    |State(st): State<SigMock>, AxumPath(id): AxumPath<String>| async move {
                        // Brief delay so a follow-up SIGINT right after EOF tests that
                        // signal handlers stay active during the cleanup drain.
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        st.deleted.lock().unwrap().push(id.clone());
                        Json(json!({"id": id, "state": "ending"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec",
                post(|| async move {
                    let exec_id = uuid::Uuid::new_v4().to_string();
                    Json(json!({"id": exec_id, "state": "running"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/stream",
                get(
                    |State(st): State<SigMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        st.streaming.lock().unwrap().push(exec);
                        let stream = futures_util::stream::pending::<
                            Result<axum::body::Bytes, std::io::Error>,
                        >();
                        Body::from_stream(stream)
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/cancel",
                post(
                    |State(st): State<SigMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        st.cancelled.lock().unwrap().push(exec);
                        Json(json!({"cancelled": true}))
                    },
                ),
            )
            .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. M1: Real MCP binary cleans up in-flight `sandbox_create` on SIGINT,
    //    SIGTERM, AND stdin EOF immediately followed by SIGINT.
    for (label, sig, close_stdin_first) in [
        ("sigint", libc::SIGINT, false),
        ("sigterm", libc::SIGTERM, false),
        ("eof_then_sigint", libc::SIGINT, true),
    ] {
        let before = state.created.lock().unwrap().len();
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .env("FLEET_API_URL", &base)
            .env("FLEET_API_TOKEN", "tok")
            .args(["mcp"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let create_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "sandbox_create", "arguments": {"profile": "box", "wait": true, "wait_secs": 30}}
        });
        stdin
            .write_all(format!("{create_req}\n").as_bytes())
            .await
            .unwrap();
        stdin.flush().await.unwrap();
        for _ in 0..100 {
            if state.created.lock().unwrap().len() > before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            state.created.lock().unwrap().len() > before,
            "{label}: expected POST /v1/sandboxes"
        );
        let id = state.created.lock().unwrap().last().unwrap().clone();
        let pid = child.id().unwrap() as libc::pid_t;
        if close_stdin_first {
            drop(stdin);
            unsafe {
                libc::kill(pid, sig);
            }
        } else {
            unsafe {
                libc::kill(pid, sig);
            }
            // Keep stdin open until child exits so signal (not EOF) drives shutdown.
            let _keep_open = stdin;
            let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
                .await
                .unwrap_or_else(|_| panic!("{label}: MCP process must exit promptly on signal"))
                .unwrap();
            assert!(status.success(), "{label}: expected clean exit");
            assert!(
                state.deleted.lock().unwrap().contains(&id),
                "{label}: MCP server must release in-flight sandbox on signal"
            );
            continue;
        }
        let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
            .await
            .unwrap_or_else(|_| panic!("{label}: MCP process must exit promptly"))
            .unwrap();
        assert!(status.success(), "{label}: expected clean exit");
        assert!(
            state.deleted.lock().unwrap().contains(&id),
            "{label}: follow-up SIGINT after EOF must not abort sandbox cleanup"
        );
    }

    // 2. L4 + L5: Invalid UTF-8 line returns -32700 without killing server, and
    //    `notifications/cancelled` inside a batch cancels a running `sandbox_exec`.
    let sb_uuid = uuid::Uuid::new_v4().to_string();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["mcp"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    // Invalid UTF-8 line -> -32700 parse error; server stays alive!
    stdin.write_all(b"\xff\xfe\n").await.unwrap();
    stdin.flush().await.unwrap();
    let mut line = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stdout.read_line(&mut line),
    )
    .await
    .unwrap()
    .unwrap();
    let parse_err: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(parse_err["error"]["code"], -32700);

    // Server still responds to ping AND handles batched `notifications/cancelled`.
    let exec_req = json!({
        "jsonrpc": "2.0",
        "id": 55,
        "method": "tools/call",
        "params": {"name": "sandbox_exec", "arguments": {"id": sb_uuid, "command": ["/bin/sleep", "100"]}}
    });
    stdin
        .write_all(format!("{exec_req}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    for _ in 0..100 {
        if !state.streaming.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let batched_cancel = json!([
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 55}},
        {"jsonrpc": "2.0", "id": 56, "method": "ping"}
    ]);
    stdin
        .write_all(format!("{batched_cancel}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    line.clear();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stdout.read_line(&mut line),
    )
    .await
    .unwrap()
    .unwrap();
    let batch_reply: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(batch_reply[0]["id"], 56);
    for _ in 0..100 {
        if !state.cancelled.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(
        state.cancelled.lock().unwrap().len(),
        1,
        "notifications/cancelled inside a batch must cancel the targeted exec"
    );
    drop(stdin);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), child.wait()).await;

    // 3. L6: Wrong-typed optional MCP arguments return explicit errors instead of defaults.
    let client = Client::new(&base, "tok".into()).unwrap();
    for (req, expected_err) in [
        (
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"profile":"box","wait":"false"}}}),
            "invalid_wait",
        ),
        (
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_create","arguments":{"profile":"box","key":42}}}),
            "invalid_key",
        ),
        (
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_exec","arguments":{"id":sb_uuid,"command":["/bin/true"],"working_dir":99}}}),
            "invalid_working_dir",
        ),
        (
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_read_file","arguments":{"id":sb_uuid,"path":"/tmp/a","max_bytes":"big"}}}),
            "invalid_max_bytes",
        ),
    ] {
        let rep = mcp::handle_request(&client, &req).await.unwrap();
        assert_eq!(rep["result"]["isError"], true);
        assert!(
            rep["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(expected_err),
            "expected {expected_err}; got {rep}"
        );
    }

    server.abort();
}

#[tokio::test]
async fn mcp_exits_promptly_with_full_unread_stdout_pipe_and_run_handles_sighup() {
    use axum::{
        Json, Router,
        body::Body,
        extract::{Path as AxumPath, State},
        routing::{delete, get, post},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use tokio::io::AsyncWriteExt;

    #[derive(Clone, Default)]
    struct HupMock {
        created: Arc<Mutex<Vec<String>>>,
        deleted: Arc<Mutex<Vec<String>>>,
        streaming: Arc<Mutex<Vec<String>>>,
        cancelled: Arc<Mutex<Vec<String>>>,
    }

    let state = HupMock::default();
    let app =
        Router::new()
            .route(
                "/v1/sandboxes",
                post(|State(st): State<HupMock>| async move {
                    let id = uuid::Uuid::new_v4().to_string();
                    st.created.lock().unwrap().push(id.clone());
                    Json(json!({"id": id, "state": "ready"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}",
                delete(
                    |State(st): State<HupMock>, AxumPath(id): AxumPath<String>| async move {
                        st.deleted.lock().unwrap().push(id.clone());
                        Json(json!({"id": id, "state": "ending"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec",
                post(|Json(body): Json<Value>| async move {
                    let is_quick = body["command"]
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(Value::as_str)
                        == Some("/bin/true");
                    let exec_id = if is_quick {
                        format!("quick-{}", uuid::Uuid::new_v4())
                    } else {
                        uuid::Uuid::new_v4().to_string()
                    };
                    Json(json!({"id": exec_id, "state": "running"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/stream",
                get(
                    |State(st): State<HupMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        if exec.starts_with("quick-") {
                            let line1 = json!({
                                "sequence": 1,
                                "stream": "stdout",
                                "data": STANDARD.encode(b"ok\n"),
                            });
                            let line2 = json!({"state": "completed", "exit_code": 0});
                            return Body::from(format!("{line1}\n{line2}\n"));
                        }
                        st.streaming.lock().unwrap().push(exec);
                        let stream = futures_util::stream::pending::<
                            Result<axum::body::Bytes, std::io::Error>,
                        >();
                        Body::from_stream(stream)
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/cancel",
                post(
                    |State(st): State<HupMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        st.cancelled.lock().unwrap().push(exec);
                        Json(json!({"cancelled": true}))
                    },
                ),
            )
            .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. M1: Real MCP binary with an unread, full stdout pipe (80 x tools/list
    //    replies exceeding the OS pipe buffer) MUST exit promptly on BOTH EOF
    //    and SIGTERM without hanging in tokio runtime shutdown.
    for (label, use_sigterm) in [("eof_full_stdout", false), ("sigterm_full_stdout", true)] {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .env("FLEET_API_URL", &base)
            .env("FLEET_API_TOKEN", "tok")
            .args(["mcp"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // Hold stdout open WITHOUT reading it so the pipe buffer fills up!
        let _unread_stdout = child.stdout.take().unwrap();
        for i in 0..80 {
            let req = format!("{{\"jsonrpc\":\"2.0\",\"id\":{i},\"method\":\"tools/list\"}}\n");
            stdin.write_all(req.as_bytes()).await.unwrap();
        }
        stdin.flush().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;

        let pid = child.id().unwrap() as libc::pid_t;
        if use_sigterm {
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let _keep_stdin = stdin;
            let status = tokio::time::timeout(std::time::Duration::from_secs(8), child.wait())
                .await
                .unwrap_or_else(|_| panic!("{label}: MCP process hung with unread stdout pipe"))
                .unwrap();
            assert!(status.success(), "{label}: expected clean exit");
        } else {
            drop(stdin);
            let status = tokio::time::timeout(std::time::Duration::from_secs(8), child.wait())
                .await
                .unwrap_or_else(|_| panic!("{label}: MCP process hung with unread stdout pipe"))
                .unwrap();
            assert!(status.success(), "{label}: expected clean exit");
        }
    }

    // 2. M2: `sandbox run` cleans up BOTH running exec AND sandbox on SIGHUP (129),
    //    SIGINT (130), and SIGTERM (143).
    for (label, sig, expected_code) in [
        ("sighup", libc::SIGHUP, 129),
        ("sigint", libc::SIGINT, 130),
        ("sigterm", libc::SIGTERM, 143),
    ] {
        let streams_before = state.streaming.lock().unwrap().len();
        let cancels_before = state.cancelled.lock().unwrap().len();
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .env("FLEET_API_URL", &base)
            .env("FLEET_API_TOKEN", "tok")
            .args(["sandbox", "run", "box", "--", "/bin/sleep", "100"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if state.streaming.lock().unwrap().len() > streams_before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            state.streaming.lock().unwrap().len() > streams_before,
            "{label}: expected exec stream to open"
        );
        let id = state.created.lock().unwrap().last().unwrap().clone();
        let pid = child.id().unwrap() as libc::pid_t;
        unsafe {
            libc::kill(pid, sig);
        }
        let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
            .await
            .unwrap_or_else(|_| panic!("{label}: sandbox run must exit promptly"))
            .unwrap();
        assert_eq!(status.code(), Some(expected_code), "{label}: exit code");
        assert_eq!(
            state.cancelled.lock().unwrap().len(),
            cancels_before + 1,
            "{label}: running guest command must be cancelled"
        );
        assert!(
            state.deleted.lock().unwrap().contains(&id),
            "{label}: sandbox must be deleted on signal"
        );
    }

    // 3. L4: MCP `sandbox_exec` accepts `"env": null`.
    let client = husker_fleet::client::Client::new(&base, "tok".into()).unwrap();
    let sb_uuid = uuid::Uuid::new_v4().to_string();
    let rep = mcp::handle_request(
        &client,
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "sandbox_exec", "arguments": {"id": sb_uuid, "command": ["/bin/true"], "env": null}}
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        rep["result"]["isError"], false,
        "env: null must be accepted"
    );

    server.abort();
}

#[tokio::test]
async fn sandbox_run_and_exec_handle_signals_when_stdout_pipe_is_stalled() {
    use axum::{
        Json, Router,
        body::Body,
        extract::{Path as AxumPath, State},
        routing::{delete, get, post},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};

    #[derive(Clone, Default)]
    struct FloodMock {
        created: Arc<Mutex<Vec<String>>>,
        deleted: Arc<Mutex<Vec<String>>>,
        streaming: Arc<Mutex<Vec<String>>>,
        cancelled: Arc<Mutex<Vec<String>>>,
    }

    // Stream 320 KiB of stdout (> 64 KiB OS pipe buffer + channel capacity) in
    // 4 KiB events, then hold the stream open indefinitely so the client's
    // unread stdout pipe is guaranteed to be full and stalled.
    let state = FloodMock::default();
    let app =
        Router::new()
            .route(
                "/v1/sandboxes",
                post(|State(st): State<FloodMock>| async move {
                    let id = uuid::Uuid::new_v4().to_string();
                    st.created.lock().unwrap().push(id.clone());
                    Json(json!({"id": id, "state": "ready"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}",
                delete(
                    |State(st): State<FloodMock>, AxumPath(id): AxumPath<String>| async move {
                        st.deleted.lock().unwrap().push(id.clone());
                        Json(json!({"id": id, "state": "ending"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec",
                post(|| async move {
                    let exec_id = uuid::Uuid::new_v4().to_string();
                    Json(json!({"id": exec_id, "state": "running"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/stream",
                get(
                    |State(st): State<FloodMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        st.streaming.lock().unwrap().push(exec);
                        let chunk_b64 = STANDARD.encode(vec![b'x'; 4096]);
                        let mut initial = String::new();
                        for seq in 1..=80u64 {
                            initial.push_str(
                                &json!({
                                    "sequence": seq,
                                    "stream": "stdout",
                                    "data": chunk_b64,
                                })
                                .to_string(),
                            );
                            initial.push('\n');
                        }
                        let first = futures_util::stream::once(async move {
                            Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from(
                                initial,
                            ))
                        });
                        let hold = futures_util::stream::pending::<
                            Result<axum::body::Bytes, std::io::Error>,
                        >();
                        Body::from_stream(futures_util::StreamExt::chain(first, hold))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/cancel",
                post(
                    |State(st): State<FloodMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        st.cancelled.lock().unwrap().push(exec);
                        Json(json!({"cancelled": true}))
                    },
                ),
            )
            .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. `sandbox run` with > 64 KiB unread stdout handles SIGINT, SIGTERM, and SIGHUP:
    //    exits promptly with 130 / 143 / 129, cancels the command, AND deletes the sandbox.
    for (label, sig, expected_code) in [
        ("run_stalled_sigint", libc::SIGINT, 130),
        ("run_stalled_sigterm", libc::SIGTERM, 143),
        ("run_stalled_sighup", libc::SIGHUP, 129),
    ] {
        let streams_before = state.streaming.lock().unwrap().len();
        let cancels_before = state.cancelled.lock().unwrap().len();
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .env("FLEET_API_URL", &base)
            .env("FLEET_API_TOKEN", "tok")
            .args(["sandbox", "run", "box", "--", "/bin/yes"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Keep stdout open WITHOUT reading so the OS pipe buffer fills and stalls!
        let _stalled_stdout = child.stdout.take().unwrap();
        let _stalled_stderr = child.stderr.take().unwrap();

        for _ in 0..100 {
            if state.streaming.lock().unwrap().len() > streams_before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            state.streaming.lock().unwrap().len() > streams_before,
            "{label}: expected exec stream to open"
        );
        // Allow the 320 KiB burst to fill both the OS pipe and bounded writer channel.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let id = state.created.lock().unwrap().last().unwrap().clone();
        let pid = child.id().unwrap() as libc::pid_t;
        unsafe {
            libc::kill(pid, sig);
        }
        let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
            .await
            .unwrap_or_else(|_| panic!("{label}: hung on signal while stdout pipe was stalled"))
            .unwrap();
        assert_eq!(status.code(), Some(expected_code), "{label}: exit code");
        assert_eq!(
            state.cancelled.lock().unwrap().len(),
            cancels_before + 1,
            "{label}: must send POST .../exec/{{id}}/cancel"
        );
        assert!(
            state.deleted.lock().unwrap().contains(&id),
            "{label}: must send DELETE /v1/sandboxes/{{id}}"
        );
    }

    // 2. `sandbox exec` with > 64 KiB unread stdout handles SIGINT promptly:
    //    exits 130 and sends POST .../exec/{id}/cancel.
    let streams_before = state.streaming.lock().unwrap().len();
    let cancels_before = state.cancelled.lock().unwrap().len();
    let sb_uuid = uuid::Uuid::new_v4().to_string();
    let mut exec_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "exec", &sb_uuid, "--", "/bin/yes"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _stalled_stdout = exec_child.stdout.take().unwrap();
    let _stalled_stderr = exec_child.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let exec_pid = exec_child.id().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(exec_pid, libc::SIGINT);
    }
    let exec_status = tokio::time::timeout(std::time::Duration::from_secs(5), exec_child.wait())
        .await
        .expect("sandbox exec hung on SIGINT while stdout pipe was stalled")
        .unwrap();
    assert_eq!(exec_status.code(), Some(130));
    assert_eq!(
        state.cancelled.lock().unwrap().len(),
        cancels_before + 1,
        "sandbox exec must send POST .../exec/{{id}}/cancel on SIGINT even with stalled stdout"
    );

    server.abort();
}

#[tokio::test]
async fn slow_readers_never_lose_output_closed_stdout_returns_125_and_cleaning_warm_refills() {
    use axum::{
        Json, Router,
        body::Body,
        extract::{Path as AxumPath, State},
        routing::{delete, get, post},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use tokio::io::AsyncReadExt;

    #[derive(Clone, Default)]
    struct SlowMock {
        created: Arc<Mutex<Vec<String>>>,
        deleted: Arc<Mutex<Vec<String>>>,
        modes: Arc<Mutex<std::collections::HashMap<String, String>>>,
    }

    let state = SlowMock::default();
    let app =
        Router::new()
            .route(
                "/v1/sandboxes",
                post(|State(st): State<SlowMock>| async move {
                    let id = uuid::Uuid::new_v4().to_string();
                    st.created.lock().unwrap().push(id.clone());
                    Json(json!({"id": id, "state": "ready"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}",
                delete(
                    |State(st): State<SlowMock>, AxumPath(id): AxumPath<String>| async move {
                        st.deleted.lock().unwrap().push(id.clone());
                        Json(json!({"id": id, "state": "ending"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec",
                post(
                    |State(st): State<SlowMock>, Json(body): Json<Value>| async move {
                        let mode = body["command"]
                            .as_array()
                            .and_then(|a| a.first())
                            .and_then(Value::as_str)
                            .unwrap_or("big_out")
                            .to_owned();
                        let exec_id = uuid::Uuid::new_v4().to_string();
                        st.modes.lock().unwrap().insert(exec_id.clone(), mode);
                        Json(json!({"id": exec_id, "state": "running"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/stream",
                get(
                    |State(st): State<SlowMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        let mode = st
                            .modes
                            .lock()
                            .unwrap()
                            .get(&exec)
                            .cloned()
                            .unwrap_or_default();
                        let mut body = String::new();
                        match mode.as_str() {
                            "/bin/big-out" => {
                                // 128 x 4 KiB = 524,288 bytes (512 KiB) on stdout.
                                let chunk = STANDARD.encode(vec![b'A'; 4096]);
                                for seq in 1..=128u64 {
                                    body.push_str(
                                    &json!({"sequence": seq, "stream": "stdout", "data": chunk})
                                        .to_string(),
                                );
                                    body.push('\n');
                                }
                                body.push_str(
                                    &json!({"state": "completed", "exit_code": 0}).to_string(),
                                );
                                body.push('\n');
                            }
                            "/bin/small-out" => {
                                body.push_str(
                                    &json!({
                                        "sequence": 1,
                                        "stream": "stdout",
                                        "data": STANDARD.encode(b"hello-world-1234"),
                                    })
                                    .to_string(),
                                );
                                body.push('\n');
                                body.push_str(
                                    &json!({"state": "completed", "exit_code": 0}).to_string(),
                                );
                                body.push('\n');
                            }
                            _ => {
                                // 80 x 4 KiB = 327,680 bytes on stderr + output_truncated warning.
                                let chunk = STANDARD.encode(vec![b'E'; 4096]);
                                for seq in 1..=80u64 {
                                    body.push_str(
                                    &json!({"sequence": seq, "stream": "stderr", "data": chunk})
                                        .to_string(),
                                );
                                    body.push('\n');
                                }
                                body.push_str(
                                    &json!({
                                        "state": "completed",
                                        "exit_code": 0,
                                        "output_truncated": true,
                                    })
                                    .to_string(),
                                );
                                body.push('\n');
                            }
                        }
                        Body::from(body)
                    },
                ),
            )
            .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let sb_uuid = uuid::Uuid::new_v4().to_string();

    // 1. H1 (exec): Slow reader pausing 2s before reading 512 KiB receives ALL bytes and exits 0.
    let mut exec_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "exec", &sb_uuid, "--", "/bin/big-out"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut exec_out = exec_child.stdout.take().unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let mut received = Vec::new();
    exec_out.read_to_end(&mut received).await.unwrap();
    let exec_status = exec_child.wait().await.unwrap();
    assert_eq!(exec_status.code(), Some(0));
    assert_eq!(
        received.len(),
        524_288,
        "slow stdout reader on `sandbox exec` must receive all 512 KiB without truncation"
    );

    // 2. H1 (run): Slow reader pausing 2s before reading 512 KiB receives ALL bytes,
    //    exits 0, AND sandbox DELETE happens before the slow reader even begins reading.
    let mut run_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "box", "--", "/bin/big-out"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut run_out = run_child.stdout.take().unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let mut run_bytes = Vec::new();
    run_out.read_to_end(&mut run_bytes).await.unwrap();
    let run_status = run_child.wait().await.unwrap();
    assert_eq!(run_status.code(), Some(0));
    assert_eq!(
        run_bytes.len(),
        524_288,
        "slow stdout reader on `sandbox run` must receive all 512 KiB without truncation"
    );
    let run_id = state.created.lock().unwrap().last().unwrap().clone();
    assert!(state.deleted.lock().unwrap().contains(&run_id));

    // 3. M1 (closed stdout): Both `sandbox exec` (small output) and `sandbox create`
    //    must report `output_closed` on stderr and exit 125 when stdout is closed.
    for (label, args) in [
        (
            "exec_closed_stdout",
            vec!["sandbox", "exec", &sb_uuid, "--", "/bin/small-out"],
        ),
        ("create_closed_stdout", vec!["sandbox", "create", "box"]),
    ] {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .env("FLEET_API_URL", &base)
            .env("FLEET_API_TOKEN", "tok")
            .args(&args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Close the read end of stdout immediately so writes fail with EPIPE.
        drop(child.stdout.take());
        let mut err_pipe = child.stderr.take().unwrap();
        let mut err_text = String::new();
        err_pipe.read_to_string(&mut err_text).await.unwrap();
        let status = child.wait().await.unwrap();
        assert_eq!(
            status.code(),
            Some(125),
            "{label}: closed stdout must exit 125; stderr={err_text}"
        );
        assert!(
            err_text.contains("output_closed"),
            "{label}: stderr must report output_closed; got: {err_text}"
        );
    }

    // 4. M2 (busy/slow stderr): `sandbox run --keep` with 320 KiB of stderr +
    //    `output_truncated: true` and a reader that pauses 2s MUST deliver all
    //    stderr bytes, the `output_truncated` warning, AND the kept sandbox ID.
    let mut err_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "box", "--keep", "--", "/bin/big-err"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut err_pipe = err_child.stderr.take().unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let mut err_bytes = Vec::new();
    err_pipe.read_to_end(&mut err_bytes).await.unwrap();
    let err_status = err_child.wait().await.unwrap();
    assert_eq!(err_status.code(), Some(0));
    let kept_id = state.created.lock().unwrap().last().unwrap().clone();
    let err_str = String::from_utf8_lossy(&err_bytes);
    assert!(
        err_bytes.len() >= 327_680,
        "all 320 KiB of stderr must be delivered; got {} bytes",
        err_bytes.len()
    );
    assert!(
        err_str.contains("output_truncated"),
        "output_truncated warning must not be dropped when stderr is busy"
    );
    assert!(
        err_str.contains(&kept_id) && err_str.contains("\"kept\":true"),
        "kept sandbox ID must not be dropped when stderr is busy"
    );

    // 5. L2 (Round 10 L6): A warm lease stuck in `cleaning` must not prevent
    //    `reconcile_warm_pools` from refilling the warm pool target.
    let warm_p = sandbox_profile("agent-box", vec!["h1"], 1, 50);
    let mut cfg = two_host_config(vec![warm_p]);
    cfg.hosts.retain(|h| h.id == "h1");
    cfg.hosts[0].slots = 2;
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    ctrl.tick(&cfg, now).await.unwrap();
    ctrl.tick(&cfg, now + 1).await.unwrap();
    ctrl.tick(&cfg, now + 2).await.unwrap();
    let mut stuck = ctrl.store.all().unwrap().pop().unwrap();
    ctrl.backend.vms.lock().unwrap().clear();
    stuck.phase = "cleaning".into();
    stuck.create_uncertain = true;
    ctrl.store.save(&stuck).unwrap();

    // Next tick: stuck cleaning warm VM stays in `cleaning`, AND a replacement
    // warm VM is enqueued because `cleaning` does not count toward warm target.
    ctrl.tick(&cfg, now + 3).await.unwrap();
    let all = ctrl.store.all().unwrap();
    assert_eq!(
        all.len(),
        2,
        "warm pool must refill when existing warm lease is stuck in cleaning"
    );

    server.abort();
}

#[tokio::test]
async fn merged_stdout_stderr_preserves_order_and_closed_stdout_exits_while_quiet() {
    use axum::{
        Json, Router,
        body::Body,
        extract::{Path as AxumPath, State},
        http::StatusCode as HttpStatus,
        response::IntoResponse,
        routing::{delete, get, post},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::os::unix::io::FromRawFd;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    #[derive(Clone, Default)]
    struct OrderMock {
        modes: Arc<Mutex<std::collections::HashMap<String, String>>>,
        deleted: Arc<Mutex<Vec<String>>>,
        streaming: Arc<Mutex<Vec<String>>>,
    }

    let state = OrderMock::default();
    let app =
        Router::new()
            .route(
                "/v1/sandboxes",
                post(|| async move {
                    let id = uuid::Uuid::new_v4().to_string();
                    Json(json!({"id": id, "state": "ready"}))
                }),
            )
            .route(
                "/v1/sandboxes/{id}",
                delete(
                    |State(st): State<OrderMock>, AxumPath(id): AxumPath<String>| async move {
                        st.deleted.lock().unwrap().push(id.clone());
                        Json(json!({"id": id, "state": "ending"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec",
                post(
                    |State(st): State<OrderMock>, Json(body): Json<Value>| async move {
                        let mode = body["command"]
                            .as_array()
                            .and_then(|a| a.first())
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let exec_id = uuid::Uuid::new_v4().to_string();
                        st.modes.lock().unwrap().insert(exec_id.clone(), mode);
                        Json(json!({"id": exec_id, "state": "running"}))
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/stream",
                get(
                    |State(st): State<OrderMock>,
                     AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                        let mode = st
                            .modes
                            .lock()
                            .unwrap()
                            .get(&exec)
                            .cloned()
                            .unwrap_or_default();
                        st.streaming.lock().unwrap().push(exec);
                        match mode.as_str() {
                            "/bin/alternate" => {
                                let mut body = String::new();
                                for seq in 1..=200u64 {
                                    let stream = if seq % 2 == 1 { "stdout" } else { "stderr" };
                                    let line = format!("{seq:03}:{stream}\n");
                                    body.push_str(
                                        &json!({
                                            "sequence": seq,
                                            "stream": stream,
                                            "data": STANDARD.encode(line.as_bytes()),
                                        })
                                        .to_string(),
                                    );
                                    body.push('\n');
                                }
                                body.push_str(
                                    &json!({"state": "completed", "exit_code": 0}).to_string(),
                                );
                                body.push('\n');
                                Body::from(body)
                            }
                            "/bin/head-quiet" => {
                                // Line 1 immediately, line 2 after 300ms, then 15s of silence.
                                let s = futures_util::stream::unfold(0u8, |step| async move {
                                    match step {
                                        0 => {
                                            let ev = format!(
                                                "{}\n",
                                                json!({
                                                    "sequence": 1,
                                                    "stream": "stdout",
                                                    "data": STANDARD.encode(b"line-1\n"),
                                                })
                                            );
                                            Some((
                                                Ok::<axum::body::Bytes, std::io::Error>(
                                                    axum::body::Bytes::from(ev),
                                                ),
                                                1,
                                            ))
                                        }
                                        1 => {
                                            tokio::time::sleep(std::time::Duration::from_millis(
                                                300,
                                            ))
                                            .await;
                                            let ev = format!(
                                                "{}\n",
                                                json!({
                                                    "sequence": 2,
                                                    "stream": "stdout",
                                                    "data": STANDARD.encode(b"line-2\n"),
                                                })
                                            );
                                            Some((Ok(axum::body::Bytes::from(ev)), 2))
                                        }
                                        2 => {
                                            tokio::time::sleep(std::time::Duration::from_secs(15))
                                                .await;
                                            let done = format!(
                                                "{}\n",
                                                json!({"state": "completed", "exit_code": 0})
                                            );
                                            Some((Ok(axum::body::Bytes::from(done)), 3))
                                        }
                                        _ => None,
                                    }
                                });
                                Body::from_stream(s)
                            }
                            _ => {
                                // Flood 320 KiB of stdout then hang, with cancel returning 503.
                                let chunk_b64 = STANDARD.encode(vec![b'z'; 4096]);
                                let mut initial = String::new();
                                for seq in 1..=80u64 {
                                    initial.push_str(
                                    &json!({"sequence": seq, "stream": "stdout", "data": chunk_b64})
                                        .to_string(),
                                );
                                    initial.push('\n');
                                }
                                let first = futures_util::stream::once(async move {
                                    Ok::<axum::body::Bytes, std::io::Error>(
                                        axum::body::Bytes::from(initial),
                                    )
                                });
                                let hold = futures_util::stream::pending::<
                                    Result<axum::body::Bytes, std::io::Error>,
                                >();
                                Body::from_stream(futures_util::StreamExt::chain(first, hold))
                            }
                        }
                    },
                ),
            )
            .route(
                "/v1/sandboxes/{id}/exec/{exec}/cancel",
                post(|| async {
                    (
                        HttpStatus::SERVICE_UNAVAILABLE,
                        Json(json!({"error": "unavailable"})),
                    )
                        .into_response()
                }),
            )
            .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let sb_uuid = uuid::Uuid::new_v4().to_string();

    // 1. M1: 200 alternating stdout/stderr lines merged onto ONE pipe (`2>&1`)
    //    MUST arrive in exact 1..=200 order across repeated runs.
    let expected: Vec<String> = (1..=200u64)
        .map(|seq| {
            let s = if seq % 2 == 1 { "stdout" } else { "stderr" };
            format!("{seq:03}:{s}")
        })
        .collect();
    for run in 0..5 {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_end = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let write_out = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let write_err = write_out.try_clone().unwrap();

        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .env("FLEET_API_URL", &base)
            .env("FLEET_API_TOKEN", "tok")
            .args(["sandbox", "exec", &sb_uuid, "--", "/bin/alternate"])
            .stdout(std::process::Stdio::from(write_out))
            .stderr(std::process::Stdio::from(write_err))
            .spawn()
            .unwrap();
        let mut async_read = tokio::fs::File::from_std(read_end);
        let mut merged = String::new();
        async_read.read_to_string(&mut merged).await.unwrap();
        let status = child.wait().await.unwrap();
        assert_eq!(status.code(), Some(0));
        let lines: Vec<String> = merged.lines().map(str::to_owned).collect();
        assert_eq!(
            lines, expected,
            "run {run}: merged stdout/stderr must preserve exact API event order"
        );
    }

    // 2. M2: Reader closes stdout after line 1; line 2 arrives at 300ms followed
    //    by 15s of silence -> `sandbox exec` MUST exit 125 with `output_closed`
    //    immediately (~0.3s), NOT wait 15s!
    let mut head_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "exec", &sb_uuid, "--", "/bin/head-quiet"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut head_out = BufReader::new(head_child.stdout.take().unwrap());
    let mut head_err = head_child.stderr.take().unwrap();
    let mut first_line = String::new();
    head_out.read_line(&mut first_line).await.unwrap();
    assert_eq!(first_line, "line-1\n");
    // Simulate `| head -1`: close stdout read end immediately after line 1.
    drop(head_out);
    let closed_at = std::time::Instant::now();
    let head_status = tokio::time::timeout(std::time::Duration::from_secs(4), head_child.wait())
        .await
        .expect("closed stdout must be detected promptly while command is quiet")
        .unwrap();
    assert_eq!(head_status.code(), Some(125));
    assert!(
        closed_at.elapsed() < std::time::Duration::from_secs(4),
        "must not wait 15s for silent command to finish"
    );
    let mut head_err_text = String::new();
    head_err.read_to_string(&mut head_err_text).await.unwrap();
    assert!(
        head_err_text.contains("output_closed"),
        "stderr must report output_closed; got: {head_err_text}"
    );

    // 3. L1: First Ctrl-C ends `sandbox exec` promptly even when `/cancel`
    //    returns 503 AND stdout is stalled.
    let streams_before = state.streaming.lock().unwrap().len();
    let mut fail_cancel_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "exec", &sb_uuid, "--", "/bin/flood-503"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _stalled_out = fail_cancel_child.stdout.take().unwrap();
    let mut fc_err = fail_cancel_child.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let pid = fail_cancel_child.id().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    let fc_status = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        fail_cancel_child.wait(),
    )
    .await
    .expect("first Ctrl-C must exit promptly even when /cancel returns 503 and stdout is stalled")
    .unwrap();
    assert_eq!(fc_status.code(), Some(125));
    let mut fc_err_text = String::new();
    fc_err.read_to_string(&mut fc_err_text).await.unwrap();
    assert!(
        fc_err_text.contains("unavailable") && fc_err_text.contains("503"),
        "healthy stderr must receive /cancel error JSON even when stdout is stalled; got: {fc_err_text}"
    );

    server.abort();
}

#[tokio::test]
async fn stalled_or_closed_stdout_delivers_diagnostics_and_shell_ctrl_c_preserves_later_output() {
    use axum::{
        Json, Router,
        extract::{Path as AxumPath, Query, State},
        http::StatusCode,
        response::IntoResponse,
        routing::{delete, get, post},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct MockState {
        delete_503: AtomicBool,
        next_sb: AtomicUsize,
        next_exec: AtomicUsize,
        exec_modes: Mutex<std::collections::HashMap<String, String>>,
        streaming: Mutex<Vec<String>>,
        cancelled: Mutex<Vec<String>>,
        created_ids: Mutex<Vec<String>>,
    }

    let state = Arc::new(MockState::default());

    let app = Router::new()
        .route(
            "/v1/sandboxes",
            post(|State(st): State<Arc<MockState>>| async move {
                let n = st.next_sb.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("00000000-0000-4000-8000-{n:012}");
                st.created_ids.lock().unwrap().push(id.clone());
                Json(serde_json::json!({
                    "id": id,
                    "key": format!("k{n}"),
                    "profile": "agent",
                    "state": "ready",
                    "created_at": 1,
                }))
            }),
        )
        .route(
            "/v1/sandboxes/{id}",
            get(|AxumPath(id): AxumPath<String>| async move {
                Json(serde_json::json!({
                    "id": id,
                    "key": "shell",
                    "profile": "agent",
                    "state": "ready",
                    "created_at": 1,
                }))
            }),
        )
        .route(
            "/v1/sandboxes/{id}",
            delete(
                |State(st): State<Arc<MockState>>, AxumPath(id): AxumPath<String>| async move {
                    if st.delete_503.load(Ordering::SeqCst) {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({"error": "unavailable"})),
                        )
                            .into_response();
                    }
                    Json(serde_json::json!({
                        "id": id,
                        "key": "k",
                        "profile": "agent",
                        "state": "ending",
                        "outcome": "released",
                        "created_at": 1,
                    }))
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/exec",
            post(
                |State(st): State<Arc<MockState>>, Json(body): Json<serde_json::Value>| async move {
                    let n = st.next_exec.fetch_add(1, Ordering::SeqCst) + 1;
                    let eid = format!("exec-{n}");
                    let cmd_str = body["command"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str())
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default();
                    let mode = if cmd_str.contains("flood") {
                        "flood"
                    } else if cmd_str.contains("exit125") {
                        "exit125"
                    } else if cmd_str.contains("sleep") {
                        "sleep"
                    } else if cmd_str.contains("big200k") {
                        "big200k"
                    } else {
                        "quick"
                    };
                    st.exec_modes
                        .lock()
                        .unwrap()
                        .insert(eid.clone(), mode.to_owned());
                    Json(serde_json::json!({"id": eid, "state": "running"}))
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/exec/{exec}/stream",
            get(
                |State(st): State<Arc<MockState>>,
                 AxumPath((_id, exec)): AxumPath<(String, String)>,
                 Query(_q): Query<std::collections::HashMap<String, String>>| async move {
                    let mode = st
                        .exec_modes
                        .lock()
                        .unwrap()
                        .get(&exec)
                        .cloned()
                        .unwrap_or_default();
                    st.streaming.lock().unwrap().push(exec.clone());
                    let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(16);
                    tokio::spawn(async move {
                        match mode.as_str() {
                            "flood" => {
                                let big = vec![b'F'; 16 * 1024];
                                let b64 = STANDARD.encode(&big);
                                for seq in 1..=200u64 {
                                    let line = format!(
                                        "{}\n",
                                        serde_json::json!({
                                            "sequence": seq,
                                            "stream": "stdout",
                                            "data": b64,
                                        })
                                    );
                                    if tx.send(Ok(line)).await.is_err() {
                                        return;
                                    }
                                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                                }
                                let _ = tx
                                    .send(Ok(format!(
                                        "{}\n",
                                        serde_json::json!({
                                            "state": "exited",
                                            "exit_code": 0,
                                            "next_cursor": 200,
                                        })
                                    )))
                                    .await;
                            }
                            "exit125" => {
                                let line = format!(
                                    "{}\n",
                                    serde_json::json!({
                                        "sequence": 1,
                                        "stream": "stdout",
                                        "data": STANDARD.encode(b"bye\n"),
                                    })
                                );
                                let _ = tx.send(Ok(line)).await;
                                let _ = tx
                                    .send(Ok(format!(
                                        "{}\n",
                                        serde_json::json!({
                                            "state": "exited",
                                            "exit_code": 125,
                                            "next_cursor": 1,
                                        })
                                    )))
                                    .await;
                            }
                            "sleep" => {
                                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                            }
                            "big200k" => {
                                let chunk = vec![b'B'; 4096];
                                let b64 = STANDARD.encode(&chunk);
                                for seq in 1..=50u64 {
                                    let line = format!(
                                        "{}\n",
                                        serde_json::json!({
                                            "sequence": seq,
                                            "stream": "stdout",
                                            "data": b64,
                                        })
                                    );
                                    if tx.send(Ok(line)).await.is_err() {
                                        return;
                                    }
                                }
                                let _ = tx
                                    .send(Ok(format!(
                                        "{}\n",
                                        serde_json::json!({
                                            "state": "exited",
                                            "exit_code": 0,
                                            "next_cursor": 50,
                                        })
                                    )))
                                    .await;
                            }
                            _ => {
                                let _ = tx
                                    .send(Ok(format!(
                                        "{}\n",
                                        serde_json::json!({
                                            "state": "exited",
                                            "exit_code": 0,
                                            "next_cursor": 0,
                                        })
                                    )))
                                    .await;
                            }
                        }
                    });
                    axum::body::Body::from_stream(futures_util::stream::unfold(
                        rx,
                        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
                    ))
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/exec/{exec}/cancel",
            post(
                |State(st): State<Arc<MockState>>,
                 AxumPath((_id, exec)): AxumPath<(String, String)>| async move {
                    st.cancelled.lock().unwrap().push(exec);
                    Json(serde_json::json!({"cancelled": true}))
                },
            ),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");

    // 1A. Closed stdout with `run --keep`: stderr MUST receive BOTH `kept` (with sandbox ID)
    //     and `output_closed`, and exit 125.
    let mut keep_closed = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--keep", "--", "/bin/flood"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(keep_closed.stdout.take().unwrap());
    let mut err_buf = keep_closed.stderr.take().unwrap();
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), keep_closed.wait())
        .await
        .expect("closed stdout run --keep must exit promptly")
        .unwrap();
    assert_eq!(status.code(), Some(125));
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    let sb_1a = state.created_ids.lock().unwrap().last().cloned().unwrap();
    assert!(
        err_text.contains(&sb_1a) && err_text.contains("\"kept\":true"),
        "closed stdout must still deliver kept diagnostic to stderr; got: {err_text}"
    );
    assert!(
        err_text.contains("output_closed"),
        "closed stdout must report output_closed; got: {err_text}"
    );

    // 1B. Closed stdout with `run` where DELETE returns 503: stderr MUST receive BOTH
    //     `cleanup_failed` (with sandbox ID) and `output_closed`, and exit 125.
    state.delete_503.store(true, Ordering::SeqCst);
    let mut clean_closed = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--", "/bin/flood"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(clean_closed.stdout.take().unwrap());
    let mut err_buf = clean_closed.stderr.take().unwrap();
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), clean_closed.wait())
        .await
        .expect("closed stdout run cleanup_failed must exit promptly")
        .unwrap();
    assert_eq!(status.code(), Some(125));
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    let sb_1b = state.created_ids.lock().unwrap().last().cloned().unwrap();
    assert!(
        err_text.contains(&sb_1b) && err_text.contains("cleanup_failed"),
        "closed stdout must still deliver cleanup_failed diagnostic to stderr; got: {err_text}"
    );
    assert!(
        err_text.contains("output_closed"),
        "closed stdout must report output_closed; got: {err_text}"
    );

    // 1C. Stalled stdout + SIGINT with `run --keep`: exit 130 AND stderr has `kept` + sandbox ID.
    state.delete_503.store(false, Ordering::SeqCst);
    let streams_before = state.streaming.lock().unwrap().len();
    let mut keep_stalled = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--keep", "--", "/bin/flood"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _stalled_out = keep_stalled.stdout.take().unwrap();
    let mut err_buf = keep_stalled.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    unsafe {
        libc::kill(keep_stalled.id().unwrap() as libc::pid_t, libc::SIGINT);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), keep_stalled.wait())
        .await
        .expect("stalled stdout + SIGINT run --keep must exit promptly")
        .unwrap();
    assert_eq!(status.code(), Some(130));
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    let sb_1c = state.created_ids.lock().unwrap().last().cloned().unwrap();
    assert!(
        err_text.contains(&sb_1c) && err_text.contains("\"kept\":true"),
        "stalled stdout + SIGINT must still deliver kept diagnostic to stderr; got: {err_text}"
    );

    // 1D. Stalled stdout + SIGINT with `run` where DELETE returns 503:
    //     exit 130 AND stderr has `cleanup_failed` + sandbox ID.
    state.delete_503.store(true, Ordering::SeqCst);
    let streams_before = state.streaming.lock().unwrap().len();
    let mut clean_stalled = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--", "/bin/flood"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _stalled_out = clean_stalled.stdout.take().unwrap();
    let mut err_buf = clean_stalled.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    unsafe {
        libc::kill(clean_stalled.id().unwrap() as libc::pid_t, libc::SIGINT);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), clean_stalled.wait())
        .await
        .expect("stalled stdout + SIGINT run cleanup_failed must exit promptly")
        .unwrap();
    assert_eq!(status.code(), Some(130));
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    let sb_1d = state.created_ids.lock().unwrap().last().cloned().unwrap();
    assert!(
        err_text.contains(&sb_1d) && err_text.contains("cleanup_failed"),
        "stalled stdout + SIGINT must still deliver cleanup_failed diagnostic to stderr; got: {err_text}"
    );
    state.delete_503.store(false, Ordering::SeqCst);

    // 1E. Remote command exits with code 125 while stdout is closed -> MUST still
    //     report `output_closed` on stderr (error_reported tracked explicitly, not code != 125).
    let mut exit125_closed = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args([
            "sandbox",
            "exec",
            "00000000-0000-4000-8000-000000000099",
            "--",
            "/bin/exit125",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(exit125_closed.stdout.take().unwrap());
    let mut err_buf = exit125_closed.stderr.take().unwrap();
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), exit125_closed.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.code(), Some(125));
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    assert!(
        err_text.contains("output_closed"),
        "remote exit 125 with broken stdout must still emit output_closed; got: {err_text}"
    );

    // 2. Medium 2: `sandbox shell` Ctrl-C on an earlier command must NOT leave
    //    `signaled = true` sticky for subsequent commands' slow-reader exit drain.
    let streams_before = state.streaming.lock().unwrap().len();
    let cancels_before = state.cancelled.lock().unwrap().len();
    let mut sh = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "shell", "00000000-0000-4000-8000-000000000099"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut sh_in = sh.stdin.take().unwrap();
    let mut sh_out = sh.stdout.take().unwrap();
    let mut sh_err = sh.stderr.take().unwrap();
    let err_drain = tokio::spawn(async move {
        let mut s = Vec::new();
        let _ = sh_err.read_to_end(&mut s).await;
    });
    // Start a long-running command and cancel it with SIGINT.
    sh_in.write_all(b"sleep 100\n").await.unwrap();
    sh_in.flush().await.unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    unsafe {
        libc::kill(sh.id().unwrap() as libc::pid_t, libc::SIGINT);
    }
    for _ in 0..100 {
        if state.cancelled.lock().unwrap().len() > cancels_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        state.cancelled.lock().unwrap().len() > cancels_before,
        "SIGINT must cancel the running shell command"
    );
    // Now run a 200 KiB command followed by `exit`, and delay reading stdout by 2s
    // (> 1s signaled drain timeout) to prove the drain is unbounded and lossless.
    sh_in.write_all(b"big200k\nexit\n").await.unwrap();
    sh_in.flush().await.unwrap();
    drop(sh_in);
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let mut out_bytes = Vec::new();
    let read_res = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        sh_out.read_to_end(&mut out_bytes),
    )
    .await
    .expect("delayed stdout drain after earlier Ctrl-C must complete")
    .unwrap();
    let sh_status = tokio::time::timeout(std::time::Duration::from_secs(5), sh.wait())
        .await
        .unwrap()
        .unwrap();
    let _ = err_drain.await;
    assert_eq!(sh_status.code(), Some(0));
    assert_eq!(
        read_res,
        50 * 4096,
        "all 200 KiB from later shell command must arrive intact after earlier Ctrl-C"
    );

    server.abort();
}

#[tokio::test]
async fn duplicate_signals_preserve_cleanup_delete_and_hung_delete_breaks_out() {
    use axum::{
        Json, Router,
        extract::{Path as AxumPath, Query, State},
        routing::{delete, get, post},
    };
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tokio::io::AsyncReadExt;

    #[derive(Default)]
    struct MockState {
        hang_delete: AtomicBool,
        next_sb: AtomicUsize,
        next_exec: AtomicUsize,
        exec_modes: Mutex<std::collections::HashMap<String, String>>,
        streaming: Mutex<Vec<String>>,
        deleted: Mutex<Vec<String>>,
        created: Mutex<Vec<String>>,
    }

    let state = Arc::new(MockState::default());

    let app = Router::new()
        .route(
            "/v1/sandboxes",
            post(|State(st): State<Arc<MockState>>| async move {
                let n = st.next_sb.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("00000000-0000-4000-9000-{n:012}");
                st.created.lock().unwrap().push(id.clone());
                Json(serde_json::json!({
                    "id": id,
                    "key": format!("k{n}"),
                    "profile": "agent",
                    "state": "ready",
                    "created_at": 1,
                }))
            }),
        )
        .route(
            "/v1/sandboxes/{id}",
            delete(
                |State(st): State<Arc<MockState>>, AxumPath(id): AxumPath<String>| async move {
                    st.deleted.lock().unwrap().push(id.clone());
                    if st.hang_delete.load(Ordering::SeqCst) {
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    }
                    Json(serde_json::json!({
                        "id": id,
                        "key": "k",
                        "profile": "agent",
                        "state": "ending",
                        "outcome": "released",
                        "created_at": 1,
                    }))
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/exec",
            post(
                |State(st): State<Arc<MockState>>, Json(body): Json<serde_json::Value>| async move {
                    let n = st.next_exec.fetch_add(1, Ordering::SeqCst) + 1;
                    let eid = format!("exec-{n}");
                    let cmd_str = body["command"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str())
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default();
                    let mode = if cmd_str.contains("quick") {
                        "quick"
                    } else {
                        "sleep"
                    };
                    st.exec_modes
                        .lock()
                        .unwrap()
                        .insert(eid.clone(), mode.to_owned());
                    Json(serde_json::json!({"id": eid, "state": "running"}))
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/exec/{exec}/stream",
            get(
                |State(st): State<Arc<MockState>>,
                 AxumPath((_id, exec)): AxumPath<(String, String)>,
                 Query(_q): Query<std::collections::HashMap<String, String>>| async move {
                    let mode = st
                        .exec_modes
                        .lock()
                        .unwrap()
                        .get(&exec)
                        .cloned()
                        .unwrap_or_default();
                    st.streaming.lock().unwrap().push(exec);
                    let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
                    tokio::spawn(async move {
                        if mode == "quick" {
                            let _ = tx
                                .send(Ok(format!(
                                    "{}\n",
                                    serde_json::json!({
                                        "state": "exited",
                                        "exit_code": 0,
                                        "next_cursor": 0,
                                    })
                                )))
                                .await;
                        } else {
                            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                        }
                    });
                    axum::body::Body::from_stream(futures_util::stream::unfold(
                        rx,
                        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
                    ))
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/exec/{exec}/cancel",
            post(|| async {
                // Slow /cancel so a second signal arrives while /cancel is in flight.
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                Json(serde_json::json!({"cancelled": true}))
            }),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Duplicate SIGINTs 20ms apart during a slow /cancel: DELETE MUST reach
    //    the server and stderr MUST have no `cleanup_failed`.
    for (sig1, sig2, gap_ms, expected_exit) in [
        (libc::SIGINT, libc::SIGINT, 20u64, 130),
        (libc::SIGTERM, libc::SIGHUP, 5u64, 143),
    ] {
        let streams_before = state.streaming.lock().unwrap().len();
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .env("FLEET_API_URL", &base)
            .env("FLEET_API_TOKEN", "tok")
            .args(["sandbox", "run", "agent", "--", "/bin/sleep"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut err_buf = child.stderr.take().unwrap();
        for _ in 0..100 {
            if state.streaming.lock().unwrap().len() > streams_before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let pid = child.id().unwrap() as libc::pid_t;
        unsafe {
            libc::kill(pid, sig1);
        }
        tokio::time::sleep(std::time::Duration::from_millis(gap_ms)).await;
        unsafe {
            libc::kill(pid, sig2);
        }
        let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
            .await
            .expect("duplicate signals must finish promptly after DELETE")
            .unwrap();
        assert_eq!(status.code(), Some(expected_exit));
        let mut err_text = String::new();
        err_buf.read_to_string(&mut err_text).await.unwrap();
        let sb = state.created.lock().unwrap().last().cloned().unwrap();
        assert!(
            state.deleted.lock().unwrap().contains(&sb),
            "DELETE must reach server despite duplicate signals ({sig1}+{sig2}); stderr: {err_text}"
        );
        assert!(
            !err_text.contains("cleanup_failed"),
            "healthy DELETE must not emit cleanup_failed; stderr: {err_text}"
        );
    }

    // 2. Hung DELETE after an earlier SIGINT: a second SIGINT breaks out after the
    //    3s grace window with `cleanup_failed` + sandbox ID and exit 130.
    state.hang_delete.store(true, Ordering::SeqCst);
    let streams_before = state.streaming.lock().unwrap().len();
    let mut hung_sig = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--", "/bin/sleep"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut err_buf = hung_sig.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let pid = hung_sig.id().unwrap() as libc::pid_t;
    let sb_hung = state.created.lock().unwrap().last().cloned().unwrap();
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    // Wait until DELETE actually hits the server, then send a second SIGINT.
    for _ in 0..100 {
        if state.deleted.lock().unwrap().contains(&sb_hung) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(7), hung_sig.wait())
        .await
        .expect("hung DELETE + second SIGINT must break out after grace window")
        .unwrap();
    assert_eq!(status.code(), Some(130));
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    assert!(
        err_text.contains(&sb_hung) && err_text.contains("cleanup_failed"),
        "interrupted hung DELETE must print sandbox ID and cleanup_failed; got: {err_text}"
    );

    // 3. Hung DELETE after a normal exit: SIGINT breaks out after the 3s grace
    //    window with `cleanup_failed` + sandbox ID and exit 130 (not hanging 90s).
    let deletes_before = state.deleted.lock().unwrap().len();
    let mut hung_norm = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--", "/bin/quick"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut err_buf = hung_norm.stderr.take().unwrap();
    for _ in 0..100 {
        if state.deleted.lock().unwrap().len() > deletes_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let sb_norm = state.created.lock().unwrap().last().cloned().unwrap();
    unsafe {
        libc::kill(hung_norm.id().unwrap() as libc::pid_t, libc::SIGINT);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(7), hung_norm.wait())
        .await
        .expect("hung DELETE after normal finish must break out on SIGINT")
        .unwrap();
    assert_eq!(status.code(), Some(130));
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    assert!(
        err_text.contains(&sb_norm) && err_text.contains("cleanup_failed"),
        "interrupted hung DELETE after normal exit must print sandbox ID and cleanup_failed; got: {err_text}"
    );

    server.abort();
}

#[tokio::test]
async fn slow_cancel_reaches_delete_and_drain_signal_preserves_output() {
    use axum::{
        Json, Router,
        extract::{Path as AxumPath, Query, State},
        routing::{get, post},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct MockState {
        cancel_delay_ms: AtomicU64,
        delete_delay_ms: AtomicU64,
        next_sb: AtomicUsize,
        next_exec: AtomicUsize,
        exec_modes: Mutex<std::collections::HashMap<String, String>>,
        streaming: Mutex<Vec<String>>,
        deleted: Mutex<Vec<(String, std::time::Instant)>>,
        created: Mutex<Vec<String>>,
    }

    let state = Arc::new(MockState::default());

    let app = Router::new()
        .route(
            "/v1/sandboxes",
            post(|State(st): State<Arc<MockState>>| async move {
                let n = st.next_sb.fetch_add(1, Ordering::SeqCst) + 1;
                let id = format!("00000000-0000-4000-a000-{n:012}");
                st.created.lock().unwrap().push(id.clone());
                Json(serde_json::json!({
                    "id": id,
                    "key": format!("k{n}"),
                    "profile": "agent",
                    "state": "ready",
                    "created_at": 1,
                }))
            }),
        )
        .route(
            "/v1/sandboxes/{id}",
            get(|AxumPath(id): AxumPath<String>| async move {
                Json(serde_json::json!({
                    "id": id,
                    "key": "shell",
                    "profile": "agent",
                    "state": "ready",
                    "created_at": 1,
                }))
            })
            .delete(
                |State(st): State<Arc<MockState>>, AxumPath(id): AxumPath<String>| async move {
                    st.deleted
                        .lock()
                        .unwrap()
                        .push((id.clone(), std::time::Instant::now()));
                    let delay = st.delete_delay_ms.load(Ordering::SeqCst);
                    if delay > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    }
                    Json(serde_json::json!({
                        "id": id,
                        "key": "k",
                        "profile": "agent",
                        "state": "ending",
                        "outcome": "released",
                        "created_at": 1,
                    }))
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/exec",
            post(
                |State(st): State<Arc<MockState>>, Json(body): Json<serde_json::Value>| async move {
                    let n = st.next_exec.fetch_add(1, Ordering::SeqCst) + 1;
                    let eid = format!("exec-{n}");
                    let cmd_str = body["command"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str())
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default();
                    let mode = if cmd_str.contains("out80k") {
                        "out80k"
                    } else if cmd_str.contains("out256k") {
                        "out256k"
                    } else if cmd_str.contains("still-alive") {
                        "still-alive"
                    } else {
                        "sleep"
                    };
                    st.exec_modes
                        .lock()
                        .unwrap()
                        .insert(eid.clone(), mode.to_owned());
                    Json(serde_json::json!({"id": eid, "state": "running"}))
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/exec/{exec}/stream",
            get(
                |State(st): State<Arc<MockState>>,
                 AxumPath((_id, exec)): AxumPath<(String, String)>,
                 Query(_q): Query<std::collections::HashMap<String, String>>| async move {
                    let mode = st
                        .exec_modes
                        .lock()
                        .unwrap()
                        .get(&exec)
                        .cloned()
                        .unwrap_or_default();
                    st.streaming.lock().unwrap().push(exec);
                    let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(16);
                    tokio::spawn(async move {
                        match mode.as_str() {
                            "out80k" | "out256k" => {
                                let chunks = if mode == "out256k" { 64u64 } else { 20u64 };
                                let chunk = vec![b'O'; 4096];
                                let b64 = STANDARD.encode(&chunk);
                                for seq in 1..=chunks {
                                    let line = format!(
                                        "{}\n",
                                        serde_json::json!({
                                            "sequence": seq,
                                            "stream": "stdout",
                                            "data": b64,
                                        })
                                    );
                                    if tx.send(Ok(line)).await.is_err() {
                                        return;
                                    }
                                }
                                let _ = tx
                                    .send(Ok(format!(
                                        "{}\n",
                                        serde_json::json!({
                                            "state": "exited",
                                            "exit_code": 0,
                                            "next_cursor": chunks,
                                        })
                                    )))
                                    .await;
                            }
                            "still-alive" => {
                                let _ = tx
                                    .send(Ok(format!(
                                        "{}\n",
                                        serde_json::json!({
                                            "sequence": 1,
                                            "stream": "stdout",
                                            "data": STANDARD.encode(b"still-alive\n"),
                                        })
                                    )))
                                    .await;
                                let _ = tx
                                    .send(Ok(format!(
                                        "{}\n",
                                        serde_json::json!({
                                            "state": "exited",
                                            "exit_code": 0,
                                            "next_cursor": 1,
                                        })
                                    )))
                                    .await;
                            }
                            _ => {
                                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                            }
                        }
                    });
                    axum::body::Body::from_stream(futures_util::stream::unfold(
                        rx,
                        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
                    ))
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/exec/{exec}/cancel",
            post(|State(st): State<Arc<MockState>>| async move {
                let delay = st.cancel_delay_ms.load(Ordering::SeqCst);
                if delay > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                Json(serde_json::json!({"cancelled": true}))
            }),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1A. Medium 1: 20s stalled /cancel + instant DELETE -> DELETE MUST arrive
    //     within ~2s (well under 5s), exit 130, and stderr must be empty.
    state.cancel_delay_ms.store(20_000, Ordering::SeqCst);
    state.delete_delay_ms.store(0, Ordering::SeqCst);
    let streams_before = state.streaming.lock().unwrap().len();
    let mut run_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--", "/bin/sleep"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut err_buf = run_child.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let sb_1a = state.created.lock().unwrap().last().cloned().unwrap();
    let pid = run_child.id().unwrap() as libc::pid_t;
    let signaled_at = std::time::Instant::now();
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), run_child.wait())
        .await
        .expect("slow /cancel must not block DELETE in `sandbox run`")
        .unwrap();
    assert_eq!(status.code(), Some(130));
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    assert!(
        !err_text.contains("cleanup_failed"),
        "DELETE should succeed promptly; got stderr: {err_text}"
    );
    let deleted_at = state
        .deleted
        .lock()
        .unwrap()
        .iter()
        .find(|(id, _)| id == &sb_1a)
        .map(|(_, ts)| *ts)
        .expect("DELETE must reach server despite 20s /cancel");
    assert!(
        deleted_at.duration_since(signaled_at) < std::time::Duration::from_secs(4),
        "DELETE must arrive promptly (~2s), not wait 20s for /cancel"
    );

    // 1B. Medium 1 (`--keep`): 20s stalled /cancel + second SIGINT breaks out
    //     promptly and prints `{"sandbox": id, "kept": true}` with exit 130.
    let streams_before = state.streaming.lock().unwrap().len();
    let mut keep_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--keep", "--", "/bin/sleep"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut err_buf = keep_child.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let sb_1b = state.created.lock().unwrap().last().cloned().unwrap();
    let pid = keep_child.id().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(4), keep_child.wait())
        .await
        .expect("second SIGINT must break out of stalled /cancel under --keep")
        .unwrap();
    assert_eq!(status.code(), Some(130));
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    assert!(
        err_text.contains(&sb_1b) && err_text.contains("\"kept\":true"),
        "interrupted --keep must still print kept sandbox ID; got: {err_text}"
    );

    // 2. Low 1: SIGTERM followed by SIGINT during /cancel with a 4s slow DELETE
    //    must NOT let the stale SIGINT abort DELETE at 3s or overwrite exit 143.
    state.cancel_delay_ms.store(150, Ordering::SeqCst);
    state.delete_delay_ms.store(4_000, Ordering::SeqCst);
    let streams_before = state.streaming.lock().unwrap().len();
    let mut slow_del = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--", "/bin/sleep"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut err_buf = slow_del.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let pid = slow_del.id().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(8), slow_del.wait())
        .await
        .expect("4s DELETE must complete cleanly")
        .unwrap();
    assert_eq!(
        status.code(),
        Some(143),
        "stale SIGINT during /cancel must not overwrite initial SIGTERM exit 143"
    );
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    assert!(
        !err_text.contains("cleanup_failed"),
        "stale SIGINT during /cancel must not abort 4s DELETE; got: {err_text}"
    );

    // 2B. Low 2 (`if !was_signaled` guard): SIGTERM during exec, then a fresh
    //     SIGINT during a hung DELETE breaks out after the 3s grace window with
    //     `cleanup_failed` + sandbox ID while PRESERVING the first SIGTERM's exit 143.
    state.cancel_delay_ms.store(0, Ordering::SeqCst);
    state.delete_delay_ms.store(30_000, Ordering::SeqCst);
    let streams_before = state.streaming.lock().unwrap().len();
    let mut hung_preserve = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--", "/bin/sleep"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut err_buf = hung_preserve.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let sb_2b = state.created.lock().unwrap().last().cloned().unwrap();
    let pid = hung_preserve.id().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    for _ in 0..100 {
        if state
            .deleted
            .lock()
            .unwrap()
            .iter()
            .any(|(id, _)| id == &sb_2b)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    // Now send SIGINT while DELETE is hung: must break out and keep 143 (NOT 130).
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(7), hung_preserve.wait())
        .await
        .expect("fresh SIGINT during hung DELETE must break out after grace window")
        .unwrap();
    assert_eq!(
        status.code(),
        Some(143),
        "interrupting hung DELETE with SIGINT must preserve earlier SIGTERM exit 143"
    );
    let mut err_text = String::new();
    err_buf.read_to_string(&mut err_text).await.unwrap();
    assert!(
        err_text.contains(&sb_2b) && err_text.contains("cleanup_failed"),
        "interrupted hung DELETE must emit cleanup_failed + sandbox ID; got: {err_text}"
    );

    // 3. Low 1 (`done_rx` wait in `sig_fut`): 80 KiB on STDOUT while STDERR is
    //    completely free so `diag_done_rx` finishes immediately; without `done_rx`
    //    in `sig_fut`, the child exits before the 150ms stdout reader delay and
    //    truncates stdout to the 64 KiB OS pipe buffer.
    state.cancel_delay_ms.store(0, Ordering::SeqCst);
    state.delete_delay_ms.store(0, Ordering::SeqCst);
    let streams_before = state.streaming.lock().unwrap().len();
    let mut drain_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--keep", "--", "/bin/out80k"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut out_buf = drain_child.stdout.take().unwrap();
    let mut err_buf = drain_child.stderr.take().unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let sb_3 = state.created.lock().unwrap().last().cloned().unwrap();
    // Wait until exec finished, `kept` was enqueued, and run_stdio is blocked in `done_rx`
    // because the 80 KiB stdout payload filled the 64 KiB OS pipe buffer (stderr is empty!).
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    unsafe {
        libc::kill(drain_child.id().unwrap() as libc::pid_t, libc::SIGINT);
    }
    // Delay reading stdout by 150ms AFTER SIGINT so removing `done_rx` from `sig_fut`
    // exits immediately (diag_done_rx finishes in <1ms on free stderr) and truncates stdout.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let mut out_drained = Vec::new();
    let mut err_drained = String::new();
    let (out_res, err_res) = tokio::join!(
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            out_buf.read_to_end(&mut out_drained),
        ),
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            err_buf.read_to_string(&mut err_drained),
        ),
    );
    out_res.expect("stdout drain must finish").unwrap();
    err_res.expect("stderr drain must finish").unwrap();
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), drain_child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.code(), Some(130));
    assert_eq!(
        out_drained.len(),
        20 * 4096,
        "all 80 KiB of stdout must finish flushing during bounded done_rx wait"
    );
    assert!(
        err_drained.contains(&sb_3) && err_drained.contains("\"kept\":true"),
        "kept diagnostic must arrive intact on stderr; got: {err_drained}"
    );

    // 4. Round 16 Medium: Signal arriving during a fast DELETE after normal exit
    //    while stdout is slow/stalled MUST exit promptly with signal code 130 (NOT
    //    silently exit 0 with truncated output, and NOT hang waiting for stdout).
    state.cancel_delay_ms.store(0, Ordering::SeqCst);
    state.delete_delay_ms.store(800, Ordering::SeqCst);
    let deletes_before = state.deleted.lock().unwrap().len();
    let mut fast_del = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "run", "agent", "--", "/bin/out256k"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Hold stdout unread so a full drain would block forever.
    let _unread_out = fast_del.stdout.take().unwrap();
    for _ in 0..100 {
        if state.deleted.lock().unwrap().len() > deletes_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    unsafe {
        libc::kill(fast_del.id().unwrap() as libc::pid_t, libc::SIGINT);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(4), fast_del.wait())
        .await
        .expect("SIGINT during fast DELETE must bound stalled stdout drain")
        .unwrap();
    assert_eq!(
        status.code(),
        Some(130),
        "signal during fast DELETE with truncated stdout must exit 130, never 0"
    );

    // 5. Round 16 Low 3: Quick double Ctrl-C during a slow /cancel in `sandbox shell`
    //    must discard the buffered 2nd SIGINT instead of closing the shell at the next prompt.
    state.cancel_delay_ms.store(400, Ordering::SeqCst);
    state.delete_delay_ms.store(0, Ordering::SeqCst);
    let streams_before = state.streaming.lock().unwrap().len();
    let mut sh = tokio::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .env("FLEET_API_URL", &base)
        .env("FLEET_API_TOKEN", "tok")
        .args(["sandbox", "shell", "00000000-0000-4000-a000-000000000099"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut sh_in = sh.stdin.take().unwrap();
    let mut sh_out = sh.stdout.take().unwrap();
    let mut sh_err = sh.stderr.take().unwrap();
    let err_drain = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = sh_err.read_to_end(&mut buf).await;
    });
    sh_in.write_all(b"sleep 100\n").await.unwrap();
    sh_in.flush().await.unwrap();
    for _ in 0..100 {
        if state.streaming.lock().unwrap().len() > streams_before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let sh_pid = sh.id().unwrap() as libc::pid_t;
    unsafe {
        libc::kill(sh_pid, libc::SIGINT);
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    unsafe {
        libc::kill(sh_pid, libc::SIGINT);
    }
    // Wait for the 400ms /cancel to settle, then verify the shell is still alive.
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    sh_in.write_all(b"echo still-alive\nexit\n").await.unwrap();
    sh_in.flush().await.unwrap();
    drop(sh_in);
    let mut sh_out_text = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        sh_out.read_to_string(&mut sh_out_text),
    )
    .await
    .expect("shell must remain open and run next command after double Ctrl-C")
    .unwrap();
    let sh_status = tokio::time::timeout(std::time::Duration::from_secs(5), sh.wait())
        .await
        .unwrap()
        .unwrap();
    let _ = err_drain.await;
    assert_eq!(sh_status.code(), Some(0));
    assert!(
        sh_out_text.contains("still-alive"),
        "shell must run subsequent command after double Ctrl-C; got stdout: {sh_out_text}"
    );

    server.abort();
}

#[tokio::test]
async fn capability_selection_prefers_warm_then_available_and_preserves_a_claim_on_retry() {
    let small = sandbox_profile("small", vec!["h1"], 0, 50);
    let mut large = sandbox_profile("large", vec!["h2"], 1, 50);
    large.memory_mib = 2048;
    let config = two_host_config(vec![small, large]);
    let client = ApiClient {
        id: "agents".into(),
        token_env: "API_TOKEN".into(),
        profiles: vec!["small".into(), "large".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    for tick in 0..3 {
        ctrl.tick(&config, now + tick).await.unwrap();
    }
    let standby = ctrl.store.all().unwrap().pop().unwrap();
    let req = husker_fleet::store::placement::Requirements {
        cpus: Some(1),
        ..Default::default()
    };
    assert_eq!(
        ctrl.store
            .capacity(&config, Some(&client), now + 3)
            .unwrap()[1]["availability"],
        "warm"
    );
    let first = ctrl
        .store
        .sandbox_matching(&config, &client, "one", req.clone())
        .unwrap();
    assert_eq!(first.id, standby.id);
    ctrl.store.save(&standby).unwrap();
    assert_eq!(
        ctrl.store
            .sandbox_matching(&config, &client, "one", req.clone())
            .unwrap()
            .id,
        first.id
    );
    assert_eq!(
        ctrl.store
            .sandbox_matching(&config, &client, "two", req.clone())
            .unwrap()
            .profile
            .id,
        "small"
    );
    ctrl.store.drain("h1", true).unwrap();
    assert_eq!(
        ctrl.store
            .sandbox_matching(&config, &client, "three", req)
            .unwrap()
            .profile
            .id,
        "large"
    );
}

#[tokio::test]
async fn capability_admission_rechecks_approved_profiles_when_first_choice_is_blocked() {
    for excluded in [true, false] {
        let small = sandbox_profile("small", vec!["h1"], 0, 50);
        let mut large = sandbox_profile("large", vec!["h2"], 0, 50);
        large.memory_mib = 2048;
        let denied = sandbox_profile("denied", vec!["h2"], 0, 50);
        let mut online = sandbox_profile("online", vec!["h2"], 0, 50);
        online.egress_https = Some(vec!["example.com".into()]);
        let mut cfg = two_host_config(vec![small, large, denied, online]);
        let client = ApiClient {
            id: "agents".into(),
            token_env: "API_TOKEN".into(),
            profiles: vec!["small".into(), "large".into(), "online".into()],
            max_sandboxes: 4,
            max_cpus: None,
            max_memory_mib: None,
        };
        cfg.api_clients.push(client.clone());
        cfg.validate().unwrap();
        let now = chrono::Utc::now().timestamp();
        let mut ctrl = Controller {
            store: Store::memory().unwrap(),
            backend: FakeBackend::default(),
        };
        if excluded {
            ctrl.backend.vms.lock().unwrap().push((
                "h1".into(),
                Vm {
                    id: "foreign".into(),
                    name: "untracked".into(),
                    owner: Some("runner-fleet/other/job".into()),
                    state: None,
                    public_egress_deny: None,
                    expires_at: None,
                },
            ));
        } else {
            ctrl.store.drain("h1", true).unwrap();
            let busy = ctrl
                .store
                .sandbox(&cfg.profiles[1], &client, "busy")
                .unwrap();
            let busy2 = ctrl
                .store
                .sandbox(&cfg.profiles[1], &client, "busy2")
                .unwrap();
            ctrl.store.admit(&cfg, now).unwrap();
            assert!(ctrl.store.lease(&busy.id).unwrap().unwrap().host.is_some());
            assert!(ctrl.store.lease(&busy2.id).unwrap().unwrap().host.is_some());
        }
        let req = husker_fleet::store::placement::Requirements {
            cpus: Some(1),
            ..Default::default()
        };
        let lease = ctrl
            .store
            .sandbox_matching(&cfg, &client, "auto", req.clone())
            .unwrap();
        assert_eq!(lease.profile.id, "small");
        if !excluded {
            let mut freed = ctrl.store.all().unwrap().remove(0);
            freed.phase = "finished".into();
            ctrl.store.save(&freed).unwrap();
        }
        ctrl.tick(&cfg, now + 1).await.unwrap();
        let current = ctrl
            .store
            .sandbox_matching(&cfg, &client, "auto", req)
            .unwrap();
        assert_eq!(current.id, lease.id);
        assert_eq!(
            current.phase, "reserved",
            "inventory exclusion = {excluded}"
        );
        assert_eq!(current.profile.id, "large");
        assert_eq!(
            json!(current)["decisions"][0]["alternatives"]["small"]["h1"]["reason"],
            if excluded {
                "untracked_fleet_vm"
            } else {
                "drained"
            }
        );
        assert_eq!(current.host.unwrap().id, "h2");
    }
}

fn overflow_config() -> Config {
    let a = sandbox_profile("small", vec!["h1"], 0, 90);
    let mut b = sandbox_profile("large", vec!["h2"], 0, 10);
    b.memory_mib = 2048;
    let c = sandbox_profile("other", vec!["h2"], 0, 50);
    let mut cfg = two_host_config(vec![a, b, c]);
    cfg.hosts[1].slots = 1;
    cfg.api_clients.push(ApiClient {
        id: "agent".into(),
        token_env: "API_TOKEN".into(),
        profiles: vec!["small".into(), "large".into(), "other".into()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    });
    cfg
}

#[test]
fn losing_a_fallback_slot_keeps_the_original_queue_priority() {
    let mut cfg = overflow_config();
    cfg.api_clients[0].profiles.pop();
    let mut store = Store::memory().unwrap();
    let req = husker_fleet::store::placement::Requirements {
        cpus: Some(1),
        ..Default::default()
    };
    let first = store
        .sandbox_matching(&cfg, &cfg.api_clients[0], "job", req)
        .unwrap();
    assert_eq!(first.profile.id, "small");
    store.drain("h1", true).unwrap();
    let competitor = ApiClient {
        id: "competitor".into(),
        token_env: "OTHER".into(),
        profiles: vec!["other".into()],
        max_sandboxes: 1,
        max_cpus: None,
        max_memory_mib: None,
    };
    let second = store
        .sandbox(&cfg.profiles[2], &competitor, "fixed")
        .unwrap();
    store.admit(&cfg, chrono::Utc::now().timestamp()).unwrap();
    assert_eq!(store.lease(&second.id).unwrap().unwrap().phase, "reserved");
    let queued = store.lease(&first.id).unwrap().unwrap();
    assert_eq!(queued.phase, "queued");
    assert_eq!(queued.profile.priority, 90);
    assert_eq!(queued.placement["h1"].reason, "drained");
}

#[tokio::test]
async fn idle_standby_on_an_alternative_host_yields_to_queued_requirements() {
    let mut cfg = overflow_config();
    cfg.api_clients[0].profiles.pop();
    cfg.profiles[2].warm_pool = 1;
    cfg.validate().unwrap();
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    for step in 0..3 {
        ctrl.tick(&cfg, now + step).await.unwrap();
    }
    let standby = ctrl.store.all().unwrap().pop().unwrap();
    assert!(standby.usable(now + 3));
    let req = husker_fleet::store::placement::Requirements {
        cpus: Some(1),
        ..Default::default()
    };
    let first = ctrl
        .store
        .sandbox_matching(&cfg, &cfg.api_clients[0], "job", req)
        .unwrap();
    ctrl.store.drain("h1", true).unwrap();
    ctrl.tick(&cfg, now + 3).await.unwrap();
    assert!(ctrl.store.lease(&standby.id).unwrap().unwrap().cancelled);
    for step in 4..8 {
        ctrl.tick(&cfg, now + step).await.unwrap();
    }
    let lease = ctrl.store.lease(&first.id).unwrap().unwrap();
    assert_eq!(lease.profile.id, "large");
    assert_eq!(lease.host.unwrap().id, "h2");
}

fn sandbox_client(id: &str, profiles: Vec<&str>) -> ApiClient {
    ApiClient {
        id: id.into(),
        token_env: "TOK".into(),
        profiles: profiles.into_iter().map(str::to_owned).collect(),
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    }
}

#[tokio::test]
async fn higher_priority_sandbox_preempts_only_strictly_lower_claimed_sandboxes() {
    let low = sandbox_profile("batch", vec!["h1"], 0, 20);
    let high = sandbox_profile("interactive", vec!["h1"], 0, 90);
    let equal = sandbox_profile("equal", vec!["h1"], 0, 20);
    let mut cfg = two_host_config(vec![low.clone(), high.clone(), equal.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");
    cfg.hosts[0].slots = 1;
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    let low_client = sandbox_client("low", vec!["batch", "equal"]);
    let high_client = sandbox_client("high", vec!["interactive"]);
    let low_lease = ctrl.store.sandbox(&low, &low_client, "low").unwrap();
    for step in 0..3 {
        ctrl.tick(&cfg, now + step).await.unwrap();
    }
    assert_eq!(
        ctrl.store.lease(&low_lease.id).unwrap().unwrap().phase,
        "running"
    );
    // An equal-priority request does not preempt.
    let equal_lease = ctrl.store.sandbox(&equal, &low_client, "equal").unwrap();
    ctrl.tick(&cfg, now + 3).await.unwrap();
    assert!(!ctrl.store.lease(&low_lease.id).unwrap().unwrap().cancelled);
    assert_eq!(
        ctrl.store.lease(&equal_lease.id).unwrap().unwrap().phase,
        "queued"
    );
    // A higher-priority request cancels the lower one, but is not admitted in the same tick.
    let high_lease = ctrl.store.sandbox(&high, &high_client, "high").unwrap();
    ctrl.tick(&cfg, now + 4).await.unwrap();
    let victim = ctrl.store.lease(&low_lease.id).unwrap().unwrap();
    assert!(victim.cancelled);
    assert_eq!(victim.stop_reason.as_deref(), Some("preempted"));
    assert_eq!(
        ctrl.store.lease(&high_lease.id).unwrap().unwrap().phase,
        "queued"
    );
    for step in 5..8 {
        ctrl.tick(&cfg, now + step).await.unwrap();
    }
    let finished = ctrl.store.lease(&low_lease.id).unwrap().unwrap();
    assert!(finished.terminal());
    assert_eq!(finished.outcome.as_deref(), Some("preempted"));
    assert_eq!(
        ctrl.store.lease(&high_lease.id).unwrap().unwrap().phase,
        "running"
    );
}

#[tokio::test]
async fn preemption_uses_the_waiting_requests_own_priority_not_an_alternative() {
    let victim = sandbox_profile("victim", vec!["h1"], 0, 60);
    let mut own = sandbox_profile("own-low", vec!["h1"], 0, 40);
    own.memory_mib = 512;
    let mut alternative = sandbox_profile("alt-high", vec!["h1"], 0, 90);
    alternative.memory_mib = 1024;
    let mut cfg = two_host_config(vec![victim.clone(), own.clone(), alternative.clone()]);
    cfg.hosts.retain(|h| h.id == "h1");
    cfg.hosts[0].slots = 1;
    cfg.hosts[0].cpus = 4;
    cfg.hosts[0].memory_mib = 4096;
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    let victim_client = sandbox_client("victim", vec!["victim"]);
    let victim_lease = ctrl
        .store
        .sandbox(&victim, &victim_client, "victim")
        .unwrap();
    for step in 0..3 {
        ctrl.tick(&cfg, now + step).await.unwrap();
    }
    assert_eq!(
        ctrl.store.lease(&victim_lease.id).unwrap().unwrap().phase,
        "running"
    );
    let request_client = sandbox_client("requester", vec!["own-low", "alt-high"]);
    let request = ctrl
        .store
        .sandbox_matching(
            &cfg,
            &request_client,
            "low-with-high-alternative",
            husker_fleet::store::placement::Requirements {
                cpus: Some(1),
                memory_mib: Some(512),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(request.profile.id, "own-low");
    ctrl.tick(&cfg, now + 3).await.unwrap();
    assert!(
        !ctrl
            .store
            .lease(&victim_lease.id)
            .unwrap()
            .unwrap()
            .cancelled,
        "an alternative profile's higher priority must not justify preemption"
    );
    assert_eq!(
        ctrl.store.lease(&request.id).unwrap().unwrap().phase,
        "queued"
    );
}

#[tokio::test]
async fn preemption_picks_the_fewest_lowest_priority_victims_across_hosts() {
    let batch_h1 = sandbox_profile("batch-h1", vec!["h1"], 0, 30);
    let batch_h2 = sandbox_profile("batch-h2", vec!["h2"], 0, 10);
    let urgent = sandbox_profile("urgent", vec!["h1", "h2"], 0, 90);
    let mut cfg = two_host_config(vec![batch_h1.clone(), batch_h2.clone(), urgent.clone()]);
    cfg.hosts[0].slots = 2;
    cfg.hosts[0].cpus = 4;
    cfg.hosts[0].memory_mib = 4096;
    cfg.hosts[1].slots = 1;
    cfg.hosts[1].cpus = 4;
    cfg.hosts[1].memory_mib = 4096;
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    let h1_client = sandbox_client("batch-h1", vec!["batch-h1"]);
    let h2_client = sandbox_client("batch-h2", vec!["batch-h2"]);
    let urgent_client = sandbox_client("urgent", vec!["urgent"]);
    let h1_a = ctrl.store.sandbox(&batch_h1, &h1_client, "h1-a").unwrap();
    let h1_b = ctrl.store.sandbox(&batch_h1, &h1_client, "h1-b").unwrap();
    let h2_a = ctrl.store.sandbox(&batch_h2, &h2_client, "h2-a").unwrap();
    for step in 0..3 {
        ctrl.tick(&cfg, now + step).await.unwrap();
    }
    for lease in [&h1_a, &h1_b, &h2_a] {
        assert_eq!(
            ctrl.store.lease(&lease.id).unwrap().unwrap().phase,
            "running"
        );
    }
    let request = ctrl.store.sandbox(&urgent, &urgent_client, "now").unwrap();
    ctrl.tick(&cfg, now + 3).await.unwrap();
    assert!(
        !ctrl.store.lease(&h1_a.id).unwrap().unwrap().cancelled,
        "freeing both h1 slots is not the smallest victim plan"
    );
    assert!(!ctrl.store.lease(&h1_b.id).unwrap().unwrap().cancelled);
    let victim = ctrl.store.lease(&h2_a.id).unwrap().unwrap();
    assert!(victim.cancelled);
    assert_eq!(victim.stop_reason.as_deref(), Some("preempted"));
    assert_eq!(
        ctrl.store.lease(&request.id).unwrap().unwrap().phase,
        "queued"
    );
    for step in 4..8 {
        ctrl.tick(&cfg, now + step).await.unwrap();
    }
    let placed = ctrl.store.lease(&request.id).unwrap().unwrap();
    assert_eq!(placed.phase, "running");
    assert_eq!(placed.host.unwrap().id, "h2");
    assert_eq!(
        ctrl.store
            .lease(&h2_a.id)
            .unwrap()
            .unwrap()
            .outcome
            .as_deref(),
        Some("preempted")
    );
    assert_eq!(
        ctrl.store.lease(&h1_a.id).unwrap().unwrap().phase,
        "running"
    );
    assert_eq!(
        ctrl.store.lease(&h1_b.id).unwrap().unwrap().phase,
        "running"
    );
}

#[test]
fn five_host_failures_quarantine_a_host_until_cleared() {
    let p = sandbox_profile("agent-box", vec!["h1"], 0, 50);
    let cfg = two_host_config(vec![p.clone()]);
    let mut store = Store::memory().unwrap();
    store
        .observation("controller:last_valid_inventory", &json!(cfg))
        .unwrap();
    for n in 0..5 {
        let opened = store.record_host_failure("h1", 1000 + n).unwrap();
        assert_eq!(opened, n >= 2);
        assert_eq!(store.quarantined("h1").unwrap(), n >= 4);
    }
    let client = sandbox_client("agents", vec!["agent-box"]);
    let lease = store.sandbox(&p, &client, "blocked").unwrap();
    store.admit(&cfg, 1100).unwrap();
    let blocked = store.lease(&lease.id).unwrap().unwrap();
    assert!(blocked.host.is_none());
    assert_eq!(blocked.placement["h1"].reason, "quarantined");
    let report = health::report(&store, 1100).unwrap();
    assert!(
        report
            .alerts
            .iter()
            .any(|a| a.code == "host_quarantined" && a.target == "h1")
    );
    let host = json!(report)["hosts"][0].clone();
    assert_eq!(host["quarantined"], true);
    assert_eq!(host["conditions"][1]["reason"], "Quarantined");
    assert!(health::metrics(&report).contains("runner_fleet_host_quarantined{host=\"h1\"} 1"));

    store.clear_quarantine("h1").unwrap();
    store.clear_host_circuit("h1").unwrap();
    store.admit(&cfg, 1200).unwrap();
    assert_eq!(store.lease(&lease.id).unwrap().unwrap().phase, "reserved");
}

#[tokio::test]
async fn auto_resume_probes_quarantined_host_after_cooldown_and_preserves_drain() {
    let p = sandbox_profile("agent-box", vec!["h1"], 0, 50);
    let mut cfg = two_host_config(vec![p]);
    cfg.auto_resume_quarantined_secs = Some(30);
    let backend = FakeBackend::default();
    *backend.inventory_fails.lock().unwrap() = true;
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: backend.clone(),
    };
    for n in 0..5 {
        ctrl.store.record_host_failure("h1", 1000 + n).unwrap();
    }
    ctrl.store.drain("h1", true).unwrap();
    ctrl.tick(&cfg, 1030).await.unwrap();
    assert!(
        ctrl.store.quarantined("h1").unwrap(),
        "cooldown not elapsed yet"
    );
    ctrl.tick(&cfg, 1034).await.unwrap();
    assert!(
        ctrl.store.quarantined("h1").unwrap(),
        "failed probe must keep quarantine"
    );
    *backend.inventory_fails.lock().unwrap() = false;
    ctrl.tick(&cfg, 1035).await.unwrap();
    assert!(!ctrl.store.quarantined("h1").unwrap());
    assert!(!ctrl.store.host_circuit_open("h1", 1035).unwrap());
    assert!(
        ctrl.store.drained("h1").unwrap(),
        "automatic recovery must not lift an operator drain"
    );
}

#[tokio::test]
async fn drain_deadline_ends_remaining_leases_after_the_deadline() {
    let p = sandbox_profile("agent-box", vec!["h1"], 0, 50);
    let cfg = two_host_config(vec![p.clone()]);
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    let client = sandbox_client("agents", vec!["agent-box"]);
    let lease = ctrl.store.sandbox(&p, &client, "live").unwrap();
    for step in 0..3 {
        ctrl.tick(&cfg, now + step).await.unwrap();
    }
    assert_eq!(
        ctrl.store.lease(&lease.id).unwrap().unwrap().phase,
        "running"
    );
    ctrl.store
        .drain_with_deadline("h1", true, Some(now + 10))
        .unwrap();
    assert_eq!(ctrl.store.drain_deadline("h1").unwrap(), Some(now + 10));
    ctrl.tick(&cfg, now + 9).await.unwrap();
    assert_eq!(
        ctrl.store.lease(&lease.id).unwrap().unwrap().phase,
        "running"
    );
    ctrl.tick(&cfg, now + 10).await.unwrap();
    let ended = ctrl.store.lease(&lease.id).unwrap().unwrap();
    assert!(ended.terminal());
    assert_eq!(ended.stop_reason.as_deref(), Some("drained"));
    assert_eq!(ended.outcome.as_deref(), Some("drained"));
}

#[tokio::test]
async fn plain_drain_clears_a_previous_deadline() {
    let p = sandbox_profile("agent-box", vec!["h1"], 0, 50);
    let cfg = two_host_config(vec![p.clone()]);
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    let now = chrono::Utc::now().timestamp();
    let client = sandbox_client("agents", vec!["agent-box"]);
    let lease = ctrl.store.sandbox(&p, &client, "live").unwrap();
    for step in 0..3 {
        ctrl.tick(&cfg, now + step).await.unwrap();
    }
    ctrl.store
        .drain_with_deadline("h1", true, Some(now + 10))
        .unwrap();
    ctrl.store.drain("h1", true).unwrap();
    assert_eq!(ctrl.store.drain_deadline("h1").unwrap(), None);
    ctrl.tick(&cfg, now + 20).await.unwrap();
    assert_eq!(
        ctrl.store.lease(&lease.id).unwrap().unwrap().phase,
        "running"
    );
}

#[tokio::test]
async fn adaptive_pool_tracks_real_bursts_and_retires_idle_standby() {
    let mut raw = json!(sandbox_profile("adaptive", vec!["h1"], 2, 50));
    raw["adaptive_warm_pool"] = json!(true);
    raw["lifetime_secs"] = json!(3600);
    let p: Profile = serde_json::from_value(raw).unwrap();
    let cfg = two_host_config(vec![p.clone()]);
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    ctrl.store
        .observation("controller:last_valid_inventory", &json!(cfg))
        .unwrap();
    let now = chrono::Utc::now().timestamp();
    ctrl.tick(&cfg, now).await.unwrap();
    assert!(
        ctrl.store.all().unwrap().is_empty(),
        "idle pool must start empty"
    );
    let client = ApiClient {
        id: "agents".into(),
        token_env: "TOK".into(),
        profiles: vec![p.id.clone()],
        max_sandboxes: 4,
        max_cpus: None,
        max_memory_mib: None,
    };
    for n in 0..3 {
        let request = ctrl
            .store
            .sandbox(&p, &client, &format!("request-{n}"))
            .unwrap();
        ctrl.store.admit(&cfg, now + 1).unwrap();
        let mut done = ctrl.store.lease(&request.id).unwrap().unwrap();
        done.phase = "finished".into();
        ctrl.store.save_at(&done, now + 2).unwrap();
    }
    for t in 3..6 {
        ctrl.tick(&cfg, now + t).await.unwrap();
    }
    let report = health::report(&ctrl.store, now + 6).unwrap();
    assert_eq!(report.warm_pool["adaptive"], 2);
    assert_eq!(json!(report)["warm_pool_target"]["adaptive"], 2);
    ctrl.tick(&cfg, now + 910).await.unwrap();
    assert!(
        ctrl.store
            .all()
            .unwrap()
            .iter()
            .all(|l| l.terminal() || l.cancelled)
    );
    let idle = health::report(&ctrl.store, now + 911).unwrap();
    assert_eq!(json!(idle)["warm_pool_target"]["adaptive"], 0);
    assert!(
        health::metrics(&idle).contains("runner_fleet_warm_pool_target{profile=\"adaptive\"} 0")
    );
}

#[tokio::test]
async fn disk_report_caps_reservations_and_must_still_fit_before_create() {
    let now = chrono::Utc::now().timestamp();
    let mut profile = direct_profile("render", vec!["h1", "h2"], 0);
    profile.disk_mib = Some(4096);
    let mut cfg = two_host_config(vec![profile.clone()]);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("sample.json");
    let sample = |stamp, amount| {
        std::fs::write(
            &path,
            json!({"captured_at": stamp, "available_mib":amount}).to_string(),
        )
        .unwrap()
    };
    cfg.hosts[0].disk_mib = Some(4096);
    cfg.hosts[0].disk_report = Some(path.clone());
    let mut ctrl = Controller {
        store: Store::memory().unwrap(),
        backend: FakeBackend::default(),
    };
    ctrl.store
        .submit(&profile, "clip", &["/bin/true".into()])
        .unwrap();
    for stamp in [now - 300, now + 300] {
        sample(stamp, 4096);
        ctrl.tick(&cfg, now).await.unwrap();
        assert_eq!(
            ctrl.store.all().unwrap()[0].placement["h1"].reason,
            "disk_unknown"
        );
    }
    sample(now, 4096);
    ctrl.tick(&cfg, now).await.unwrap();
    assert_eq!(ctrl.store.all().unwrap()[0].phase, "reserved");
    sample(now, 4095);
    ctrl.tick(&cfg, now).await.unwrap();
    assert!(ctrl.backend.vms.lock().unwrap().is_empty());
    assert_eq!(
        ctrl.store.all().unwrap()[0].placement["h1"].reason,
        "insufficient_disk"
    );
    cfg.hosts[1].disk_mib = Some(4096);
    ctrl.tick(&cfg, now).await.unwrap();
    assert_eq!(ctrl.store.all().unwrap()[0].host.as_ref().unwrap().id, "h2");
    ctrl.tick(&cfg, now).await.unwrap();
    assert_eq!(ctrl.backend.vms.lock().unwrap().len(), 1);
}
