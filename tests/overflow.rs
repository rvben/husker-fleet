#![allow(clippy::unwrap_used)]
use chrono::Utc;
use husker_fleet::{config::Config, overflow, store::Store};
use reqwest::StatusCode;
use ring::digest;
use serde_json::{Value, json};

const TOKEN: &str = "test-only-private-routing-token-for-linux";
const REPO: &str = "example/private-pilot";

fn policy(limit: u32) -> String {
    let hash: String = digest::digest(&digest::SHA256, TOKEN.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!(
        r#"
monthly_limit_cents = {limit}
[jobs.test]
profile = "private-linux"
repository = "{REPO}"
token_sha256 = "{hash}"
queue_secs = 90
reserve_cents = 12
"#
    )
}

struct Fixture {
    _dir: tempfile::TempDir,
    config: Config,
    store: Store,
    url: String,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Fixture {
    async fn new(limit: u32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let store = Store::init(&state).unwrap();
        let config = Config::parse(include_str!("../deploy/fleet.app.example.toml")).unwrap();
        let now = Utc::now().timestamp();
        store
            .observation("controller:last_valid_inventory", &json!(config))
            .unwrap();
        store
            .observation(
                "monitor:controller",
                &json!({"observed_at":now,
            "interval_secs":5,"discover":true,"admissions_enabled":true}),
            )
            .unwrap();
        store
            .observation(
                "monitor:host:linux",
                &json!({"observed_at":now,"reachable":true}),
            )
            .unwrap();
        let app = overflow::router(state, &policy(limit)).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/github/route", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            _dir: dir,
            store,
            config,
            url,
            task,
        }
    }

    fn send(&self, id: i64) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .post(&self.url)
            .json(&json!({"repository":REPO,"run_id":id,"attempt":1,"job":"test"}))
    }
    async fn route(&self, id: i64) -> Value {
        self.send(id)
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn circuit_and_quarantine_recovery_follow_the_scheduler_without_allocating() {
    let f = Fixture::new(100).await;
    assert_eq!(
        f.route(1).await,
        json!({"hosted":false,"reason":"available","reserved_cents":0})
    );
    let now = Utc::now().timestamp();
    for _ in 0..3 {
        f.store.record_host_failure("linux", now).unwrap();
    }
    let decision = f.route(2).await;
    assert_eq!(
        decision,
        json!({"hosted":true,"reason":"unavailable","reserved_cents":12})
    );
    for _ in 0..2 {
        f.store.record_host_failure("linux", now).unwrap();
    }
    f.store.clear_host_circuit("linux").unwrap();
    assert_eq!(f.route(3).await["hosted"], true);
    f.store.resume("linux").unwrap();
    assert_eq!(f.route(2).await, decision);
    assert_eq!(f.route(4).await["hosted"], false);
    assert!(f.store.all().unwrap().is_empty());
    assert_eq!(
        f.store.overflow_report(Utc::now()).unwrap()["reserved_cents"],
        24
    );
}

#[tokio::test]
async fn only_live_automatic_backlog_triggers_overflow_when_busy() {
    let mut f = Fixture::new(100).await;
    let now = Utc::now().timestamp();
    let profile = &f.config.profiles[0];
    f.store.enqueue(profile, "running").unwrap();
    f.store.admit(&f.config, now).unwrap();
    assert_eq!(f.route(1).await["reason"], "busy");
    let mut queue = f
        .store
        .enqueue_with_config(&f.config, profile, "auto:waiting")
        .unwrap();
    queue.demand_valid_until = Some(now + 300);
    queue.enqueued_at = now - 20;
    f.store.save(&queue).unwrap();
    assert_eq!(f.route(2).await["reason"], "busy");
    queue.enqueued_at = now - 90;
    f.store.save(&queue).unwrap();
    assert_eq!(f.route(3).await["reason"], "queue_threshold");
    queue.demand_valid_until = Some(now - 1);
    f.store.save(&queue).unwrap();
    assert_eq!(f.route(4).await["reason"], "busy");
}

#[tokio::test]
async fn concurrent_decisions_share_one_budget_and_retries_are_idempotent() {
    let f = Fixture::new(12).await;
    f.store.drain("linux", true).unwrap();
    let (a, b) = tokio::join!(f.route(30), f.route(31));
    assert_ne!(a["hosted"], b["hosted"]);
    assert!(a["reason"] == "budget_limit" || b["reason"] == "budget_limit");
    assert_eq!(f.route(30).await, a);
    assert_eq!(f.route(31).await, b);
    let report = f.store.overflow_report(Utc::now()).unwrap();
    assert_eq!(report["reserved_cents"], 12);
    assert_eq!(report["decisions"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn token_scope_and_freshness_fail_closed() {
    let f = Fixture::new(24).await;
    assert_eq!(
        f.send(1)
            .bearer_auth("different-credential-with-enough-bytes")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let wrong = json!({"repository":"example/other","job":"test","run_id":1,"attempt":1});
    assert_eq!(
        f.send(1)
            .json(&wrong)
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let key = "monitor:host:linux";
    f.store
        .observation(key, &json!({"observed_at":1,"reachable":false}))
        .unwrap();
    assert_eq!(
        f.send(2).bearer_auth(TOKEN).send().await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    f.store
        .observation(
            key,
            &json!({"observed_at":Utc::now().timestamp(),"reachable":false}),
        )
        .unwrap();
    assert_eq!(f.route(2).await["hosted"], true);
    f.store.clear_observation("monitor:controller").unwrap();
    assert_eq!(
        f.send(3).bearer_auth(TOKEN).send().await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        f.store.overflow_report(Utc::now()).unwrap()["reserved_cents"],
        12
    );
}

#[tokio::test]
async fn overdue_demand_precedes_a_free_slot_between_admissions() {
    use husker_fleet::demand::{self, Job, Observation, Snapshot};
    let mut f = Fixture::new(30).await;
    let now = Utc::now().timestamp();
    let profile = f.config.profiles[0].clone();
    let observation = Observation {
        profile: profile.clone(),
        observed_at: now,
        failure: None,
        snapshot: Some(Snapshot {
            jobs: vec![Job {
                id: 42,
                labels: profile.labels.clone(),
            }],
            ..Default::default()
        }),
    };
    demand::apply(&mut f.store, &f.config, vec![observation], now).unwrap();
    let mut waiting = f.store.all().unwrap().remove(0);
    waiting.enqueued_at = now - 95;
    f.store.save(&waiting).unwrap();
    assert_eq!(f.route(41).await["reason"], "queue_threshold");
    f.store.clear_observation("monitor:host:linux").unwrap();
    assert_eq!(f.route(43).await["reason"], "queue_threshold");
    f.store
        .observation(
            "monitor:host:linux",
            &json!({"observed_at":now,"reachable":true}),
        )
        .unwrap();
    f.config.profiles[0].priority = 40;
    f.store
        .observation("controller:last_valid_inventory", &json!(f.config))
        .unwrap();
    demand::apply(&mut f.store, &f.config, vec![], now).unwrap();
    assert!(f.store.lease(&waiting.id).unwrap().unwrap().cancelled);
    assert_eq!(f.route(42).await["reason"], "available");
}

#[tokio::test]
async fn dry_run_budget_and_invalid_policy_cannot_authorize_spending() {
    let f = Fixture::new(0).await;
    f.store.drain("linux", true).unwrap();
    assert_eq!(
        f.route(10).await,
        json!({"hosted":false,"reason":"budget_limit","reserved_cents":0})
    );
    let state = f._dir.path().join("state");
    for invalid in [
        policy(12).replace(REPO, "example/wrong"),
        policy(12).replace("private-linux", "unknown"),
        policy(12).replace("reserve_cents = 12", "reserve_cents = 0"),
        policy(12).replace("queue_secs = 90", "queue_secs = 0"),
        format!(
            "{}\n[jobs.second]\n{}",
            policy(12),
            policy(12).split_once("[jobs.test]").unwrap().1
        ),
    ] {
        assert!(overflow::router(state.clone(), &invalid).is_err());
    }
    assert!(overflow::router(state, &policy(12)).is_ok());
}

#[tokio::test]
async fn undersized_worker_cannot_mask_an_outage() {
    let mut f = Fixture::new(30).await;
    let mut small = f.config.hosts[0].clone();
    small.id = "small".into();
    small.url = "http://127.0.0.1:7778".into();
    small.cpus = 1;
    f.config.hosts.push(small);
    f.config.profiles[0].hosts.push("small".into());
    f.config.validate().unwrap();
    f.store
        .observation("controller:last_valid_inventory", &json!(f.config))
        .unwrap();
    f.store
        .observation(
            "monitor:host:small",
            &json!({"observed_at":Utc::now().timestamp(),"reachable":true}),
        )
        .unwrap();
    f.store.drain("linux", true).unwrap();
    assert_eq!(f.route(1).await["reason"], "unavailable");
    f.store.resume("linux").unwrap();
    assert_eq!(f.route(2).await["reason"], "available");
}
