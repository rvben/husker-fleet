#![allow(clippy::unwrap_used)]
use axum::http::StatusCode;
use husker_fleet::{config::Config, store::Store, webhook};
use ring::hmac;
use serde_json::{Value, json};
use std::path::PathBuf;
const SECRET: &[u8] = b"test-only-webhook-key-32-bytes-long";
fn signature(body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET);
    format!(
        "sha256={}",
        hmac::sign(&key, body)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}
fn payload() -> Value {
    json!({"action":"queued","installation":{"id":12345678},"repository":{"full_name":"example/private-pilot","private":true,"archived":false},"workflow_job":{"id":99,"labels":["fleet-linux"]}})
}
struct Fixture {
    _dir: tempfile::TempDir,
    state: PathBuf,
    config: PathBuf,
    url: String,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    Store::init(&state).unwrap();
    let config = dir.path().join("fleet.toml");
    std::fs::write(&config, include_str!("../deploy/fleet.app.example.toml")).unwrap();
    let router = webhook::router(state.clone(), config.clone(), SECRET).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Fixture {
        _dir: dir,
        state,
        config,
        url: format!("http://{address}/v1/github/webhook"),
        task,
    }
}
async fn send(f: &Fixture, body: Value, delivery: &str) -> reqwest::Response {
    let body = serde_json::to_vec(&body).unwrap();
    reqwest::Client::new()
        .post(&f.url)
        .header("x-github-event", "workflow_job")
        .header("x-github-delivery", delivery)
        .header("x-hub-signature-256", signature(&body))
        .body(body)
        .send()
        .await
        .unwrap()
}

#[test]
fn rfc4231_sha256_vector_and_changed_body() {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[0x0b; 20]);
    let signature = "sha256=b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    assert!(webhook::verify_signature(&key, b"Hi There", signature));
    assert!(!webhook::verify_signature(&key, b"Hi There!", signature));
    assert!(!webhook::verify_signature(
        &key,
        b"Hi There",
        "sha1=deadbeef"
    ));
    assert!(!webhook::verify_signature(
        &key,
        b"Hi There",
        &format!("sha256={}", "z".repeat(64))
    ));
}

#[tokio::test]
async fn signed_hint_survives_restart_and_replays_cannot_allocate_or_multiply_hints() {
    let f = fixture().await;
    let id = uuid::Uuid::new_v4().to_string();
    assert_eq!(
        send(&f, payload(), &id).await.status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        send(&f, payload(), &id).await.status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        send(&f, payload(), &uuid::Uuid::new_v4().to_string())
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    let store = Store::open(&f.state).unwrap();
    let hints = store.webhook_hints().unwrap();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].generation, 1);
    assert_eq!(hints[0].repository, "example/private-pilot");
    assert!(store.all().unwrap().is_empty()); // HTTP cannot create leases, registrations or VMs.
    drop(store);
    let reopened = Store::open(&f.state).unwrap();
    assert_eq!(reopened.webhook_hints().unwrap(), hints);
    let mut completed = payload();
    completed["action"] = "completed".into();
    assert_eq!(
        send(&f, completed, &uuid::Uuid::new_v4().to_string())
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    reopened.acknowledge_webhook(&hints[0]).unwrap();
    let newer = reopened.webhook_hints().unwrap();
    assert_eq!(newer[0].generation, 2);
    reopened.acknowledge_webhook(&newer[0]).unwrap();
    assert!(reopened.webhook_hints().unwrap().is_empty());
    assert_eq!(
        send(&f, payload(), &uuid::Uuid::new_v4().to_string())
            .await
            .status(),
        StatusCode::ACCEPTED
    );
    assert!(reopened.webhook_hints().unwrap().is_empty()); // Changing the unsigned delivery ID still cannot replay.
}

#[tokio::test]
async fn rejects_tampering_and_ignores_public_wrong_installation_and_wrong_owner() {
    let f = fixture().await;
    let bad = reqwest::Client::new()
        .post(&f.url)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    for (field, value) in [
        ("private", json!(false)),
        ("archived", json!(true)),
        ("full_name", json!("outsider/repo")),
    ] {
        let mut body = payload();
        body["repository"][field] = value;
        assert_eq!(
            send(&f, body, &uuid::Uuid::new_v4().to_string())
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
    }
    let mut wrong = payload();
    wrong["installation"]["id"] = json!(7);
    assert_eq!(
        send(&f, wrong, &uuid::Uuid::new_v4().to_string())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(&f, payload(), "not-a-delivery-id").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert!(
        Store::open(&f.state)
            .unwrap()
            .webhook_hints()
            .unwrap()
            .is_empty()
    );
    let signed = serde_json::to_vec(&payload()).unwrap();
    let altered = [signed.as_slice(), b" "].concat();
    let response = reqwest::Client::new()
        .post(&f.url)
        .header("x-github-event", "workflow_job")
        .header("x-github-delivery", uuid::Uuid::new_v4().to_string())
        .header("x-hub-signature-256", signature(&signed))
        .body(altered)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn fails_closed_on_bad_inventory_and_enforces_body_limit() {
    let f = fixture().await;
    std::fs::write(&f.config, "broken = [").unwrap();
    assert_eq!(
        send(&f, payload(), &uuid::Uuid::new_v4().to_string())
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let response = reqwest::Client::new()
        .post(&f.url)
        .body(vec![0u8; 1024 * 1024 + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(Store::open(&f.state).unwrap().all().unwrap().is_empty());
}

#[test]
fn bounded_hint_queue_and_coalesced_events_preserve_pending_work() {
    let mut store = Store::memory().unwrap();
    for i in 0..64 {
        assert!(
            store
                .webhook_hint(
                    &format!("id{i}"),
                    &format!("hash{i}"),
                    &format!("example/r{i}"),
                    100
                )
                .unwrap()
        );
    }
    assert!(
        store
            .webhook_hint("extra", "extra", "example/extra", 101)
            .is_err()
    );
    assert!(store.webhook_hint("new", "new", "example/r1", 102).unwrap());
    let hints = store.webhook_hints().unwrap();
    assert_eq!(hints.len(), 64);
    let updated = hints.iter().find(|h| h.repository == "example/r1").unwrap();
    assert_eq!(updated.generation, 2);
    assert_eq!(updated.pending_since, 100);
    assert_eq!(store.webhook_hints().unwrap().len(), 64);
}

#[test]
fn private_scope_requires_current_app_and_explicit_or_discovered_repository() {
    let mut config: Config =
        toml::from_str(include_str!("../deploy/fleet.app.example.toml")).unwrap();
    let mut body = payload();
    body["repository"]["full_name"] = json!("example/new-private");
    assert_eq!(
        webhook::authorized_repository(&config, &body),
        Some("example/new-private".into())
    );
    config.repository_discovery = None;
    assert!(webhook::authorized_repository(&config, &body).is_none());
    body["repository"]["full_name"] = json!("example/private-pilot");
    assert!(webhook::authorized_repository(&config, &body).is_some());
    config.github_app = None;
    assert!(webhook::authorized_repository(&config, &body).is_none());
}

#[tokio::test]
async fn notification_scans_only_hinted_repository_and_preserves_unrelated_requests() {
    use axum::{
        Json,
        extract::State,
        http::{Method, Uri},
    };
    use husker_fleet::{demand, ports::HttpBackend};
    use std::sync::{Arc, Mutex};
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let router = axum::Router::new()
        .fallback(
            |State(calls): State<Arc<Mutex<Vec<String>>>>, method: Method, uri: Uri| async move {
                assert_eq!(method, Method::GET);
                calls.lock().unwrap().push(uri.to_string());
                let result = if uri.path() == "/repos/example/private-pilot" {
                    json!({"id":10,"private":true})
                } else {
                    json!({"total_count":0,"workflow_runs":[]})
                };
                Json(result)
            },
        )
        .with_state(calls.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let backend = HttpBackend::with_secret_source(&origin, |_| Ok("test-only".into())).unwrap();
    let mut config: Config =
        toml::from_str(include_str!("../deploy/fleet.app.example.toml")).unwrap();
    config.repository_discovery = None;
    let mut other = config.profiles[0].clone();
    other.id = "other".into();
    other.repository = "example/other".into();
    config.profiles.push(other.clone());
    let mut store = Store::memory().unwrap();
    let unrelated = store.enqueue(&other, "auto:unrelated").unwrap();
    store
        .webhook_hint("delivery", "digest", "example/private-pilot", 100)
        .unwrap();
    let hints = store.webhook_hints().unwrap();
    let (expanded, observations) = demand::notification_refresh(&config, &backend, &hints)
        .await
        .unwrap();
    assert_eq!(expanded.profiles.len(), 2);
    assert_eq!(observations.len(), 1);
    assert!(observations[0].snapshot.is_some());
    demand::apply_notification_refresh(&mut store, &expanded, observations, &hints, 200).unwrap();
    assert!(store.webhook_hints().unwrap().is_empty());
    assert!(
        store
            .all()
            .unwrap()
            .iter()
            .any(|l| l.id == unrelated.id && !l.cancelled)
    );
    assert!(
        calls
            .lock()
            .unwrap()
            .iter()
            .all(|p| p.starts_with("/repos/example/private-pilot"))
    );
    task.abort();
}

#[test]
fn failed_authoritative_reads_remain_pending_and_cannot_supply_capacity() {
    use husker_fleet::demand::{self, Observation};
    let mut config: Config =
        toml::from_str(include_str!("../deploy/fleet.app.example.toml")).unwrap();
    config.repository_discovery = None;
    let mut store = Store::memory().unwrap();
    store
        .webhook_hint("d", "h", "example/private-pilot", 100)
        .unwrap();
    let hints = store.webhook_hints().unwrap();
    let observations = vec![Observation {
        profile: config.profiles[0].clone(),
        observed_at: 200,
        snapshot: None,
        failure: Some("test outage".into()),
    }];
    demand::apply_notification_refresh(&mut store, &config, observations, &hints, 200).unwrap();
    assert_eq!(store.webhook_hints().unwrap(), hints);
    assert!(store.all().unwrap().is_empty());
    let report = husker_fleet::health::report(&store, 401).unwrap();
    assert!(
        report
            .alerts
            .iter()
            .any(|a| a.code == "webhook_refresh_stale")
    );
}

#[test]
fn read_only_preupgrade_snapshot_remains_inspectable() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let store = Store::init(&state).unwrap();
    drop(store);
    let conn = rusqlite::Connection::open(state.join("fleet.sqlite3")).unwrap();
    conn.execute_batch("DROP TABLE webhook_hints; DROP TABLE webhook_deliveries;")
        .unwrap();
    drop(conn);
    let old = Store::open_read_only(&state).unwrap();
    assert!(old.webhook_hints().unwrap().is_empty());
}
