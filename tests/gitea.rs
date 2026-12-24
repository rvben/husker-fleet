#![allow(clippy::unwrap_used)]
use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use husker_fleet::{
    config::Config,
    demand::{self, DemandSource, Job, Observation, Snapshot},
    ports::{Backend, HttpBackend},
    store::Store,
    webhook,
};
use serde_json::json;
use std::{collections::HashMap, os::unix::fs::PermissionsExt, path::Path, sync::Arc};

const EXAMPLE: &str = include_str!("../deploy/fleet.gitea.example.toml");
const SECRET: &[u8] = b"gitea-test-only-key-at-least-32-bytes";
const REPO: &str = "example/homelab";

fn fixture(origin: &str) -> Config {
    let mut config: Config = toml::from_str(EXAMPLE).unwrap();
    let gitea = config.profiles[0].gitea.as_mut().unwrap();
    gitea.origin = origin.into();
    if origin.starts_with("http://") {
        gitea.egress_https = None;
    }
    config.validate().unwrap();
    config
}

fn secrets(key: &str) -> anyhow::Result<String> {
    match key {
        "FLEET_GITEA_API_TOKEN" => Ok("local-test-api".into()),
        "FLEET_GITEA_REGISTRATION_TOKEN" => Ok("local-test-reusable".into()),
        _ => anyhow::bail!("unexpected credential key"),
    }
}

fn authenticated(headers: &HeaderMap) {
    assert_eq!(headers["authorization"], "Bearer local-test-api");
    assert!(!headers.contains_key("x-github-api-version"));
}

#[test]
fn filtered_egress_rejects_ambiguous_destinations_and_unsupported_workers() {
    let mut config = fixture("https://gitea.example.com");
    for invalid in [
        "*.example.com",
        "192.0.2.4",
        "downloads.example.com/path",
        "gitea.example.com",
    ] {
        config.profiles[0].gitea.as_mut().unwrap().egress_https = Some(vec![invalid.into()]);
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("filtered egress")
        );
    }
    config.profiles[0].gitea.as_mut().unwrap().egress_https = Some(vec![]);
    config.validate().unwrap();
    config.hosts[0].backend = husker_fleet::config::HostBackend::AppleVz;
    config.hosts[0].architecture = husker_fleet::config::Architecture::Arm64;
    config.profiles[0].architecture = husker_fleet::config::Architecture::Arm64;
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("incompatible profile host")
    );
}

#[tokio::test]
async fn api_tunnel_keeps_the_guest_origin_and_rejects_non_loopback_endpoints() {
    let app = Router::new()
        .route(
            "/api/v1/repos/example/homelab",
            get(|headers: HeaderMap| async move {
                authenticated(&headers);
                Json(json!({"private":true,"archived":false,"has_actions":true}))
            }),
        )
        .route(
            "/api/v1/repos/example/homelab/actions/jobs",
            get(|headers: HeaderMap, uri: axum::http::Uri| async move {
                authenticated(&headers);
                assert_eq!(uri.query(), Some("status=queued&page=1&limit=50"));
                Json(json!({"jobs": [], "total_count": 0}))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config_for = |endpoint: &str| {
        EXAMPLE.replace(
            "[profiles.gitea]",
            &format!("[profiles.gitea]\napi_origin = \"{endpoint}\""),
        )
    };
    let config: Config = toml::from_str(&config_for(&endpoint)).unwrap();
    config.validate().unwrap();
    assert_eq!(
        config.profiles[0].gitea.as_ref().unwrap().origin,
        "https://gitea.example.com"
    );
    let backend = HttpBackend::with_secret_source("https://api.github.com", secrets).unwrap();
    assert!(
        backend
            .snapshot(&config.profiles[0])
            .await
            .unwrap()
            .jobs
            .is_empty()
    );
    for endpoint in [
        "http://192.0.2.10:8481",
        "http://localhost:8481",
        "http://127.0.0.1:8481/",
        "http://127.0.0.1:8481/path",
        "https://127.0.0.1:8481",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://user@127.0.0.1:8481",
    ] {
        let invalid: Config = toml::from_str(&config_for(endpoint)).unwrap();
        assert!(invalid.validate().is_err(), "{endpoint}");
    }
    server.abort();
}

#[tokio::test]
async fn real_wire_shape_reconciles_queue_and_supply() {
    let healthy = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let app = Router::new()
        .route(
            "/api/v1/repos/example/homelab",
            get(|headers: HeaderMap| async move {
                authenticated(&headers);
                Json(json!({"private":true,"archived":false,"has_actions":true}))
            }),
        )
        .route(
            "/api/v1/repos/example/homelab/actions/jobs",
            get(
                |headers: HeaderMap,
                 uri: axum::http::Uri,
                 State(healthy): State<Arc<std::sync::atomic::AtomicBool>>| async move {
                    authenticated(&headers);
                    assert_eq!(uri.query(), Some("status=queued&page=1&limit=50"));
                    Json(json!({
                        "jobs":[{"id":9,"status":"queued","run_attempt":2,"labels":["fleet-gitea-homelab"]}],
                        "total_count": if healthy.load(std::sync::atomic::Ordering::Relaxed) { 1 } else { 2 }
                    }))
                },
            ),
        )
        .route(
            "/api/v1/repos/example/homelab/actions/runners",
            get(|headers: HeaderMap, Query(query): Query<HashMap<String, usize>>| async move {
                authenticated(&headers);
                assert_eq!(query["limit"], 50);
                let runners = match query["page"] {
                    1 => (1..=50)
                        .map(|id| json!({"id":id,"name":format!("runner-{id}"),"status":"offline","busy":id==5,"disabled":false}))
                        .collect::<Vec<_>>(),
                    2 => vec![
                        json!({"id":51,"name":"idle","status":"online","busy":false,"disabled":false}),
                        json!({"id":52,"name":"disabled","status":"online","busy":false,"disabled":true}),
                    ],
                    _ => panic!("unexpected inventory page"),
                };
                Json(json!({
                    "runners":runners,
                    "total_count":52
                }))
            }),
        )
        .with_state(healthy.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config = fixture(&origin);
    // Even an identical numeric origin cannot select GitHub authentication.
    let backend = HttpBackend::with_secret_source(&origin, secrets).unwrap();
    let snapshot = backend.snapshot(&config.profiles[0]).await.unwrap();
    assert_eq!(snapshot.jobs[0].id, 9);
    assert_eq!(snapshot.idle_runner_ids, [51].into());
    assert_eq!(snapshot.busy_runner_ids, [5].into());
    healthy.store(false, std::sync::atomic::Ordering::Relaxed);
    assert!(backend.snapshot(&config.profiles[0]).await.is_err());
    server.abort();
}

#[test]
fn demand_with_equal_repository_and_job_ids_stays_provider_scoped() {
    let mut config = fixture("https://gitea.example.com");
    let mut github = config.profiles[0].clone();
    github.id = "github-profile".into();
    github.gitea = None;
    github.github_token_env = "GITHUB_API_TOKEN".into();
    config.profiles.push(github);
    config.validate().unwrap();
    let now = chrono::Utc::now().timestamp();
    let sample = |config: &Config| {
        config
            .profiles
            .iter()
            .map(|profile| Observation {
                profile: profile.clone(),
                observed_at: now,
                failure: None,
                snapshot: Some(Snapshot {
                    jobs: vec![Job {
                        id: 9,
                        labels: profile.labels.clone(),
                    }],
                    ..Snapshot::default()
                }),
            })
            .collect()
    };
    let mut store = Store::memory().unwrap();
    let report = demand::apply(&mut store, &config, sample(&config), now).unwrap();
    assert_eq!(report.iter().map(|r| r.added).collect::<Vec<_>>(), [1, 1]);
    let before_change = sample(&config);
    config.profiles[0].gitea.as_mut().unwrap().origin = "https://new.example.com".into();
    let report = demand::apply(&mut store, &config, before_change, now + 1).unwrap();
    assert_eq!(report[0].issue, Some("discovery_configuration_changed"));
    assert_eq!(report[0].added, 0);
}

#[tokio::test]
async fn registrar_passes_the_reusable_secret_only_on_stdin_and_rejects_non_ephemeral_state() {
    let directory = tempfile::tempdir().unwrap();
    let registrar = directory.path().join("registrar");
    let credential = |ephemeral: bool| {
        format!(
            r#"#!/bin/sh
set -eu
test "$HOME" -ef .
test "$1" = register
test "$3" = --ephemeral
test "$8" = --labels
test "${{10}}" = --token-file
test "${{11}}" = /dev/stdin
test "$(cat)" = local-test-reusable
test -z "${{FLEET_GITEA_REGISTRATION_TOKEN:-}}"
printf '{{"id":7,"name":"%s","address":"%s","labels":["%s"],"token":"single-job-only","ephemeral":{ephemeral}}}' "$7" "$5" "$9" >.runner
"#
        )
    };
    let write_registrar = |path: &Path, ephemeral| {
        std::fs::write(path, credential(ephemeral)).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = fixture(&format!("http://{}", listener.local_addr().unwrap()));
    config.profiles[0].gitea.as_mut().unwrap().registrar = registrar.clone();
    let mut store = Store::memory().unwrap();
    let lease = store.enqueue(&config.profiles[0], "test").unwrap();
    let name = lease.name.clone();
    let visible = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let app = Router::new()
        .route(
            "/api/v1/repos/example/homelab/actions/runners/7",
            get(
                move |headers: HeaderMap,
                      State(visible): State<Arc<std::sync::atomic::AtomicBool>>| {
                    let name = name.clone();
                    async move {
                        authenticated(&headers);
                        if !visible.load(std::sync::atomic::Ordering::Relaxed) {
                            return Err(StatusCode::NOT_FOUND);
                        }
                        Ok(Json(json!({"name": name, "id": 7})))
                    }
                },
            ),
        )
        .with_state(visible.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let backend = HttpBackend::with_secret_source("https://api.github.com", secrets).unwrap();
    write_registrar(&registrar, true);
    let registered = backend.jit(&lease).await.unwrap();
    assert_eq!(registered.runner.id, 7);
    assert_eq!(registered.runner.name, lease.name);
    assert!(registered.encoded_jit_config.contains("single-job-only"));
    assert!(
        !registered
            .encoded_jit_config
            .contains("local-test-reusable")
    );
    visible.store(false, std::sync::atomic::Ordering::Relaxed);
    let error = backend.jit(&lease).await.err().unwrap();
    assert!(error.to_string().contains("configured repository"));
    assert!(
        error
            .downcast_ref::<husker_fleet::ports::ProviderFailure>()
            .is_some(),
        "Gitea JIT registration errors must be tagged with ProviderFailure"
    );
    visible.store(true, std::sync::atomic::Ordering::Relaxed);
    write_registrar(&registrar, false);
    let error = backend.jit(&lease).await.err().unwrap();
    assert!(!husker_fleet::ports::definitely_not_applied(&error));
    assert!(
        error
            .downcast_ref::<husker_fleet::ports::ProviderFailure>()
            .is_some(),
        "Gitea ambiguous JIT errors must be tagged with ProviderFailure"
    );
    server.abort();
}

#[tokio::test]
async fn gitea_webhook_accepts_only_signed_scoped_events_and_deduplicates() {
    let origin = "https://gitea.example.com";
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    Store::init(&state).unwrap();
    let config = dir.path().join("fleet.toml");
    std::fs::write(&config, EXAMPLE).unwrap();
    let app = webhook::router_for(state.clone(), config, SECRET, Some(origin.into())).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/gitea/webhook", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, SECRET);
    let client = reqwest::Client::new();
    let send = |repo: &str, valid| {
        let body = serde_json::to_vec(&json!({
            "action":"queued","repository":{"full_name":repo,"private":true,"archived":false},
            "workflow_job":{"id":9}
        }))
        .unwrap();
        let signature: String = ring::hmac::sign(&key, &body)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        client
            .post(&url)
            .header("X-Gitea-Event", "workflow_job")
            .header("X-Gitea-Delivery", uuid::Uuid::new_v4().to_string())
            .header(
                "X-Gitea-Signature",
                if valid { signature } else { "0".repeat(64) },
            )
            .body(body)
            .send()
    };
    assert_eq!(send(REPO, false).await.unwrap().status(), 401);
    assert_eq!(send("elsewhere/homelab", true).await.unwrap().status(), 204);
    assert_eq!(send(REPO, true).await.unwrap().status(), 202);
    assert_eq!(send(REPO, true).await.unwrap().status(), 202);
    let store = Store::open(&state).unwrap();
    let hints = store.webhook_hints().unwrap();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].repository, format!("{origin}/{REPO}"));
    assert_eq!(hints[0].generation, 1);
    assert!(store.all().unwrap().is_empty());
    server.abort();
}

#[tokio::test]
async fn gitea_preflight_outage_is_tagged_as_provider_failure() {
    use axum::routing::post;
    use std::sync::atomic::{AtomicBool, Ordering};
    // Healthy Husker /exec returns exit_code 0, while Gitea /api/v1/repos/... returns 503.
    let gitea_hit = Arc::new(AtomicBool::new(false));
    let app = Router::new()
        .route(
            "/v1/vms/{name}/exec",
            post(|| async { Json(json!({"exit_code": 0, "stdout": "", "stderr": ""})) }),
        )
        .route(
            "/api/v1/repos/example/homelab",
            get({
                let hit = gitea_hit.clone();
                move || async move {
                    hit.store(true, Ordering::SeqCst);
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut config = fixture(&origin);
    config.hosts[0].url = origin.clone();
    let mut store = Store::memory().unwrap();
    let mut lease = store
        .enqueue(&config.profiles[0], "gitea-preflight-503")
        .unwrap();
    lease.host = Some(config.hosts[0].clone());
    let backend = HttpBackend::with_secret_source(&origin, |key| match key {
        "FLEET_GITEA_API_TOKEN" => Ok("local-test-api".into()),
        _ => Ok("local-test-husker".into()),
    })
    .unwrap();
    let err = backend.preflight(&lease).await.unwrap_err();
    assert!(
        gitea_hit.load(Ordering::SeqCst),
        "preflight must reach Gitea repo check after Husker /exec succeeds"
    );
    assert!(
        err.downcast_ref::<husker_fleet::ports::ProviderFailure>()
            .is_some(),
        "Gitea preflight 503 must be tagged with ProviderFailure so it never opens host circuit breakers: {err:#}"
    );
    server.abort();
}
