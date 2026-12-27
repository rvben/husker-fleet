#![allow(clippy::unwrap_used)]
//! Sandbox leases end to end: the API router, the ledger, the controller and
//! the production HTTP backend, against an in-process Husker double.

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Parser;
use husker_fleet::{
    api, client,
    config::{ApiClient, Config},
    controller::Controller,
    ports::HttpBackend,
    store::Store,
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

const AGENTS: &str = "agents-client-token-0123456789abcdef";
const OTHER: &str = "other-client-token-0123456789abcdef!";
const WEAK: &str = "short-token";
const EXEC_ID: &str = "27a9d7ee-6b9b-428a-8802-c21181c53f26";
const HELLO: &str = "aGVsbG8=";

#[derive(Default)]
struct Husker {
    vms: HashMap<String, Value>,
    creates: Vec<Value>,
    submissions: Vec<Value>,
    chowns: Vec<Value>,
    files: HashMap<String, Vec<u8>>,
    /// Each file write: whether it appended, its mode and its byte count.
    writes: Vec<(bool, Value, usize)>,
    transfers: Vec<std::time::Instant>,
    cancelled: bool,
    file_status: Option<StatusCode>,
    without_sandbox_routes: bool,
    /// What a page of output looks like when the host breaks the contract.
    broken_output: Option<Value>,
    /// Reads that find the command still running before its last output.
    running_reads: u32,
    /// The host stops answering output reads from this cursor on.
    output_lost_after: Option<u64>,
    without_egress_confirmation: bool,
    denied_packets: u64,
    counter_reset: bool,
    wrong_pin: bool,
    unavailable_once: bool,
    wrong_port: bool,
    refuse_append: bool,
    reads: Vec<Value>,
    /// The guest agent cannot do what a file call asks.
    guest_refuses: bool,
    /// The command never stops producing large output.
    flood_pages: Option<usize>,
    rejects_create: bool,
    preflight_exit: i32,
    /// How file reads break: "grows", "stalls" or "no_total".
    read_fault: Option<&'static str>,
    /// The host kept less output than the command wrote.
    truncated: bool,
}

async fn husker(
    State(state): State<Arc<Mutex<Husker>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Option<Json<Value>>,
) -> Response {
    assert_eq!(headers["authorization"], "Bearer fake-credential");
    let body = body.map(|b| b.0).unwrap_or(Value::Null);
    let mut s = state.lock().unwrap();
    let path = uri.path();
    if path == "/v1/health" {
        return Json(json!({"status": "ok", "backend": "firecracker"})).into_response();
    }
    if path == "/api-docs/openapi.json" {
        let mut paths = json!({
            "/v1/vms": {"post": {}},
            "/v1/vms/{name}/ready": {"get": {}},
            "/v1/vms/{name}/session-submissions": {"post": {}},
            "/v1/vms/{name}/sessions": {"get": {}},
            "/v1/vms/{name}/sessions/{id}/events": {"get": {}},
        });
        if !s.without_sandbox_routes {
            paths["/v1/vms/{name}/sessions/{id}/cancel"] = json!({"post": {}});
            if !s.without_egress_confirmation {
                paths["/v1/vms/{name}/egress"] = json!({"get":{}});
            }
            paths["/v1/vms/{name}/files/read"] = json!({"post": {}});
            paths["/v1/vms/{name}/files/write"] = json!({"post": {}});
        }
        return Json(json!({
            "paths": paths,
            "components": {"schemas": {"CreateVmApiRequest": {"properties": {"name": {}, "expires_after_secs": {}, "owner": {}}}}}
        }))
        .into_response();
    }
    if path == "/v1/vms" && method == Method::GET {
        return Json(json!(s.vms.values().collect::<Vec<_>>())).into_response();
    }
    if path == "/v1/vms" && method == Method::POST && s.rejects_create {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if path == "/v1/vms" && method == Method::POST {
        let name = body["name"].as_str().unwrap().to_owned();
        let expiry = chrono::Utc::now()
            + chrono::Duration::seconds(body["expires_after_secs"].as_i64().unwrap());
        let mut vm = json!({"id": format!("generation-{name}"), "name": name, "owner": body["owner"], "expires_at": expiry.to_rfc3339(), "state": "running"});
        if !s.without_egress_confirmation && !body["public_egress_deny"].is_null() {
            vm["public_egress_deny"] = body["public_egress_deny"].clone();
        }
        s.vms.insert(name, vm.clone());
        s.creates.push(body);
        return (StatusCode::CREATED, Json(vm)).into_response();
    }
    let rest = path.strip_prefix("/v1/vms/").unwrap();
    let (name, suffix) = rest.split_once('/').unwrap_or((rest, ""));
    let Some(vm) = s.vms.get(name).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match (method.as_str(), suffix) {
        ("GET", "") => Json(vm).into_response(),
        ("DELETE", "") => {
            s.vms.remove(name);
            StatusCode::NO_CONTENT.into_response()
        }
        ("GET", "egress") if s.unavailable_once => {
            s.unavailable_once=false;
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        ("GET", "egress") if !s.without_egress_confirmation => Json(json!({
            "vm_id":vm["id"], "enforcement":"pinned_ipv4",
            "generation":if s.counter_reset {"2"} else {"1"},
            "denied_packets":s.denied_packets, "observed_at":chrono::Utc::now(),
            "rules":[{"host":"api.example.com","destination":if s.wrong_pin {"203.0.113.9"} else {"203.0.113.8"},
                "protocol":"tcp","port":if s.wrong_port {8443} else {443},"resolved_at":"2026-01-01T00:00:00Z"}]
        })).into_response(),
        ("GET", "ready") => Json(json!({"ready": true})).into_response(),
        ("POST", "exec") => {
            if body["command"]=="/usr/sbin/runuser" {
                assert_eq!(body["args"][1],"runner");
                let temp=body["args"][8].as_str().unwrap();
                let dest=body["args"][9].as_str().unwrap();
                assert!(temp.contains(".fleet-"));
                assert!(s.chowns.iter().any(|args| args[3] == temp));
                let bytes=s.files.remove(temp).unwrap();
                if body["args"][7] == "clone" {
                    assert!(body["args"][6].as_str().unwrap().contains("git clone"));
                    s.files.insert(format!("{dest}/.git/HEAD"),bytes);
                } else {
                    assert_eq!(body["args"][7], "fetch");
                    s.files.insert(dest.to_owned(),bytes);
                }
            } else if body["command"] == "/bin/chown" {
                s.chowns.push(body["args"].clone());
            } else {
                assert_eq!(body["command"], "/bin/sh");
                assert_eq!(body["env"]["FLEET_USER"], "runner");
            }
            Json(json!({"exit_code": s.preflight_exit, "stdout": "", "stderr": ""})).into_response()
        }
        ("POST", "session-submissions") => {
            let repeated = s
                .submissions
                .iter()
                .find(|old| old["idempotency_key"] == body["idempotency_key"]);
            if repeated.is_some_and(|old| old != &body) {
                return StatusCode::CONFLICT.into_response();
            }
            if repeated.is_none() {
                s.submissions.push(body);
            }
            (
                StatusCode::CREATED,
                Json(json!({"id": EXEC_ID, "state": "running", "exit_code": null})),
            )
                .into_response()
        }
        ("GET", events) if events == format!("sessions/{EXEC_ID}/events") => {
            let after: u64 = uri
                .query()
                .unwrap()
                .strip_prefix("after=")
                .unwrap()
                .parse()
                .unwrap();
            let all = [
                json!({"sequence": 1, "stream": "stdout", "data": HELLO}),
                json!({"sequence": 2, "stream": "stderr", "data": HELLO}),
            ];
            if let Some(page) = &s.broken_output {
                return Json(page.clone()).into_response();
            }
            if let Some(pages) = &mut s.flood_pages {
                *pages += 1;
                return Json(json!({
                    "session": {"id": EXEC_ID, "state": "running", "exit_code": null, "output_truncated": false},
                    "events": [{"sequence": after + 1, "stream": "stdout", "data": "A".repeat(1536 * 1024)}],
                    "next_cursor": after + 1,
                    "has_more": true,
                }))
                .into_response();
            }
            if s.output_lost_after.is_some_and(|lost| after >= lost) {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            if after == 0 && s.running_reads > 0 {
                // A running command's page holds all it has written so far.
                return Json(json!({
                    "session": {"id": EXEC_ID, "state": "running", "exit_code": null, "output_truncated": false},
                    "events": [all[0]],
                    "next_cursor": 1,
                    "has_more": false,
                }))
                .into_response();
            }
            if after == 1 && s.running_reads > 0 {
                s.running_reads -= 1;
                return Json(json!({
                    "session": {"id": EXEC_ID, "state": "running", "exit_code": null, "output_truncated": false},
                    "events": [],
                    "next_cursor": 1,
                    "has_more": false,
                }))
                .into_response();
            }
            // One event per page, so a client has to follow the cursor.
            let events: Vec<_> = all.iter().skip(after as usize).take(1).cloned().collect();
            let next = after + events.len() as u64;
            Json(json!({
                "session": {"id": EXEC_ID, "state": "completed", "exit_code": 0, "output_truncated": s.truncated},
                "events": events,
                "next_cursor": next,
                "has_more": next < 2,
            }))
            .into_response()
        }
        ("POST", cancel) if cancel == format!("sessions/{EXEC_ID}/cancel") => {
            s.cancelled = true;
            Json(json!({"id": EXEC_ID, "state": "cancelled", "exit_code": null})).into_response()
        }
        ("POST", "files/read" | "files/write") if s.guest_refuses => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"kind": "agent_error", "message": "host detail that must not leak"})),
        )
            .into_response(),
        ("POST", "files/write") => {
            if let Some(status) = s.file_status {
                return (
                    status,
                    Json(json!({"error": "host detail that must not leak"})),
                )
                    .into_response();
            }
            let path = body["path"].as_str().unwrap().to_owned();
            let data = STANDARD.decode(body["data"].as_str().unwrap()).unwrap();
            let append = body["append"].as_bool().unwrap();
            // The Linux image protects files in sticky directories. The guest
            // agent cannot reopen a staged file under /tmp after chown.
            if append && path.starts_with("/tmp/.fleet-")
                && s.chowns.iter().any(|args| args[3] == path) {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            if append && s.refuse_append {
                return StatusCode::CONFLICT.into_response();
            }
            s.transfers.push(std::time::Instant::now());
            s.writes.push((append, body["mode"].clone(), data.len()));
            let file = s.files.entry(path).or_default();
            if !append {
                file.clear();
            }
            file.extend_from_slice(&data);
            Json(json!({"bytes_written": data.len()})).into_response()
        }
        ("POST", "files/read") => {
            s.transfers.push(std::time::Instant::now());
            s.reads.push(body.clone());
            match s.files.get(body["path"].as_str().unwrap()) {
                Some(file) => {
                    let from = (body["offset"].as_u64().unwrap() as usize).min(file.len());
                    let mut to = (from + body["len"].as_u64().unwrap() as usize).min(file.len());
                    let mut content = json!({"total_size": file.len()});
                    match s.read_fault {
                        Some("grows") => content["total_size"] = json!(file.len() + s.reads.len()),
                        Some("stalls") if from > 0 => to = from,
                        Some("no_total") => content = json!({}),
                        _ => {}
                    }
                    content["data"] = json!(STANDARD.encode(&file[from..to]));
                    content["size"] = json!(to - from);
                    Json(content).into_response()
                }
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn secret(key: &str) -> anyhow::Result<String> {
    Ok(match key {
        "FLEET_HUSKER_TOKEN" => "fake-credential",
        "FLEET_API_TOKEN_AGENTS" => AGENTS,
        "FLEET_API_TOKEN_OTHER" => OTHER,
        "FLEET_API_TOKEN_WEAK" => WEAK,
        "FLEET_API_TOKEN_TWIN" => AGENTS,
        _ => anyhow::bail!("unset"),
    }
    .into())
}

fn inventory(origin: &str) -> Config {
    let mut cfg: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    cfg.hosts[0].url = origin.into();
    cfg.hosts[0].slots = 4;
    cfg.hosts[0].cpus = 8;
    cfg.hosts[0].memory_mib = 8192;
    let mut sandbox = cfg.profiles[0].clone();
    sandbox.id = "agent-box".into();
    sandbox.sandbox = true;
    sandbox.repository.clear();
    sandbox.github_token_env.clear();
    sandbox.labels.clear();
    sandbox.cpus = 1;
    sandbox.memory_mib = 512;
    let mut online = sandbox.clone();
    online.id = "agent-box-online".into();
    online.egress_https = Some(vec!["api.example.com".into()]);
    let mut public = sandbox.clone();
    public.id = "agent-box-public".into();
    public.public_egress_deny = Some(vec!["203.0.113.42".parse().unwrap()]);
    let mut renewed = sandbox.clone();
    renewed.id = "agent-box-renewed".into();
    renewed.renew_secs = Some(60);
    let mut brief = sandbox.clone();
    brief.id = "agent-box-brief".into();
    brief.lifetime_secs = 300;
    cfg.profiles
        .extend([sandbox, online, public, renewed, brief]);
    cfg.api_clients = vec![
        ApiClient {
            id: "agents".into(),
            token_env: "FLEET_API_TOKEN_AGENTS".into(),
            profiles: vec![
                "agent-box".into(),
                "agent-box-online".into(),
                "agent-box-renewed".into(),
                "agent-box-brief".into(),
                "agent-box-public".into(),
            ],
            max_sandboxes: 2,
            max_cpus: None,
            max_memory_mib: None,
        },
        ApiClient {
            id: "other".into(),
            token_env: "FLEET_API_TOKEN_OTHER".into(),
            profiles: vec!["agent-box".into()],
            max_sandboxes: 1,
            max_cpus: None,
            max_memory_mib: None,
        },
    ];
    cfg.validate().unwrap();
    cfg
}

/// Put a lease into the ledger exactly as given. `Store::save` keeps the later
/// of two renewal times, so a test that moves one back writes the row itself.
fn rewrite(state: &std::path::Path, lease: &husker_fleet::store::Lease) {
    let ledger = rusqlite::Connection::open(state.join("fleet.sqlite3")).unwrap();
    let changed = ledger
        .execute(
            "UPDATE leases SET payload=?1 WHERE id=?2",
            (serde_json::to_string(lease).unwrap(), &lease.id),
        )
        .unwrap();
    assert_eq!(changed, 1);
}

struct Fixture {
    _dir: tempfile::TempDir,
    state: PathBuf,
    config: PathBuf,
    cfg: Config,
    controller: Controller<HttpBackend>,
    husker: Arc<Mutex<Husker>>,
    audit: Arc<Mutex<Vec<Value>>>,
    api: String,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn fixture() -> Fixture {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let husker_state = Arc::new(Mutex::new(Husker::default()));
    let app = Router::new()
        .fallback(husker)
        .with_state(husker_state.clone());
    let remote = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let cfg = inventory(&origin);
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = dir.path().join("fleet.toml");
    std::fs::write(&config, toml::to_string(&cfg).unwrap()).unwrap();
    let store = Store::init(&state).unwrap();
    let backend = HttpBackend::with_secret_source(&origin, secret).unwrap();
    let audit = Arc::new(Mutex::new(Vec::new()));
    let sink = audit.clone();
    let router = api::router(
        state.clone(),
        config.clone(),
        backend.clone(),
        Arc::new(move |entry| sink.lock().unwrap().push(entry)),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Fixture {
        _dir: dir,
        state,
        config,
        cfg,
        controller: Controller { store, backend },
        husker: husker_state,
        audit,
        api,
        tasks: vec![remote, server],
    }
}

impl Fixture {
    async fn call(
        &self,
        token: Option<&str>,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = reqwest::Client::new().request(method, format!("{}{path}", self.api));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn create(&self, token: &str, profile: &str, key: &str) -> (StatusCode, Value) {
        self.call(
            Some(token),
            Method::POST,
            "/v1/sandboxes",
            Some(json!({"profile": profile, "key": key})),
        )
        .await
    }

    async fn tick(&mut self, now: i64) {
        self.controller.tick(&self.cfg, now).await.unwrap();
    }

    /// Lease a sandbox and reconcile until its client may use it.
    async fn ready(&mut self, token: &str, profile: &str, key: &str) -> String {
        let (status, created) = self.create(token, profile, key).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["state"], "queued");
        let id = created["id"].as_str().unwrap().to_owned();
        for _ in 0..8 {
            self.tick(chrono::Utc::now().timestamp()).await;
            let (_, shown) = self
                .call(
                    Some(token),
                    Method::GET,
                    &format!("/v1/sandboxes/{id}"),
                    None,
                )
                .await;
            if shown["state"] == "ready" {
                return id;
            }
        }
        panic!(
            "sandbox never became ready: {:?}",
            self.controller.store.lease(&id).unwrap().unwrap().issue
        );
    }
}

#[tokio::test]
async fn a_client_leases_a_sandbox_runs_commands_moves_files_and_releases_it() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "task-1").await;
    {
        let husker = f.husker.lock().unwrap();
        assert_eq!(husker.creates.len(), 1);
        assert_eq!(husker.creates[0]["network"], "none");
        assert!(husker.creates[0].get("egress").is_none());
    }
    let (_, shown) = f
        .call(
            Some(AGENTS),
            Method::GET,
            &format!("/v1/sandboxes/{id}"),
            None,
        )
        .await;
    assert_eq!(shown["key"], "task-1");
    assert_eq!(shown["profile"], "agent-box");
    assert!(shown["expires_at"].as_i64().unwrap() > shown["created_at"].as_i64().unwrap());
    // The client learns nothing about the host that serves it.
    let text = shown.to_string();
    assert!(!text.contains("127.0.0.1") && !text.contains("linux-pilot") && !text.contains("rf-"));

    let exec = json!({
        "command": ["/bin/sh", "-c", "echo hello"],
        "key": "step-1",
        "working_dir": "/home/runner",
        "env": {"TASK": "one"},
        "timeout_secs": 60,
    });
    let path = format!("/v1/sandboxes/{id}/exec");
    let (status, started) = f
        .call(Some(AGENTS), Method::POST, &path, Some(exec.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        started,
        json!({"id": EXEC_ID, "state": "running", "exit_code": null})
    );
    // A retried request with the same key starts nothing new.
    let (status, _) = f.call(Some(AGENTS), Method::POST, &path, Some(exec)).await;
    assert_eq!(status, StatusCode::CREATED);
    {
        let husker = f.husker.lock().unwrap();
        assert_eq!(husker.submissions.len(), 1);
        let sent = &husker.submissions[0];
        assert_eq!(sent["command"], "/usr/sbin/runuser");
        assert_eq!(
            sent["args"],
            json!([
                "-u",
                "runner",
                "--",
                "/usr/bin/env",
                "TASK=one",
                "/bin/sh",
                "-c",
                "echo hello"
            ])
        );
        // The environment is set after the switch to the user: the process
        // that runs as root gets none of it.
        assert!(sent.get("env").is_none());
        assert_eq!(sent["idempotency_key"], "step-1");
        assert_eq!(sent["working_dir"], "/home/runner");
        assert_eq!(sent["timeout_secs"], 60);
    }
    // The same key with a different command is a conflict, not a second command.
    let (status, body) = f
        .call(
            Some(AGENTS),
            Method::POST,
            &path,
            Some(json!({"command": ["/bin/true"], "key": "step-1", "timeout_secs": 60})),
        )
        .await;
    assert_eq!(
        (status, body),
        (StatusCode::CONFLICT, json!({"error": "conflict"}))
    );

    let output = format!("/v1/sandboxes/{id}/exec/{EXEC_ID}");
    let (status, first) = f.call(Some(AGENTS), Method::GET, &output, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["state"], "completed");
    assert_eq!(first["exit_code"], 0);
    assert_eq!(
        first["events"],
        json!([{"sequence": 1, "stream": "stdout", "data": HELLO}])
    );
    assert_eq!(first["has_more"], true);
    let (_, second) = f
        .call(
            Some(AGENTS),
            Method::GET,
            &format!("{output}?after={}", first["next_cursor"]),
            None,
        )
        .await;
    assert_eq!(
        second["events"],
        json!([{"sequence": 2, "stream": "stderr", "data": HELLO}])
    );
    assert_eq!(second["has_more"], false);

    let (status, cancelled) = f
        .call(
            Some(AGENTS),
            Method::POST,
            &format!("{output}/cancel"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cancelled["state"], "cancelled");
    assert!(f.husker.lock().unwrap().cancelled);

    let (status, written) = f
        .call(
            Some(AGENTS),
            Method::POST,
            &format!("/v1/sandboxes/{id}/files/write"),
            Some(json!({"path": "/home/runner/input.txt", "data": HELLO, "mode": 0o600})),
        )
        .await;
    assert_eq!(
        (status, written),
        (StatusCode::OK, json!({"bytes_written": 5}))
    );
    // The guest agent writes as root, so the file is handed to the sandbox user.
    assert_eq!(
        f.husker.lock().unwrap().chowns,
        vec![json!(["-h", "runner:", "--", "/home/runner/input.txt"])]
    );
    let (status, read) = f
        .call(
            Some(AGENTS),
            Method::POST,
            &format!("/v1/sandboxes/{id}/files/read"),
            Some(json!({"path": "/home/runner/input.txt"})),
        )
        .await;
    assert_eq!(
        (status, read),
        (
            StatusCode::OK,
            json!({"data": HELLO, "size": 5, "total_size": 5})
        )
    );

    let (status, released) = f
        .call(
            Some(AGENTS),
            Method::DELETE,
            &format!("/v1/sandboxes/{id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(released["state"], "ending");
    // A released sandbox takes no further commands, even before its guest is gone.
    let (status, body) = f
        .call(
            Some(AGENTS),
            Method::POST,
            &path,
            Some(json!({"command": ["/bin/true"]})),
        )
        .await;
    assert_eq!(
        (status, body),
        (StatusCode::CONFLICT, json!({"error": "sandbox_not_ready"}))
    );
    for _ in 0..4 {
        f.tick(chrono::Utc::now().timestamp()).await;
    }
    assert!(f.husker.lock().unwrap().vms.is_empty());
    let (status, ended) = f
        .call(
            Some(AGENTS),
            Method::DELETE,
            &format!("/v1/sandboxes/{id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ended["state"], "ended");
    assert_eq!(ended["outcome"], "released");
    let (_, listed) = f
        .call(Some(AGENTS), Method::GET, "/v1/sandboxes", None)
        .await;
    assert_eq!(listed, json!([]));

    // Every action the client took is on record once, with its result, and
    // the record holds no argument, environment value or file content.
    let audit = f.audit.lock().unwrap();
    let told: Vec<Value> = audit
        .iter()
        .map(|entry| {
            let mut entry = entry.clone();
            assert!(entry["at"].as_i64().unwrap() > 0);
            assert_eq!(entry["client"], "agents");
            assert_eq!(entry["sandbox"], json!(id));
            for field in ["at", "client", "sandbox"] {
                entry.as_object_mut().unwrap().remove(field);
            }
            entry
        })
        .collect();
    assert_eq!(
        told,
        vec![
            json!({"audit": "create", "result": "ok", "profile": "agent-box"}),
            json!({"audit": "exec", "result": "ok", "program": "/bin/sh", "exec": EXEC_ID}),
            json!({"audit": "exec", "result": "ok", "program": "/bin/sh", "exec": EXEC_ID}),
            json!({"audit": "exec", "result": "conflict", "program": "/bin/true", "exec": null}),
            json!({"audit": "exec_cancel", "result": "ok", "exec": EXEC_ID}),
            json!({"audit": "file_write", "result": "ok", "path": "/home/runner/input.txt"}),
            json!({"audit": "file_read", "result": "ok", "path": "/home/runner/input.txt"}),
            json!({"audit": "release", "result": "ok"}),
        ]
    );
    let text = serde_json::to_string(&*audit).unwrap();
    assert!(!text.contains("echo hello") && !text.contains("TASK") && !text.contains(HELLO));
}

#[derive(Parser)]
struct Line {
    #[command(subcommand)]
    action: client::Action,
}

/// Run one `sandbox` command as the given client: exit code, standard output
/// and standard error.
async fn sandbox(api: &str, token: &str, args: &[&str]) -> (i32, Vec<u8>, String) {
    let line = Line::try_parse_from(["sandbox"].iter().chain(args)).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = client::Client::new(api, token.to_owned())
        .unwrap()
        .run(line.action, &mut out, &mut err)
        .await;
    (code, out, String::from_utf8(err).unwrap())
}

#[tokio::test]
async fn the_sandbox_commands_lease_run_copy_and_release() {
    let mut f = fixture().await;
    let api = f.api.clone();
    let waiting = tokio::spawn(async move {
        sandbox(
            &api,
            AGENTS,
            &["create", "agent-box", "--key", "cli-1", "--wait"],
        )
        .await
    });
    while !waiting.is_finished() {
        f.tick(chrono::Utc::now().timestamp()).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (code, out, err) = waiting.await.unwrap();
    assert_eq!((code, err.as_str()), (0, ""));
    let created: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(created["state"], "ready");
    assert_eq!(created["key"], "cli-1");
    let id = created["id"].as_str().unwrap().to_owned();

    let (code, out, _) = sandbox(&f.api, AGENTS, &["ls"]).await;
    let listed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        (code, &listed[0]["id"], listed.as_array().unwrap().len()),
        (0, &json!(id), 1)
    );

    // The command's two streams arrive on the matching local streams, once
    // each, and its exit code is the command's.
    let (code, out, err) = sandbox(
        &f.api,
        AGENTS,
        &[
            "exec",
            &id,
            "--cwd",
            "/home/runner",
            "--env",
            "TASK=a=b",
            "--timeout-secs",
            "60",
            "--",
            "/bin/sh",
            "-c",
            "echo hello",
        ],
    )
    .await;
    assert_eq!(
        (code, out.as_slice(), err.as_str()),
        (0, b"hello".as_slice(), "hello")
    );
    {
        let husker = f.husker.lock().unwrap();
        let sent = &husker.submissions[0];
        assert_eq!(
            sent["args"],
            json!([
                "-u",
                "runner",
                "--",
                "/usr/bin/env",
                "TASK=a=b",
                "/bin/sh",
                "-c",
                "echo hello"
            ])
        );
        assert_eq!(sent["working_dir"], "/home/runner");
        assert_eq!(sent["timeout_secs"], 60);
    }

    // A file larger than one call carries goes in and comes back unchanged.
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let content: Vec<u8> = (0..2_500_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&source, &content).unwrap();
    std::fs::set_permissions(&source, std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
    let there = format!("{id}:/home/runner/data.bin");
    let (code, out, err) = sandbox(&f.api, AGENTS, &["cp", source.to_str().unwrap(), &there]).await;
    assert_eq!((code, err.as_str()), (0, ""));
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap(),
        json!({"sandbox": id, "path": "/home/runner/data.bin", "bytes": 2_500_000})
    );
    {
        let husker = f.husker.lock().unwrap();
        assert_eq!(husker.files["/home/runner/data.bin"], content);
        assert_eq!(
            husker.writes,
            vec![
                (false, json!(0o640), 1_048_576),
                (true, json!(0o640), 1_048_576),
                (true, json!(0o640), 402_848),
            ]
        );
    }
    let back = dir.path().join("back.bin");
    let (code, out, _) = sandbox(&f.api, AGENTS, &["cp", &there, back.to_str().unwrap()]).await;
    assert_eq!(code, 0);
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap()["bytes"],
        2_500_000
    );
    assert_eq!(std::fs::read(&back).unwrap(), content);

    // An empty file is still created, by one empty write.
    let empty = dir.path().join("empty");
    std::fs::write(&empty, b"").unwrap();
    let (code, _, _) = sandbox(
        &f.api,
        AGENTS,
        &[
            "cp",
            empty.to_str().unwrap(),
            &format!("{id}:/home/runner/empty"),
        ],
    )
    .await;
    assert_eq!(code, 0);
    assert_eq!(f.husker.lock().unwrap().files["/home/runner/empty"], b"");

    // A refusal is one JSON object on standard error and exit code 125, and a
    // failed copy leaves no local file behind.
    let absent = dir.path().join("absent");
    let (code, out, err) = sandbox(
        &f.api,
        AGENTS,
        &[
            "cp",
            &format!("{id}:/home/runner/absent"),
            absent.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!((code, out.as_slice()), (125, b"".as_slice()));
    assert_eq!(
        serde_json::from_str::<Value>(&err).unwrap(),
        json!({"error": "not_found", "status": 404})
    );
    assert!(!absent.exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    let (code, _, err) = sandbox(&f.api, AGENTS, &["cp", "a", "b"]).await;
    assert_eq!(
        (code, serde_json::from_str::<Value>(&err).unwrap()),
        (125, json!({"error": "one_side_must_be_a_sandbox_path"}))
    );
    let (code, _, err) = sandbox(&f.api, OTHER, &["show", &id]).await;
    assert_eq!(
        (code, serde_json::from_str::<Value>(&err).unwrap()),
        (125, json!({"error": "not_found", "status": 404}))
    );

    let (code, out, _) = sandbox(&f.api, AGENTS, &["renew", &id]).await;
    assert_eq!(
        (
            code,
            &serde_json::from_slice::<Value>(&out).unwrap()["state"]
        ),
        (0, &json!("ready"))
    );
    let (code, out, _) = sandbox(&f.api, AGENTS, &["rm", &id]).await;
    assert_eq!(
        (
            code,
            &serde_json::from_slice::<Value>(&out).unwrap()["state"]
        ),
        (0, &json!("ending"))
    );
    let (code, _, err) = sandbox(&f.api, AGENTS, &["exec", &id, "--", "/bin/true"]).await;
    assert_eq!(
        (code, serde_json::from_str::<Value>(&err).unwrap()),
        (125, json!({"error": "sandbox_not_ready", "status": 409}))
    );
}

#[tokio::test]
async fn create_wait_reports_a_sandbox_that_ended_before_it_was_ready() {
    let mut f = fixture().await;
    f.husker.lock().unwrap().rejects_create = true;
    let api = f.api.clone();
    let waiting =
        tokio::spawn(
            async move { sandbox(&api, AGENTS, &["create", "agent-box", "--wait"]).await },
        );
    while !waiting.is_finished() {
        f.tick(chrono::Utc::now().timestamp()).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (code, out, _) = waiting.await.unwrap();
    let sandbox: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 125);
    assert_eq!(sandbox["failure"], "create_rejected");
}

#[tokio::test]
async fn exec_follows_on_after_lost_output_without_repeating_any() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "resume").await;
    f.husker.lock().unwrap().output_lost_after = Some(1);
    let husker = f.husker.clone();
    let recover = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        husker.lock().unwrap().output_lost_after = None;
    });
    let (code, out, err) = sandbox(
        &f.api,
        AGENTS,
        &["exec", &id, "--", "/bin/sh", "-c", "echo hello"],
    )
    .await;
    // The host was still silent when the command returned, or nothing was resumed.
    assert!(recover.is_finished());
    assert_eq!(
        (code, out.as_slice(), err.as_str()),
        (0, b"hello".as_slice(), "hello")
    );

    // A host that stays silent ends the command with a failure, not a hang.
    f.husker.lock().unwrap().output_lost_after = Some(0);
    let (code, out, err) = sandbox(
        &f.api,
        AGENTS,
        &["exec", &id, "--", "/bin/sh", "-c", "echo hello"],
    )
    .await;
    assert_eq!((code, out.as_slice()), (125, b"".as_slice()));
    assert_eq!(
        serde_json::from_str::<Value>(&err).unwrap(),
        json!({"error": "host_unavailable", "status": 502})
    );
}

#[test]
fn the_client_sends_its_token_only_over_https_or_to_this_machine() {
    for refused in [
        "http://fleet.example.com",
        "ftp://127.0.0.1",
        "https://user:pw@fleet.example.com",
        "fleet.example.com",
    ] {
        assert!(
            client::Client::new(refused, AGENTS.into()).is_err(),
            "{refused}"
        );
    }
    for accepted in [
        "https://fleet.example.com/",
        "http://127.0.0.1:8788",
        "http://localhost:8788",
        "http://[::1]:8788",
    ] {
        assert!(
            client::Client::new(accepted, AGENTS.into()).is_ok(),
            "{accepted}"
        );
    }
}

#[test]
fn the_schema_describes_exactly_the_commands_and_arguments_that_exist() {
    use clap::CommandFactory;
    let schema = client::schema();
    let described: Vec<(String, Vec<String>)> = schema["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|command| {
            let mut args: Vec<String> = command["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|arg| arg["name"].as_str().unwrap().to_owned())
                .collect();
            args.sort();
            (command["name"].as_str().unwrap().to_owned(), args)
        })
        .collect();
    let existing: Vec<(String, Vec<String>)> = Line::command()
        .get_subcommands()
        .map(|command| {
            let mut args: Vec<String> = command
                .get_arguments()
                .map(|arg| match arg.get_long() {
                    Some(long) => format!("--{long}"),
                    None => arg.get_id().to_string(),
                })
                .collect();
            args.sort();
            (command.get_name().to_owned(), args)
        })
        .collect();
    assert_eq!(described, existing);
    // Every refusal the API can answer is a documented error kind.
    let kinds: Vec<&str> = schema["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| error["kind"].as_str().unwrap())
        .collect();
    let source = concat!(
        include_str!("../src/api.rs"),
        include_str!("../src/api/packages.rs")
    );
    for code in source
        .split("Failure(")
        .skip(1)
        .filter_map(|rest| rest.split(')').next()?.split('"').nth(1))
    {
        assert!(kinds.contains(&code), "{code}");
    }
}

#[tokio::test]
async fn a_profile_with_https_destinations_gets_filtered_egress_only() {
    let mut f = fixture().await;
    f.ready(AGENTS, "agent-box-online", "online").await;
    let husker = f.husker.lock().unwrap();
    assert_eq!(husker.creates[0]["network"], "filtered");
    assert_eq!(
        husker.creates[0]["egress"],
        json!([{"host": "api.example.com", "port": 443, "protocol": "tcp"}])
    );
}

#[tokio::test]
async fn a_public_profile_gets_public_networking_that_the_host_must_confirm() {
    let mut f = fixture().await;
    f.ready(AGENTS, "agent-box-public", "public").await;
    {
        let husker = f.husker.lock().unwrap();
        assert_eq!(husker.creates[0]["network"], "public");
        assert_eq!(
            husker.creates[0]["public_egress_deny"],
            json!(["203.0.113.42"])
        );
        assert!(husker.creates[0].get("egress").is_none());
    }

    // A guest whose host does not confirm the exclusions never becomes usable.
    f.husker.lock().unwrap().without_egress_confirmation = true;
    let (_, created) = f.create(AGENTS, "agent-box-public", "unconfirmed").await;
    let path = format!("/v1/sandboxes/{}", created["id"].as_str().unwrap());
    for step in 1..=4 {
        f.tick(chrono::Utc::now().timestamp() + step).await;
    }
    let (_, sandbox) = f.call(Some(AGENTS), Method::GET, &path, None).await;
    assert_ne!(sandbox["state"], "ready");
}

#[tokio::test]
async fn a_stream_follows_a_running_command_to_its_end() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "stream").await;
    let stream = format!("/v1/sandboxes/{id}/exec/{EXEC_ID}/stream");
    let lines = |text: String| -> Vec<Value> {
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    };
    let get = |path: String| {
        let url = format!("{}{path}", f.api);
        async move {
            let response = reqwest::Client::new()
                .get(url)
                .bearer_auth(AGENTS)
                .send()
                .await
                .unwrap();
            let kind = response.headers().get("content-type").cloned();
            (response.status(), kind, response.text().await.unwrap())
        }
    };

    // The command is still running after its first output, so the stream has
    // to wait for the rest instead of ending at the first quiet read.
    f.husker.lock().unwrap().running_reads = 2;
    let (status, kind, text) = get(stream.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kind.unwrap(), "application/x-ndjson");
    assert_eq!(f.husker.lock().unwrap().running_reads, 0);
    assert_eq!(
        lines(text),
        [
            json!({"sequence": 1, "stream": "stdout", "data": HELLO}),
            json!({"sequence": 2, "stream": "stderr", "data": HELLO}),
            json!({"state": "completed", "exit_code": 0, "output_truncated": false, "next_cursor": 2, "has_more": false}),
        ]
    );

    // Output reaches the client while the command is still running.
    f.husker.lock().unwrap().running_reads = u32::MAX;
    let mut live = reqwest::Client::new()
        .get(format!("{}{stream}", f.api))
        .bearer_auth(AGENTS)
        .send()
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), live.chunk())
        .await
        .expect("the first output waited for the command to end")
        .unwrap()
        .unwrap();
    assert_eq!(
        lines(String::from_utf8(first.to_vec()).unwrap()),
        [json!({"sequence": 1, "stream": "stdout", "data": HELLO})]
    );
    assert!(f.husker.lock().unwrap().running_reads > 0);
    f.husker.lock().unwrap().running_reads = 0;
    let mut rest = Vec::new();
    while let Some(chunk) = live.chunk().await.unwrap() {
        rest.extend_from_slice(&chunk);
    }
    assert_eq!(lines(String::from_utf8(rest).unwrap()).len(), 2);

    // A client that reconnects continues from its cursor.
    let (_, _, text) = get(format!("{stream}?after=1")).await;
    let resumed = lines(text);
    assert_eq!(resumed.len(), 2);
    assert_eq!(resumed[0]["sequence"], 2);
    assert_eq!(resumed[1]["next_cursor"], 2);

    // Losing the host mid-stream ends it with the cursor reached so far.
    f.husker.lock().unwrap().output_lost_after = Some(1);
    let (status, _, text) = get(stream.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        lines(text),
        [
            json!({"sequence": 1, "stream": "stdout", "data": HELLO}),
            json!({"error": "host_unavailable", "next_cursor": 1}),
        ]
    );

    // A stream that cannot start is refused like any other request.
    f.husker.lock().unwrap().output_lost_after = Some(0);
    let (status, _, text) = get(stream.clone()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(lines(text), [json!({"error": "host_unavailable"})]);
    assert_eq!(
        f.call(None, Method::GET, &stream, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        f.call(Some(OTHER), Method::GET, &stream, None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_sandbox_expires_at_its_deadline_without_its_client() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "forgotten").await;
    let deadline = f
        .controller
        .store
        .lease(&id)
        .unwrap()
        .unwrap()
        .deadline
        .unwrap();
    // One second before the deadline the guest is still up.
    f.tick(deadline - 1).await;
    assert_eq!(f.husker.lock().unwrap().vms.len(), 1);
    for _ in 0..4 {
        f.tick(deadline).await;
    }
    assert!(f.husker.lock().unwrap().vms.is_empty());
    let (_, shown) = f
        .call(
            Some(AGENTS),
            Method::GET,
            &format!("/v1/sandboxes/{id}"),
            None,
        )
        .await;
    assert_eq!(shown["state"], "ended");
    assert_eq!(shown["outcome"], "expired");
}

#[tokio::test]
async fn a_sandbox_with_a_renewal_window_ends_unless_its_client_renews_it() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box-renewed", "kept").await;
    let path = format!("/v1/sandboxes/{id}");
    let lease = f.controller.store.lease(&id).unwrap().unwrap();
    let (deadline, first) = (lease.deadline.unwrap(), lease.renew_by.unwrap());
    assert_eq!(first, lease.running_since.unwrap() + 60);
    let (_, shown) = f.call(Some(AGENTS), Method::GET, &path, None).await;
    assert_eq!(shown["expires_at"], first);

    // A renewal counts from now, so the sandbox outlives its first window.
    let mut nearly = lease.clone();
    nearly.renew_by = Some(chrono::Utc::now().timestamp() + 5);
    rewrite(&f.state, &nearly);
    let before = chrono::Utc::now().timestamp();
    let (status, renewed) = f
        .call(Some(AGENTS), Method::POST, &format!("{path}/renew"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let renewed = renewed["expires_at"].as_i64().unwrap();
    assert!((before + 60..=before + 62).contains(&renewed));
    f.tick(renewed - 1).await;
    assert_eq!(f.husker.lock().unwrap().vms.len(), 1);

    // Another client cannot keep it alive.
    assert_eq!(
        f.call(Some(OTHER), Method::POST, &format!("{path}/renew"), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // The profile lifetime stays the hard limit.
    let mut late = f.controller.store.lease(&id).unwrap().unwrap();
    late.deadline = Some(before + 30);
    f.controller.store.save(&late).unwrap();
    let (_, capped) = f
        .call(Some(AGENTS), Method::POST, &format!("{path}/renew"), None)
        .await;
    assert_eq!(capped["expires_at"], before + 30);
    late.deadline = Some(deadline);
    late.renew_by = Some(renewed);
    rewrite(&f.state, &late);

    // Without a renewal the window ends the sandbox, long before its lifetime.
    assert!(renewed < deadline);
    for _ in 0..4 {
        f.tick(renewed).await;
    }
    assert!(f.husker.lock().unwrap().vms.is_empty());
    let (_, shown) = f.call(Some(AGENTS), Method::GET, &path, None).await;
    assert_eq!(shown["outcome"], "expired");
    assert_eq!(
        f.call(Some(AGENTS), Method::POST, &format!("{path}/renew"), None)
            .await,
        (StatusCode::CONFLICT, json!({"error": "sandbox_not_ready"}))
    );

    // A profile without a window has nothing to renew.
    let plain = f.ready(AGENTS, "agent-box", "plain").await;
    let (status, shown) = f
        .call(
            Some(AGENTS),
            Method::POST,
            &format!("/v1/sandboxes/{plain}/renew"),
            None,
        )
        .await;
    let lease = f.controller.store.lease(&plain).unwrap().unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shown["expires_at"], lease.deadline.unwrap());
    assert_eq!(lease.renew_by, None);
}

#[tokio::test]
async fn a_sandbox_that_cannot_be_provisioned_tells_its_client_why() {
    let mut f = fixture().await;
    let husker = f.husker.clone();
    let mut failure = async |key: &str| {
        let (_, created) = f.create(AGENTS, "agent-box", key).await;
        let path = format!("/v1/sandboxes/{}", created["id"].as_str().unwrap());
        for _ in 0..8 {
            f.tick(chrono::Utc::now().timestamp()).await;
        }
        let (_, shown) = f.call(Some(AGENTS), Method::GET, &path, None).await;
        assert_eq!(shown["state"], "ended");
        assert_eq!(shown["outcome"], "failed");
        assert!(f.husker.lock().unwrap().vms.is_empty());
        shown["failure"].clone()
    };
    husker.lock().unwrap().rejects_create = true;
    assert_eq!(failure("refused").await, "create_rejected");
    husker.lock().unwrap().rejects_create = false;
    husker.lock().unwrap().preflight_exit = 1;
    assert_eq!(failure("wrong-image").await, "image_check_failed");
}

async fn next_watch_event(response: &mut reqwest::Response, buffer: &mut String) -> Value {
    loop {
        if let Some(pos) = buffer.find("\n\n") {
            let frame: String = buffer.drain(..pos + 2).collect();
            for line in frame.lines() {
                if let Some(data) = line.strip_prefix("data: ") {
                    return serde_json::from_str(data).unwrap();
                }
            }
            continue;
        }
        let chunk = tokio::time::timeout(Duration::from_secs(5), response.chunk())
            .await
            .expect("watch event timed out")
            .unwrap()
            .expect("watch stream ended before an event arrived");
        buffer.push_str(std::str::from_utf8(&chunk).unwrap());
    }
}

#[tokio::test]
async fn watch_streams_changes_to_the_clients_sandbox_list() {
    let f = fixture().await;
    let mut live = reqwest::Client::new()
        .get(format!("{}/v1/watch", f.api))
        .bearer_auth(AGENTS)
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), StatusCode::OK);
    assert!(
        live.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    let mut buffer = String::new();
    assert_eq!(next_watch_event(&mut live, &mut buffer).await, json!([]));
    let (status, created) = f.create(AGENTS, "agent-box", "watched").await;
    assert_eq!(status, StatusCode::CREATED);
    let event = next_watch_event(&mut live, &mut buffer).await;
    assert_eq!(event.as_array().unwrap().len(), 1);
    assert_eq!(event[0]["id"], created["id"]);
    assert_eq!(event[0]["state"], "queued");
    assert_eq!(event[0]["conditions"][0]["type"], "Scheduled");
    // Another client sees its own watch without this sandbox.
    let mut other = reqwest::Client::new()
        .get(format!("{}/v1/watch", f.api))
        .bearer_auth(OTHER)
        .send()
        .await
        .unwrap();
    let mut other_buffer = String::new();
    assert_eq!(
        next_watch_event(&mut other, &mut other_buffer).await,
        json!([])
    );
    assert_eq!(
        f.call(None, Method::GET, "/v1/watch", None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn sandbox_quotas_and_conditions_share_the_api_contract() {
    let mut f = fixture().await;
    let mut cfg = f.cfg.clone();
    cfg.api_clients[0].max_sandboxes = 5;
    cfg.api_clients[0].max_cpus = Some(1);
    std::fs::write(&f.config, toml::to_string(&cfg).unwrap()).unwrap();
    let (status, created) = f.create(AGENTS, "agent-box", "quota-1").await;
    assert_eq!(status, StatusCode::CREATED);
    let conditions = created["conditions"].as_array().unwrap();
    assert_eq!(
        (
            &conditions[0]["type"],
            &conditions[0]["status"],
            &conditions[0]["reason"]
        ),
        (&json!("Scheduled"), &json!("False"), &json!("Queued"))
    );
    assert_eq!(
        (
            &conditions[1]["type"],
            &conditions[1]["status"],
            &conditions[1]["reason"]
        ),
        (&json!("Ready"), &json!("False"), &json!("Queued"))
    );
    let (status, body) = f.create(AGENTS, "agent-box", "quota-2").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({"error": "quota_exceeded"}));
    cfg.api_clients[0].max_cpus = None;
    cfg.api_clients[0].max_memory_mib = Some(512);
    std::fs::write(&f.config, toml::to_string(&cfg).unwrap()).unwrap();
    let (status, body) = f.create(AGENTS, "agent-box", "quota-3").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({"error": "quota_exceeded"}));
    cfg.api_clients[0].max_memory_mib = None;
    std::fs::write(&f.config, toml::to_string(&cfg).unwrap()).unwrap();
    for step in 1..=4 {
        f.tick(chrono::Utc::now().timestamp() + step).await;
    }
    let id = created["id"].as_str().unwrap();
    let (_, shown) = f
        .call(
            Some(AGENTS),
            Method::GET,
            &format!("/v1/sandboxes/{id}"),
            None,
        )
        .await;
    assert_eq!(shown["state"], "ready");
    let conditions = shown["conditions"].as_array().unwrap();
    assert_eq!(
        (&conditions[0]["status"], &conditions[0]["reason"]),
        (&json!("True"), &json!("Assigned"))
    );
    assert_eq!(
        (&conditions[1]["status"], &conditions[1]["reason"]),
        (&json!("True"), &json!("Running"))
    );
    let (status, _) = f.create(AGENTS, "agent-box", "quota-4").await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn api_ledger_audit_flushes_on_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = dir.path().join("fleet.toml");
    let cfg = inventory("http://127.0.0.1:9");
    std::fs::write(&config, toml::to_string(&cfg).unwrap()).unwrap();
    Store::init(&state).unwrap();
    let backend = HttpBackend::with_secret_source("http://127.0.0.1:9", secret).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server_state = state.clone();
    let server_config = config.clone();
    let server = tokio::spawn(async move {
        api::serve_on_listener(
            listener,
            backend,
            &server_state,
            &server_config,
            Some(shutdown_rx),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{addr}");
    let created: Value = http
        .post(format!("{base}/v1/sandboxes"))
        .bearer_auth(AGENTS)
        .json(&json!({"profile": "agent-box", "key": "audit-live"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = created["id"].as_str().unwrap().to_owned();
    let released = http
        .delete(format!("{base}/v1/sandboxes/{id}"))
        .bearer_auth(AGENTS)
        .send()
        .await
        .unwrap();
    assert_eq!(released.status(), StatusCode::OK);
    shutdown_tx.send(true).unwrap();
    server.await.unwrap().unwrap();
    let store = Store::open_read_only(&state).unwrap();
    let entries = store.audit_log(100).unwrap();
    let actions: Vec<_> = entries
        .iter()
        .filter(|entry| entry["sandbox"].as_str() == Some(id.as_str()))
        .map(|entry| entry["audit"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["create", "release"]);
}

#[tokio::test]
async fn the_controller_ticks_early_only_while_standalone_work_moves() {
    use husker_fleet::controller::tick_due;
    use std::time::Duration;
    let mut f = fixture().await;
    let idle = f.controller.store.standalone_work().unwrap();
    assert!(idle.is_empty());
    assert!(!tick_due(&idle, &idle, &idle, Duration::from_secs(60)));

    // A client's request is seen at once.
    let (_, created) = f.create(AGENTS, "agent-box", "soon").await;
    let id = created["id"].as_str().unwrap().to_owned();
    let queued = f.controller.store.standalone_work().unwrap();
    assert_eq!(queued, [(id.clone(), "queued".to_owned(), false)]);
    assert!(tick_due(&idle, &idle, &queued, Duration::ZERO));
    // A queued sandbox without a free host waits for the interval.
    assert!(!tick_due(
        &queued,
        &queued,
        &queued,
        Duration::from_secs(60)
    ));

    // While a tick moves the lease on, the next one follows after a pause.
    f.tick(chrono::Utc::now().timestamp()).await;
    let placed = f.controller.store.standalone_work().unwrap();
    assert_eq!(placed[0].1, "reserved");
    assert!(!tick_due(
        &queued,
        &placed,
        &placed,
        Duration::from_millis(499)
    ));
    assert!(tick_due(
        &queued,
        &placed,
        &placed,
        Duration::from_millis(500)
    ));
    assert!(tick_due(
        &placed,
        &placed,
        &placed,
        Duration::from_millis(500)
    ));

    // A ready sandbox needs nothing until its client releases it.
    for _ in 0..4 {
        f.tick(chrono::Utc::now().timestamp()).await;
    }
    let running = f.controller.store.standalone_work().unwrap();
    assert_eq!(running[0].1, "running");
    assert!(!tick_due(
        &running,
        &running,
        &running,
        Duration::from_secs(60)
    ));
    f.call(
        Some(AGENTS),
        Method::DELETE,
        &format!("/v1/sandboxes/{id}"),
        None,
    )
    .await;
    let released = f.controller.store.standalone_work().unwrap();
    assert_eq!(released[0], (id, "running".to_owned(), true));
    assert!(tick_due(&running, &running, &released, Duration::ZERO));

    // Finished leases and CI runners are not standalone work.
    for _ in 0..4 {
        f.tick(chrono::Utc::now().timestamp()).await;
    }
    assert!(f.controller.store.standalone_work().unwrap().is_empty());
    f.controller
        .store
        .enqueue(&f.cfg.profiles[0], "ci-1")
        .unwrap();
    assert!(f.controller.store.standalone_work().unwrap().is_empty());
}

#[tokio::test]
async fn a_stopped_guest_ends_the_lease() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "crashed").await;
    for vm in f.husker.lock().unwrap().vms.values_mut() {
        vm["state"] = json!("stopped");
    }
    for _ in 0..4 {
        f.tick(chrono::Utc::now().timestamp()).await;
    }
    let lease = f.controller.store.lease(&id).unwrap().unwrap();
    assert!(lease.terminal());
    assert_eq!(lease.outcome.as_deref(), Some("sandbox_vm_stopped"));
    assert!(f.husker.lock().unwrap().vms.is_empty());
}

#[tokio::test]
async fn requests_without_a_configured_token_are_refused() {
    let f = fixture().await;
    let body = Some(json!({"profile": "agent-box", "key": "k"}));
    for token in [
        None,
        Some("wrong-client-token-0123456789abcdef!"),
        Some(""),
        // The host credential is not an API token.
        Some("fake-credential"),
    ] {
        let (status, error) = f
            .call(token, Method::POST, "/v1/sandboxes", body.clone())
            .await;
        assert_eq!(
            (status, error),
            (StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"}))
        );
        let (status, _) = f.call(token, Method::GET, "/v1/sandboxes", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert!(Store::open(&f.state).unwrap().all().unwrap().is_empty());
}

#[tokio::test]
async fn the_current_inventory_decides_which_tokens_are_accepted() {
    let f = fixture().await;
    let listed = |token| f.call(Some(token), Method::GET, "/v1/sandboxes", None);
    assert_eq!(listed(OTHER).await.0, StatusCode::OK);
    let mut cfg = f.cfg.clone();
    cfg.api_clients[1] = ApiClient {
        id: "weak".into(),
        token_env: "FLEET_API_TOKEN_WEAK".into(),
        profiles: vec!["agent-box".into()],
        max_sandboxes: 1,
        max_cpus: None,
        max_memory_mib: None,
    };
    std::fs::write(&f.config, toml::to_string(&cfg).unwrap()).unwrap();
    // A removed client loses access without a restart.
    assert_eq!(listed(OTHER).await.0, StatusCode::UNAUTHORIZED);
    // A token too short to resist guessing never authenticates.
    assert_eq!(listed(WEAK).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(listed(AGENTS).await.0, StatusCode::OK);
    // Two clients holding one token cannot be told apart, so neither gets in.
    cfg.api_clients[1].id = "twin".into();
    cfg.api_clients[1].token_env = "FLEET_API_TOKEN_TWIN".into();
    std::fs::write(&f.config, toml::to_string(&cfg).unwrap()).unwrap();
    assert_eq!(listed(AGENTS).await.0, StatusCode::UNAUTHORIZED);
    // An unreadable inventory refuses everyone instead of trusting the last one.
    std::fs::write(&f.config, "not an inventory").unwrap();
    assert_eq!(listed(AGENTS).await.0, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn probe_requires_the_host_routes_a_sandbox_profile_uses() {
    let f = fixture().await;
    let mut cfg = f.cfg.clone();
    // Leave only sandbox profiles, so the probe contacts no CI provider.
    cfg.profiles.remove(0);
    let report = f.controller.backend.probe(&cfg).await.unwrap();
    assert_eq!(report.hosts[0].sandbox_api, Some(true));
    assert!(report.passed());
    assert_eq!(report.hosts[0].filtered_egress_api, Some(true));
    f.husker.lock().unwrap().without_egress_confirmation = true;
    assert!(!f.controller.backend.probe(&cfg).await.unwrap().passed());
    cfg.profiles[1].egress_https = None;
    assert!(f.controller.backend.probe(&cfg).await.unwrap().passed());
    f.husker.lock().unwrap().without_sandbox_routes = true;
    let report = f.controller.backend.probe(&cfg).await.unwrap();
    assert_eq!(report.hosts[0].sandbox_api, Some(false));
    assert!(!report.passed());
}

#[tokio::test]
async fn a_client_cannot_see_or_touch_another_clients_sandbox() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "private").await;
    let sandbox = format!("/v1/sandboxes/{id}");
    let missing = (StatusCode::NOT_FOUND, json!({"error": "not_found"}));
    for (method, path, body) in [
        (Method::GET, sandbox.clone(), None),
        (Method::DELETE, sandbox.clone(), None),
        (
            Method::POST,
            format!("{sandbox}/exec"),
            Some(json!({"command": ["/bin/true"]})),
        ),
        (Method::GET, format!("{sandbox}/exec/{EXEC_ID}"), None),
        (
            Method::POST,
            format!("{sandbox}/exec/{EXEC_ID}/cancel"),
            None,
        ),
        (
            Method::POST,
            format!("{sandbox}/files/read"),
            Some(json!({"path": "/etc/hostname"})),
        ),
        (
            Method::POST,
            format!("{sandbox}/files/write"),
            Some(json!({"path": "/tmp/x", "data": HELLO})),
        ),
    ] {
        assert_eq!(
            f.call(Some(OTHER), method.clone(), &path, body).await,
            missing,
            "{method} {path}"
        );
    }
    let (_, listed) = f
        .call(Some(OTHER), Method::GET, "/v1/sandboxes", None)
        .await;
    assert_eq!(listed, json!([]));
    // The owner's sandbox is untouched by the other client's attempts.
    let (_, shown) = f.call(Some(AGENTS), Method::GET, &sandbox, None).await;
    assert_eq!(shown["state"], "ready");
    {
        let husker = f.husker.lock().unwrap();
        assert!(husker.submissions.is_empty() && husker.files.is_empty() && !husker.cancelled);
    }

    // Keys are scoped to a client: the same key leases a separate sandbox.
    let (status, own) = f.create(OTHER, "agent-box", "private").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_ne!(own["id"], json!(id));
}

#[tokio::test]
async fn profiles_quotas_and_keys_bound_what_a_client_may_lease() {
    let f = fixture().await;
    // A profile outside the client's list, a CI profile and an unknown profile
    // are refused alike.
    for profile in ["agent-box-online", "linux-smoke", "absent"] {
        assert_eq!(
            f.create(OTHER, profile, "k").await,
            (
                StatusCode::FORBIDDEN,
                json!({"error": "profile_not_allowed"})
            )
        );
    }
    let (_, first) = f.create(AGENTS, "agent-box", "one").await;
    let (status, again) = f.create(AGENTS, "agent-box", "one").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(again["id"], first["id"]);
    assert_eq!(
        f.create(AGENTS, "agent-box-online", "one").await,
        (StatusCode::CONFLICT, json!({"error": "key_conflict"}))
    );
    assert_eq!(
        f.create(AGENTS, "agent-box", "two").await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        f.create(AGENTS, "agent-box", "three").await,
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "quota_exceeded"})
        )
    );
    // A retry still answers after the operator changed the profile's details.
    let mut edited = f.cfg.clone();
    for profile in &mut edited.profiles {
        if profile.id == "agent-box" {
            profile.memory_mib = 1024;
        }
    }
    std::fs::write(&f.config, toml::to_string(&edited).unwrap()).unwrap();
    let (status, again) = f.create(AGENTS, "agent-box", "one").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(again["id"], first["id"]);
    // At the limit a retry of an existing key still answers.
    assert_eq!(
        f.create(AGENTS, "agent-box", "two").await.0,
        StatusCode::CREATED
    );
    // Another client's quota is its own.
    assert_eq!(
        f.create(OTHER, "agent-box", "one").await.0,
        StatusCode::CREATED
    );
    assert_eq!(Store::open(&f.state).unwrap().all().unwrap().len(), 3);
    for body in [
        json!({"profile": "agent-box"}),
        json!({"profile": "agent-box", "key": "bad key"}),
        json!({"profile": "agent-box", "key": "k", "host": "linux-pilot"}),
    ] {
        let (status, error) = f
            .call(Some(AGENTS), Method::POST, "/v1/sandboxes", Some(body))
            .await;
        assert_eq!(
            (status, error),
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
        );
    }
}

#[tokio::test]
async fn commands_and_files_are_refused_until_ready_and_when_malformed() {
    let mut f = fixture().await;
    let (_, queued) = f.create(AGENTS, "agent-box", "early").await;
    let early = format!("/v1/sandboxes/{}/exec", queued["id"].as_str().unwrap());
    assert_eq!(
        f.call(
            Some(AGENTS),
            Method::POST,
            &early,
            Some(json!({"command": ["/bin/true"]}))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "sandbox_not_ready"}))
    );

    let id = f.ready(AGENTS, "agent-box", "strict").await;
    let sandbox = format!("/v1/sandboxes/{id}");
    let invalid = (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
    for body in [
        json!({"command": []}),
        json!({"command": ["sh", "-c", "true"]}),
        json!({"command": ["/bin/true"], "timeout_secs": 0}),
        json!({"command": ["/bin/true"], "timeout_secs": 1801}),
        json!({"command": ["/bin/true"], "working_dir": "relative"}),
        json!({"command": ["/bin/true"], "env": {"BAD=NAME": "x"}}),
        json!({"command": ["/opt/a=b"], "env": {"TASK": "one"}}),
        json!({"command": ["/bin/true"], "key": "bad key"}),
        json!({"command": ["/bin/true"], "user": "root"}),
        json!({"command": ["/bin/true"], "secret_env": {"A": "b"}}),
    ] {
        assert_eq!(
            f.call(
                Some(AGENTS),
                Method::POST,
                &format!("{sandbox}/exec"),
                Some(body.clone())
            )
            .await,
            invalid,
            "{body}"
        );
    }
    assert!(f.husker.lock().unwrap().submissions.is_empty());
    for body in [
        json!({"path": "relative", "data": HELLO}),
        json!({"path": "/tmp/x", "data": "not base64!"}),
        // Padding belongs at the end, as much as the length calls for.
        json!({"path": "/tmp/x", "data": "aGVsbG8"}),
        json!({"path": "/tmp/x", "data": "aGVsbG8=="}),
        json!({"path": "/tmp/x", "data": "=aGVsbG8"}),
        // Two bytes over one MiB once decoded, inside the encoded length limit.
        json!({"path": "/tmp/x", "data": "A".repeat(1_398_104)}),
        json!({"path": "/tmp/x", "data": HELLO, "mode": 0o10000}),
    ] {
        assert_eq!(
            f.call(
                Some(AGENTS),
                Method::POST,
                &format!("{sandbox}/files/write"),
                Some(body)
            )
            .await,
            invalid
        );
    }
    assert!(f.husker.lock().unwrap().files.is_empty());
    // Exactly one MiB is accepted.
    let full = STANDARD.encode(vec![0u8; 1024 * 1024]);
    assert_eq!(
        f.call(
            Some(AGENTS),
            Method::POST,
            &format!("{sandbox}/files/write"),
            Some(json!({"path": "/tmp/full", "data": full}))
        )
        .await,
        (StatusCode::OK, json!({"bytes_written": 1024 * 1024}))
    );
    f.husker.lock().unwrap().files.clear();
    f.husker.lock().unwrap().chowns.clear();

    // An exec ID is a path segment on the host, so only a UUID reaches it.
    for exec in [
        "not-a-uuid",
        "..%2F..%2Fexec",
        "27A9D7EE-6B9B-428A-8802-C21181C53F26",
    ] {
        assert_eq!(
            f.call(
                Some(AGENTS),
                Method::GET,
                &format!("{sandbox}/exec/{exec}"),
                None
            )
            .await,
            (StatusCode::NOT_FOUND, json!({"error": "not_found"})),
            "{exec}"
        );
        assert_eq!(
            f.call(
                Some(AGENTS),
                Method::POST,
                &format!("{sandbox}/exec/{exec}/cancel"),
                None
            )
            .await,
            (StatusCode::NOT_FOUND, json!({"error": "not_found"})),
            "{exec}"
        );
    }
    // What a client put where an ID belongs never enters the audit log.
    assert!(
        !f.audit
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry["audit"] == "exec_cancel")
    );
    assert_eq!(
        f.call(
            Some(AGENTS),
            Method::POST,
            &format!("{sandbox}/files/read"),
            Some(json!({"path": "/absent"}))
        )
        .await,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );

    // Host refusals arrive as bounded codes without the host's response body.
    for (status, code) in [
        (StatusCode::FORBIDDEN, "path_not_allowed"),
        (StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
        (StatusCode::INTERNAL_SERVER_ERROR, "host_unavailable"),
    ] {
        f.husker.lock().unwrap().file_status = Some(status);
        let (answered, body) = f
            .call(
                Some(AGENTS),
                Method::POST,
                &format!("{sandbox}/files/write"),
                Some(json!({"path": "/etc/x", "data": HELLO})),
            )
            .await;
        assert_eq!(body, json!({"error": code}));
        assert_eq!(
            answered,
            if status == StatusCode::INTERNAL_SERVER_ERROR {
                StatusCode::BAD_GATEWAY
            } else {
                status
            }
        );
    }
    assert!(f.husker.lock().unwrap().chowns.is_empty());
    f.husker.lock().unwrap().file_status = None;

    // What the guest itself cannot do is the client's to fix, and says so.
    f.husker.lock().unwrap().guest_refuses = true;
    for (call, body) in [
        ("read", json!({"path": "/home/runner/absent"})),
        ("write", json!({"path": "/absent/x", "data": HELLO})),
    ] {
        assert_eq!(
            f.call(
                Some(AGENTS),
                Method::POST,
                &format!("{sandbox}/files/{call}"),
                Some(body),
            )
            .await,
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "guest_refused"})
            )
        );
    }
    assert!(f.husker.lock().unwrap().chowns.is_empty());
}

#[tokio::test]
async fn a_read_without_a_length_asks_the_host_for_one_bounded_chunk() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "read").await;
    let read = format!("/v1/sandboxes/{id}/files/read");
    for (body, len) in [
        (json!({"path": "/home/runner/a"}), 1024 * 1024),
        (json!({"path": "/home/runner/a", "len": 7}), 7),
    ] {
        f.call(Some(AGENTS), Method::POST, &read, Some(body)).await;
        assert_eq!(f.husker.lock().unwrap().reads.pop().unwrap()["len"], len);
    }
}

#[tokio::test]
async fn a_release_the_ledger_cannot_record_is_refused_instead_of_reported_done() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "stuck").await;
    let path = format!("/v1/sandboxes/{id}");
    // The ledger opens and reads, but refuses the write that records the release.
    let ledger = rusqlite::Connection::open(f.state.join("fleet.sqlite3")).unwrap();
    ledger
        .execute_batch(
            "CREATE TRIGGER refuse BEFORE UPDATE ON leases
             BEGIN SELECT RAISE(ABORT, 'refused'); END",
        )
        .unwrap();
    let (status, _) = f.call(Some(AGENTS), Method::DELETE, &path, None).await;
    ledger.execute_batch("DROP TRIGGER refuse").unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (_, shown) = f.call(Some(AGENTS), Method::GET, &path, None).await;
    assert_eq!(shown["state"], "ready");
    assert!(
        !f.audit
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry["audit"] == "release"),
        "a release that did not happen is not in the audit log"
    );
}

#[tokio::test]
async fn a_client_that_stops_reading_gives_its_stream_slot_back() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "stall").await;
    let stream = format!("/v1/sandboxes/{id}/exec/{EXEC_ID}/stream");
    let mut lease = f.controller.store.lease(&id).unwrap().unwrap();
    lease.deadline = Some(chrono::Utc::now().timestamp() + 12);
    f.controller.store.save(&lease).unwrap();
    // Keep the first page small until every client has a stream permit.
    // Otherwise an early probe can take the last permit and read until expiry.
    f.husker.lock().unwrap().running_reads = u32::MAX;

    let mut stalled = Vec::new();
    for _ in 0..16 {
        // A small receive buffer, so the unread response backs up at once.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let address = f.api.strip_prefix("http://").unwrap().parse().unwrap();
        let mut socket = socket.connect(address).await.unwrap();
        let request = format!(
            "GET {stream} HTTP/1.1\r\nhost: fleet\r\nauthorization: Bearer {AGENTS}\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        stalled.push(socket);
    }
    // Wait for each HTTP status, leaving all response bodies unread.
    for socket in &mut stalled {
        let mut status = [0; 12];
        tokio::time::timeout(
            std::time::Duration::from_secs(8),
            socket.read_exact(&mut status),
        )
        .await
        .expect("stalled stream did not open")
        .unwrap();
        assert_eq!(&status, b"HTTP/1.1 200");
    }
    let mut answer = f.call(Some(AGENTS), Method::GET, &stream, None).await.0;
    assert_eq!(answer, StatusCode::SERVICE_UNAVAILABLE);
    f.husker.lock().unwrap().flood_pages = Some(0);
    // The connections stay open, yet the slots come back: a request is then
    // refused for the expired sandbox instead of for the missing slot.
    for _ in 0..120 {
        answer = f.call(Some(AGENTS), Method::GET, &stream, None).await.0;
        if answer != StatusCode::SERVICE_UNAVAILABLE {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert_eq!(answer, StatusCode::CONFLICT);
    assert!(f.husker.lock().unwrap().flood_pages.unwrap() >= stalled.len());
    drop(stalled);
}

#[tokio::test]
async fn output_that_breaks_the_host_contract_is_not_passed_on() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "output").await;
    let output = format!("/v1/sandboxes/{id}/exec/{EXEC_ID}");
    let page = |id: &str, events: Value, next_cursor: u64, has_more: bool| {
        json!({
            "session": {"id": id, "state": "completed", "exit_code": 0, "output_truncated": false},
            "events": events,
            "next_cursor": next_cursor,
            "has_more": has_more,
        })
    };
    let event = |sequence: u64, stream: &str| json!({"sequence": sequence, "stream": stream, "data": HELLO});
    for broken in [
        // An event is missing between the cursor and the first one returned.
        page(EXEC_ID, json!([event(2, "stdout")]), 2, false),
        page(
            EXEC_ID,
            json!([event(1, "stdout"), event(3, "stdout")]),
            3,
            false,
        ),
        page(EXEC_ID, json!([event(1, "console")]), 1, false),
        // The cursor does not point at the last event returned.
        page(EXEC_ID, json!([event(1, "stdout")]), 5, false),
        // More output is promised but none is delivered, which would loop.
        page(EXEC_ID, json!([]), 0, true),
        page(
            "4b0f3a52-7a57-4d0c-9d43-0d6a3a5c2f11",
            json!([event(1, "stdout")]),
            1,
            false,
        ),
    ] {
        f.husker.lock().unwrap().broken_output = Some(broken.clone());
        assert_eq!(
            f.call(Some(AGENTS), Method::GET, &output, None).await,
            (
                StatusCode::BAD_GATEWAY,
                json!({"error": "host_unavailable"})
            ),
            "{broken}"
        );
    }
    f.husker.lock().unwrap().broken_output = None;
    let (status, _) = f.call(Some(AGENTS), Method::GET, &output, None).await;
    assert_eq!(status, StatusCode::OK);
}

#[test]
fn inventory_rules_keep_sandbox_profiles_and_clients_well_formed() {
    let valid = inventory("http://127.0.0.1:17777");
    let rejected = |change: fn(&mut Config)| {
        let mut cfg = valid.clone();
        change(&mut cfg);
        cfg.validate().is_err()
    };
    assert!(rejected(|c| c.profiles[1].direct = true));
    assert!(rejected(|c| c.profiles[1].labels = vec!["fleet-x".into()]));
    assert!(rejected(|c| c.profiles[1].runner_user = "root".into()));
    // Destinations belong to sandbox profiles and must be plain DNS names.
    assert!(rejected(
        |c| c.profiles[0].egress_https = Some(vec!["api.example.com".into()])
    ));
    assert!(rejected(|c| c.profiles[2].egress_https = Some(vec![])));
    assert!(rejected(
        |c| c.profiles[2].egress_https = Some(vec!["203.0.113.7".into()])
    ));
    assert!(rejected(
        |c| c.profiles[2].egress_https = Some(vec!["*.example.com".into()])
    ));
    // Public networking is one mode of a sandbox, never of a direct job, and
    // excludes a destination list.
    let direct: fn(&mut Config) = |c| {
        c.profiles[3].sandbox = false;
        c.profiles[3].direct = true;
        c.api_clients[0].profiles.pop();
    };
    assert!(rejected(direct));
    assert!(!rejected(|c| {
        c.profiles[3].sandbox = false;
        c.profiles[3].direct = true;
        c.profiles[3].public_egress_deny = None;
        c.api_clients[0].profiles.pop();
    }));
    assert!(rejected(
        |c| c.profiles[3].egress_https = Some(vec!["api.example.com".into()])
    ));
    assert!(rejected(|c| c.profiles[3].public_egress_deny = Some(vec![])));
    // A renewal window belongs to a sandbox and fits inside its lifetime.
    assert!(rejected(|c| c.profiles[0].renew_secs = Some(60)));
    assert!(rejected(|c| c.profiles[4].renew_secs = Some(29)));
    assert!(rejected(
        |c| c.profiles[4].renew_secs = Some(c.profiles[4].lifetime_secs + 1)
    ));
    // A client may only name sandbox profiles and needs its own token key.
    assert!(rejected(
        |c| c.api_clients[0].profiles = vec!["linux-smoke".into()]
    ));
    assert!(rejected(
        |c| c.api_clients[0].profiles = vec!["absent".into()]
    ));
    assert!(rejected(|c| c.api_clients[0].profiles.clear()));
    assert!(rejected(
        |c| c.api_clients[1].token_env = "FLEET_API_TOKEN_AGENTS".into()
    ));
    assert!(rejected(|c| c.api_clients[1].id = "agents".into()));
    assert!(rejected(|c| c.api_clients[0].max_sandboxes = 0));
    assert!(rejected(|c| c.api_clients[0].id = "has:colon".into()));

    // Sandboxes are leased through the API, never through the CI or job queue.
    let mut store = Store::memory().unwrap();
    assert!(store.enqueue(&valid.profiles[1], "manual").is_err());
    assert!(
        store
            .submit(&valid.profiles[1], "manual", &["/bin/true".into()])
            .is_err()
    );
    assert!(
        store
            .sandbox(&valid.profiles[0], &valid.api_clients[0], "ci")
            .is_err()
    );
    assert!(store.all().unwrap().is_empty());
}

#[test]
fn the_api_refuses_to_start_exposed_or_without_clients() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    Store::init(&state).unwrap();
    let config = dir.path().join("fleet.toml");
    let run_with = |cfg: &Config, listen: &str, agents: Option<&str>, other: &str| {
        std::fs::write(&config, toml::to_string(cfg).unwrap()).unwrap();
        let mut api = std::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .arg("--config")
            .arg(&config)
            .arg("--state")
            .arg(&state)
            .args(["api", "--listen", listen])
            .env_remove("FLEET_API_TOKEN_AGENTS")
            .envs(agents.map(|token| ("FLEET_API_TOKEN_AGENTS", token)))
            .env("FLEET_API_TOKEN_OTHER", other)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // An API that starts after all would listen for ever.
        let started = std::time::Instant::now();
        while api.try_wait().unwrap().is_none() {
            if started.elapsed() > Duration::from_secs(20) {
                api.kill().unwrap();
                api.wait().unwrap();
                panic!("the API started and kept listening");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let output = api.wait_with_output().unwrap();
        assert!(!output.status.success());
        String::from_utf8(output.stderr).unwrap()
    };
    let run = |cfg: &Config, listen: &str| run_with(cfg, listen, None, "too-short");
    let cfg = inventory("http://127.0.0.1:17777");
    assert!(run(&cfg, "0.0.0.0:0").contains("must be loopback"));
    let mut none = cfg.clone();
    none.api_clients.clear();
    assert!(run(&none, "127.0.0.1:0").contains("at least one configured client"));
    // A client whose token is unset stops the API before it listens.
    assert!(run(&cfg, "127.0.0.1:0").contains("FLEET_API_TOKEN_AGENTS"));
    let mut short = cfg.clone();
    short.api_clients.remove(0);
    assert!(run(&short, "127.0.0.1:0").contains("at least 32 bytes"));
    // Two clients sharing a token would be indistinguishable to the API.
    assert!(run_with(&cfg, "127.0.0.1:0", Some(AGENTS), AGENTS).contains("a token of its own"));
}

#[tokio::test]
async fn a_command_without_a_timeout_gets_ten_minutes_or_the_sandbox_lifetime() {
    let mut f = fixture().await;
    for (profile, expected) in [("agent-box", 600), ("agent-box-brief", 300)] {
        let id = f.ready(AGENTS, profile, profile).await;
        let (status, _) = f
            .call(
                Some(AGENTS),
                Method::POST,
                &format!("/v1/sandboxes/{id}/exec"),
                Some(json!({"command": ["/bin/true"], "key": profile})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{profile}");
        let husker = f.husker.lock().unwrap();
        assert_eq!(
            husker.submissions.last().unwrap()["timeout_secs"],
            expected,
            "{profile}"
        );
    }
}

#[tokio::test]
async fn a_renewal_survives_the_controller_step_it_raced() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box-renewed", "raced").await;
    // What a controller step read before the client renewed.
    let stale = f.controller.store.lease(&id).unwrap().unwrap();
    let first = stale.renew_by.unwrap();
    let renewed = Store::open(&f.state)
        .unwrap()
        .renew(&id, first - 1)
        .unwrap()
        .renew_by
        .unwrap();
    assert_eq!(renewed, first + 59);
    // The step finishes and writes back what it read.
    f.controller.store.save(&stale).unwrap();
    let stored = f.controller.store.lease(&id).unwrap().unwrap();
    assert_eq!(stored.renew_by, Some(renewed));
    // The end of the first window passes without ending the sandbox.
    assert!(f.controller.store.end_if_due(&id, first).unwrap().is_none());
    f.tick(first).await;
    let (_, shown) = f
        .call(
            Some(AGENTS),
            Method::GET,
            &format!("/v1/sandboxes/{id}"),
            None,
        )
        .await;
    assert_eq!(
        (&shown["state"], &shown["expires_at"]),
        (&json!("ready"), &json!(renewed))
    );
    // The renewed window still ends it.
    let ending = f
        .controller
        .store
        .end_if_due(&id, renewed)
        .unwrap()
        .unwrap();
    assert_eq!(
        (ending.phase.as_str(), ending.outcome.as_deref()),
        ("cleaning", Some("expired"))
    );
}

#[tokio::test]
async fn a_sandbox_whose_guest_was_replaced_ends_and_refuses_its_client() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "swapped").await;
    // Another guest now answers to the sandbox's name.
    for vm in f.husker.lock().unwrap().vms.values_mut() {
        vm["id"] = json!("generation-of-another-guest");
    }
    f.tick(chrono::Utc::now().timestamp()).await;
    let sandbox = format!("/v1/sandboxes/{id}");
    let (_, shown) = f.call(Some(AGENTS), Method::GET, &sandbox, None).await;
    assert_eq!(
        (&shown["state"], &shown["outcome"]),
        (&json!("ending"), &json!("sandbox_vm_replaced"))
    );
    assert_eq!(
        f.call(
            Some(AGENTS),
            Method::POST,
            &format!("{sandbox}/exec"),
            Some(json!({"command": ["/bin/true"]}))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "sandbox_not_ready"}))
    );
    // The guest is not this lease's to delete, so it stays for the operator.
    for _ in 0..3 {
        f.tick(chrono::Utc::now().timestamp()).await;
    }
    let husker = f.husker.lock().unwrap();
    assert_eq!(husker.vms.len(), 1);
    assert!(husker.submissions.is_empty());
}

/// Serve a stand-in for some other party on this machine and return its origin.
async fn serve(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (origin, task)
}

#[tokio::test]
async fn the_client_never_follows_a_redirect_with_its_request() {
    let seen = Arc::new(Mutex::new(0u32));
    let count = seen.clone();
    let (elsewhere, _target) = serve(Router::new().fallback(move || {
        *count.lock().unwrap() += 1;
        async { Json(json!({"bytes_written": 5})) }
    }))
    .await;
    let (api, _redirecting) = serve(Router::new().fallback(move |uri: Uri| {
        let location = format!("{elsewhere}{}", uri.path());
        async move {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(axum::http::header::LOCATION, location)],
            )
        }
    }))
    .await;
    let dir = tempfile::tempdir().unwrap();
    let local = dir.path().join("task.txt");
    std::fs::write(&local, "hello").unwrap();
    let target = format!("{}:/home/runner/task.txt", uuid::Uuid::new_v4());
    let (code, _, err) = sandbox(&api, AGENTS, &["cp", local.to_str().unwrap(), &target]).await;
    assert_eq!(
        (code, serde_json::from_str::<Value>(&err).unwrap()),
        (125, json!({"error": "unexpected_response", "status": 307}))
    );
    assert_eq!(*seen.lock().unwrap(), 0);
}

#[tokio::test]
async fn a_local_api_is_reached_directly_whatever_proxy_the_environment_names() {
    let f = fixture().await;
    let seen = Arc::new(Mutex::new(0u32));
    let count = seen.clone();
    let (proxy, _proxy) = serve(Router::new().fallback(move || {
        *count.lock().unwrap() += 1;
        async { StatusCode::BAD_GATEWAY }
    }))
    .await;
    let api = f.api.clone();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .args(["sandbox", "--api", &api, "ls"])
            .env("FLEET_API_TOKEN", AGENTS)
            .envs([
                ("HTTP_PROXY", &proxy),
                ("http_proxy", &proxy),
                ("ALL_PROXY", &proxy),
            ])
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap().trim()
        ),
        (Some(0), "[]"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(*seen.lock().unwrap(), 0);
}

#[test]
fn a_sandbox_command_that_cannot_be_set_up_fails_like_any_other() {
    let run = |args: &[&str], env: &[(&str, &str)]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .arg("sandbox")
            .args(args)
            .env_remove("FLEET_API_URL")
            .env_remove("FLEET_API_TOKEN")
            .envs(env.iter().copied())
            .output()
            .unwrap();
        assert!(output.stdout.is_empty());
        (
            output.status.code(),
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
        )
    };
    let token = ("FLEET_API_TOKEN", AGENTS);
    assert_eq!(
        run(&["ls"], &[token]),
        (Some(125), json!({"error": "api_url_missing"}))
    );
    assert_eq!(
        run(&["--api", "http://127.0.0.1:1", "ls"], &[]),
        (Some(125), json!({"error": "token_missing"}))
    );
    assert_eq!(
        run(
            &["ls"],
            &[
                ("FLEET_API_URL", "http://127.0.0.1:1"),
                ("FLEET_API_TOKEN", "")
            ]
        ),
        (Some(125), json!({"error": "token_missing"}))
    );
    assert_eq!(
        run(&["--api", "http://fleet.example.com", "ls"], &[token]),
        (Some(125), json!({"error": "api_url_invalid"}))
    );
    // Each of them is a documented error kind.
    let schema = client::schema();
    for kind in ["api_url_missing", "token_missing", "api_url_invalid"] {
        assert!(
            schema["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|error| error["kind"] == kind && error["exit_code"] == 125),
            "{kind}"
        );
    }
}

#[tokio::test]
async fn create_wait_gives_up_on_time_while_the_api_is_silent() {
    let (api, _silent) = serve(
        Router::new()
            .route(
                "/v1/sandboxes",
                axum::routing::post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(json!({"id": EXEC_ID, "state": "queued"})),
                    )
                }),
            )
            .fallback(|| async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                StatusCode::OK
            }),
    )
    .await;
    let started = std::time::Instant::now();
    let (code, out, err) = sandbox(
        &api,
        AGENTS,
        &["create", "agent-box", "--wait", "--wait-secs", "1"],
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(out.is_empty());
    assert_eq!(
        (code, serde_json::from_str::<Value>(&err).unwrap()),
        (125, json!({"error": "wait_timed_out"}))
    );
}

#[tokio::test]
async fn a_file_that_changes_while_it_is_copied_out_is_not_delivered() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "moving").await;
    let content: Vec<u8> = (0..(2 * 1024 * 1024 + 7)).map(|byte| byte as u8).collect();
    f.husker
        .lock()
        .unwrap()
        .files
        .insert("/home/runner/big".into(), content.clone());
    let dir = tempfile::tempdir().unwrap();
    let local = dir.path().join("big");
    let from = format!("{id}:/home/runner/big");
    for fault in ["grows", "stalls"] {
        f.husker.lock().unwrap().read_fault = Some(fault);
        let (code, out, err) =
            sandbox(&f.api, AGENTS, &["cp", &from, local.to_str().unwrap()]).await;
        assert!(out.is_empty(), "{fault}");
        assert_eq!(
            (code, serde_json::from_str::<Value>(&err).unwrap()),
            (125, json!({"error": "remote_file_changed"})),
            "{fault}"
        );
        // Neither the file nor a partial copy is left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "{fault}");
    }

    // A host that does not say how large the file is cannot be read in parts.
    f.husker.lock().unwrap().read_fault = Some("no_total");
    assert_eq!(
        f.call(
            Some(AGENTS),
            Method::POST,
            &format!("/v1/sandboxes/{id}/files/read"),
            Some(json!({"path": "/home/runner/big"}))
        )
        .await,
        (
            StatusCode::BAD_GATEWAY,
            json!({"error": "host_unavailable"})
        )
    );

    f.husker.lock().unwrap().read_fault = None;
    let (code, _, _) = sandbox(&f.api, AGENTS, &["cp", &from, local.to_str().unwrap()]).await;
    assert_eq!(code, 0);
    assert_eq!(std::fs::read(&local).unwrap(), content);
}

#[tokio::test]
async fn exec_says_when_the_host_kept_less_output_than_the_command_wrote() {
    let mut f = fixture().await;
    let id = f.ready(AGENTS, "agent-box", "loud").await;
    f.husker.lock().unwrap().truncated = true;
    let (code, out, err) = sandbox(
        &f.api,
        AGENTS,
        &["exec", &id, "--", "/bin/sh", "-c", "echo hello"],
    )
    .await;
    assert_eq!((code, out.as_slice()), (0, b"hello".as_slice()));
    assert_eq!(err, "hello{\"warning\":\"output_truncated\"}\n");
}

#[tokio::test]
async fn capability_discovery_is_scoped_and_create_enforces_requirements() {
    let f = fixture().await;
    let path = "/v1/capacity";
    assert_eq!(
        f.call(None, Method::GET, path, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, data) = f.call(Some(OTHER), Method::GET, path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(data.as_array().unwrap().len(), 1);
    assert_eq!(data[0]["profile"], "agent-box");
    assert_eq!(data[0]["availability"], "fits");
    assert!(!data.to_string().contains("linux-pilot"));
    assert!(!data.to_string().contains("rootfs"));
    let post = |body| f.call(Some(OTHER), Method::POST, "/v1/sandboxes", Some(body));
    for requirements in [json!({}), json!({"cpus":0}), json!({"bogus":true})] {
        assert_eq!(
            post(json!({"requirements":requirements,"key":"test"}))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    for requirements in [
        json!({"cpus":2}),
        json!({"architecture":"arm64"}),
        json!({"capabilities":["docker"]}),
    ] {
        assert_eq!(
            post(json!({"requirements":requirements,"key":"test"}))
                .await
                .1["error"],
            "no_matching_profile"
        );
    }
    let body =
        json!({"requirements":{"cpus":1,"memory_mib":512,"architecture":"x64"},"key":"test"});
    let (status, first) = post(body.clone()).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(first["profile"], "agent-box");
    f.controller.store.drain("linux-pilot", true).unwrap();
    assert_eq!(post(body).await.1["id"], first["id"]);
    assert_eq!(
        post(json!({"requirements":{"cpus":1},"key":"test"}))
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        post(json!({"requirements":{"cpus":1},"key":"another"}))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        f.call(Some(OTHER), Method::GET, path, None).await.1[0]["availability"],
        "queued"
    );
}

#[tokio::test]
async fn requirements_choose_approved_offline_images_through_cli_and_mcp() {
    let mut f = fixture().await;
    f.cfg.hosts[0].disk_mib = Some(8192);
    for p in &mut f.cfg.profiles {
        if p.sandbox && p.id != "agent-box" {
            p.capabilities = vec!["docker".into(), "rust".into()];
            if p.id == "agent-box-brief" {
                p.memory_mib = 1024;
                p.disk_mib = Some(4096);
            } else if p.id == "agent-box-renewed" {
                p.memory_mib = 2048;
            }
        }
    }
    f.cfg.validate().unwrap();
    std::fs::write(&f.config, toml::to_string(&f.cfg).unwrap()).unwrap();
    let (code, out, _) = sandbox(&f.api, AGENTS, &["capacity"]).await;
    assert_eq!(code, 0);
    let profiles: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(profiles.as_array().unwrap().len(), 5);
    assert!(
        profiles
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["network"] == "public")
    );
    let args = [
        "create",
        "--os",
        "linux",
        "--arch",
        "x64",
        "--disk",
        "4G",
        "--cpus",
        "1",
        "--capability",
        "rust",
        "--capability",
        "docker",
        "--key",
        "cli",
    ];
    let (code, out, err) = sandbox(&f.api, AGENTS, &args).await;
    assert_eq!(code, 0, "{err}");
    let created: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(created["profile"], "agent-box-brief");
    let (code, _, err) = sandbox(&f.api, OTHER, &args).await;
    assert_eq!(code, 125);
    assert!(err.contains("no_matching_profile"));
    let (code, out, err) = sandbox(
        &f.api,
        AGENTS,
        &["create", "--memory", "2G", "--key", "large"],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap()["profile"],
        "agent-box-renewed"
    );
    for invalid in [
        vec!["create"],
        vec!["create", "--disk", "0"],
        vec!["create", "--disk", "4294967295G"],
        vec!["run", "agent-box", "--disk", "2G", "--", "/bin/true"],
        vec!["create", "agent-box", "--cpus", "1"],
        vec!["create", "--memory", "4294967295G"],
    ] {
        assert!(Line::try_parse_from(["sandbox"].into_iter().chain(invalid)).is_err());
    }
    let client = client::Client::new(&f.api, AGENTS.to_owned()).unwrap();
    for (name, arguments) in [
        ("sandbox_capacity", json!({})),
        (
            "sandbox_create",
            json!({"requirements":{"os":"linux","architecture":"x64","cpus":1,"disk_mib":4096,"capabilities":["docker","rust"]},"key":"cli","wait":false}),
        ),
    ] {
        let result=husker_fleet::mcp::handle_request(&client,&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}})).await.unwrap();
        assert_eq!(result["result"]["isError"], false, "{result}");
        let data: Value =
            serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        if name == "sandbox_capacity" {
            assert_eq!(data, profiles);
        } else {
            assert_eq!(data["id"], created["id"]);
        }
    }
}

#[test]
fn capability_declarations_are_unique_bounded_and_sandbox_only() {
    let mut cfg = inventory("http://127.0.0.1:17777");
    cfg.profiles[0].capabilities = vec!["docker".into()];
    assert!(cfg.validate().is_err());
    cfg.profiles[0].capabilities.clear();
    for invalid in [
        vec!["rust".to_owned(), "rust".to_owned()],
        vec!["".into()],
        (0..33).map(|n| format!("feature-{n}")).collect(),
    ] {
        cfg.profiles[1].capabilities = invalid;
        assert!(cfg.validate().is_err());
    }
    cfg.profiles[1].capabilities = vec!["rust".into()];
    cfg.validate().unwrap();
    let mut drifted = cfg.profiles[1].clone();
    drifted.capabilities.clear();
    assert!(!cfg.profiles[1].guest_spec_matches(&drifted));
}

#[tokio::test]
async fn legacy_filtered_leases_recover_after_a_verified_observation() {
    let mut f = fixture().await;
    f.husker.lock().unwrap().unavailable_once = true;
    let id = f.ready(AGENTS, "agent-box-online", "upgrade").await;
    let mut lease = f.controller.store.lease(&id).unwrap().unwrap();
    let deadline = lease.deadline;
    lease.egress = None;
    rewrite(&f.state, &lease);
    let now = chrono::Utc::now().timestamp();
    assert!(!f.controller.store.lease(&id).unwrap().unwrap().usable(now));
    f.tick(now).await;
    let lease = f.controller.store.lease(&id).unwrap().unwrap();
    assert!(lease.usable(now));
    assert_eq!(lease.deadline, deadline);
}

#[tokio::test]
async fn filtered_readiness_requires_worker_confirmation() {
    for unavailable in [true, false] {
        let mut f = fixture().await;
        {
            let mut worker = f.husker.lock().unwrap();
            worker.without_egress_confirmation = unavailable;
            worker.wrong_port = !unavailable;
        }
        let (_, created) = f.create(AGENTS, "agent-box-online", "check").await;
        for _ in 0..6 {
            f.tick(chrono::Utc::now().timestamp()).await;
        }
        let lease = f
            .controller
            .store
            .lease(created["id"].as_str().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(lease.failure.as_deref(), Some("egress_unverified"));
        assert!(!lease.usable(chrono::Utc::now().timestamp()));
    }
}

#[tokio::test]
async fn filtered_warm_claim_rechecks_pins_and_counts_only_client_packets() {
    for changed in [false, true] {
        let mut f = fixture().await;
        f.cfg.profiles[2].warm_pool = 1;
        std::fs::write(&f.config, toml::to_string(&f.cfg).unwrap()).unwrap();
        for _ in 0..7 {
            f.tick(chrono::Utc::now().timestamp()).await;
        }
        {
            let mut worker = f.husker.lock().unwrap();
            worker.denied_packets = 20;
            worker.wrong_pin = changed;
        }
        let (status, created) = f.create(AGENTS, "agent-box-online", "warm").await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["state"], "starting", "{created}");
        let id = created["id"].as_str().unwrap();
        let client = client::Client::new(&f.api, AGENTS.into()).unwrap();
        assert!(client.explain(id).await.is_err());
        f.tick(chrono::Utc::now().timestamp()).await;
        if changed {
            assert_eq!(
                client.show_sandbox(id).await.unwrap()["failure"],
                "egress_unverified"
            );
            continue;
        }
        assert_eq!(client.explain(id).await.unwrap()["denied_packets"], 0);
        f.husker.lock().unwrap().denied_packets = 29;
        let (status, out, _) = sandbox(&f.api, AGENTS, &["explain", id]).await;
        assert_eq!(status, 0);
        let report: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(report["denied_packets"], 9);
        assert_eq!(report["enforcement"], "pinned_ipv4_tcp_443");
        assert_eq!(report["rules"][0]["host"], "api.example.com");
        let denied = client::Client::new(&f.api, OTHER.into()).unwrap();
        assert_eq!(denied.explain(id).await.unwrap_err().status, Some(404));
        f.husker.lock().unwrap().counter_reset = true;
        assert!(client.explain(id).await.unwrap()["denied_packets"].is_null());
        f.husker.lock().unwrap().without_egress_confirmation = true;
        assert!(client.explain(id).await.is_err());
    }
}

#[tokio::test]
async fn offline_package_fetch_checks_authorization_digest_and_revocation() {
    let mut f = fixture().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mirror = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/package",
            axum::routing::get(|headers: HeaderMap| async move {
                assert!(!headers.contains_key("authorization"));
                "hello"
            }),
        )
        .route(
            "/large",
            axum::routing::get(|| async { vec![b'z'; 1024 * 1024 + 1] }),
        )
        .route(
            "/redirect",
            axum::routing::get(|| async { axum::response::Redirect::temporary("/package") }),
        );
    f.tasks.push(tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    }));
    let package = husker_fleet::config::Package {
        url: format!("{mirror}/package"),
        sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into(),
        token_env: None,
    };
    let grant = &mut f.cfg.profiles[1].packages;
    grant.insert("sample".into(), package.clone());
    grant.insert(
        "large".into(),
        husker_fleet::config::Package {
            url: format!("{mirror}/large"),
            sha256: "30e6be021fa7a25926b73623f17fa762cd9a30531b90a917a742b1a22e0d6777".into(),
            token_env: None,
        },
    );
    grant.insert(
        "bad".into(),
        husker_fleet::config::Package {
            sha256: "0".repeat(64),
            ..package.clone()
        },
    );
    grant.insert(
        "redirect".into(),
        husker_fleet::config::Package {
            url: format!("{mirror}/redirect"),
            ..package
        },
    );
    std::fs::write(&f.config, toml::to_string(&f.cfg).unwrap()).unwrap();
    let id = f.ready(AGENTS, "agent-box", "package").await;
    let client = client::Client::new(&f.api, AGENTS.into()).unwrap();
    let capacity = client.capacity().await.unwrap();
    assert!(!capacity.to_string().contains(&mirror));
    assert!(capacity.to_string().contains("sample"));
    assert_eq!(client.explain(&id).await.unwrap()["enforcement"], "offline");
    let path = "/tmp/archive.whl";
    for (name, code) in [
        ("unknown", "package_not_allowed"),
        ("bad", "package_digest_mismatch"),
        ("redirect", "package_unavailable"),
    ] {
        assert_eq!(
            client
                .fetch_package(&id, name, path)
                .await
                .unwrap_err()
                .code,
            code
        );
    }
    assert!(f.husker.lock().unwrap().writes.is_empty());
    let (rc, output, err) = sandbox(&f.api, AGENTS, &["fetch", &id, "sample", path]).await;
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap()["bytes_written"],
        5
    );
    assert_eq!(f.husker.lock().unwrap().files[path], b"hello");
    let repo = "/tmp/project";
    let (rc, output, err) = sandbox(&f.api, AGENTS, &["clone", &id, "sample", repo]).await;
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap()["path"],
        repo
    );
    assert!(
        f.husker
            .lock()
            .unwrap()
            .files
            .contains_key("/tmp/project/.git/HEAD")
    );
    f.husker.lock().unwrap().refuse_append = true;
    assert!(client.fetch_package(&id, "large", path).await.is_err());
    assert_eq!(f.husker.lock().unwrap().files[path], b"hello");
    f.husker.lock().unwrap().refuse_append = false;
    client.fetch_package(&id, "large", path).await.unwrap();
    assert_eq!(
        f.husker.lock().unwrap().files[path],
        vec![b'z'; 1024 * 1024 + 1]
    );
    assert_eq!(f.husker.lock().unwrap().creates[0]["network"], "none");
    for (name, args) in [
        ("sandbox_explain", json!({"id":id})),
        (
            "sandbox_clone",
            json!({"id":id,"package":"sample","path":"/tmp/second"}),
        ),
        (
            "sandbox_fetch",
            json!({"id":id,"package":"sample","path":path}),
        ),
    ] {
        let result=husker_fleet::mcp::handle_request(&client,&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})).await.unwrap();
        assert_eq!(result["result"]["isError"], false, "{result}");
    }
    let audit = serde_json::to_string(&*f.audit.lock().unwrap()).unwrap();
    assert!(!audit.contains(&mirror));
    assert!(audit.contains("package_fetch"));
    assert!(audit.contains("repository_clone"));
    f.cfg.profiles[1].packages.clear();
    std::fs::write(&f.config, toml::to_string(&f.cfg).unwrap()).unwrap();
    assert_eq!(
        client
            .fetch_package(&id, "sample", path)
            .await
            .unwrap_err()
            .code,
        "package_not_allowed"
    );
}

#[test]
fn packages_require_named_sandbox_grants_and_protected_credentials() {
    let mut cfg = inventory("http://127.0.0.1:17777");
    let mut spec = husker_fleet::config::Package {
        url: "https://mirror.example.test/archive".into(),
        sha256: "a".repeat(64),
        token_env: Some("PACKAGE_TOKEN".into()),
    };
    cfg.profiles[1]
        .packages
        .insert("archive".into(), spec.clone());
    cfg.validate().unwrap();
    for invalid in [
        "http://127.0.0.1/archive",
        "http://mirror.example.test/archive",
        "https://user@mirror.example.test/archive",
        "https://mirror.example.test/archive?key=value",
        "file:///archive",
    ] {
        spec.url = invalid.into();
        cfg.profiles[1]
            .packages
            .insert("archive".into(), spec.clone());
        assert!(cfg.validate().is_err(), "{invalid}");
    }
}

#[tokio::test]
async fn run_paces_each_push_and_pull_chunk() {
    let mut f = fixture().await;
    let api = f.api.clone();
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("input");
    let dst = dir.path().join("output");
    let content = vec![42; 1_048_577];
    std::fs::write(&src, &content).unwrap();
    let push = format!("{}:/home/runner/input", src.display());
    let pull = format!("/home/runner/input:{}", dst.display());
    let run = tokio::spawn(async move {
        sandbox(
            &api,
            AGENTS,
            &[
                "run",
                "agent-box",
                "--transfer-delay-ms",
                "200",
                "--push",
                &push,
                "--pull",
                &pull,
                "--",
                "/bin/true",
            ],
        )
        .await
    });
    while !run.is_finished() {
        f.tick(chrono::Utc::now().timestamp()).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (code, _, err) = run.await.unwrap();
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(dst).unwrap(), content);
    let husker = f.husker.lock().unwrap();
    assert_eq!(husker.transfers.len(), 4);
    for pair in husker.transfers.windows(2) {
        assert!(pair[1].duration_since(pair[0]) >= Duration::from_millis(200));
    }
}
