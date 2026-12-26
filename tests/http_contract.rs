#![allow(clippy::unwrap_used)]
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use husker_fleet::{
    config::Config,
    controller::Controller,
    ports::{Backend, HttpBackend},
    store::Store,
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

const DIRECT_COMMAND: &str = "printf 'out\\n'; printf 'err\\n' >&2; exit 7";

#[derive(Default)]
struct Remote {
    vm: Option<Value>,
    runner: Option<Value>,
    session: Option<Value>,
    complete: bool,
    runner_exit_code: i32,
    create_status: Option<StatusCode>,
    create_error: Option<Value>,
    repo_status: Option<StatusCode>,
    jit_status: Option<StatusCode>,
    private: Option<bool>,
    vm_route_broken: bool,
    legacy_api: bool,
    degraded: bool,
    offline: bool,
    macos: bool,
    windows: bool,
    qemu: bool,
    direct: bool,
    direct_submissions: usize,
    direct_events_unavailable: bool,
    filtered_egress: Option<Value>,
    public_egress_deny: Option<Value>,
    omit_public_egress_confirmation: bool,
    preflight_exit: i32,
    not_ready: bool,
    readiness_unavailable: bool,
    requests: Vec<(Method, String, Value)>,
}

async fn dispatch(
    State(state): State<Arc<Mutex<Remote>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Option<Json<Value>>,
) -> Response {
    assert_eq!(headers["authorization"], "Bearer fake-credential");
    assert_eq!(
        headers["user-agent"],
        concat!("husker-fleet/", env!("CARGO_PKG_VERSION"))
    );
    let body = body.map(|b| b.0).unwrap_or(Value::Null);
    let mut s = state.lock().unwrap();
    let path = uri.path();
    s.requests
        .push((method.clone(), uri.to_string(), body.clone()));
    if s.offline && path.starts_with("/v1/") {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if path == "/v1/health" && method == Method::GET {
        return Json(
            json!({"capabilities":{"snapshot":true,"fork":false,"internal":"do-not-echo"},"status": if s.degraded {"degraded"} else {"ok"}, "backend": if s.windows { "hyper_v" } else if s.macos { "apple_vz" } else { "firecracker" }}),
        )
        .into_response();
    }
    if path == "/api-docs/openapi.json" && method == Method::GET {
        if s.legacy_api {
            return Json(json!({"paths": {}, "components": {"schemas": {}}})).into_response();
        }
        return Json(json!({
            "info": {"version": "1.4.0"},
            "paths": {"/v1/vms": {"post": {}}, "/v1/vms/{name}/session-submissions": {"post": {}}, "/v1/vms/{name}/ready": {"get": {}}},
            "components": {"schemas": {
                "CreateVmApiRequest": {"allOf": [{"$ref": "#/components/schemas/CreateVmRequest"}, {"properties": {"expires_after_secs": {}, "owner": {}}}]},
                "CreateVmRequest": {"properties": {"name": {}}}
            }}
        })).into_response();
    }
    if path == "/v1/vms" && method == Method::POST {
        s.direct = body["rootfs_path"] == "/images/direct.ext4";
        if let Some(status) = s.create_status {
            return (
                status,
                Json(
                    s.create_error
                        .clone()
                        .unwrap_or_else(|| json!({"secret": "never log error bodies"})),
                ),
            )
                .into_response();
        }
        if s.direct {
            assert_eq!(body["network"], "none");
            assert!(s.vm.is_none(), "must not double allocate the worker");
        } else if let Some(deny) = &s.public_egress_deny {
            assert_eq!(body["network"], "public");
            assert_eq!(&body["public_egress_deny"], deny);
            assert!(body.get("egress").is_none());
        } else if let Some(egress) = &s.filtered_egress {
            assert_eq!(body["network"], "filtered");
            assert_eq!(&body["egress"], egress);
        } else {
            assert_eq!(body["network"], "nat");
            assert!(body.get("egress").is_none());
        }
        if s.windows {
            assert_eq!(body["windows_image"], "fleet-windows-v1");
            for key in [
                "vmm",
                "rootfs_path",
                "kernel_path",
                "initrd_path",
                "macos_image",
            ] {
                assert!(body.get(key).is_none());
            }
        } else if s.macos {
            assert!(body.get("vmm").is_none());
            assert_eq!(body["macos_image"], "fleet-macos-v1");
            for key in ["rootfs_path", "kernel_path", "initrd_path"] {
                assert!(body.get(key).is_none());
            }
        } else {
            assert_eq!(body["vmm"], if s.qemu { "qemu" } else { "firecracker" });
            assert!(body.get("macos_image").is_none());
        }
        assert!(body.get("userdata").is_none());
        assert!(body.get("env").is_none());
        let expiry = chrono::Utc::now()
            + chrono::Duration::seconds(body["expires_after_secs"].as_i64().unwrap());
        let mut vm = json!({"id": "host-vm-generation", "name": body["name"], "owner": body["owner"], "expires_at": expiry.to_rfc3339(), "state": "running"});
        if let Some(deny) = &s.public_egress_deny
            && !s.omit_public_egress_confirmation
        {
            vm["public_egress_deny"] = deny.clone();
        }
        s.vm = Some(vm.clone());
        s.session = None;
        return (StatusCode::CREATED, Json(vm)).into_response();
    }
    if path == "/v1/vms" && method == Method::GET {
        return Json(json!(s.vm.clone().into_iter().collect::<Vec<_>>())).into_response();
    }
    if path == "/repos/example/pilot" && method == Method::GET {
        if let Some(status) = s.repo_status {
            return status.into_response();
        }
        return Json(json!({"private": s.private.unwrap_or(true)})).into_response();
    }
    if path.ends_with("/generate-jitconfig") && method == Method::POST {
        assert_eq!(headers["x-github-api-version"], "2022-11-28");
        assert_eq!(body["runner_group_id"], 1);
        assert_eq!(body["work_folder"], "_work");
        assert_eq!(
            body["labels"],
            json!([if s.windows {
                "fleet-windows-x64"
            } else if s.macos {
                "fleet-macos-arm64"
            } else {
                "fleet-pilot-linux"
            }])
        );
        let runner = json!({"id": 765, "name": body["name"]});
        s.runner = Some(runner.clone());
        if let Some(status) = s.jit_status {
            return status.into_response();
        }
        return (
            StatusCode::CREATED,
            Json(json!({"runner": runner, "encoded_jit_config": "short-lived-JIT-secret"})),
        )
            .into_response();
    }
    if path.ends_with("/ready") && method == Method::GET {
        if s.readiness_unavailable {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        return Json(json!({"ready": !s.not_ready})).into_response();
    }
    if path.ends_with("/exec") {
        assert_eq!(
            body["command"],
            if s.windows {
                "fleet-windows-preflight"
            } else {
                "/bin/sh"
            }
        );
        assert_eq!(body["env"]["FLEET_USER"], "runner");
        assert_eq!(
            body["env"]["FLEET_OS"],
            if s.windows {
                "Windows"
            } else if s.macos {
                "Darwin"
            } else {
                "Linux"
            }
        );
        assert_eq!(
            body["env"]["FLEET_ARCH"],
            if s.windows {
                "AMD64"
            } else if s.macos {
                "arm64"
            } else {
                "x86_64"
            }
        );
        if s.windows {
            assert_eq!(body["args"], json!([]));
        } else {
            assert!(body["args"][2].as_str().unwrap().contains("uname -m"));
        }
        return Json(json!({"exit_code": s.preflight_exit, "stdout": "", "stderr": ""}))
            .into_response();
    }
    if path.ends_with("/session-submissions") {
        if s.direct {
            assert_eq!(body["command"], "/usr/sbin/runuser");
            assert_eq!(
                body["args"],
                json!(["-u", "runner", "--", "/bin/sh", "-c", DIRECT_COMMAND])
            );
            assert!(body.get("env").is_none());
            let session = json!({"id": "27a9d7ee-6b9b-428a-8802-c21181c53f26", "state": "running", "exit_code": null});
            s.session.get_or_insert(session);
            s.direct_submissions += 1;
            return StatusCode::GATEWAY_TIMEOUT.into_response();
        }
        assert_eq!(
            body["command"],
            if s.windows {
                "fleet-windows-runner"
            } else if s.macos {
                "/usr/bin/sudo"
            } else {
                "/usr/sbin/runuser"
            }
        );
        if s.windows {
            assert_eq!(body["args"], json!([]));
        } else if s.macos {
            assert_eq!(body["args"][0], "-n");
            assert_eq!(body["args"][1], "-H");
            assert_eq!(
                body["args"][2],
                "--preserve-env=ACTIONS_RUNNER_INPUT_JITCONFIG"
            );
            assert_eq!(body["args"][4], "runner");
        } else {
            assert_eq!(body["args"][1], "runner");
        }
        assert_eq!(
            body["env"]["ACTIONS_RUNNER_INPUT_JITCONFIG"],
            "short-lived-JIT-secret"
        );
        assert!(!body["args"].to_string().contains("short-lived-JIT-secret"));
        assert!(body["idempotency_key"].as_str().is_some());
        let session = json!({"id": "27a9d7ee-6b9b-428a-8802-c21181c53f26", "state": "running", "exit_code": null});
        s.session = Some(session.clone());
        return (StatusCode::CREATED, Json(session)).into_response();
    }
    if path.ends_with("/sessions") && method == Method::GET && s.direct {
        return Json(s.session.clone().into_iter().collect::<Vec<_>>()).into_response();
    }
    if path.contains("/sessions/") && method == Method::GET {
        if s.vm.as_ref().is_some_and(|vm| vm["state"] == "stopped") {
            return StatusCode::CONFLICT.into_response();
        }
        let mut session = s.session.clone().unwrap();
        if s.complete {
            session["state"] = json!("completed");
            session["exit_code"] = json!(if s.direct { 7 } else { s.runner_exit_code });
        }
        if s.direct && path.ends_with("/events") {
            if s.direct_events_unavailable {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            session["output_truncated"] = json!(false);
            let (sequence, stream, data, has_more) = match uri.query() {
                Some("after=0") => (1, "stdout", "b3V0Cg==", true),
                Some("after=1") => (2, "stderr", "ZXJyCg==", false),
                _ => panic!("incorrect log cursor"),
            };
            return Json(json!({
                "session": session,
                "events": [{"sequence": sequence, "stream": stream, "data": data}],
                "next_cursor": sequence,
                "has_more": has_more
            }))
            .into_response();
        }
        return Json(session).into_response();
    }
    if path.starts_with("/v1/vms/") {
        if method == Method::GET {
            if s.vm_route_broken {
                return StatusCode::NOT_FOUND.into_response();
            }
            return match &s.vm {
                Some(vm) => Json(vm.clone()).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            };
        }
        if method == Method::DELETE {
            s.vm = None;
            return StatusCode::NO_CONTENT.into_response();
        }
    }
    if path.ends_with("/actions/runners") && method == Method::GET {
        let mut runners = vec![json!({"id": 999, "name": "unrelated-existing-runner"})];
        if let Some(r) = &s.runner {
            runners.push(r.clone());
        }
        return Json(json!({"total_count": runners.len(), "runners": runners})).into_response();
    }
    if path.ends_with("/actions/runners/765") && method == Method::DELETE {
        assert!(
            s.vm.is_none(),
            "destroy and confirm VM absence before deleting registration"
        );
        s.runner = None;
        return StatusCode::NO_CONTENT.into_response();
    }
    if path.ends_with("/actions/runners/765") && method == Method::GET {
        return match &s.runner {
            Some(runner) => Json(runner.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    panic!("unexpected request {method} {path}");
}

#[tokio::test]
async fn real_http_adapters_complete_a_single_use_lifecycle_against_local_protocol_servers() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let remote = Arc::new(Mutex::new(Remote::default()));
    let app = Router::new().fallback(dispatch).with_state(remote.clone());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let mut config: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    config.hosts[0].url = origin.clone();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let mut store = Store::init(&path).unwrap();
    store.enqueue(&config.profiles[0], "http-smoke").unwrap();
    let backend =
        HttpBackend::with_secret_source(&origin, |_| Ok("fake-credential".into())).unwrap();
    let mut controller = Controller { store, backend };
    for _ in 0..4 {
        controller
            .tick(&config, chrono::Utc::now().timestamp())
            .await
            .unwrap();
    }
    assert_eq!(controller.store.all().unwrap()[0].phase, "running");
    assert!(
        remote
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|(method, path, body)| *method == Method::POST
                && path == "/v1/vms"
                && body["initrd_path"] == config.profiles[0].initrd.as_deref().unwrap())
    );
    remote.lock().unwrap().complete = true;
    for _ in 0..2 {
        controller
            .tick(&config, chrono::Utc::now().timestamp())
            .await
            .unwrap();
    }
    assert_eq!(controller.store.all().unwrap()[0].phase, "finished");
    drop(controller);
    for entry in std::fs::read_dir(&path).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(
            !bytes
                .windows(b"short-lived-JIT-secret".len())
                .any(|w| w == b"short-lived-JIT-secret")
        );
        assert!(
            !bytes
                .windows(b"fake-credential".len())
                .any(|w| w == b"fake-credential")
        );
    }
    assert!(
        remote
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(_, path, _)| !path.contains("/actions/runners/999"))
    );
    server.abort();
    let _ = server.await;
}

async fn fixture() -> (
    Config,
    Controller<HttpBackend>,
    Arc<Mutex<Remote>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let remote = Arc::new(Mutex::new(Remote::default()));
    let app = Router::new().fallback(dispatch).with_state(remote.clone());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let mut cfg: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    cfg.hosts[0].url = origin.clone();
    let mut store = Store::memory().unwrap();
    store.enqueue(&cfg.profiles[0], "http-test").unwrap();
    let backend =
        HttpBackend::with_secret_source(&origin, |_| Ok("fake-credential".into())).unwrap();
    (cfg, Controller { store, backend }, remote, server)
}

#[tokio::test]
async fn direct_job_and_ci_share_a_slot_and_direct_result_survives_restart() {
    let (mut cfg, mut controller, remote, server) = fixture().await;
    let mut profile = cfg.profiles[0].clone();
    profile.id = "direct-inventory".into();
    profile.direct = true;
    profile.repository.clear();
    profile.github_token_env.clear();
    profile.labels.clear();
    profile.rootfs = "/images/direct.ext4".into();
    cfg.hosts[0].slots = 1;
    cfg.profiles.push(profile);
    cfg.validate().unwrap();
    let mut invalid = cfg.clone();
    invalid.profiles[1].runner_user = "root".into();
    assert!(invalid.validate().is_err());

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let inventory = dir.path().join("fleet.toml");
    std::fs::write(&inventory, toml::to_string(&cfg).unwrap()).unwrap();
    controller.store = Store::init(&state).unwrap();
    let cli = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .arg("--config")
            .arg(&inventory)
            .arg("--state")
            .arg(&state)
            .args(args)
            .output()
            .unwrap()
    };
    let args = [
        "submit",
        "direct-inventory",
        "--key",
        "inventory-run",
        "--",
        "/bin/sh",
        "-c",
        DIRECT_COMMAND,
    ];
    let submit = cli(&args);
    assert!(
        submit.status.success(),
        "{}",
        String::from_utf8_lossy(&submit.stderr)
    );
    let receipt: Value = serde_json::from_slice(&submit.stdout).unwrap();
    let id = receipt["id"].as_str().unwrap();
    let duplicate = cli(&args);
    assert!(duplicate.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&duplicate.stdout).unwrap()["id"],
        id
    );
    let mut changed = args;
    changed[7] = "different input";
    assert!(!cli(&changed).status.success());
    assert!(
        !cli(&["enqueue", "direct-inventory", "--key", "wrong"])
            .status
            .success()
    );
    assert!(!cli(&["job-result", id]).status.success());
    controller
        .store
        .enqueue(&cfg.profiles[0], "ci-while-job-runs")
        .unwrap();

    let now = chrono::Utc::now().timestamp();
    for tick in 0..4 {
        controller.tick(&cfg, now + tick).await.unwrap();
    }
    let leases = controller.store.all().unwrap();
    assert_eq!(leases[0].phase, "starting");
    assert_eq!(leases[1].phase, "queued");
    assert_eq!(remote.lock().unwrap().direct_submissions, 1);
    drop(controller.store);
    controller.store = Store::open(&state).unwrap();
    controller.tick(&cfg, now + 4).await.unwrap();
    assert_eq!(controller.store.all().unwrap()[0].phase, "starting");
    let accepted_session = remote.lock().unwrap().session.take();
    controller.tick(&cfg, now + 20).await.unwrap();
    let waiting = &controller.store.all().unwrap()[0];
    assert_eq!(waiting.phase, "starting");
    assert_eq!(waiting.issue.as_deref(), Some("job_session_not_observed"));
    assert_eq!(remote.lock().unwrap().direct_submissions, 2);
    remote.lock().unwrap().session = accepted_session;
    controller.tick(&cfg, now + 21).await.unwrap();
    assert_eq!(controller.store.all().unwrap()[0].phase, "running");

    {
        let mut remote = remote.lock().unwrap();
        remote.complete = true;
        remote.direct_events_unavailable = true;
    }
    controller.tick(&cfg, now + 22).await.unwrap();
    let summary = cli(&["job-result", id]);
    assert!(summary.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&summary.stdout).unwrap(),
        json!({"state": "completed", "exit_code": 7, "output_truncated": null, "events": []})
    );
    assert_eq!(controller.store.all().unwrap()[0].phase, "running");
    drop(controller.store);
    controller.store = Store::open(&state).unwrap();
    remote.lock().unwrap().direct_events_unavailable = false;
    controller.tick(&cfg, now + 23).await.unwrap();
    let result = cli(&["job-result", id]);
    assert!(result.status.success());
    let result: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        result,
        json!({
            "state": "completed", "exit_code": 7, "output_truncated": false,
            "events": [
                {"sequence": 1, "stream": "stdout", "data": "b3V0Cg=="},
                {"sequence": 2, "stream": "stderr", "data": "ZXJyCg=="}
            ]
        })
    );
    let leases = controller.store.all().unwrap();
    assert_eq!(leases[0].phase, "cleaning");
    assert_eq!(leases[0].outcome.as_deref(), Some("job_failed"));
    assert_eq!(leases[1].phase, "queued");
    drop(controller.store);
    controller.store = Store::open(&state).unwrap();
    controller.tick(&cfg, now + 24).await.unwrap();
    assert_eq!(controller.store.all().unwrap()[0].phase, "finished");
    assert_eq!(controller.store.all().unwrap()[1].phase, "reserved");
    for tick in 25..29 {
        controller.tick(&cfg, now + tick).await.unwrap();
    }
    let ci = &controller.store.all().unwrap()[1];
    assert_eq!(ci.phase, "finished");
    assert_eq!(ci.outcome.as_deref(), Some("runner_exited"));
    let remote = remote.lock().unwrap();
    assert!(remote.vm.is_none() && remote.runner.is_none());
    let requests = &remote.requests;
    let direct_cleanup = requests
        .iter()
        .position(|(method, _, _)| *method == Method::DELETE)
        .unwrap();
    let ci_registration = requests
        .iter()
        .position(|(_, path, _)| path.ends_with("/generate-jitconfig"))
        .unwrap();
    assert!(direct_cleanup < ci_registration);
    let direct_requests = &requests[..=direct_cleanup];
    assert!(
        !direct_requests
            .iter()
            .any(|(_, path, _)| path.starts_with("/repos/"))
    );
    let starts: Vec<_> = direct_requests
        .iter()
        .filter(|(_, path, _)| path.ends_with("/session-submissions"))
        .collect();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0], starts[1]);
    assert_eq!(starts[0].2["idempotency_key"], id);
    let lifetime = u64::from(cfg.profiles[1].lifetime_secs);
    assert!(starts[0].2["timeout_secs"].as_u64().unwrap() < lifetime - lifetime / 4 - 15);
    assert_eq!(
        direct_requests
            .iter()
            .filter(|(method, path, _)| *method == Method::POST && path == "/v1/vms")
            .count(),
        1
    );
    server.abort();
}

#[tokio::test]
async fn gitea_vm_creation_filters_the_origin_and_configured_https_destinations() {
    let (cfg, mut controller, remote, server) = fixture().await;
    let mut gitea: Config =
        toml::from_str(include_str!("../deploy/fleet.gitea.example.toml")).unwrap();
    gitea.hosts[0].url = cfg.hosts[0].url.clone();
    gitea.profiles[0].gitea.as_mut().unwrap().origin = "https://gitea.example.com:8443".into();
    gitea.validate().unwrap();
    remote.lock().unwrap().filtered_egress = Some(json!([
        {"host":"gitea.example.com", "port":8443, "protocol":"tcp"},
        {"host":"registry-1.docker.io", "port":443, "protocol":"tcp"},
        {"host":"auth.docker.io", "port":443, "protocol":"tcp"}
    ]));
    let mut lease = controller
        .store
        .enqueue(&gitea.profiles[0], "gitea-egress")
        .unwrap();
    lease.deadline = Some(chrono::Utc::now().timestamp() + 1_800);
    lease.host = Some(gitea.hosts[0].clone());
    controller.backend.create_vm(&lease).await.unwrap();
    server.abort();
}

#[tokio::test]
async fn isolated_delivery_only_registers_after_successful_vm_creation() {
    for (reject, omit_confirmation) in [(false, false), (true, false), (false, true)] {
        let (mut cfg, mut controller, remote, server) = fixture().await;
        let temporary = tempfile::tempdir().unwrap();
        controller.store = Store::init(&temporary.path().join("state")).unwrap();
        cfg.profiles[0].public_egress_deny = Some(vec!["203.0.113.42".parse().unwrap()]);
        cfg.validate().unwrap();
        {
            let mut remote = remote.lock().unwrap();
            remote.public_egress_deny = Some(json!(["203.0.113.42"]));
            remote.omit_public_egress_confirmation = omit_confirmation;
            if reject {
                remote.create_status = Some(StatusCode::UNPROCESSABLE_ENTITY);
            }
        }
        let now = chrono::Utc::now().timestamp();
        controller
            .store
            .enqueue(&cfg.profiles[0], "delivery")
            .unwrap();
        for _ in 0..4 {
            controller.tick(&cfg, now).await.unwrap();
        }
        let requests = remote.lock().unwrap().requests.clone();
        let create = requests
            .iter()
            .position(|(method, path, _)| *method == Method::POST && path == "/v1/vms")
            .unwrap();
        assert_eq!(requests[create].2["network"], "public");
        assert_eq!(
            requests[create].2["public_egress_deny"],
            json!(["203.0.113.42"])
        );
        let jit = requests
            .iter()
            .position(|(_, path, _)| path.ends_with("/generate-jitconfig"));
        if !reject && !omit_confirmation {
            assert!(jit.is_some_and(|position| position > create));
        } else {
            assert!(jit.is_none());
            assert!(controller.store.all().unwrap()[0].terminal());
        }
        server.abort();
    }
}

#[tokio::test]
async fn worker_outage_places_new_work_elsewhere_and_restart_preserves_cleanup_ownership() {
    let (mut cfg, mut c, first, server_a) = fixture().await;
    let (other_cfg, _, second, server_b) = fixture().await;
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    c.store = Store::init(&state).unwrap();
    c.store.enqueue(&cfg.profiles[0], "first").unwrap();
    for _ in 0..3 {
        c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    }
    let first_lease = c.store.all().unwrap()[0].clone();
    assert_eq!(first_lease.phase, "running");
    let mut host_b = other_cfg.hosts[0].clone();
    host_b.id = "secondary".into();
    cfg.hosts.push(host_b);
    cfg.profiles[0].hosts.push("secondary".into());
    first.lock().unwrap().offline = true;
    c.store.enqueue(&cfg.profiles[0], "second").unwrap();
    c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    let rows = c.store.all().unwrap();
    assert_eq!(rows[0].phase, "running");
    assert_eq!(rows[0].host.as_ref().unwrap().id, cfg.hosts[0].id);
    assert_eq!(rows[0].issue.as_deref(), Some("observation_unavailable"));
    assert_eq!(rows[1].host.as_ref().unwrap().id, "secondary");
    assert_eq!(rows[1].phase, "reserved");
    c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    assert_eq!(c.store.all().unwrap()[1].phase, "booted");
    // Restart while the first worker is still unavailable. Never recreate or
    // migrate its running job; cancel both and clean the reachable worker first.
    let backend = c.backend.clone();
    drop(c);
    let mut c = Controller {
        store: Store::open(&state).unwrap(),
        backend,
    };
    for row in c.store.all().unwrap() {
        c.store.cancel(&row.id).unwrap();
    }
    c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    assert_eq!(c.store.all().unwrap()[0].phase, "cleaning");
    assert_eq!(c.store.all().unwrap()[0].vm_id, first_lease.vm_id);
    assert!(c.store.all().unwrap()[1].terminal());
    assert!(second.lock().unwrap().vm.is_none());
    first.lock().unwrap().offline = false;
    c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    assert!(c.store.all().unwrap().iter().all(|l| l.terminal()));
    for remote in [&first, &second] {
        let remote = remote.lock().unwrap();
        assert!(remote.vm.is_none());
        assert!(remote.runner.is_none());
        assert_eq!(
            remote
                .requests
                .iter()
                .filter(|(m, p, _)| *m == Method::POST && p == "/v1/vms")
                .count(),
            1
        );
    }
    server_a.abort();
    server_b.abort();
    let _ = server_a.await;
    let _ = server_b.await;
}

#[tokio::test]
async fn background_health_contract_is_get_only_and_rejects_degraded_workers() {
    let (cfg, c, remote, server) = fixture().await;
    c.backend.host_health(&cfg.hosts[0]).await.unwrap();
    remote.lock().unwrap().degraded = true;
    assert!(c.backend.host_health(&cfg.hosts[0]).await.is_err());
    assert!(
        remote
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(m, p, _)| *m == Method::GET && p == "/v1/health")
    );
    server.abort();
    let _ = server.await;
}

fn use_mac(cfg: &mut Config, c: &mut Controller<HttpBackend>) {
    let mac: Config = toml::from_str(include_str!("../deploy/fleet.macos.example.toml")).unwrap();
    cfg.hosts[0].backend = mac.hosts[0].backend;
    cfg.hosts[0].architecture = mac.hosts[0].architecture;
    cfg.hosts[0].cpus = 4;
    cfg.hosts[0].memory_mib = 8192;
    cfg.profiles[0] = mac.profiles[0].clone();
    cfg.profiles[0].hosts = vec![cfg.hosts[0].id.clone()];
    cfg.profiles[0].automatic = false;
    let mut queued = c.store.all().unwrap()[0].clone();
    queued.profile = cfg.profiles[0].clone();
    c.store.save(&queued).unwrap();
    cfg.validate().unwrap();
}

#[tokio::test]
async fn macos_cold_start_uses_apple_vz_runs_unprivileged_and_returns_to_zero() {
    for reject_preflight in [false, true] {
        let (mut cfg, mut c, remote, server) = fixture().await;
        use_mac(&mut cfg, &mut c);
        {
            let mut r = remote.lock().unwrap();
            r.macos = true;
            r.preflight_exit = i32::from(reject_preflight);
            assert!(r.vm.is_none() && r.runner.is_none());
        }
        assert!(c.backend.probe(&cfg).await.unwrap().passed());
        for _ in 0..4 {
            c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
        }
        if reject_preflight {
            assert!(c.store.all().unwrap()[0].terminal());
            assert!(
                !remote
                    .lock()
                    .unwrap()
                    .requests
                    .iter()
                    .any(|(_, p, _)| p.ends_with("/generate-jitconfig"))
            );
        } else {
            assert_eq!(c.store.all().unwrap()[0].phase, "running");
            remote.lock().unwrap().complete = true;
            for _ in 0..2 {
                c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
            }
            assert!(c.store.all().unwrap()[0].terminal());
            assert_eq!(
                c.store.all().unwrap()[0].outcome.as_deref(),
                Some("runner_exited")
            );
        }
        let r = remote.lock().unwrap();
        assert!(r.vm.is_none() && r.runner.is_none());
        server.abort();
    }
}

#[tokio::test]
async fn linux_boot_timeout_is_scoped_to_the_reserved_host_and_original_deadline() {
    for (override_reserved_host, becomes_ready) in [(false, false), (true, false), (true, true)] {
        let (cfg, mut c, remote, server) = fixture().await;
        let host = if override_reserved_host {
            cfg.hosts[0].id.as_str()
        } else {
            "another-host"
        };
        let timeouts =
            std::collections::BTreeMap::from([(host.to_owned(), 480.try_into().unwrap())]);
        remote.lock().unwrap().not_ready = true;
        let now = chrono::Utc::now().timestamp();
        for _ in 0..3 {
            c.reconcile(&cfg, now, true, &timeouts).await.unwrap();
        }
        let row = &c.store.all().unwrap()[0];
        let start = row.deadline.unwrap() - i64::from(row.profile.lifetime_secs);
        c.reconcile(&cfg, start + 119, true, &timeouts)
            .await
            .unwrap();
        assert_eq!(c.store.all().unwrap()[0].phase, "booted");
        c.reconcile(&cfg, start + 120, true, &timeouts)
            .await
            .unwrap();
        if !override_reserved_host {
            assert_eq!(
                c.store.all().unwrap()[0].failure.as_deref(),
                Some("boot_timed_out")
            );
        } else {
            c.reconcile(&cfg, start + 367, true, &timeouts)
                .await
                .unwrap();
            assert_eq!(c.store.all().unwrap()[0].phase, "booted");
            assert!(remote.lock().unwrap().runner.is_none());
            if becomes_ready {
                remote.lock().unwrap().not_ready = false;
                c.reconcile(&cfg, start + 368, true, &timeouts)
                    .await
                    .unwrap();
                assert_eq!(c.store.all().unwrap()[0].phase, "running");
            } else {
                c.reconcile(&cfg, start + 480, true, &timeouts)
                    .await
                    .unwrap();
                assert_eq!(
                    c.store.all().unwrap()[0].failure.as_deref(),
                    Some("boot_timed_out")
                );
            }
        }
        server.abort();
    }
}

#[tokio::test]
async fn an_image_check_that_ran_out_of_time_is_repeated_within_the_boot_budget() {
    // What the repeated check reports, and how the lease ends up.
    for (exit, phase, failure) in [
        (0, "running", None),
        (1, "cleaning", Some("image_check_failed")),
        (124, "cleaning", Some("boot_timed_out")),
    ] {
        let (cfg, mut c, remote, server) = fixture().await;
        let timeouts =
            std::collections::BTreeMap::from([(cfg.hosts[0].id.clone(), 480.try_into().unwrap())]);
        remote.lock().unwrap().preflight_exit = 124;
        let now = chrono::Utc::now().timestamp();
        for _ in 0..3 {
            c.reconcile(&cfg, now, true, &timeouts).await.unwrap();
        }
        let booting = c.store.all().unwrap()[0].clone();
        let start = booting.deadline.unwrap() - i64::from(booting.profile.lifetime_secs);
        let sent = |path: &str| {
            let r = remote.lock().unwrap();
            let matches =
                |(m, p, _): &&(Method, String, Value)| *m == Method::POST && p.ends_with(path);
            r.requests.iter().filter(matches).count()
        };
        // Each check that runs out of time leaves the other leases room before
        // the next one, which asks the guest again.
        for (after, checks) in [(5, 1), (200, 2), (229, 2), (240, 3), (420, 4)] {
            c.reconcile(&cfg, start + after, true, &timeouts)
                .await
                .unwrap();
            let l = &c.store.all().unwrap()[0];
            assert_eq!(l.phase, "booted");
            assert_eq!(l.issue.as_deref(), Some("guest_booting"));
            assert_eq!((&l.failure, l.image_verified_at), (&None, None));
            assert!(remote.lock().unwrap().runner.is_none());
            assert_eq!(sent("/exec"), checks, "after {after} s");
        }

        remote.lock().unwrap().preflight_exit = exit;
        let last = if exit == 124 { 480 } else { 470 };
        c.reconcile(&cfg, start + last, true, &timeouts)
            .await
            .unwrap();
        let l = &c.store.all().unwrap()[0];
        assert_eq!((l.phase.as_str(), l.failure.as_deref()), (phase, failure));
        assert_eq!(l.vm_id, booting.vm_id);
        assert_eq!(sent("/v1/vms"), 1);
        server.abort();
    }
}

#[tokio::test]
async fn linux_boot_timeout_cannot_extend_the_vm_lifetime() {
    let (cfg, mut c, remote, server) = fixture().await;
    let timeouts =
        std::collections::BTreeMap::from([(cfg.hosts[0].id.clone(), u32::MAX.try_into().unwrap())]);
    remote.lock().unwrap().not_ready = true;
    let now = chrono::Utc::now().timestamp();
    for _ in 0..3 {
        c.reconcile(&cfg, now, true, &timeouts).await.unwrap();
    }
    let lease = &c.store.all().unwrap()[0];
    let deadline = lease.deadline.unwrap();
    c.reconcile(&cfg, deadline, true, &timeouts).await.unwrap();
    assert_eq!(
        c.store.all().unwrap()[0].outcome.as_deref(),
        Some("expired")
    );
    assert!(remote.lock().unwrap().runner.is_none());
    server.abort();
}

#[tokio::test]
async fn macos_readiness_waits_across_ticks_without_reprovisioning_or_extending_deadline() {
    for (expires, unavailable) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut cfg, mut c, remote, server) = fixture().await;
        use_mac(&mut cfg, &mut c);
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("state");
        let mut store = Store::init(&state_path).unwrap();
        store.enqueue(&cfg.profiles[0], "mac-cold-restart").unwrap();
        c.store = store;
        {
            let mut r = remote.lock().unwrap();
            r.macos = true;
            r.not_ready = true;
            r.readiness_unavailable = unavailable;
        }
        let now = chrono::Utc::now().timestamp();
        for _ in 0..3 {
            c.tick(&cfg, now).await.unwrap();
        }
        let l = c.store.all().unwrap()[0].clone();
        assert_eq!(l.phase, "booted");
        assert_eq!(
            l.issue.as_deref(),
            Some(if unavailable {
                "guest_readiness_unavailable"
            } else {
                "guest_booting"
            })
        );
        let start = l.deadline.unwrap() - i64::from(l.profile.lifetime_secs);
        c.tick(&cfg, start + 180).await.unwrap();
        assert_eq!(c.store.all().unwrap()[0].phase, "booted");
        assert!(
            !remote
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|(_, p, _)| p.ends_with("/generate-jitconfig"))
        );
        // Drop the entire controller and connection, then recover from SQLite
        // with a fresh HTTP client while the same remote VM is still booting.
        drop(c);
        let mut c = Controller {
            store: Store::open(&state_path).unwrap(),
            backend: HttpBackend::with_secret_source(&cfg.hosts[0].url, |_| {
                Ok("fake-credential".into())
            })
            .unwrap(),
        };
        assert_eq!(c.store.all().unwrap()[0].vm_id, l.vm_id);
        assert_eq!(c.store.all().unwrap()[0].name, l.name);
        if expires {
            let timeouts = std::collections::BTreeMap::from([(
                cfg.hosts[0].id.clone(),
                900.try_into().unwrap(),
            )]);
            c.reconcile(&cfg, start + 480, true, &timeouts)
                .await
                .unwrap();
            assert_eq!(c.store.all().unwrap()[0].phase, "cleaning");
            c.tick(&cfg, start + 481).await.unwrap();
            assert!(c.store.all().unwrap()[0].terminal());
            assert!(remote.lock().unwrap().vm.is_none());
        } else {
            {
                let mut r = remote.lock().unwrap();
                r.not_ready = false;
                r.readiness_unavailable = false;
            }
            c.tick(&cfg, start + 181).await.unwrap();
            assert_eq!(c.store.all().unwrap()[0].phase, "running");
            remote.lock().unwrap().complete = true;
            for _ in 0..2 {
                c.tick(&cfg, start + 182).await.unwrap();
            }
            assert!(c.store.all().unwrap()[0].terminal());
            let r = remote.lock().unwrap();
            assert!(r.vm.is_none() && r.runner.is_none());
        }
        assert_eq!(
            remote
                .lock()
                .unwrap()
                .requests
                .iter()
                .filter(|(m, p, _)| *m == Method::POST && p == "/v1/vms")
                .count(),
            1
        );
        assert_eq!(c.store.all().unwrap()[0].deadline, l.deadline);
        server.abort();
    }
}

#[tokio::test]
async fn delayed_creation_uses_remaining_lifetime_instead_of_extending_the_reservation() {
    use husker_fleet::ports::Backend;
    let (cfg, mut c, remote, server) = fixture().await;
    let now = chrono::Utc::now().timestamp();
    c.store.admit(&cfg, now - 300).unwrap();
    let mut lease = c.store.all().unwrap()[0].clone();
    lease.deadline = Some(now + 1500);
    let vm = c.backend.create_vm(&lease).await.unwrap();
    let expires = chrono::DateTime::parse_from_rfc3339(vm.expires_at.as_deref().unwrap())
        .unwrap()
        .timestamp();
    assert!(expires <= lease.deadline.unwrap() + 2);
    assert!(
        remote.lock().unwrap().requests[0].2["expires_after_secs"]
            .as_i64()
            .unwrap()
            <= 1500
    );
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn linux_qemu_selector_preserves_hard_expiry_and_private_repository_checks() {
    let (mut cfg, mut c, remote, server) = fixture().await;
    cfg.hosts[0].linux_vmm = husker_fleet::config::LinuxVmm::Qemu;
    remote.lock().unwrap().qemu = true;
    // The fixture already queued a request; admission freezes the host selector.
    let now = chrono::Utc::now().timestamp();
    for _ in 0..4 {
        c.tick(&cfg, now).await.unwrap();
    }
    assert_eq!(c.store.all().unwrap()[0].phase, "running");
    let requests = &remote.lock().unwrap().requests;
    let create = requests
        .iter()
        .find(|(m, p, _)| *m == Method::POST && p == "/v1/vms")
        .unwrap();
    assert_eq!(create.2["vmm"], "qemu");
    assert!((30..=1800).contains(&create.2["expires_after_secs"].as_u64().unwrap()));
    assert!(
        requests
            .iter()
            .any(|(m, p, _)| *m == Method::GET && p == "/repos/example/pilot")
    );
    server.abort();
}

#[tokio::test]
async fn missing_credentials_do_not_turn_an_unsent_create_into_a_permanent_quarantine() {
    let (cfg, mut c, remote, server) = fixture().await;
    let now = chrono::Utc::now().timestamp();
    c.store.admit(&cfg, now).unwrap();
    c.backend =
        HttpBackend::with_secret_source(&cfg.hosts[0].url, |_| anyhow::bail!("missing test key"))
            .unwrap();
    c.tick(&cfg, now).await.unwrap();
    let row = &c.store.all().unwrap()[0];
    assert!(row.terminal());
    assert!(!row.create_uncertain);
    assert!(remote.lock().unwrap().requests.is_empty());
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn definitive_http_rejection_releases_the_reservation_without_retrying_the_create() {
    let (cfg, mut c, remote, server) = fixture().await;
    remote.lock().unwrap().create_status = Some(StatusCode::UNPROCESSABLE_ENTITY);
    let now = chrono::Utc::now().timestamp();
    c.store.admit(&cfg, now).unwrap();
    c.tick(&cfg, now).await.unwrap();
    let row = &c.store.all().unwrap()[0];
    assert!(row.terminal());
    assert!(!row.create_uncertain);
    assert_eq!(remote.lock().unwrap().requests.len(), 1);
    assert!(!serde_json::to_string(row).unwrap().contains("never log"));
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn only_a_definite_husker_memory_refusal_releases_a_429_reservation() {
    let refusal = json!({
        "kind": "host_memory_reserve",
        "message": "VMM error: insufficient host memory: 7249 MiB available, 20224 MiB required including VM commitments and host reserve",
        "error": "VMM error: insufficient host memory: 7249 MiB available, 20224 MiB required including VM commitments and host reserve"
    });
    for (status, body, rejected) in [
        (StatusCode::TOO_MANY_REQUESTS, refusal.clone(), true),
        (StatusCode::SERVICE_UNAVAILABLE, refusal, false),
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!({"kind": "other", "message": "host_memory_reserve"}),
            false,
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!({"kind": "host_memory_reserve", "message": "x".repeat(4096)}),
            false,
        ),
    ] {
        let (cfg, mut c, remote, server) = fixture().await;
        {
            let mut state = remote.lock().unwrap();
            state.create_status = Some(status);
            state.create_error = Some(body);
        }
        let now = chrono::Utc::now().timestamp();
        c.store.admit(&cfg, now).unwrap();
        for _ in 0..4 {
            c.tick(&cfg, now).await.unwrap();
        }
        let row = &c.store.all().unwrap()[0];
        assert_eq!(row.phase, if rejected { "queued" } else { "cleaning" });
        assert_eq!(row.host.is_none(), rejected);
        assert!(row.outcome.is_none() || !rejected);
        assert_eq!(row.create_uncertain, !rejected);
        assert_eq!(
            row.issue.as_deref(),
            Some(if rejected {
                "worker_memory_pressure"
            } else {
                "ambiguous_create_requires_inspection"
            })
        );
        assert_eq!(
            remote
                .lock()
                .unwrap()
                .requests
                .iter()
                .filter(|(method, path, _)| *method == Method::POST && path == "/v1/vms")
                .count(),
            1
        );
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn worker_memory_refusal_requeues_the_same_lease_and_uses_another_worker() {
    let (mut cfg, mut c, first, server_a) = fixture().await;
    let (other_cfg, _, second, server_b) = fixture().await;
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    c.store = Store::init(&state).unwrap();
    let now = chrono::Utc::now().timestamp();

    let mut alternate = other_cfg.hosts[0].clone();
    alternate.id = "secondary".into();
    cfg.hosts.push(alternate);
    cfg.profiles[0].hosts.push("secondary".into());
    let original = c.store.enqueue(&cfg.profiles[0], "reassign").unwrap();
    c.store.drain("secondary", true).unwrap();
    c.store.admit(&cfg, now).unwrap();
    c.store.drain("secondary", false).unwrap();
    {
        let mut remote = first.lock().unwrap();
        remote.create_status = Some(StatusCode::TOO_MANY_REQUESTS);
        remote.create_error = Some(json!({"kind": "host_memory_reserve"}));
    }

    c.tick(&cfg, now).await.unwrap();
    let row = &c.store.all().unwrap()[0];
    assert_eq!(row.id, original.id);
    assert_eq!(row.enqueued_at, original.enqueued_at);
    assert_eq!(row.phase, "reserved");
    assert_eq!(row.host.as_ref().unwrap().id, "secondary");
    assert!(row.outcome.is_none());

    let backend = c.backend.clone();
    drop(c);
    let mut c = Controller {
        store: Store::open(&state).unwrap(),
        backend,
    };
    c.store.drain("secondary", true).unwrap();
    let mut smaller = cfg.profiles[0].clone();
    smaller.id = "smaller".into();
    smaller.memory_mib /= 2;
    let waiting = c.store.enqueue(&cfg.profiles[0], "wait").unwrap();
    let small = c.store.enqueue(&smaller, "small").unwrap();
    c.store.admit(&cfg, now + 1).unwrap();
    let rows = c.store.all().unwrap();
    let same_size = rows.iter().find(|row| row.id == waiting.id).unwrap();
    assert_eq!(same_size.phase, "queued");
    let small = rows.iter().find(|row| row.id == small.id).unwrap();
    assert_eq!(small.host.as_ref().unwrap().id, cfg.hosts[0].id);
    c.store.cancel(&small.id).unwrap();

    c.tick(&cfg, now + 1).await.unwrap();
    assert_eq!(c.store.all().unwrap()[0].phase, "booted");
    assert_eq!(
        first
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|(method, path, _)| *method == Method::POST && path == "/v1/vms")
            .count(),
        1
    );
    assert!(second.lock().unwrap().vm.is_some());

    first.lock().unwrap().create_status = None;
    c.store.admit(&cfg, now + 61).unwrap();
    let rows = c.store.all().unwrap();
    let retried = rows.iter().find(|row| row.id == waiting.id).unwrap();
    assert_eq!(retried.host.as_ref().unwrap().id, cfg.hosts[0].id);
    c.tick(&cfg, now + 61).await.unwrap();
    assert!(first.lock().unwrap().vm.is_some());

    server_a.abort();
    server_b.abort();
}

#[tokio::test]
async fn verified_vm_removal_allows_a_worker_to_retry_before_cooldown_expires() {
    let (mut cfg, mut c, remote, server) = fixture().await;
    let directory = tempfile::tempdir().unwrap();
    c.store = Store::init(&directory.path().join("state")).unwrap();
    cfg.hosts[0].slots = 2;
    cfg.hosts[0].cpus *= 2;
    cfg.hosts[0].memory_mib *= 2;
    let now = chrono::Utc::now().timestamp();
    c.store.enqueue(&cfg.profiles[0], "existing").unwrap();
    for _ in 0..4 {
        c.tick(&cfg, now).await.unwrap();
    }
    assert_eq!(c.store.all().unwrap()[0].phase, "running");
    c.store.enqueue(&cfg.profiles[0], "after-release").unwrap();
    {
        let mut state = remote.lock().unwrap();
        state.create_status = Some(StatusCode::TOO_MANY_REQUESTS);
        state.create_error = Some(json!({"kind": "host_memory_reserve"}));
    }
    for _ in 0..2 {
        c.tick(&cfg, now + 1).await.unwrap();
    }
    assert_eq!(c.store.all().unwrap()[1].phase, "queued");
    {
        let mut state = remote.lock().unwrap();
        state.complete = true;
        state.create_status = None;
    }
    for _ in 0..3 {
        c.tick(&cfg, now + 2).await.unwrap();
    }
    let rows = c.store.all().unwrap();
    assert!(rows[0].terminal());
    assert_eq!(rows[1].phase, "booted");
    server.abort();
}

#[tokio::test]
async fn public_repositories_are_rejected_before_jit_registration() {
    let (cfg, mut c, remote, server) = fixture().await;
    remote.lock().unwrap().private = Some(false);
    for _ in 0..4 {
        c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    }
    assert!(c.store.all().unwrap()[0].terminal());
    assert!(
        !remote
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|(_, p, _)| p.ends_with("generate-jitconfig"))
    );
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn create_conflict_does_not_release_an_unobserved_reservation() {
    let (cfg, mut c, remote, server) = fixture().await;
    remote.lock().unwrap().create_status = Some(StatusCode::CONFLICT);
    for _ in 0..4 {
        c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    }
    let row = &c.store.all().unwrap()[0];
    assert!(!row.terminal());
    assert!(row.create_uncertain);
    assert_eq!(
        row.issue.as_deref(),
        Some("ambiguous_create_requires_inspection")
    );
    assert_eq!(
        remote
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|(m, p, _)| *m == Method::POST && p == "/v1/vms")
            .count(),
        1
    );
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn jit_conflict_recovers_and_deletes_the_exact_registration() {
    let (cfg, mut c, remote, server) = fixture().await;
    remote.lock().unwrap().jit_status = Some(StatusCode::CONFLICT);
    for _ in 0..4 {
        c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    }
    let row = &c.store.all().unwrap()[0];
    assert!(row.terminal());
    assert_eq!(row.runner_id, Some(765));
    {
        let state = remote.lock().unwrap();
        assert!(state.vm.is_none());
        assert!(state.runner.is_none());
        assert!(
            !state
                .requests
                .iter()
                .any(|(_, p, _)| p.ends_with("session-submissions"))
        );
        assert!(
            state
                .requests
                .iter()
                .any(|(_, p, _)| p.contains("?name=") && p.contains("per_page=100"))
        );
    }
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn stopped_vm_enters_cleanup_without_asking_for_its_session() {
    let (cfg, mut c, remote, server) = fixture().await;
    let now = chrono::Utc::now().timestamp();
    for _ in 0..3 {
        c.tick(&cfg, now).await.unwrap();
    }
    assert_eq!(c.store.all().unwrap()[0].phase, "running");
    let original_generation = {
        let mut state = remote.lock().unwrap();
        let vm = state.vm.as_mut().unwrap();
        vm["state"] = json!("stopped");
        let original = vm["id"].clone();
        vm["id"] = json!("replacement-vm-generation");
        state.requests.clear();
        original
    };

    c.tick(&cfg, now + 1).await.unwrap();
    let row = &c.store.all().unwrap()[0];
    assert_eq!(row.phase, "running");
    assert_eq!(row.issue.as_deref(), Some("observation_unavailable"));
    {
        let mut state = remote.lock().unwrap();
        assert!(
            !state
                .requests
                .iter()
                .any(|(method, _, _)| *method == Method::DELETE)
        );
        state.vm.as_mut().unwrap()["id"] = original_generation;
    }

    c.tick(&cfg, now + 2).await.unwrap();
    let row = &c.store.all().unwrap()[0];
    assert_eq!(row.phase, "cleaning");
    assert_eq!(row.outcome.as_deref(), Some("runner_failed"));
    assert_eq!(row.failed_at, Some(now + 2));
    assert!(row.issue.is_none());

    c.tick(&cfg, now + 3).await.unwrap();
    assert!(c.store.all().unwrap()[0].terminal());
    {
        let state = remote.lock().unwrap();
        assert!(state.vm.is_none());
        assert!(state.runner.is_none());
        assert!(
            !state
                .requests
                .iter()
                .any(|(_, path, _)| path.contains("/sessions/"))
        );
    }
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn broken_vm_route_cannot_claim_absence_while_inventory_still_contains_the_vm() {
    let (cfg, mut c, remote, server) = fixture().await;
    for _ in 0..3 {
        c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    }
    assert_eq!(c.store.all().unwrap()[0].phase, "running");
    remote.lock().unwrap().vm_route_broken = true;
    c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    let row = &c.store.all().unwrap()[0];
    assert_eq!(row.phase, "running");
    assert_eq!(row.issue.as_deref(), Some("observation_unavailable"));
    c.store.cancel(&row.id).unwrap();
    c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    assert!(!c.store.all().unwrap()[0].terminal());
    assert!(
        !remote
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|(m, _, _)| *m == Method::DELETE)
    );
    remote.lock().unwrap().vm_route_broken = false;
    c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    assert!(c.store.all().unwrap()[0].terminal());
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn probe_checks_protocol_and_private_repository_using_only_get_without_touching_queue() {
    let (cfg, c, remote, server) = fixture().await;
    let report = c.backend.probe(&cfg).await.unwrap();
    assert!(report.passed());
    assert_eq!(report.hosts[0].api_version.as_deref(), Some("1.4.0"));
    assert_eq!(c.store.all().unwrap()[0].phase, "queued");
    assert!(
        remote
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(method, _, _)| *method == Method::GET)
    );
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn probe_fails_closed_for_legacy_api_unhealthy_host_or_public_repository() {
    for failure in ["legacy", "degraded", "public", "credential"] {
        let (cfg, mut c, remote, server) = fixture().await;
        {
            let mut state = remote.lock().unwrap();
            match failure {
                "legacy" => state.legacy_api = true,
                "degraded" => state.degraded = true,
                "public" => state.private = Some(false),
                _ => {}
            }
        }
        if failure == "credential" {
            c.backend = HttpBackend::with_secret_source(&cfg.hosts[0].url, |_| {
                anyhow::bail!("missing SECRET")
            })
            .unwrap();
        }
        let report = c.backend.probe(&cfg).await.unwrap();
        assert!(!report.passed(), "{failure}");
        if failure == "legacy" {
            assert_eq!(report.hosts[0].api_version, None);
        }
        assert!(!serde_json::to_string(&report).unwrap().contains("SECRET"));
        assert!(
            remote
                .lock()
                .unwrap()
                .requests
                .iter()
                .all(|(method, _, _)| *method == Method::GET)
        );
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn unspecified_initrd_is_omitted_for_daemon_default_resolution() {
    use husker_fleet::ports::Backend;
    let (cfg, mut c, remote, server) = fixture().await;
    let now = chrono::Utc::now().timestamp();
    c.store.admit(&cfg, now).unwrap();
    let mut lease = c.store.all().unwrap()[0].clone();
    lease.deadline = Some(now + 1800);
    lease.profile.initrd = None;
    c.backend.create_vm(&lease).await.unwrap();
    assert!(
        remote.lock().unwrap().requests[0]
            .2
            .get("initrd_path")
            .is_none()
    );
    server.abort();
    let _ = server.await;
}

/// Runs the submitted start command like the guest does, against a stand-in for
/// GitHub's `run.sh` whose runner release is refused. That script exits 0 unless
/// the variable is exactly `1`.
fn refused_runner_exit_code(submission: &Value) -> i32 {
    let args: Vec<&str> = submission["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|arg| arg.as_str().unwrap())
        .collect();
    let env = submission["env"].as_object().unwrap();
    // sudo drops every variable it is not told to keep; runuser keeps them all.
    let kept: Vec<&str> = if submission["command"] == "/usr/bin/sudo" {
        args.iter()
            .find_map(|arg| arg.strip_prefix("--preserve-env="))
            .unwrap()
            .split(',')
            .collect()
    } else {
        env.keys().map(String::as_str).collect()
    };
    let shell = args.iter().position(|arg| *arg == "/bin/sh").unwrap();
    let (script, options) = args[shell + 1..].split_last().unwrap();

    let runner = tempfile::tempdir().unwrap();
    std::fs::write(
        runner.path().join("run.sh"),
        "#!/bin/sh\n\
         [ -n \"$ACTIONS_RUNNER_INPUT_JITCONFIG\" ] || exit 64\n\
         [ \"$ACTIONS_RUNNER_RETURN_VERSION_DEPRECATED_EXIT_CODE\" = 1 ] && exit 7\n\
         exit 0\n",
    )
    .unwrap();
    let script = script
        .replace("/opt/actions-runner", runner.path().to_str().unwrap())
        .replace("./run.sh", "/bin/sh ./run.sh");
    std::process::Command::new("/bin/sh")
        .args(options)
        .arg(script)
        .env_clear()
        .envs(
            kept.iter()
                .filter_map(|name| Some((name, env.get(*name)?.as_str()?))),
        )
        .status()
        .unwrap()
        .code()
        .unwrap()
}

#[tokio::test]
async fn refused_runner_release_is_reported_as_a_failure() {
    for macos in [false, true] {
        let (mut cfg, mut c, remote, server) = fixture().await;
        if macos {
            use_mac(&mut cfg, &mut c);
            remote.lock().unwrap().macos = true;
        }
        for _ in 0..4 {
            c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
        }
        assert_eq!(c.store.all().unwrap()[0].phase, "running");
        {
            let mut r = remote.lock().unwrap();
            let (_, _, submission) = r
                .requests
                .iter()
                .find(|(_, path, _)| path.ends_with("/session-submissions"))
                .unwrap();
            r.runner_exit_code = refused_runner_exit_code(submission);
            r.complete = true;
        }
        let now = chrono::Utc::now().timestamp();
        for _ in 0..3 {
            c.tick(&cfg, now).await.unwrap();
        }

        let lease = &c.store.all().unwrap()[0];
        assert!(lease.terminal());
        assert_eq!(lease.outcome.as_deref(), Some("runner_failed"), "{macos}");
        assert_eq!(lease.failure.as_deref(), Some("runner_version_refused"));
        assert_eq!(lease.failed_at, Some(now));
        let report = husker_fleet::health::report(&c.store, now).unwrap();
        assert!(
            report
                .alerts
                .iter()
                .any(|a| a.code == "recent_runner_failure")
        );
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn windows_lifecycle_uses_bounded_worker_commands_and_cleans_up() {
    use husker_fleet::config::{GuestOs, HostBackend};
    let (mut cfg, mut c, remote, server) = fixture().await;
    remote.lock().unwrap().windows = true;
    cfg.hosts[0].backend = HostBackend::HyperV;
    let p = &mut cfg.profiles[0];
    p.os = GuestOs::Windows;
    p.rootfs.clear();
    p.kernel.clear();
    p.initrd = None;
    p.windows_image = Some("fleet-windows-v1".into());
    p.cpus = 2;
    p.memory_mib = 4096;
    p.labels = vec!["fleet-windows-x64".into()];
    cfg.hosts[0].cpus = 2;
    cfg.hosts[0].memory_mib = 4096;
    cfg.validate().unwrap();
    c.store = Store::memory().unwrap();
    c.store.enqueue(&cfg.profiles[0], "windows").unwrap();
    for _ in 0..3 {
        c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    }
    assert_eq!(c.store.all().unwrap()[0].phase, "running");
    remote.lock().unwrap().complete = true;
    for _ in 0..3 {
        c.tick(&cfg, chrono::Utc::now().timestamp()).await.unwrap();
    }
    assert!(c.store.all().unwrap()[0].terminal());
    let s = remote.lock().unwrap();
    assert!(s.vm.is_none() && s.runner.is_none());
    server.abort();
}

#[tokio::test]
async fn github_provider_outages_do_not_open_host_circuit_over_real_http() {
    // Verify over the real HttpBackend wire that 3 consecutive GitHub 503 outages
    // on either `GET /repos/...` (preflight) or `POST .../generate-jitconfig` (jit)
    // do NOT open the healthy worker host's circuit breaker.
    for (label, fail_repo, fail_jit) in [
        ("repo_preflight_503", true, false),
        ("jit_registration_503", false, true),
    ] {
        let (cfg, mut c, remote, server) = fixture().await;
        c.store = Store::memory().unwrap();
        {
            let mut r = remote.lock().unwrap();
            if fail_repo {
                r.repo_status = Some(StatusCode::SERVICE_UNAVAILABLE);
            }
            if fail_jit {
                r.jit_status = Some(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        let now = chrono::Utc::now().timestamp();
        for i in 0..3 {
            c.store
                .enqueue(&cfg.profiles[0], &format!("{label}-{i}"))
                .unwrap();
            for step in 0..5 {
                c.tick(&cfg, now + i * 10 + step).await.unwrap();
            }
        }
        let leases = c.store.all().unwrap();
        assert_eq!(leases.len(), 3, "{label}: expected 3 leases");
        assert!(
            leases
                .iter()
                .all(|l| l.outcome.as_deref() == Some("failed")),
            "{label}: all 3 leases should have failed due to GitHub 503"
        );
        let reqs = remote.lock().unwrap().requests.clone();
        if fail_repo {
            assert!(
                reqs.iter()
                    .filter(|(m, p, _)| *m == Method::GET && p == "/repos/example/pilot")
                    .count()
                    >= 3,
                "{label}: expected >= 3 repo preflight requests"
            );
        }
        if fail_jit {
            assert!(
                reqs.iter()
                    .filter(|(m, p, _)| *m == Method::POST && p.ends_with("/generate-jitconfig"))
                    .count()
                    >= 3,
                "{label}: expected >= 3 JIT registration requests"
            );
        }
        assert_eq!(
            c.store.host_circuit_failures(&cfg.hosts[0].id).unwrap(),
            0,
            "{label}: GitHub 503 outage must NOT record ANY host failure against the circuit breaker"
        );
        assert!(
            !c.store
                .host_circuit_open(&cfg.hosts[0].id, now + 40)
                .unwrap(),
            "{label}: GitHub 503 outage must NOT open the healthy host's circuit breaker"
        );
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboard_discovers_platform_and_emits_a_valid_inventory_without_writes() {
    let (mut cfg, _, remote, server) = fixture().await;
    remote.lock().unwrap().macos = true;
    let tmp = tempfile::tempdir().unwrap();
    let run = |url: &str, extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .current_dir(tmp.path())
            .env("TEST_WORKER_TOKEN", "fake-credential")
            .args([
                "onboard",
                "--id",
                "new-mac",
                "--url",
                url,
                "--token-env",
                "TEST_WORKER_TOKEN",
                "--slots",
                "2",
                "--cpus",
                "4",
                "--memory-mib",
                "6144",
                "--json",
            ])
            .args(extra)
            .output()
            .unwrap()
    };
    let url = cfg.hosts[0].url.clone();
    assert!(!run(&format!("{url}/wrong"), &[]).status.success());
    assert!(remote.lock().unwrap().requests.is_empty());
    let out = run(&url, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("fake-credential") && !text.contains("do-not-echo"));
    let data: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(data["host"]["backend"], "apple_vz");
    assert_eq!(data["host"]["architecture"], "arm64");
    assert_eq!(data["capabilities"]["snapshot"], true);
    assert_eq!(data["capabilities"]["fork"], false);
    assert!(data["capabilities"]["oci_import"].is_null());
    assert_eq!(data["api"]["sandbox_api"], false);
    let entry: toml::Value = toml::from_str(data["toml"].as_str().unwrap()).unwrap();
    cfg.hosts[0].url = "http://127.0.0.1:17777".into();
    cfg.hosts
        .push(entry["hosts"][0].clone().try_into().unwrap());
    cfg.validate().unwrap();
    assert_eq!(cfg.hosts[1].memory_mib, 6144);
    assert_eq!(remote.lock().unwrap().requests.len(), 3);
    assert!(!run(&url, &["--arch", "x64"]).status.success());
    remote.lock().unwrap().macos = false;
    assert!(!run(&url, &[]).status.success());
    assert!(run(&url, &["--arch", "x64"]).status.success());
    remote.lock().unwrap().legacy_api = true;
    assert!(!run(&url, &["--arch", "x64"]).status.success());
    assert!(
        remote
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(m, _, _)| *m == Method::GET)
    );
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    server.abort();
}
