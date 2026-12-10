mod broker;
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::{Mutex, Semaphore};

struct App {
    config: PathBuf,
    script: PathBuf,
    token: Vec<u8>,
    capacity: Semaphore,
    host_broker: Mutex<broker::Broker>,
    guest_broker: Mutex<broker::Broker>,
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn equal_token(actual: &[u8], expected: &[u8]) -> bool {
    if actual.len() != expected.len() {
        return false;
    }
    actual
        .iter()
        .zip(expected)
        .fold(0_u8, |v, (a, b)| v | (a ^ b))
        == 0
}
async fn authenticate(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let valid = request
        .headers()
        .get("authorization")
        .and_then(|h| h.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|v| equal_token(v, &app.token));
    if !valid {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}
fn operation(method: &Method, path: &str, body: &Value) -> Result<(&'static str, Value)> {
    let mut request = body.clone();
    if !request.is_object() {
        request = json!({});
    }
    if path == "/v1/health" && method == Method::GET {
        return Ok(("health", request));
    }
    if path == "/v1/vms" {
        if method == Method::GET {
            return Ok(("inventory", request));
        }
        ensure!(method == Method::POST, "method");
        let name = request["name"].as_str().context("name")?;
        ensure!(name.starts_with("rf-") && identifier(name), "name");
        ensure!(
            request["owner"].as_str().is_some_and(|v| !v.is_empty()
                && v.len() <= 200
                && !v.chars().any(char::is_control)),
            "owner"
        );
        ensure!(
            request["windows_image"].as_str().is_some_and(identifier),
            "image"
        );
        ensure!(
            request["vcpu_count"] == 2
                && request["mem_size_mib"] == 4096
                && request["network"] == "nat",
            "budget"
        );
        ensure!(
            (60..=3600).contains(&request["expires_after_secs"].as_u64().context("expiry")?),
            "expiry"
        );
        ensure!(
            [
                "vmm",
                "rootfs_path",
                "kernel_path",
                "initrd_path",
                "macos_image"
            ]
            .iter()
            .all(|key| request.get(key).is_none()),
            "boot paths"
        );
        return Ok(("create", request));
    }
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    ensure!(
        parts.len() >= 3
            && parts[0] == "v1"
            && parts[1] == "vms"
            && parts[2].starts_with("rf-")
            && identifier(parts[2]),
        "route"
    );
    request["name"] = json!(parts[2]);
    let op = match (&parts[3..], method) {
        ([], &Method::GET) => "get",
        ([], &Method::DELETE) => "destroy",
        (["ready"], &Method::GET) => "ready",
        (["exec"], &Method::POST) => {
            ensure!(
                request["command"] == "fleet-windows-preflight"
                    && request["args"].as_array().is_some_and(Vec::is_empty),
                "preflight command"
            );
            ensure!(
                request["env"]["FLEET_USER"] == "runner"
                    && request["env"]["FLEET_OS"] == "Windows"
                    && request["env"]["FLEET_ARCH"] == "AMD64"
                    && request["env"]["FLEET_IMAGE"]
                        .as_str()
                        .is_some_and(identifier),
                "preflight identity"
            );
            "preflight"
        }
        (["session-submissions"], &Method::POST) => {
            uuid::Uuid::parse_str(request["idempotency_key"].as_str().context("session key")?)?;
            ensure!(
                request["command"] == "fleet-windows-runner"
                    && request["args"].as_array().is_some_and(Vec::is_empty)
                    && request["env"]["FLEET_USER"] == "runner",
                "runner command"
            );
            ensure!(
                request["env"]["ACTIONS_RUNNER_INPUT_JITCONFIG"]
                    .as_str()
                    .is_some_and(|v| !v.is_empty()
                        && v.len() <= 48000
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b))),
                "jit config"
            );
            "start"
        }
        (["sessions", id], &Method::GET) => {
            uuid::Uuid::parse_str(id)?;
            request["session_id"] = json!(id);
            "session"
        }
        _ => anyhow::bail!("route"),
    };
    Ok((op, request))
}
async fn invoke(app: &App, operation: &str, payload: Value) -> Result<Value> {
    let _permit = app.capacity.acquire().await?;
    let channel = if matches!(operation, "ready" | "preflight" | "start" | "session") {
        &app.guest_broker
    } else {
        &app.host_broker
    };
    let mut broker = tokio::time::timeout(Duration::from_secs(2), channel.lock()).await?;
    let timeout = match operation {
        "health" => 8,
        "ready" => 80,
        _ => 120,
    };
    broker
        .invoke(
            &app.config,
            &app.script,
            operation,
            payload,
            Duration::from_secs(timeout),
        )
        .await
}
fn schema() -> Value {
    json!({"paths":{"/v1/vms":{"post":{}},"/v1/vms/{name}/ready":{"get":{}},"/v1/vms/{name}/session-submissions":{"post":{}}},"components":{"schemas":{"CreateVmApiRequest":{"properties":{"owner":{},"expires_after_secs":{}}}}}})
}
async fn dispatch(
    State(app): State<Arc<App>>,
    method: Method,
    uri: axum::http::Uri,
    body: Option<Json<Value>>,
) -> Response {
    if method == Method::GET && uri.path() == "/api-docs/openapi.json" {
        return Json(schema()).into_response();
    }
    let Ok((op, payload)) = operation(
        &method,
        uri.path(),
        &body.map(|v| v.0).unwrap_or(Value::Null),
    ) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"kind":"invalid_request"})),
        )
            .into_response();
    };
    match invoke(&app, op, payload).await {
        Ok(value) if value.get("absent") == Some(&json!(true)) => {
            StatusCode::NOT_FOUND.into_response()
        }
        Ok(value) => Json(value).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"kind":"operation_unavailable"})),
        )
            .into_response(),
    }
}
#[tokio::main]
async fn main() -> Result<()> {
    ensure!(cfg!(windows), "The Hyper-V worker runs on Windows only");
    let config = PathBuf::from(
        std::env::args()
            .nth(1)
            .context("usage: worker.exe CONFIG.json")?,
    );
    let settings: Value = serde_json::from_slice(&std::fs::read(&config)?)?;
    let token =
        std::fs::read_to_string(settings["api_token_file"].as_str().context("token file")?)?;
    let token = token.trim().as_bytes().to_vec();
    ensure!(
        token.len() == 64 && token.iter().all(u8::is_ascii_hexdigit),
        "invalid bearer token"
    );
    let script = std::env::current_exe()?
        .parent()
        .context("worker directory")?
        .join("hyperv-worker.ps1");
    ensure!(script.is_file(), "missing host implementation");
    let app = Arc::new(App {
        config,
        script,
        token,
        capacity: Semaphore::new(4),
        host_broker: Mutex::new(broker::Broker::default()),
        guest_broker: Mutex::new(broker::Broker::default()),
    });
    let router = Router::new()
        .fallback(dispatch)
        .layer(DefaultBodyLimit::max(65536))
        .layer(middleware::from_fn_with_state(app.clone(), authenticate))
        .with_state(app);
    axum::serve(
        tokio::net::TcpListener::bind("127.0.0.1:7777").await?,
        router,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn create() -> Value {
        json!({"name":"rf-test","owner":"fleet/test","windows_image":"windows-v1","vcpu_count":2,"mem_size_mib":4096,"network":"nat","expires_after_secs":600})
    }
    #[test]
    fn reject_unsafe_vm_requests_before_any_host_execution() {
        assert!(operation(&Method::POST, "/v1/vms", &create()).is_ok());
        for (key, value) in [
            ("name", json!("../host")),
            ("owner", json!("")),
            ("vcpu_count", json!(4)),
            ("mem_size_mib", json!(8192)),
            ("expires_after_secs", json!(0)),
            ("expires_after_secs", json!(3601)),
            ("windows_image", json!("C:\\host.vhdx")),
            ("rootfs_path", json!("C:\\host.vhdx")),
        ] {
            let mut v = create();
            v[key] = value;
            assert!(operation(&Method::POST, "/v1/vms", &v).is_err(), "{key}");
        }
    }
    #[test]
    fn bearer_auth_requires_exact_full_token() {
        assert!(equal_token(b"abcd", b"abcd"));
        assert!(!equal_token(b"abcd", b"abce"));
        assert!(!equal_token(b"abc", b"abcd"));
    }
    #[test]
    fn arbitrary_guest_commands_and_invalid_session_routes_are_rejected() {
        assert!(
            operation(
                &Method::POST,
                "/v1/vms/rf-test/exec",
                &json!({"command":"powershell.exe","args":[]})
            )
            .is_err()
        );
        assert!(
            operation(
                &Method::GET,
                "/v1/vms/rf-test/sessions/not-a-uuid",
                &json!({})
            )
            .is_err()
        );
        assert!(operation(&Method::POST,"/v1/vms/rf-test/session-submissions",&json!({"idempotency_key":uuid::Uuid::new_v4().to_string(),"command":"fleet-windows-runner","args":[],"env":{"FLEET_USER":"administrator","ACTIONS_RUNNER_INPUT_JITCONFIG":"abc"}})).is_err());
    }
}
