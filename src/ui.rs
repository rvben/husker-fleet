//! Embedded Mission Control Web UI and live `/metrics` Prometheus endpoint.
//!
//! Serves a self-contained single-binary web console strictly on loopback,
//! protected by a Host allowlist (anti-DNS-rebinding), Origin validation,
//! per-process CSRF token + custom header (`X-Husker-UI: 1`), and optional
//! `HUSKER_FLEET_UI_TOKEN` authentication (via `Authorization: Bearer` or
//! `HttpOnly; SameSite=Strict` session cookie set by `POST /api/auth`).

use crate::{config::Config, health, insights, notify, store::Store};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{Path as UrlPath, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{
        Html, IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post},
};
use futures_util::stream;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    convert::Infallible,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Notify, Semaphore, watch};

const INDEX_HTML_TEMPLATE: &str = include_str!("ui/index.html");
const STYLES_CSS: &str = include_str!("ui/styles.css");
const APP_JS: &str = include_str!("ui/app.js");

const MAX_UI_SSE_STREAMS: usize = 16;
const LIVE_FINISHED_RETENTION_SECS: i64 = 24 * 60 * 60;
const SESSION_COOKIE_NAME: &str = "husker_ui_session";

struct UiService {
    state: PathBuf,
    config: Option<PathBuf>,
    blind: hmac::Key,
    csrf_token: String,
    session_cookie: String,
    ui_token: Option<String>,
    index_html: String,
    snapshot_rx: watch::Receiver<Arc<String>>,
    refresh_notify: Arc<Notify>,
    sse_permits: Arc<Semaphore>,
    shutdown_rx: watch::Receiver<bool>,
    /// Keeps the internal watch channel alive when `router()` is constructed
    /// without an external shutdown handle (e.g. in tests).
    _owned_shutdown_tx: Option<watch::Sender<bool>>,
}

fn verify_blinded(blind: &hmac::Key, provided: &str, expected: &str) -> bool {
    hmac::verify(
        blind,
        provided.as_bytes(),
        hmac::sign(blind, expected.as_bytes()).as_ref(),
    )
    .is_ok()
}

#[derive(Serialize)]
struct HostMeta {
    id: String,
    backend: String,
    architecture: String,
    slots: u32,
    cpus: u32,
    memory_mib: u32,
    labels: std::collections::BTreeMap<String, String>,
    taints: Vec<crate::config::Taint>,
}

#[derive(Serialize)]
struct LeaseView {
    #[serde(flatten)]
    lease: crate::store::Lease,
    conditions: Vec<crate::conditions::Condition>,
}

#[derive(Serialize)]
struct Snapshot {
    health: health::Report,
    leases: Vec<LeaseView>,
    hosts: Vec<HostMeta>,
    audit: Vec<serde_json::Value>,
}

fn record_audit(store: &Store, action: &str, detail: serde_json::Value) {
    let mut entry = json!({
        "audit": action,
        "at": chrono::Utc::now().timestamp(),
        "actor": "ui",
    });
    if let (Some(target), serde_json::Value::Object(detail)) = (entry.as_object_mut(), detail) {
        target.extend(detail);
    }
    if store.record_audit(&entry).is_err() {
        eprintln!("audit_write_failed");
    }
}

fn derive_session_cookie(token: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, token.as_bytes());
    let tag = hmac::sign(&key, b"husker-fleet-ui-session-v1");
    tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn generate_random_hex() -> String {
    let mut bytes = [0u8; 32];
    let rng = SystemRandom::new();
    if rng.fill(&mut bytes).is_err() {
        return format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn load_inventory(state: &Path, config: Option<&Path>) -> Option<Config> {
    config
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| Config::parse(&t).ok())
        .or_else(|| {
            Store::open_read_only(state)
                .ok()?
                .observation_value("controller:last_valid_inventory")
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_value(v).ok())
        })
}

fn load_snapshot(state: &Path, config: Option<&Path>) -> Result<Snapshot> {
    let now = chrono::Utc::now().timestamp();
    let store = Store::open_read_only(state)?;
    let report = health::report(&store, now)?;
    let cutoff = now.saturating_sub(LIVE_FINISHED_RETENTION_SECS);
    let leases = store
        .all()?
        .into_iter()
        .filter(|l| !l.terminal() || l.finished_at.is_none_or(|t| t >= cutoff))
        .map(|lease| LeaseView {
            conditions: crate::conditions::lease_conditions(&lease, now),
            lease,
        })
        .collect();
    let hosts = load_inventory(state, config)
        .map(|cfg| {
            cfg.hosts
                .into_iter()
                .map(|h| HostMeta {
                    id: h.id,
                    backend: h.backend.api_name().to_owned(),
                    architecture: format!("{:?}", h.architecture).to_ascii_lowercase(),
                    slots: h.slots,
                    cpus: h.cpus,
                    memory_mib: h.memory_mib,
                    labels: h.labels,
                    taints: h.taints,
                })
                .collect()
        })
        .unwrap_or_default();
    let audit = store.audit_log(100)?;
    Ok(Snapshot {
        health: report,
        leases,
        hosts,
        audit,
    })
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    if headers.get_all(name).iter().count() != 1 {
        return None;
    }
    headers.get(name)?.to_str().ok()
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k.trim() == name
            {
                return Some(v.trim());
            }
        }
    }
    None
}

fn is_loopback_host_header(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|port| port.parse::<u16>().is_ok());
    }
    let (name, port) = match trimmed.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (trimmed, None),
    };
    let host_ok = name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1";
    let port_ok = port.is_none_or(|p| p.parse::<u16>().is_ok());
    host_ok && port_ok
}

fn origin_matches_host(origin: &str, host_header: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(origin) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let loopback = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
    if !loopback {
        return false;
    }
    let origin_authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    origin_authority.eq_ignore_ascii_case(host_header.trim())
}

fn apply_security_headers(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

async fn guard_request(
    State(svc): State<Arc<UiService>>,
    request: Request,
    next: Next,
) -> Response {
    apply_security_headers(guard_request_inner(svc, request, next).await)
}

async fn guard_request_inner(svc: Arc<UiService>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let path = request.uri().path();
    let method = request.method().clone();

    // 1. Strict Host allowlist blocks DNS rebinding across every endpoint.
    let Some(host) = single_header(headers, "host") else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "host_not_allowed"})),
        )
            .into_response();
    };
    if !is_loopback_host_header(host) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "host_not_allowed"})),
        )
            .into_response();
    }

    // 2. Mutations require same-origin (when Origin is present), custom
    //    header X-Husker-UI: 1, and the per-process CSRF token.
    if method != Method::GET && method != Method::HEAD {
        if let Some(origin) = single_header(headers, "origin")
            && !origin_matches_host(origin, host)
        {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "origin_not_allowed"})),
            )
                .into_response();
        }
        if headers.get_all("origin").iter().count() > 1 {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "origin_not_allowed"})),
            )
                .into_response();
        }
        if single_header(headers, "x-husker-ui") != Some("1") {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "csrf_header_required"})),
            )
                .into_response();
        }
        let csrf = single_header(headers, "x-husker-csrf").unwrap_or("");
        if !verify_blinded(&svc.blind, csrf, &svc.csrf_token) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "csrf_token_invalid"})),
            )
                .into_response();
        }
    }

    // 3. Optional token protection for shared multi-user machines.
    //    Static shell assets and `/api/auth` remain reachable so browsers can
    //    exchange the token for an HttpOnly SameSite=Strict session cookie
    //    (which `EventSource` sends automatically).
    let public_shell = matches!(
        path,
        "/" | "/assets/styles.css" | "/assets/app.js" | "/healthz" | "/api/auth"
    );
    if !public_shell && let Some(expected) = svc.ui_token.as_deref() {
        let bearer_ok = single_header(headers, "authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|provided| verify_blinded(&svc.blind, provided, expected));
        let cookie_ok = cookie_value(headers, SESSION_COOKIE_NAME)
            .is_some_and(|provided| verify_blinded(&svc.blind, provided, &svc.session_cookie));
        if !bearer_ok && !cookie_ok {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            )
                .into_response();
        }
    }

    next.run(request).await
}

#[derive(Deserialize)]
struct AuthRequest {
    token: String,
}

async fn api_auth(State(svc): State<Arc<UiService>>, Json(req): Json<AuthRequest>) -> Response {
    let Some(expected) = svc.ui_token.as_deref() else {
        return Json(json!({"ok": true})).into_response();
    };
    if verify_blinded(&svc.blind, &req.token, expected) {
        let mut resp = Json(json!({"ok": true})).into_response();
        if let Ok(cookie) = HeaderValue::from_str(&format!(
            "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Strict",
            svc.session_cookie
        )) {
            resp.headers_mut().insert(header::SET_COOKIE, cookie);
        }
        return resp;
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

async fn index(State(svc): State<Arc<UiService>>) -> Html<String> {
    Html(svc.index_html.clone())
}

async fn styles() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLES_CSS,
    )
        .into_response()
}

async fn script() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
        .into_response()
}

async fn api_snapshot(State(svc): State<Arc<UiService>>) -> Response {
    let state = svc.state.clone();
    let config = svc.config.clone();
    match tokio::task::spawn_blocking(move || load_snapshot(&state, config.as_deref())).await {
        Ok(Ok(snap)) => Json(snap).into_response(),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "ledger_unavailable"})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryQuery {
    since: String,
    host: Option<String>,
    add_memory: Option<std::num::NonZeroU32>,
}

async fn api_insights(
    State(svc): State<Arc<UiService>>,
    Query(query): Query<HistoryQuery>,
) -> Response {
    let Ok(seconds) = insights::window(&query.since) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let extra = match (query.host, query.add_memory) {
        (None, None) => None,
        (Some(host), Some(memory)) if crate::config::identifier(&host) => {
            Some((host, memory.get()))
        }
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    match tokio::task::spawn_blocking(move || {
        let store = Store::open_read_only(&svc.state)?;
        insights::report(
            &store,
            chrono::Utc::now().timestamp(),
            seconds,
            extra.as_ref().map(|(h, m)| (h.as_str(), *m)),
        )
    })
    .await
    {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err(err)) if err.is::<insights::NoSamples>() => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"error":"no_samples"})),
        )
            .into_response(),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"ledger_unavailable"})),
        )
            .into_response(),
    }
}

async fn api_metrics(State(svc): State<Arc<UiService>>) -> Response {
    let state = svc.state.clone();
    match tokio::task::spawn_blocking(move || -> Result<String> {
        let store = Store::open_read_only(&state)?;
        let report = health::report(&store, chrono::Utc::now().timestamp())?;
        Ok(health::metrics(&report))
    })
    .await
    {
        Ok(Ok(text)) => (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            text,
        )
            .into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn api_events(State(svc): State<Arc<UiService>>) -> Response {
    let Ok(permit) = svc.sse_permits.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "too_many_streams"})),
        )
            .into_response();
    };
    let rx = svc.snapshot_rx.clone();
    let shutdown_rx = svc.shutdown_rx.clone();
    // Wake the shared publisher immediately so a newly connected tab gets a fresh snapshot.
    svc.refresh_notify.notify_one();
    let initial = rx.borrow().clone();
    let stream = stream::unfold(
        (rx, shutdown_rx, Some(initial), permit),
        |(mut rx, mut shutdown_rx, first, permit)| async move {
            if *shutdown_rx.borrow() {
                return None;
            }
            if let Some(data) = first {
                if !data.is_empty() {
                    return Some((
                        Ok::<Event, Infallible>(Event::default().data(data.as_ref())),
                        (rx, shutdown_rx, None, permit),
                    ));
                }
                return Some((
                    Ok::<Event, Infallible>(Event::default().comment("init")),
                    (rx, shutdown_rx, None, permit),
                ));
            }
            tokio::select! {
                _ = shutdown_rx.changed() => None,
                changed = tokio::time::timeout(Duration::from_secs(15), rx.changed()) => {
                    match changed {
                        Ok(Ok(())) => {
                            let data = rx.borrow().clone();
                            Some((
                                Ok::<Event, Infallible>(Event::default().data(data.as_ref())),
                                (rx, shutdown_rx, None, permit),
                            ))
                        }
                        Ok(Err(_)) => None,
                        Err(_) => Some((
                            Ok::<Event, Infallible>(Event::default().comment("hb")),
                            (rx, shutdown_rx, None, permit),
                        )),
                    }
                }
            }
        },
    );
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

async fn api_drain(State(svc): State<Arc<UiService>>, UrlPath(host): UrlPath<String>) -> Response {
    set_drain(svc, host, true).await
}

async fn api_resume(State(svc): State<Arc<UiService>>, UrlPath(host): UrlPath<String>) -> Response {
    set_drain(svc, host, false).await
}

async fn set_drain(svc: Arc<UiService>, host: String, drained: bool) -> Response {
    let state = svc.state.clone();
    let config = svc.config.clone();
    let refresh = svc.refresh_notify.clone();
    match tokio::task::spawn_blocking(move || -> std::result::Result<(), StatusCode> {
        let known = load_inventory(&state, config.as_deref())
            .is_some_and(|cfg| cfg.hosts.iter().any(|h| h.id == host));
        if !known {
            return Err(StatusCode::NOT_FOUND);
        }
        let store = Store::open(&state).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let result = if drained {
            store.drain(&host, true)
        } else {
            store.resume(&host)
        };
        result.map_err(|_| StatusCode::BAD_REQUEST)?;
        record_audit(
            &store,
            if drained { "drain" } else { "resume" },
            json!({"host": host}),
        );
        notify::wake(&state);
        Ok(())
    })
    .await
    {
        Ok(Ok(())) => {
            refresh.notify_one();
            Json(json!({"ok": true, "drained": drained})).into_response()
        }
        Ok(Err(StatusCode::NOT_FOUND)) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "unknown_host"})),
        )
            .into_response(),
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "drain_failed"})),
        )
            .into_response(),
    }
}

async fn api_cancel(State(svc): State<Arc<UiService>>, UrlPath(id): UrlPath<String>) -> Response {
    let state = svc.state.clone();
    let refresh = svc.refresh_notify.clone();
    match tokio::task::spawn_blocking(move || -> Result<()> {
        let mut store = Store::open(&state)?;
        store.cancel(&id)?;
        record_audit(&store, "cancel", json!({"lease": id}));
        notify::wake(&state);
        Ok(())
    })
    .await
    {
        Ok(Ok(())) => {
            refresh.notify_one();
            Json(json!({"ok": true})).into_response()
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "cancel_failed"})),
        )
            .into_response(),
    }
}

pub fn router(state: PathBuf, config: Option<PathBuf>) -> Router {
    let (tx, rx) = watch::channel(false);
    let ui_token = std::env::var("HUSKER_FLEET_UI_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    router_internal(state, config, rx, Some(tx), ui_token)
}

pub fn router_with_shutdown(
    state: PathBuf,
    config: Option<PathBuf>,
    shutdown_rx: watch::Receiver<bool>,
) -> Router {
    let ui_token = std::env::var("HUSKER_FLEET_UI_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    router_internal(state, config, shutdown_rx, None, ui_token)
}

pub fn router_with_options(
    state: PathBuf,
    config: Option<PathBuf>,
    shutdown_rx: watch::Receiver<bool>,
    ui_token: Option<String>,
) -> Router {
    router_internal(state, config, shutdown_rx, None, ui_token)
}

fn router_internal(
    state: PathBuf,
    config: Option<PathBuf>,
    shutdown_rx: watch::Receiver<bool>,
    owned_shutdown_tx: Option<watch::Sender<bool>>,
    ui_token: Option<String>,
) -> Router {
    let csrf_token = generate_random_hex();
    // Derive the session cookie deterministically from `HUSKER_FLEET_UI_TOKEN`
    // via HMAC-SHA256 so restarting the UI with the same token keeps active
    // browser sessions alive, while rotating the token invalidates them immediately.
    let session_cookie = ui_token
        .as_deref()
        .map(derive_session_cookie)
        .unwrap_or_else(generate_random_hex);
    let index_html = INDEX_HTML_TEMPLATE.replace("__HUSKER_CSRF__", &csrf_token);
    let initial = load_snapshot(&state, config.as_deref())
        .ok()
        .and_then(|s| serde_json::to_string(&s).ok())
        .unwrap_or_default();
    let (tx, rx) = watch::channel(Arc::new(initial));
    let refresh_notify = Arc::new(Notify::new());

    // Single shared snapshot publisher for all SSE subscribers. Skips scanning
    // SQLite while zero SSE clients are connected (receiver_count <= 1) and
    // exits promptly when `shutdown_rx` signals.
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let bg_state = state.clone();
        let bg_config = config.clone();
        let bg_notify = refresh_notify.clone();
        let mut bg_shutdown = shutdown_rx.clone();
        handle.spawn(async move {
            loop {
                if *bg_shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    _ = bg_shutdown.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {},
                    _ = bg_notify.notified() => {},
                }
                if tx.receiver_count() == 0 {
                    break;
                }
                // `UiService` holds 1 baseline receiver; skip DB reads when no SSE tab is open.
                if tx.receiver_count() <= 1 {
                    continue;
                }
                let st = bg_state.clone();
                let cfg = bg_config.clone();
                if let Ok(Some(next)) = tokio::task::spawn_blocking(move || {
                    load_snapshot(&st, cfg.as_deref())
                        .ok()
                        .and_then(|s| serde_json::to_string(&s).ok())
                })
                .await
                    && next != **tx.borrow()
                {
                    let _ = tx.send(Arc::new(next));
                }
            }
        });
    }

    let blind = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
        .unwrap_or_else(|_| hmac::Key::new(hmac::HMAC_SHA256, csrf_token.as_bytes()));
    let svc = Arc::new(UiService {
        state,
        config,
        blind,
        csrf_token,
        session_cookie,
        ui_token,
        index_html,
        snapshot_rx: rx,
        refresh_notify,
        sse_permits: Arc::new(Semaphore::new(MAX_UI_SSE_STREAMS)),
        shutdown_rx,
        _owned_shutdown_tx: owned_shutdown_tx,
    });

    Router::new()
        .route("/", get(index))
        .route("/assets/styles.css", get(styles))
        .route("/assets/app.js", get(script))
        .route("/api/auth", post(api_auth))
        .route("/api/snapshot", get(api_snapshot))
        .route("/api/insights", get(api_insights))
        .route("/api/events", get(api_events))
        .route("/api/hosts/{id}/drain", post(api_drain))
        .route("/api/hosts/{id}/resume", post(api_resume))
        .route("/api/leases/{id}/cancel", post(api_cancel))
        .route("/metrics", get(api_metrics))
        .route("/healthz", get(|| async { StatusCode::OK }))
        .layer(middleware::from_fn_with_state(svc.clone(), guard_request))
        .with_state(svc)
}

pub async fn bind_listener(state: &Path, listen: SocketAddr) -> Result<tokio::net::TcpListener> {
    ensure!(
        listen.ip().is_loopback(),
        "UI listener must be loopback; use an HTTPS reverse proxy with authentication for remote access"
    );
    Store::open_read_only(state)?;
    Ok(tokio::net::TcpListener::bind(listen).await?)
}

pub async fn serve_on_listener(
    listener: tokio::net::TcpListener,
    state: &Path,
    config: Option<&Path>,
    shutdown: Option<watch::Receiver<bool>>,
) -> Result<()> {
    let (internal_tx, internal_rx) = watch::channel(false);
    let rx = if let Some(external) = shutdown {
        external
    } else {
        tokio::spawn(async move {
            if let Ok(mut terminate) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                tokio::select! {_ = tokio::signal::ctrl_c()=>{}, _ = terminate.recv()=>{}}
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
            let _ = internal_tx.send(true);
        });
        internal_rx
    };
    if std::env::var("HUSKER_FLEET_UI_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
        .is_none()
    {
        eprintln!(
            "Warning: Mission Control UI running without HUSKER_FLEET_UI_TOKEN (loopback-only). \
             On shared machines, set HUSKER_FLEET_UI_TOKEN to require authentication."
        );
    }
    let app = router_with_shutdown(
        state.to_path_buf(),
        config.map(Path::to_path_buf),
        rx.clone(),
    );
    let mut graceful_rx = rx;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            while !*graceful_rx.borrow() {
                if graceful_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await?;
    Ok(())
}

pub async fn serve(
    state: &Path,
    config: Option<&Path>,
    listen: SocketAddr,
    shutdown: Option<watch::Receiver<bool>>,
) -> Result<()> {
    let listener = bind_listener(state, listen).await?;
    serve_on_listener(listener, state, config, shutdown).await
}
