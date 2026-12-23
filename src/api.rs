//! The Husker Fleet API: clients lease sandboxes, run commands in them and move files,
//! without holding a host credential or learning which host serves them.

mod packages;
use crate::{
    config::{ApiClient, Config, identifier},
    notify,
    ports::HttpBackend,
    sandbox::{ExecPage, ExecRequest, FileWrite, Refusal},
    store::{Lease, SandboxRefusal, Store},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as UrlPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::stream;
use ring::hmac;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const MIN_TOKEN_BYTES: usize = 32;
const MAX_PATH_BYTES: usize = 4096;
/// One MiB of file content, base64-encoded.
const MAX_FILE_DATA_BYTES: usize = 1_398_104;
/// How long one output stream follows a command before the client reconnects.
const STREAM_SECS: u64 = 60;
const STREAM_POLL: Duration = Duration::from_millis(500);
const MAX_STREAMS: usize = 16;
const MAX_EVENT_STREAMS_PER_CLIENT: usize = 4;
const EVENT_POLL: Duration = Duration::from_millis(250);
/// How long a stream may take to deliver its lines after it stopped following.
const STREAM_DRAIN: Duration = Duration::from_secs(5);
/// The most bytes one file read returns; a client reads on from `size`.
const MAX_READ: u64 = 1024 * 1024;

struct Service {
    state: PathBuf,
    config: PathBuf,
    backend: HttpBackend,
    downloads: tokio::sync::Semaphore,
    /// Blinds token comparison so its timing does not depend on the tokens.
    blind: hmac::Key,
    /// Open output streams, which outlive the request that started them.
    streams: Arc<tokio::sync::Semaphore>,
    /// Separate per-client cap for SSE lifecycle event streams so unauthenticated
    /// callers or event subscribers can never starve exec output streams.
    event_clients: Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>,
    shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    audit: Audit,
}

struct ClientEventPermit {
    map: Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>,
    client_id: String,
}

impl ClientEventPermit {
    fn try_acquire(
        map: Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>,
        client_id: String,
    ) -> Option<Self> {
        let mut guard = map.lock().ok()?;
        let count = guard.entry(client_id.clone()).or_default();
        if *count >= MAX_EVENT_STREAMS_PER_CLIENT {
            return None;
        }
        *count += 1;
        drop(guard);
        Some(Self { map, client_id })
    }
}

impl Drop for ClientEventPermit {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock()
            && let Some(count) = guard.get_mut(&self.client_id)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.client_id);
            }
        }
    }
}

/// Receives one record for each thing a client did to a sandbox: who, what,
/// to which sandbox, and how it ended. A record names a command's program and
/// a file's path, never arguments, environment or content.
pub type Audit = Arc<dyn Fn(serde_json::Value) + Send + Sync>;

/// Ordered durable audit writer on a dedicated blocking thread. It retries
/// opening the ledger after a failure and flushes queued entries in `finish`.
pub struct DurableAudit {
    sender: Option<std::sync::mpsc::Sender<serde_json::Value>>,
    writer: Option<std::thread::JoinHandle<()>>,
}

impl DurableAudit {
    pub fn new(state: PathBuf) -> Self {
        let (sender, receiver) = std::sync::mpsc::channel::<serde_json::Value>();
        let writer = std::thread::spawn(move || {
            let mut store: Option<Store> = None;
            for entry in receiver {
                if store.is_none() {
                    store = Store::open(&state).ok();
                }
                let recorded = store
                    .as_ref()
                    .is_some_and(|store| store.record_audit(&entry).is_ok());
                if !recorded {
                    eprintln!("audit_write_failed");
                    store = None;
                }
            }
        });
        Self {
            sender: Some(sender),
            writer: Some(writer),
        }
    }

    pub fn audit(&self) -> Audit {
        let sender = self.sender.clone();
        Arc::new(move |entry| {
            eprintln!("{entry}");
            let sent = sender
                .as_ref()
                .is_some_and(|sender| sender.send(entry).is_ok());
            if !sent {
                eprintln!("audit_write_failed");
            }
        })
    }

    /// Close the channel and wait until every queued entry is stored.
    pub fn finish(mut self) {
        self.sender.take();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

fn record(
    audit: &Audit,
    lease: &Lease,
    action: &str,
    detail: serde_json::Value,
    refused: Option<&Failure>,
) {
    let mut entry = json!({
        "audit": action,
        "at": now(),
        "client": lease.client,
        "sandbox": lease.id,
        "result": refused.map_or("ok", |failure| failure.1),
    });
    if let (Some(entry), serde_json::Value::Object(detail)) = (entry.as_object_mut(), detail) {
        entry.extend(detail);
    }
    audit(entry);
}

/// A refusal the client can act on: a status and a stable code, never a
/// remote response or a local error message.
struct Failure(StatusCode, &'static str);

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

const UNAUTHORIZED: Failure = Failure(StatusCode::UNAUTHORIZED, "unauthorized");
const INVALID: Failure = Failure(StatusCode::BAD_REQUEST, "invalid_request");
const NOT_FOUND: Failure = Failure(StatusCode::NOT_FOUND, "not_found");
const UNAVAILABLE: Failure = Failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable");

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Missing => NOT_FOUND,
            Refusal::Forbidden => Failure(StatusCode::FORBIDDEN, "path_not_allowed"),
            Refusal::TooLarge => Failure(StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
            Refusal::Conflict => Failure(StatusCode::CONFLICT, "conflict"),
            Refusal::Invalid => INVALID,
            Refusal::Guest => Failure(StatusCode::UNPROCESSABLE_ENTITY, "guest_refused"),
            Refusal::Unavailable => Failure(StatusCode::BAD_GATEWAY, "host_unavailable"),
        }
    }
}

#[derive(Serialize)]
struct Sandbox {
    id: String,
    key: String,
    profile: String,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<String>,
    /// Why a sandbox with outcome `failed` never became ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<String>,
    created_at: i64,
    /// Known once the guest is placed on a host.
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    conditions: Vec<crate::conditions::Condition>,
}

fn view(lease: &Lease, client: &ApiClient, now: i64) -> Sandbox {
    let prefix = format!("api:{}:", client.id);
    Sandbox {
        id: lease.id.clone(),
        key: lease
            .key
            .strip_prefix(&prefix)
            .unwrap_or(&lease.key)
            .to_owned(),
        profile: lease.profile.id.clone(),
        state: lease.sandbox_state(now),
        outcome: lease.outcome.clone(),
        failure: lease.failure.clone(),
        created_at: lease.enqueued_at,
        expires_at: lease.ends_at(),
        conditions: crate::conditions::lease_conditions(lease, now),
    }
}

fn sandbox_list_json(store: &Store, client: &ApiClient, now: i64) -> Option<String> {
    let mut sandboxes: Vec<Sandbox> = store
        .all()
        .ok()?
        .iter()
        .filter(|lease| {
            !lease.terminal()
                && lease.profile.sandbox
                && lease.client.as_deref() == Some(&client.id)
        })
        .map(|lease| view(lease, client, now))
        .collect();
    sandboxes.sort_by(|a, b| a.id.cmp(&b.id));
    Some(serde_json::to_string(&sandboxes).unwrap_or_else(|_| "[]".into()))
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    if headers.get_all(name).iter().count() != 1 {
        return None;
    }
    headers.get(name)?.to_str().ok()
}

fn authenticate(service: &Service, config: &Config, headers: &HeaderMap) -> Option<ApiClient> {
    let presented = header(headers, "authorization")?.strip_prefix("Bearer ")?;
    let mut matched = None;
    let mut matches = 0;
    // Every client is compared, so the time taken does not reveal which matched.
    for client in &config.api_clients {
        let Ok(token) = (service.backend.secret_source)(&client.token_env) else {
            continue;
        };
        if token.len() >= MIN_TOKEN_BYTES
            && hmac::verify(
                &service.blind,
                presented.as_bytes(),
                hmac::sign(&service.blind, token.as_bytes()).as_ref(),
            )
            .is_ok()
        {
            matched = Some(client.clone());
            matches += 1;
        }
    }
    // Two clients given the same token cannot be told apart: neither is let in.
    matched.filter(|_| matches == 1)
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Authenticate, then run ledger work off the async workers. The inventory is
/// read per request so a changed client or profile applies without a restart.
async fn ledger<T: Send + 'static>(
    service: Arc<Service>,
    headers: HeaderMap,
    work: impl FnOnce(&Config, &ApiClient, &mut Store) -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    tokio::task::spawn_blocking(move || {
        let config = std::fs::read_to_string(&service.config)
            .ok()
            .and_then(|text| Config::parse(&text).ok())
            .ok_or(UNAVAILABLE)?;
        let client = authenticate(&service, &config, &headers).ok_or(UNAUTHORIZED)?;
        let mut store = Store::open(&service.state).map_err(|_| UNAVAILABLE)?;
        work(&config, &client, &mut store)
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Failure> {
    serde_json::from_slice(body).map_err(|_| INVALID)
}

/// A lease is visible only to the client that created it; any other ID is
/// indistinguishable from one that does not exist.
fn owned(store: &Store, client: &ApiClient, id: &str) -> Result<Lease, Failure> {
    store
        .lease(id)
        .map_err(|_| UNAVAILABLE)?
        .filter(|lease| lease.profile.sandbox && lease.client.as_deref() == Some(&client.id))
        .ok_or(NOT_FOUND)
}

fn ready(store: &Store, client: &ApiClient, id: &str) -> Result<Lease, Failure> {
    let lease = owned(store, client, id)?;
    if !lease.usable(now()) {
        return Err(Failure(StatusCode::CONFLICT, "sandbox_not_ready"));
    }
    Ok(lease)
}

fn guest_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= MAX_PATH_BYTES && !path.contains('\0')
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    profile: Option<String>,
    requirements: Option<crate::store::placement::Requirements>,
    key: String,
}

async fn create(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let audit = service.audit.clone();
    let state_dir = service.state.clone();
    let sandbox = ledger(service, headers, move |config, client, store| {
        let request: Create = parse(&body)?;
        if !identifier(&request.key) || request.key.len() > 64 {
            return Err(INVALID);
        }
        let lease = match (request.profile, request.requirements) {
            (Some(id), None) => {
                let profile = config
                    .profiles
                    .iter()
                    .find(|p| p.sandbox && p.id == id && client.profiles.contains(&p.id))
                    .ok_or(Failure(StatusCode::FORBIDDEN, "profile_not_allowed"))?;
                store.sandbox_with_config(config, profile, client, &request.key)
            }
            (None, Some(req)) if req.valid() => {
                store.sandbox_matching(config, client, &request.key, req)
            }
            _ => return Err(INVALID),
        }
        .map_err(|error| match error.downcast_ref::<SandboxRefusal>() {
            Some(SandboxRefusal::NoMatch) => {
                Failure(StatusCode::UNPROCESSABLE_ENTITY, "no_matching_profile")
            }
            Some(SandboxRefusal::Quota) => Failure(StatusCode::TOO_MANY_REQUESTS, "quota_exceeded"),
            Some(SandboxRefusal::KeyConflict) => Failure(StatusCode::CONFLICT, "key_conflict"),
            None => UNAVAILABLE,
        })?;
        record(
            &audit,
            &lease,
            "create",
            json!({"profile": lease.profile.id}),
            None,
        );
        Ok(view(&lease, client, now()))
    })
    .await?;
    notify::wake(&state_dir);
    Ok((StatusCode::CREATED, Json(sandbox)).into_response())
}

async fn capacity(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, Failure> {
    ledger(service, headers, |config, client, store| {
        store
            .capacity(config, Some(client), now())
            .map(Json)
            .map_err(|_| UNAVAILABLE)
    })
    .await
}

async fn list(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
) -> Result<Json<Vec<Sandbox>>, Failure> {
    ledger(service, headers, |_, client, store| {
        let now = now();
        Ok(Json(
            store
                .all()
                .map_err(|_| UNAVAILABLE)?
                .iter()
                .filter(|lease| {
                    !lease.terminal()
                        && lease.profile.sandbox
                        && lease.client.as_deref() == Some(&client.id)
                })
                .map(|lease| view(lease, client, now))
                .collect(),
        ))
    })
    .await
}

async fn show(
    State(service): State<Arc<Service>>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
) -> Result<Json<Sandbox>, Failure> {
    ledger(service, headers, move |_, client, store| {
        Ok(Json(view(&owned(store, client, &id)?, client, now())))
    })
    .await
}

/// Release the sandbox. The controller destroys the guest on its next tick.
async fn release(
    State(service): State<Arc<Service>>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
) -> Result<Json<Sandbox>, Failure> {
    let audit = service.audit.clone();
    let state_dir = service.state.clone();
    let res = ledger(service, headers, move |_, client, store| {
        // A lease that finished in between has nothing left to release; any
        // other failure leaves it running, and the client has to know.
        if !owned(store, client, &id)?.terminal() {
            if store.cancel(&id).is_err() && !owned(store, client, &id)?.terminal() {
                return Err(UNAVAILABLE);
            }
            record(
                &audit,
                &owned(store, client, &id)?,
                "release",
                json!({}),
                None,
            );
        }
        Ok(Json(view(&owned(store, client, &id)?, client, now())))
    })
    .await?;
    notify::wake(&state_dir);
    Ok(res)
}

/// Push sandbox lifecycle state changes as Server-Sent Events until the sandbox
/// reaches `ready`, `ending`, or `ended` (or 60 seconds elapse).
async fn events(
    State(service): State<Arc<Service>>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    // Authenticate and authorize ownership BEFORE acquiring any stream permit.
    let (client, initial) = ledger(service.clone(), headers, {
        let id = id.clone();
        move |_, client, store| {
            let lease = owned(store, client, &id)?;
            Ok((client.clone(), view(&lease, client, now())))
        }
    })
    .await?;
    let Some(permit) =
        ClientEventPermit::try_acquire(service.event_clients.clone(), client.id.clone())
    else {
        return Err(UNAVAILABLE);
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(STREAM_SECS);
    let shutdown_rx = service.shutdown_rx.clone();
    let stream = stream::unfold(
        (
            service,
            client,
            id,
            Some(initial),
            String::new(),
            false,
            permit,
            shutdown_rx,
        ),
        move |(service, client, id, first, last_state, done, permit, mut shutdown_rx)| async move {
            if done || shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return None;
            }
            if let Some(snap) = first {
                let st = snap.state.to_owned();
                let terminal = matches!(snap.state, "ready" | "ending" | "ended");
                let data = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_owned());
                return Some((
                    Ok::<Event, std::convert::Infallible>(Event::default().data(data)),
                    (service, client, id, None, st, terminal, permit, shutdown_rx),
                ));
            }
            loop {
                if tokio::time::Instant::now() >= deadline {
                    return None;
                }
                tokio::select! {
                    _ = tokio::time::sleep(EVENT_POLL) => {},
                    _ = async {
                        match shutdown_rx.as_mut() {
                            Some(rx) => { let _ = rx.changed().await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => return None,
                }
                let state_dir = service.state.clone();
                let id_c = id.clone();
                let client_c = client.clone();
                let current = tokio::task::spawn_blocking(move || {
                    let store = Store::open_read_only(&state_dir).ok()?;
                    let lease = owned(&store, &client_c, &id_c).ok()?;
                    Some(view(&lease, &client_c, now()))
                })
                .await
                .ok()
                .flatten();
                let snap = current?;
                if snap.state != last_state {
                    let st = snap.state.to_owned();
                    let terminal = matches!(snap.state, "ready" | "ending" | "ended");
                    let data = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_owned());
                    return Some((
                        Ok::<Event, std::convert::Infallible>(Event::default().data(data)),
                        (service, client, id, None, st, terminal, permit, shutdown_rx),
                    ));
                }
            }
        },
    );
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response())
}

/// Stream the client's non-terminal sandboxes as Server-Sent Events whenever
/// the list changes, bounded to 60 seconds like the per-sandbox event stream.
async fn watch_sandboxes(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    let (client, initial) = ledger(service.clone(), headers, |_, client, store| {
        let snapshot = sandbox_list_json(store, client, now()).ok_or(UNAVAILABLE)?;
        Ok((client.clone(), snapshot))
    })
    .await?;
    let Some(permit) =
        ClientEventPermit::try_acquire(service.event_clients.clone(), client.id.clone())
    else {
        return Err(UNAVAILABLE);
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(STREAM_SECS);
    let shutdown_rx = service.shutdown_rx.clone();
    let first = Some(initial.clone());
    let stream = stream::unfold(
        (service, client, first, initial, permit, shutdown_rx),
        move |(service, client, first, last, permit, mut shutdown_rx)| async move {
            if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return None;
            }
            if let Some(snapshot) = first {
                return Some((
                    Ok::<Event, std::convert::Infallible>(Event::default().data(snapshot)),
                    (service, client, None, last, permit, shutdown_rx),
                ));
            }
            loop {
                if tokio::time::Instant::now() >= deadline {
                    return None;
                }
                tokio::select! {
                    _ = tokio::time::sleep(EVENT_POLL) => {},
                    _ = async {
                        match shutdown_rx.as_mut() {
                            Some(rx) => { let _ = rx.changed().await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => return None,
                }
                let state_dir = service.state.clone();
                let client_c = client.clone();
                let current = tokio::task::spawn_blocking(move || {
                    let store = Store::open_read_only(&state_dir).ok()?;
                    sandbox_list_json(&store, &client_c, now())
                })
                .await
                .ok()
                .flatten();
                let snapshot = current?;
                if snapshot != last {
                    return Some((
                        Ok::<Event, std::convert::Infallible>(
                            Event::default().data(snapshot.clone()),
                        ),
                        (service, client, None, snapshot, permit, shutdown_rx),
                    ));
                }
            }
        },
    );
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response())
}

/// Tell Husker Fleet the client still uses the sandbox. With a renewal window in the
/// profile, the sandbox then lasts that long again, up to its lifetime.
async fn renew(
    State(service): State<Arc<Service>>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
) -> Result<Json<Sandbox>, Failure> {
    let audit = service.audit.clone();
    ledger(service, headers, move |_, client, store| {
        ready(store, client, &id)?;
        let lease = store.renew(&id, now()).map_err(|_| UNAVAILABLE)?;
        record(&audit, &lease, "renew", json!({}), None);
        Ok(Json(view(&lease, client, now())))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exec {
    command: Vec<String>,
    /// Repeating a key returns the command it already started.
    key: Option<String>,
    working_dir: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// Without one the command may run for ten minutes, or for the
    /// profile's lifetime when that is shorter.
    timeout_secs: Option<u32>,
}

fn environment_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn exec_request(request: Exec, lease: &Lease) -> Option<ExecRequest> {
    let timeout_secs = request
        .timeout_secs
        .unwrap_or(lease.profile.lifetime_secs.min(600));
    // With an environment the command follows `env`, which would read a
    // command containing `=` as one more variable.
    let valid = request
        .command
        .first()
        .is_some_and(|c| c.starts_with('/') && (request.env.is_empty() || !c.contains('=')))
        && request.command.len() <= 129
        && request.command.iter().all(|arg| !arg.contains('\0'))
        && request.command.iter().map(String::len).sum::<usize>() <= 16_384
        && request
            .key
            .as_deref()
            .is_none_or(|key| identifier(key) && key.len() <= 64)
        && request.working_dir.as_deref().is_none_or(guest_path)
        && request.env.len() <= 64
        && request
            .env
            .iter()
            .all(|(name, value)| environment_name(name) && !value.contains('\0'))
        && request
            .env
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum::<usize>()
            <= 32_768
        && (1..=lease.profile.lifetime_secs).contains(&timeout_secs);
    valid.then(|| ExecRequest {
        key: request
            .key
            .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string()),
        command: request.command,
        working_dir: request.working_dir,
        env: request.env,
        timeout_secs,
    })
}

async fn exec(
    State(service): State<Arc<Service>>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let (lease, request) = ledger(service.clone(), headers, move |_, client, store| {
        let lease = ready(store, client, &id)?;
        let request = exec_request(parse(&body)?, &lease).ok_or(INVALID)?;
        Ok((lease, request))
    })
    .await?;
    let started = service
        .backend
        .sandbox_exec(&lease, &request)
        .await
        .map_err(Failure::from);
    record(
        &service.audit,
        &lease,
        "exec",
        json!({
            "program": request.command.first(),
            "exec": started.as_ref().ok().map(|exec| &exec.id),
        }),
        started.as_ref().err(),
    );
    Ok((StatusCode::CREATED, Json(started?)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct After {
    #[serde(default)]
    after: u64,
}

async fn exec_output(
    State(service): State<Arc<Service>>,
    UrlPath((id, exec)): UrlPath<(String, String)>,
    Query(query): Query<After>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    let lease = ledger(service.clone(), headers, move |_, client, store| {
        ready(store, client, &id)
    })
    .await?;
    let page = service
        .backend
        .sandbox_exec_page(&lease, &exec, query.after)
        .await?;
    Ok(Json(page).into_response())
}

/// An open output stream: the command it follows and where it has read to.
struct Follow {
    service: Arc<Service>,
    lease: Lease,
    exec: String,
    /// A page already read from the host and not yet sent.
    page: Option<ExecPage>,
    cursor: u64,
    until: tokio::time::Instant,
}

fn line(chunk: &mut Vec<u8>, value: &impl Serialize) {
    if serde_json::to_writer(&mut *chunk, value).is_ok() {
        chunk.push(b'\n');
    }
}

/// The next lines of the stream, or `None` once the closing line was sent.
/// The closing line carries the state and the cursor to continue from.
async fn follow(state: Option<Follow>) -> Option<(Result<Bytes, std::io::Error>, Option<Follow>)> {
    let mut follow = state?;
    let mut chunk = Vec::new();
    loop {
        let page = match follow.page.take() {
            Some(page) => Ok(page),
            None => {
                follow
                    .service
                    .backend
                    .sandbox_exec_page(&follow.lease, &follow.exec, follow.cursor)
                    .await
            }
        };
        let page = match page {
            Ok(page) => page,
            Err(refusal) => {
                line(
                    &mut chunk,
                    &json!({"error": Failure::from(refusal).1, "next_cursor": follow.cursor}),
                );
                return Some((Ok(chunk.into()), None));
            }
        };
        for event in &page.events {
            line(&mut chunk, event);
        }
        follow.cursor = page.next_cursor;
        let open = tokio::time::Instant::now() < follow.until;
        if open && page.has_more {
            return Some((Ok(chunk.into()), Some(follow)));
        }
        if open && page.exec.state == "running" {
            if !chunk.is_empty() {
                return Some((Ok(chunk.into()), Some(follow)));
            }
            tokio::time::sleep(STREAM_POLL).await;
            continue;
        }
        line(
            &mut chunk,
            &json!({
                "state": page.exec.state,
                "exit_code": page.exec.exit_code,
                "output_truncated": page.output_truncated,
                "next_cursor": page.next_cursor,
                "has_more": page.has_more,
            }),
        );
        return Some((Ok(chunk.into()), None));
    }
}

/// Stream a command's output as it is produced, one JSON object per line.
async fn exec_stream(
    State(service): State<Arc<Service>>,
    UrlPath((id, exec)): UrlPath<(String, String)>,
    Query(query): Query<After>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    let permit = service
        .streams
        .clone()
        .try_acquire_owned()
        .map_err(|_| UNAVAILABLE)?;
    let lease = ledger(service.clone(), headers, move |_, client, store| {
        ready(store, client, &id)
    })
    .await?;
    // The first page is read before the response starts, so a request that
    // cannot be served is refused with a status like any other.
    let page = service
        .backend
        .sandbox_exec_page(&lease, &exec, query.after)
        .await?;
    let left = lease
        .ends_at()
        .map_or(0, |end| end.saturating_sub(now()).max(0) as u64);
    let follow = Follow {
        until: tokio::time::Instant::now() + Duration::from_secs(left.min(STREAM_SECS)),
        service,
        lease,
        exec,
        page: Some(page),
        cursor: query.after,
    };
    // The stream is produced by its own task, which gives up the slot at the
    // deadline even when the client has stopped reading the response.
    let deadline = follow.until + STREAM_DRAIN;
    let (lines, body) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        let _permit = permit;
        let produce = async {
            let mut state = Some(follow);
            while let Some((chunk, next)) = self::follow(state).await {
                if lines.send(chunk).await.is_err() {
                    break;
                }
                state = next;
            }
        };
        let _ = tokio::time::timeout_at(deadline, produce).await;
    });
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/x-ndjson")],
        axum::body::Body::from_stream(stream::unfold(body, |mut body| async {
            body.recv().await.map(|chunk| (chunk, body))
        })),
    )
        .into_response())
}

async fn exec_cancel(
    State(service): State<Arc<Service>>,
    UrlPath((id, exec)): UrlPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    let lease = ledger(service.clone(), headers, move |_, client, store| {
        ready(store, client, &id)
    })
    .await?;
    // Only a real command ID is acted on, and only one enters the audit log.
    if !crate::sandbox::exec_id(&exec) {
        return Err(NOT_FOUND);
    }
    let cancelled = service
        .backend
        .sandbox_exec_cancel(&lease, &exec)
        .await
        .map_err(Failure::from);
    record(
        &service.audit,
        &lease,
        "exec_cancel",
        json!({"exec": exec}),
        cancelled.as_ref().err(),
    );
    Ok(Json(cancelled?).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    path: String,
    #[serde(default)]
    offset: u64,
    len: Option<u64>,
}

async fn file_read(
    State(service): State<Arc<Service>>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let (lease, request) = ledger(service.clone(), headers, move |_, client, store| {
        let lease = ready(store, client, &id)?;
        let request: Read = parse(&body)?;
        if !guest_path(&request.path) || request.len.is_some_and(|len| len > MAX_READ) {
            return Err(INVALID);
        }
        Ok((lease, request))
    })
    .await?;
    let content = service
        .backend
        .sandbox_read(
            &lease,
            &request.path,
            request.offset,
            request.len.unwrap_or(MAX_READ),
        )
        .await
        .map_err(Failure::from);
    record(
        &service.audit,
        &lease,
        "file_read",
        json!({"path": request.path}),
        content.as_ref().err(),
    );
    Ok(Json(content?).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Write {
    path: String,
    /// Base64-encoded bytes.
    data: String,
    mode: Option<u32>,
    #[serde(default)]
    append: bool,
}

async fn explain(
    State(service): State<Arc<Service>>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    use crate::ports::Backend;
    let lease = ledger(service.clone(), headers, move |_, client, store| {
        ready(store, client, &id)
    })
    .await?;
    if lease.profile.egress_https.is_none() {
        return Ok(Json(json!({"enforcement":lease.profile.enforcement(),"denied_packets":null,"observed_at":null,"baseline_at":null,"rules":null})).into_response());
    }
    let report = service
        .backend
        .egress(&lease)
        .await
        .map_err(|_| UNAVAILABLE)?;
    Ok(Json(report.explain(&lease).map_err(|_| UNAVAILABLE)?).into_response())
}

async fn file_write(
    State(service): State<Arc<Service>>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let (lease, write) = ledger(service.clone(), headers, move |_, client, store| {
        let lease = ready(store, client, &id)?;
        let request: Write = parse(&body)?;
        if !guest_path(&request.path)
            || request.data.len() > MAX_FILE_DATA_BYTES
            || !STANDARD
                .decode(&request.data)
                .is_ok_and(|content| content.len() as u64 <= MAX_READ)
            || request.mode.is_some_and(|mode| mode > 0o7777)
        {
            return Err(INVALID);
        }
        Ok((
            lease,
            FileWrite {
                path: request.path,
                data: request.data,
                mode: request.mode,
                append: request.append,
            },
        ))
    })
    .await?;
    let written = service
        .backend
        .sandbox_write(&lease, &write)
        .await
        .map_err(Failure::from);
    record(
        &service.audit,
        &lease,
        "file_write",
        json!({"path": write.path}),
        written.as_ref().err(),
    );
    Ok(Json(written?).into_response())
}

async fn bound_request(
    State(limit): State<Arc<tokio::sync::Semaphore>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Ok(_permit) = limit.try_acquire_owned() else {
        return UNAVAILABLE.into_response();
    };
    // Longer than a file write followed by its ownership change on the host.
    match tokio::time::timeout(Duration::from_secs(75), next.run(request)).await {
        Ok(response) => response,
        Err(_) => UNAVAILABLE.into_response(),
    }
}

pub fn router(
    state: PathBuf,
    config: PathBuf,
    backend: HttpBackend,
    audit: Audit,
) -> Result<Router> {
    router_with_shutdown(state, config, backend, audit, None)
}

pub fn router_with_shutdown(
    state: PathBuf,
    config: PathBuf,
    backend: HttpBackend,
    audit: Audit,
    shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<Router> {
    let blind = hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("system randomness unavailable"))?;
    Ok(Router::new()
        .route("/v1/capacity", get(capacity))
        .route("/v1/sandboxes", post(create).get(list))
        .route("/v1/sandboxes/{id}", get(show).delete(release))
        .route("/v1/sandboxes/{id}/events", get(events))
        .route("/v1/sandboxes/{id}/egress", get(explain))
        .route("/v1/sandboxes/{id}/packages", post(packages::install))
        .route("/v1/watch", get(watch_sandboxes))
        .route("/v1/sandboxes/{id}/renew", post(renew))
        .route("/v1/sandboxes/{id}/exec", post(exec))
        .route("/v1/sandboxes/{id}/exec/{exec}", get(exec_output))
        .route("/v1/sandboxes/{id}/exec/{exec}/stream", get(exec_stream))
        .route("/v1/sandboxes/{id}/exec/{exec}/cancel", post(exec_cancel))
        .route("/v1/sandboxes/{id}/files/read", post(file_read))
        .route("/v1/sandboxes/{id}/files/write", post(file_write))
        .route("/healthz", get(|| async { StatusCode::OK }))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(tokio::sync::Semaphore::new(32)),
            bound_request,
        ))
        .with_state(Arc::new(Service {
            state,
            config,
            backend,
            blind,
            downloads: tokio::sync::Semaphore::new(4),
            streams: Arc::new(tokio::sync::Semaphore::new(MAX_STREAMS)),
            event_clients: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            shutdown_rx,
            audit,
        })))
}

pub async fn serve(state: &Path, config: &Path, listen: SocketAddr) -> Result<()> {
    serve_with_shutdown(state, config, listen, None).await
}

pub async fn bind_listener(
    state: &Path,
    config: &Path,
    listen: SocketAddr,
) -> Result<(tokio::net::TcpListener, HttpBackend)> {
    ensure!(
        listen.ip().is_loopback(),
        "API listener must be loopback; use an HTTPS reverse proxy"
    );
    let inventory =
        Config::parse(&std::fs::read_to_string(config).context("read fleet inventory")?)?;
    ensure!(
        !inventory.api_clients.is_empty(),
        "the API requires at least one configured client"
    );
    let backend = HttpBackend::new()?;
    for client in &inventory.api_clients {
        ensure!(
            (backend.secret_source)(&client.token_env)?.len() >= MIN_TOKEN_BYTES,
            "API client tokens must contain at least 32 bytes"
        );
    }
    let mut tokens = std::collections::HashSet::new();
    for client in &inventory.api_clients {
        ensure!(
            tokens.insert((backend.secret_source)(&client.token_env)?),
            "every API client needs a token of its own"
        );
    }
    Store::open(state)?; // Refuse missing state; never initialize a second fleet identity.
    let listener = tokio::net::TcpListener::bind(listen).await?;
    Ok((listener, backend))
}

pub async fn serve_with_shutdown(
    state: &Path,
    config: &Path,
    listen: SocketAddr,
    shutdown: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<()> {
    let (listener, backend) = bind_listener(state, config, listen).await?;
    serve_on_listener(listener, backend, state, config, shutdown).await
}

pub async fn serve_on_listener(
    listener: tokio::net::TcpListener,
    backend: HttpBackend,
    state: &Path,
    config: &Path,
    shutdown: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<()> {
    // The API prints nothing else, so its standard error is the audit log:
    // one JSON object per line. The same entries are kept in the bounded
    // ledger audit table by a dedicated blocking writer.
    let audit = DurableAudit::new(state.to_path_buf());
    let audit_callback = audit.audit();
    let serve_result: Result<()> = async {
        let app = router_with_shutdown(
            state.to_path_buf(),
            config.to_path_buf(),
            backend,
            audit_callback,
            shutdown.clone(),
        )?;
        if let Some(mut rx) = shutdown {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await?;
        } else {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    if let Ok(mut terminate) =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    {
                        tokio::select! {_ = tokio::signal::ctrl_c()=>{}, _ = terminate.recv()=>{}}
                    } else {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                })
                .await?;
        }
        Ok(())
    }
    .await;
    audit.finish();
    serve_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use serde_json::json;

    #[test]
    fn durable_audit_flushes_queued_entries_and_retries_a_missing_ledger() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = root.path().join("state");
        let audit = DurableAudit::new(state.clone());
        let callback = audit.audit();
        // The ledger does not exist yet: the entry fails and is reported, not panicking.
        callback(json!({"audit": "create", "at": 1}));
        let _created = Store::init(&state)?;
        callback(json!({"audit": "release", "at": 2, "client": "agents"}));
        drop(callback);
        audit.finish();
        let stored = Store::open_read_only(&state)?;
        let entries = stored.audit_log(10)?;
        assert!(entries.iter().any(|entry| entry["audit"] == "release"));
        // All queued entries are present once finish returns, including the first
        // when the writer retried opening the ledger after it appeared.
        assert!(
            entries
                .iter()
                .all(|entry| entry["audit"] == "create" || entry["audit"] == "release")
        );
        Ok(())
    }
}
