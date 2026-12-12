//! Signed notifications are durable hints, never authority to allocate a runner.
use crate::{config::Config, store::Store};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use ring::{digest, hmac};
use rusqlite::{TransactionBehavior, params};
use serde_json::Value;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hint {
    pub repository: String,
    pub generation: i64,
    pub pending_since: i64,
}

impl Store {
    /// Delivery ID and body digest both deduplicate: delivery headers are unsigned.
    pub fn webhook_hint(
        &mut self,
        delivery: &str,
        digest: &str,
        repository: &str,
        now: i64,
    ) -> Result<bool> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM webhook_deliveries WHERE received_at < ?1",
            [now.saturating_sub(86400)],
        )?;
        let duplicate: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM webhook_deliveries WHERE delivery=?1 OR digest=?2)",
            params![delivery, digest],
            |r| r.get(0),
        )?;
        if duplicate {
            tx.commit()?;
            return Ok(false);
        }
        let count: i64 =
            tx.query_row("SELECT COUNT(*) FROM webhook_deliveries", [], |r| r.get(0))?;
        ensure!(count < 20000, "webhook delivery budget exhausted");
        let hints: i64 = tx.query_row(
            "SELECT COUNT(*) FROM webhook_hints WHERE repository != ?1",
            [repository],
            |r| r.get(0),
        )?;
        ensure!(hints < 64, "webhook scope budget exhausted");
        tx.execute(
            "INSERT INTO webhook_deliveries VALUES (?1,?2,?3)",
            params![delivery, digest, now],
        )?;
        tx.execute("INSERT INTO webhook_hints VALUES (?1,1,?2) ON CONFLICT(repository) DO UPDATE SET generation=generation+1", params![repository,now])?;
        tx.commit()?;
        Ok(true)
    }

    pub fn webhook_hints(&self) -> Result<Vec<Hint>> {
        let exists: bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='webhook_hints')",[],|r|r.get(0))?;
        if !exists {
            return Ok(Vec::new());
        } // Read-only pre-upgrade snapshots remain inspectable.
        let mut stmt=self.conn.prepare("SELECT repository,generation,pending_since FROM webhook_hints ORDER BY pending_since,repository")?;
        Ok(stmt
            .query_map([], |r| {
                Ok(Hint {
                    repository: r.get(0)?,
                    generation: r.get(1)?,
                    pending_since: r.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// A notification arriving during a scan must remain pending for another scan.
    pub fn acknowledge_webhook(&self, hint: &Hint) -> Result<()> {
        self.conn.execute(
            "DELETE FROM webhook_hints WHERE repository=?1 AND generation=?2",
            params![hint.repository, hint.generation],
        )?;
        Ok(())
    }
}

pub fn authorized_repository(config: &Config, payload: &Value) -> Option<String> {
    if payload["installation"]["id"].as_u64()? != config.github_app.as_ref()?.installation_id
        || !payload["repository"]["private"].as_bool()?
        || payload["repository"]["archived"].as_bool() == Some(true)
    {
        return None;
    }
    let repository = payload["repository"]["full_name"]
        .as_str()?
        .to_ascii_lowercase();
    let (owner, name) = repository.split_once('/')?;
    if owner.is_empty()
        || name.is_empty()
        || repository.len() > 200
        || !repository
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
        || name.contains('/')
    {
        return None;
    }
    let explicit = config.profiles.iter().any(|p| {
        p.automatic && p.gitea.is_none() && p.repository.eq_ignore_ascii_case(&repository)
    });
    let discovered = config
        .repository_discovery
        .as_ref()
        .is_some_and(|d| d.owner.eq_ignore_ascii_case(owner));
    (explicit || discovered).then_some(repository)
}

pub fn verify_signature(key: &hmac::Key, body: &[u8], signature: &str) -> bool {
    signature
        .strip_prefix("sha256=")
        .is_some_and(|hex| verify_hex_signature(key, body, hex))
}

fn verify_hex_signature(key: &hmac::Key, body: &[u8], hex: &str) -> bool {
    if hex.len() != 64 {
        return false;
    }
    let mut expected = [0u8; 32];
    for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let Some(value) = std::str::from_utf8(pair)
            .ok()
            .and_then(|s| u8::from_str_radix(s, 16).ok())
        else {
            return false;
        };
        expected[i] = value;
    }
    hmac::verify(key, body, &expected).is_ok()
}

#[derive(Clone)]
struct Service {
    key: hmac::Key,
    state: PathBuf,
    config: PathBuf,
    gitea_origin: Option<String>,
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    if headers.get_all(name).iter().count() != 1 {
        return None;
    }
    headers.get(name)?.to_str().ok()
}

async fn bound_request(
    State(limit): State<Arc<tokio::sync::Semaphore>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Ok(_permit) = limit.try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match tokio::time::timeout(std::time::Duration::from_secs(8), next.run(request)).await {
        Ok(response) => response,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn receive(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let namespace = if service.gitea_origin.is_some() {
        "x-gitea"
    } else {
        "x-github"
    };
    let signature_valid = if service.gitea_origin.is_some() {
        header(&headers, "x-gitea-signature")
            .is_some_and(|s| verify_hex_signature(&service.key, &body, s))
    } else {
        header(&headers, "x-hub-signature-256")
            .is_some_and(|s| verify_signature(&service.key, &body, s))
    };
    if !signature_valid {
        return StatusCode::UNAUTHORIZED;
    }
    let Some(delivery) = header(&headers, &format!("{namespace}-delivery"))
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
    else {
        return StatusCode::BAD_REQUEST;
    };
    let Some(event) = header(&headers, &format!("{namespace}-event")) else {
        return StatusCode::BAD_REQUEST;
    };
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    if event == "ping" {
        return StatusCode::ACCEPTED;
    }
    if event != "workflow_job" {
        return StatusCode::NO_CONTENT;
    }
    if !matches!(
        payload["action"].as_str(),
        Some("queued" | "in_progress" | "completed" | "waiting")
    ) {
        return StatusCode::NO_CONTENT;
    }
    let digest = digest::digest(&digest::SHA256, &body)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    // SQLite work runs outside async workers. No raw event, signature, secret or URL is logged.
    match tokio::task::spawn_blocking(move || -> Result<bool> {
        let config: Config = toml::from_str(&std::fs::read_to_string(&service.config)?)?;
        config.validate()?;
        let (scope, delivery, digest) = if let Some(origin) = &service.gitea_origin {
            let name = payload["repository"]["full_name"].as_str();
            let profile = config.profiles.iter().find(|p| {
                p.automatic
                    && p.gitea.as_ref().is_some_and(|g| &g.origin == origin)
                    && name.is_some_and(|repo| p.repository.eq_ignore_ascii_case(repo))
            });
            let Some(profile) = profile.filter(|_| {
                payload["repository"]["private"] == true
                    && payload["repository"]["archived"] != true
            }) else {
                return Ok(false);
            };
            (
                profile.notification_scope(),
                format!("{origin}/{delivery}"),
                format!("{origin}/{digest}"),
            )
        } else if let Some(repository) = authorized_repository(&config, &payload) {
            (repository, delivery.to_string(), digest)
        } else {
            return Ok(false);
        };
        let now = chrono::Utc::now().timestamp();
        Store::open(&service.state)?.webhook_hint(&delivery, &digest, &scope, now)?;
        crate::notify::wake(&service.state);
        Ok(true)
    })
    .await
    {
        Ok(Ok(true)) => StatusCode::ACCEPTED,
        Ok(Ok(false)) => StatusCode::NO_CONTENT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

pub fn router(state: PathBuf, config: PathBuf, secret: &[u8]) -> Result<Router> {
    router_for(state, config, secret, None)
}

pub fn router_for(
    state: PathBuf,
    config: PathBuf,
    secret: &[u8],
    gitea_origin: Option<String>,
) -> Result<Router> {
    ensure!(
        secret.len() >= 32 && secret.len() <= 4096,
        "webhook secret must contain 32-4096 bytes"
    );
    let path = if gitea_origin.is_some() {
        "/v1/gitea/webhook"
    } else {
        "/v1/github/webhook"
    };
    Ok(Router::new()
        .route(path, post(receive))
        .route("/healthz", get(|| async { StatusCode::OK }))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(tokio::sync::Semaphore::new(8)),
            bound_request,
        ))
        .with_state(Arc::new(Service {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
            state,
            config,
            gitea_origin,
        })))
}

pub async fn serve(
    state: &Path,
    config: &Path,
    listen: SocketAddr,
    secret_file: &Path,
    gitea_origin: Option<String>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    ensure!(
        listen.ip().is_loopback(),
        "webhook listener must be loopback; use an HTTPS reverse proxy"
    );
    ensure!(
        secret_file.is_absolute(),
        "webhook secret path must be absolute"
    );
    let info = std::fs::symlink_metadata(secret_file)?;
    ensure!(
        info.is_file()
            && (32..=4097).contains(&info.len())
            && info.permissions().mode() & 0o077 == 0,
        "webhook secret must be a private regular file"
    );
    let secret = std::fs::read(secret_file).context("read webhook secret")?;
    let secret = secret.strip_suffix(b"\n").unwrap_or(&secret);
    Store::open(state)?; // Refuse missing state; never initialize a second fleet identity.
    let listener = tokio::net::TcpListener::bind(listen).await?;
    axum::serve(
        listener,
        router_for(
            state.to_path_buf(),
            config.to_path_buf(),
            secret,
            gitea_origin,
        )?,
    )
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
    Ok(())
}
