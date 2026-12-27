use crate::{
    client::NO_EXIT_CODE,
    config::{Architecture, Config, GuestOs, Host, HostBackend, Profile},
    store::{JobResult, Lease},
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use reqwest::{Client, Method, Response, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    NotSent,
    Rejected,
    HostMemoryPressure,
    Ambiguous,
}

#[derive(Debug)]
pub struct RemoteFailure(pub FailureKind);
impl std::fmt::Display for RemoteFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            FailureKind::NotSent => "remote request was not sent",
            FailureKind::Rejected => "remote request was rejected",
            FailureKind::HostMemoryPressure => "worker refused VM creation to preserve host memory",
            FailureKind::Ambiguous => "remote request outcome is ambiguous",
        })
    }
}
impl std::error::Error for RemoteFailure {}

impl RemoteFailure {
    /// Classify a failure and keep its cause in the error chain. The displayed
    /// message is still the classification; `{:#}` adds the cause.
    fn because(kind: FailureKind, cause: impl Into<String>) -> anyhow::Error {
        anyhow::Error::msg(cause.into()).context(Self(kind))
    }
}

/// Describe a transport error in fixed words, because reqwest's own message can
/// contain the request URL.
pub(crate) fn transport_cause(error: &reqwest::Error) -> &'static str {
    use std::error::Error;
    if error.is_timeout() {
        "timed out"
    } else if error.is_connect() {
        "connection failed"
    } else if error.is_builder() {
        "invalid request"
    } else if error
        .source()
        .is_some_and(|source| source.is::<serde_json::Error>())
    {
        "unexpected content"
    } else {
        "connection interrupted"
    }
}

/// Describe an unsuccessful response by its status and rate limit headers only.
pub(crate) fn status_cause(response: &reqwest::Response) -> String {
    let status = response.status().as_u16();
    let headers = response.headers();
    let limited = status == 429
        || status == 403
            && (headers.contains_key(reqwest::header::RETRY_AFTER)
                || headers
                    .get("x-ratelimit-remaining")
                    .is_some_and(|remaining| remaining.as_bytes() == b"0"));
    if limited {
        format!("HTTP {status}, rate limited")
    } else {
        format!("HTTP {status}")
    }
}

/// Marks a failure coming from an external CI provider (GitHub / Gitea) rather
/// than the virtualization host, so provider outages never trip host circuit breakers.
/// Preserves the wrapped error's exact message as its `Display` output.
#[derive(Clone, Debug)]
pub struct ProviderFailure(pub String);
impl ProviderFailure {
    pub fn wrap(error: anyhow::Error) -> anyhow::Error {
        let message = error.to_string();
        error.context(Self(message))
    }
}
impl std::fmt::Display for ProviderFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ProviderFailure {}

/// A provisioning failure whose cause the lease's owner can act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unprovisioned {
    /// The guest booted and its image is not what the profile describes.
    ImageCheck,
    /// The guest did not become ready, or did not finish the image check,
    /// within its boot budget.
    BootTimeout,
    EgressCheck,
}
impl std::fmt::Display for Unprovisioned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ImageCheck => "guest image failed preflight",
            Self::EgressCheck => "filtered egress verification failed",
            Self::BootTimeout => "guest boot readiness timed out",
        })
    }
}
impl std::error::Error for Unprovisioned {}

/// The guest ran out of time for the image check, as a guest under heavy disk
/// load does. It says nothing about the image, so the check can be repeated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageCheckUnfinished;
impl std::fmt::Display for ImageCheckUnfinished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("guest image check ran out of time")
    }
}
impl std::error::Error for ImageCheckUnfinished {}

pub fn definitely_not_applied(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<RemoteFailure>()
        .is_some_and(|e| e.0 != FailureKind::Ambiguous)
}

async fn is_husker_memory_refusal(mut response: Response) -> bool {
    const MAX_BYTES: usize = 4096;

    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= MAX_BYTES - body.len() => {
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            _ => return false,
        }
    }

    #[derive(Deserialize)]
    struct ErrorKind {
        kind: String,
    }

    serde_json::from_slice::<ErrorKind>(&body)
        .is_ok_and(|reply| reply.kind == "host_memory_reserve")
}

#[derive(Clone, Debug, Deserialize)]
pub struct Vm {
    pub id: String,
    pub name: String,
    pub owner: Option<String>,
    pub expires_at: Option<String>,
    pub state: Option<String>,
    pub public_egress_deny: Option<Vec<std::net::Ipv4Addr>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Runner {
    pub id: u64,
    pub name: String,
}

#[derive(Deserialize)]
pub struct Jit {
    pub runner: Runner,
    pub encoded_jit_config: String,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub state: String,
    pub exit_code: Option<i32>,
}

/// Outcome of an image ensure request or status poll, with worker application
/// failures separated from host-attributable transport reachability failures.
/// Map a bounded worker image error code to the lease failure code.
pub fn image_failure_code(code: &str) -> &'static str {
    match code {
        "digest_mismatch" => "image_digest_mismatch",
        "manifest_invalid" => "image_manifest_invalid",
        "trust_denied" | "trust_policy_unavailable" => "image_trust_denied",
        "registry_auth" | "registry_not_found" | "pull_failed" => "image_pull_failed",
        _ => "image_unavailable",
    }
}

/// A definite create rejection tied to image state, mapped to a lease failure
/// code without counting as a host transport failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageCreateFailure(pub &'static str);
impl std::fmt::Display for ImageCreateFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ImageCreateFailure {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImageCall {
    Verified,
    Pending,
    /// Content is present but the requested policy check is missing or pending
    /// in a status poll; re-POST ensure so the worker starts/restarts it.
    Reensure,
    MissingRecord,
    Retryable {
        code: String,
    },
    Terminal {
        code: String,
    },
    Unavailable,
    Transport,
}

#[async_trait]
pub trait Backend: Sync {
    async fn inventory(&self, host: &Host) -> Result<Vec<Vm>>;
    async fn create_vm(&self, lease: &Lease) -> Result<Vm>;
    async fn image_ensure(&self, _lease: &Lease, _retry: bool) -> ImageCall {
        ImageCall::Unavailable
    }
    async fn image_status(&self, _lease: &Lease) -> ImageCall {
        ImageCall::Unavailable
    }
    async fn vm(&self, lease: &Lease) -> Result<Option<Vm>>;
    async fn ready(&self, _lease: &Lease) -> Result<bool> {
        Ok(true)
    }
    async fn egress(&self, _lease: &Lease) -> Result<crate::egress::Observation> {
        anyhow::bail!("worker cannot verify filtered egress")
    }
    async fn preflight(&self, lease: &Lease) -> Result<()>;
    async fn jit(&self, lease: &Lease) -> Result<Jit>;
    async fn launch(&self, lease: &Lease, jit: &str) -> Result<Session>;
    async fn launch_job(&self, _lease: &Lease) -> Result<Session> {
        Err(RemoteFailure(FailureKind::Rejected).into())
    }
    async fn find_job_session(&self, _lease: &Lease) -> Result<Option<Session>> {
        anyhow::bail!("direct job session lookup is unavailable")
    }
    async fn session(&self, lease: &Lease) -> Result<Session>;
    async fn collect_job(&self, _lease: &Lease, _session: &Session) -> Result<JobResult> {
        anyhow::bail!("direct job output is unavailable")
    }
    async fn destroy_vm(&self, lease: &Lease) -> Result<()>;
    async fn runners(&self, lease: &Lease) -> Result<Vec<Runner>>;
    async fn runner(&self, lease: &Lease, id: u64) -> Result<Option<Runner>>;
    async fn delete_runner(&self, lease: &Lease, id: u64) -> Result<()>;
}

enum ImageHttp {
    Response(StatusCode, Option<Value>),
    Transport,
    Unavailable,
}

fn known_image_error_code(code: &str) -> bool {
    matches!(
        code,
        "digest_mismatch"
            | "manifest_invalid"
            | "invalid_reference"
            | "registry_auth"
            | "registry_not_found"
            | "pull_failed"
            | "store_full"
            | "trust_denied"
            | "trust_policy_unavailable"
            | "retry_rate_limited"
    )
}

fn image_http_failure(status: StatusCode, body: &Option<Value>) -> anyhow::Error {
    let code = body
        .as_ref()
        .and_then(|value| value.pointer("/error/code"))
        .and_then(Value::as_str)
        .filter(|code| known_image_error_code(code));
    match code {
        Some(code) => anyhow::anyhow!("image request failed: {code}"),
        None => anyhow::anyhow!("image request failed: HTTP {}", status.as_u16()),
    }
}

fn parse_image_record(profile: &Profile, value: &Value, status_poll: bool) -> ImageCall {
    match value["state"].as_str() {
        Some("present") => {
            if let Some(policy) = &profile.image_trust {
                let check = &value["policy_checks"][policy];
                match check["state"].as_str() {
                    Some("verified") => ImageCall::Verified,
                    Some("failed") => ImageCall::Terminal {
                        code: "trust_denied".into(),
                    },
                    Some("pending") | None if status_poll => ImageCall::Reensure,
                    Some("pending") | None => ImageCall::Pending,
                    _ => ImageCall::Unavailable,
                }
            } else {
                ImageCall::Verified
            }
        }
        Some("failed") => {
            let Some(code) = value["error"]["code"]
                .as_str()
                .filter(|code| known_image_error_code(code))
            else {
                return ImageCall::Unavailable;
            };
            let retryable = value["error"]["retryable"].as_bool().unwrap_or(false);
            if code == "store_full" || retryable {
                ImageCall::Retryable {
                    code: code.to_owned(),
                }
            } else {
                ImageCall::Terminal {
                    code: code.to_owned(),
                }
            }
        }
        Some("pulling" | "verifying" | "pending") => ImageCall::Pending,
        _ => ImageCall::Unavailable,
    }
}

fn parse_image_error(status: StatusCode, body: &Option<Value>) -> ImageCall {
    if status.as_u16() == 507 {
        return ImageCall::Retryable {
            code: "store_full".into(),
        };
    }
    if status.is_server_error() {
        return ImageCall::Transport;
    }
    if let Some(error) = body
        .as_ref()
        .and_then(|value| value.get("error"))
        .filter(|error| error.is_object())
    {
        let Some(code) = error["code"]
            .as_str()
            .filter(|code| known_image_error_code(code))
        else {
            return ImageCall::Unavailable;
        };
        if code == "store_full" {
            return ImageCall::Retryable {
                code: "store_full".into(),
            };
        }
        let retryable = error["retryable"].as_bool().unwrap_or(false);
        return if retryable {
            ImageCall::Retryable {
                code: code.to_owned(),
            }
        } else {
            ImageCall::Terminal {
                code: code.to_owned(),
            }
        };
    }
    ImageCall::Unavailable
}

#[derive(clap::Args)]
pub struct Onboard {
    #[arg(long)]
    pub id: String,
    #[arg(long)]
    pub url: String,
    #[arg(long)]
    pub token_env: String,
    /// Required for Linux workers that omit architecture from health.
    #[arg(long)]
    pub arch: Option<Architecture>,
    #[arg(long)]
    pub slots: std::num::NonZeroU32,
    #[arg(long)]
    pub cpus: std::num::NonZeroU32,
    #[arg(long)]
    pub memory_mib: std::num::NonZeroU32,
}

#[derive(Clone)]
pub struct HttpBackend {
    pub(crate) client: Client,
    pub(crate) github_origin: String,
    pub(crate) secret_source: fn(&str) -> Result<String>,
    app: Option<crate::auth::AppAuth>,
}

#[derive(Serialize)]
pub struct ProbeReport {
    pub hosts: Vec<HostProbe>,
    pub profiles: Vec<ProfileProbe>,
}

#[derive(Serialize)]
pub struct HostProbe {
    pub host: String,
    pub healthy_backend: bool,
    pub inventory_accessible: bool,
    pub hard_expiry_api: bool,
    pub session_submission_api: bool,
    pub readiness_api: bool,
    /// Worker OpenAPI `info.version` when advertised; informational.
    #[serde(default)]
    pub api_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_session_api: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_api: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filtered_egress_api: Option<bool>,
    /// Worker image store contract availability for hosts serving image profiles.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_api: Option<bool>,
    /// Trust policy names advertised by GET /v1/image-policies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_policies: Option<Vec<String>>,
    /// Required profile trust policies missing from the worker policy list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_policy_missing: Option<Vec<String>>,
}

#[derive(Serialize)]
pub struct ProfileProbe {
    pub profile: String,
    pub repository_private: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gitea_actions_ready: Option<bool>,
    pub runner_inventory_accessible: bool,
}

impl ProbeReport {
    pub fn passed(&self) -> bool {
        self.hosts.iter().all(|h| {
            h.healthy_backend
                && h.inventory_accessible
                && h.hard_expiry_api
                && h.session_submission_api
                && h.readiness_api
                && h.job_session_api != Some(false)
                && h.sandbox_api != Some(false)
                && h.filtered_egress_api != Some(false)
                && h.image_api != Some(false)
                && h.image_policy_missing.as_ref().is_none_or(Vec::is_empty)
        }) && self.profiles.iter().all(|p| {
            p.repository_private == Some(true)
                && p.gitea_actions_ready != Some(false)
                && p.runner_inventory_accessible
        })
    }
}

impl HttpBackend {
    /// Cheap authenticated HTTP health read; avoids worker management channels.
    pub async fn host_health(&self, host: &Host) -> Result<()> {
        let health: Value = self
            .request(
                Method::GET,
                &host.url,
                &host.token_env,
                "/v1/health",
                None,
                false,
            )
            .await?
            .context("empty host health response")?;
        ensure!(health["status"] == "ok", "host health check failed");
        Ok(())
    }

    /// Import only selected, private, non-archived repositories belonging to the
    /// configured owner. The stable GitHub ID keeps generated profile IDs short.
    pub async fn expand_config(&self, config: &Config) -> Result<Config> {
        let Some(discovery) = &config.repository_discovery else {
            return Ok(config.clone());
        };
        let templates = config.discovery_templates()?;
        let credential = &templates
            .first()
            .context("repository discovery template missing")?
            .0
            .github_token_env;
        let mut expanded = config.clone();
        expanded.repository_discovery = None;
        expanded
            .profiles
            .retain(|p| !templates.iter().any(|(t, _)| t.id == p.id));
        let mut seen = std::collections::HashSet::new();
        let mut count = 0usize;
        for page in 1..=20 {
            let response: Value = self
                .request(
                    Method::GET,
                    &self.github_origin,
                    credential,
                    &format!("/installation/repositories?per_page=100&page={page}"),
                    None,
                    false,
                )
                .await?
                .context("empty installation repository response")?;
            let total = response["total_count"]
                .as_u64()
                .context("missing installation repository count")?;
            ensure!(total <= 2000, "installation repository limit exceeded");
            let repos = response["repositories"]
                .as_array()
                .context("invalid installation repository list")?;
            for repo in repos {
                let id = repo["id"]
                    .as_u64()
                    .filter(|id| *id > 0)
                    .context("invalid repository ID")?;
                ensure!(seen.insert(id), "unstable installation pagination");
                count += 1;
                if repo["private"] != true
                    || repo["archived"] != false
                    || repo["disabled"] != false
                    || !repo["owner"]["login"]
                        .as_str()
                        .is_some_and(|o| o.eq_ignore_ascii_case(&discovery.owner))
                {
                    continue;
                }
                let name = repo["full_name"]
                    .as_str()
                    .context("missing repository name")?;
                for (template, suffix) in &templates {
                    if expanded.profiles.iter().any(|p| {
                        p.gitea.is_none()
                            && p.repository.eq_ignore_ascii_case(name)
                            && p.serves_same_jobs(template)
                    }) {
                        continue;
                    }
                    let mut profile = (*template).clone();
                    profile.id = format!("discovered-{id}{suffix}");
                    profile.repository = name.into();
                    expanded.profiles.push(profile);
                }
            }
            if count as u64 >= total {
                expanded.validate()?;
                return Ok(expanded);
            }
            ensure!(!repos.is_empty(), "incomplete installation pagination");
        }
        anyhow::bail!("installation repository limit exceeded")
    }
    pub fn configured(config: &Config) -> Result<Self> {
        let mut backend = Self::new()?;
        backend.app = config
            .github_app
            .as_ref()
            .map(crate::auth::AppAuth::load)
            .transpose()?;
        Ok(backend)
    }
    /// Probe only the named origin. Never infer budgets from live VM counts.
    pub async fn onboard(&self, input: Onboard, existing: &[Host]) -> Result<Value> {
        let endpoint = crate::config::worker_endpoint(&input.url, &input.token_env)?;
        ensure!(crate::config::identifier(&input.id), "invalid worker ID");
        for h in existing {
            ensure!(
                h.id != input.id && reqwest::Url::parse(&h.url)?.origin() != endpoint.origin(),
                "worker ID or origin already in inventory"
            );
        }
        let health: Value = self
            .request(
                Method::GET,
                &input.url,
                &input.token_env,
                "/v1/health",
                None,
                false,
            )
            .await?
            .context("missing worker health")?;
        ensure!(health["status"] == "ok", "worker is not healthy");
        let backend: HostBackend = serde_json::from_value(health["backend"].clone())
            .map_err(|_| anyhow::anyhow!("unknown worker backend"))?;
        let platform = match backend {
            HostBackend::AppleVz => Some(Architecture::Arm64),
            HostBackend::HyperV => Some(Architecture::X64),
            HostBackend::Firecracker => None,
        };
        let reported: Option<Architecture> = serde_json::from_value(health["architecture"].clone())
            .map_err(|_| anyhow::anyhow!("invalid worker architecture"))?;
        let architecture = reported
            .or(platform)
            .or(input.arch)
            .context("worker does not report architecture, supply --arch x64 or arm64")?;
        ensure!(
            [platform, input.arch]
                .into_iter()
                .flatten()
                .all(|a| a == architecture),
            "worker architecture mismatch"
        );
        let host = Host {
            id: input.id,
            url: input.url,
            token_env: input.token_env,
            slots: input.slots.get(),
            cpus: input.cpus.get(),
            memory_mib: input.memory_mib.get(),
            disk_mib: None,
            disk_report: None,
            backend,
            architecture,
            linux_vmm: Default::default(),
            labels: Default::default(),
            taints: Default::default(),
        };
        let supports_images = health["capabilities"]["images"].as_u64() == Some(1);
        let api = self
            .probe_host(&host, Some(&health), true, true, supports_images, &[])
            .await;
        ensure!(
            api.inventory_accessible
                && api.hard_expiry_api
                && api.session_submission_api
                && api.readiness_api,
            "worker inventory or required VM lifecycle API unavailable"
        );
        let mut capabilities = serde_json::Map::new();
        for key in [
            "fork",
            "snapshot",
            "oci_import",
            "port_forward",
            "bridged_net",
            "fork_network",
        ] {
            capabilities.insert(key.into(), json!(health["capabilities"][key].as_bool()));
        }
        capabilities.insert(
            "images".into(),
            json!(health["capabilities"]["images"].as_u64()),
        );
        let entry = format!("[[hosts]]\n{}", toml::to_string(&host)?);
        Ok(json!({"host":host,"toml":entry,"api":api,"capabilities":capabilities}))
    }

    async fn probe_host(
        &self,
        host: &Host,
        health: Option<&Value>,
        jobs: bool,
        sandboxes: bool,
        images: bool,
        required_policies: &[String],
    ) -> HostProbe {
        let schema = self
            .request::<Value>(
                Method::GET,
                &host.url,
                &host.token_env,
                "/api-docs/openapi.json",
                None,
                false,
            )
            .await
            .ok()
            .flatten();
        let api_version = schema
            .as_ref()
            .and_then(|s| s.pointer("/info/version"))
            .and_then(Value::as_str)
            .filter(|version| !version.is_empty())
            .map(str::to_owned);
        let image_api = images.then(|| {
            health.is_some_and(|h| h["capabilities"]["images"].as_u64() == Some(1))
                && schema.as_ref().is_some_and(|s| {
                    [
                        "/paths/~1v1~1images/get",
                        "/paths/~1v1~1images~1ensure/post",
                        "/paths/~1v1~1images~1{digest}/get",
                        "/paths/~1v1~1images~1prune/post",
                        "/paths/~1v1~1image-policies/get",
                    ]
                    .iter()
                    .all(|pointer| s.pointer(pointer).is_some())
                        && s.pointer("/components/schemas/CreateVmRequest")
                            .is_some_and(|request| {
                                schema_property(s, request, "image_digest", 0)
                                    && schema_property(s, request, "trust_policy", 0)
                                    && !schema_required(s, request, "rootfs_path", 0)
                                    && !schema_required(s, request, "kernel_path", 0)
                            })
                })
        });
        let (image_policies, image_policy_missing) = if images {
            let policies = self.image_policies(host).await.ok();
            let missing = required_policies
                .iter()
                .filter(|required| {
                    policies
                        .as_ref()
                        .is_none_or(|listed| !listed.iter().any(|name| name == *required))
                })
                .cloned()
                .collect::<Vec<_>>();
            if required_policies.is_empty() {
                (policies, None)
            } else {
                (policies, Some(missing))
            }
        } else {
            (None, None)
        };
        let image_api = image_api.map(|ok| ok && image_policies.is_some());
        HostProbe {
            host: host.id.clone(),
            healthy_backend: health
                .is_some_and(|h| h["status"] == "ok" && h["backend"] == host.backend.api_name()),
            inventory_accessible: self.inventory(host).await.is_ok(),
            api_version,
            hard_expiry_api: schema.as_ref().is_some_and(|s| {
                s.pointer("/components/schemas/CreateVmApiRequest")
                    .is_some_and(|request| {
                        schema_property(s, request, "expires_after_secs", 0)
                            && schema_property(s, request, "owner", 0)
                    })
                    && s.pointer("/paths/~1v1~1vms/post").is_some()
            }),
            session_submission_api: schema.as_ref().is_some_and(|s| {
                s.pointer("/paths/~1v1~1vms~1{name}~1session-submissions/post")
                    .is_some()
            }),
            readiness_api: schema
                .as_ref()
                .is_some_and(|s| s.pointer("/paths/~1v1~1vms~1{name}~1ready/get").is_some()),
            job_session_api: jobs.then(|| {
                schema.as_ref().is_some_and(|s| {
                    s.pointer("/paths/~1v1~1vms~1{name}~1sessions/get")
                        .is_some()
                        && s.pointer("/paths/~1v1~1vms~1{name}~1sessions~1{id}~1events/get")
                            .is_some()
                })
            }),
            image_api,
            image_policies,
            image_policy_missing,
            filtered_egress_api: sandboxes.then(|| {
                schema
                    .as_ref()
                    .is_some_and(|s| s.pointer("/paths/~1v1~1vms~1{name}~1egress/get").is_some())
            }),
            sandbox_api: sandboxes.then(|| {
                schema.as_ref().is_some_and(|s| {
                    [
                        "/paths/~1v1~1vms~1{name}~1sessions~1{id}~1cancel/post",
                        "/paths/~1v1~1vms~1{name}~1files~1read/post",
                        "/paths/~1v1~1vms~1{name}~1files~1write/post",
                    ]
                    .iter()
                    .all(|path| s.pointer(path).is_some())
                })
            }),
        }
    }

    /// GET-only connectivity and API contract checks. Does not prove image readiness,
    /// guest protocol compatibility, spare capacity, or GitHub write permissions.
    pub async fn probe(&self, config: &Config) -> Result<ProbeReport> {
        config.validate()?;
        let mut report = ProbeReport {
            hosts: Vec::new(),
            profiles: Vec::new(),
        };
        for host in &config.hosts {
            let health = self
                .request::<Value>(
                    Method::GET,
                    &host.url,
                    &host.token_env,
                    "/v1/health",
                    None,
                    false,
                )
                .await
                .ok()
                .flatten();
            let profiles = || {
                config
                    .profiles
                    .iter()
                    .filter(|p| p.hosts.contains(&host.id))
            };
            let images = profiles().any(|p| p.image.is_some());
            let mut required_policies: Vec<String> =
                profiles().filter_map(|p| p.image_trust.clone()).collect();
            required_policies.sort();
            required_policies.dedup();
            let mut probe = self
                .probe_host(
                    host,
                    health.as_ref(),
                    profiles().any(|p| p.standalone()),
                    profiles().any(|p| p.sandbox),
                    images,
                    &required_policies,
                )
                .await;
            if !profiles().any(|p| p.egress_https.is_some()) {
                probe.filtered_egress_api = None;
            }
            report.hosts.push(probe);
        }
        for profile in config.profiles.iter().filter(|p| !p.standalone()) {
            if profile.gitea.is_some() {
                let repository = self.gitea_repository(profile).await.ok();
                report.profiles.push(ProfileProbe {
                    profile: profile.id.clone(),
                    repository_private: repository.as_ref().map(|r| r.private),
                    gitea_actions_ready: repository.as_ref().map(|r| r.actions_ready()),
                    runner_inventory_accessible: self.gitea_runners(profile).await.is_ok(),
                });
                continue;
            }
            let repository = self
                .request::<Value>(
                    Method::GET,
                    &self.github_origin,
                    &profile.github_token_env,
                    &format!("/repos/{}", profile.repository),
                    None,
                    false,
                )
                .await
                .ok()
                .flatten();
            #[derive(Deserialize)]
            struct RunnerPage {
                total_count: u64,
                runners: Vec<Runner>,
            }
            let runners = self
                .request::<RunnerPage>(
                    Method::GET,
                    &self.github_origin,
                    &profile.github_token_env,
                    &format!("/repos/{}/actions/runners?per_page=1", profile.repository),
                    None,
                    false,
                )
                .await
                .ok()
                .flatten();
            report.profiles.push(ProfileProbe {
                profile: profile.id.clone(),
                repository_private: repository.and_then(|r| r["private"].as_bool()),
                gitea_actions_ready: None,
                runner_inventory_accessible: runners.is_some_and(|r| {
                    (r.total_count == 0 && r.runners.is_empty())
                        || (r.total_count > 0 && !r.runners.is_empty())
                }),
            });
        }
        Ok(report)
    }
    pub fn new() -> Result<Self> {
        Self::with_origin("https://api.github.com")
    }

    /// Alternate origin is for local protocol tests; production CLI uses new().
    #[doc(hidden)]
    pub fn with_origin(origin: &str) -> Result<Self> {
        Self::with_secret_source(origin, Self::secret)
    }

    /// Allows an in-memory credential broker without putting secrets in inventory or state.
    pub fn with_secret_source(
        origin: &str,
        secret_source: fn(&str) -> Result<String>,
    ) -> Result<Self> {
        Ok(Self {
            client: Client::builder()
                .no_proxy()
                .user_agent(concat!("husker-fleet/", env!("CARGO_PKG_VERSION")))
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                // Cover the 120-second cold-boot wait plus the preflight command.
                .timeout(Duration::from_secs(150))
                .build()?,
            github_origin: origin.into(),
            secret_source,
            app: None,
        })
    }

    fn secret(key: &str) -> Result<String> {
        let value = std::env::var(key)
            .with_context(|| format!("required credential environment key is unset: {key}"))?;
        ensure!(
            !value.trim().is_empty(),
            "credential environment value is empty"
        );
        Ok(value)
    }

    fn host(lease: &Lease) -> Result<&Host> {
        lease.host.as_ref().context("lease has no host")
    }

    pub(crate) async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        origin: &str,
        token_env: &str,
        path: &str,
        body: Option<Value>,
        missing_ok: bool,
    ) -> Result<Option<T>> {
        let timeout = if origin != self.github_origin && method == Method::GET {
            10
        } else {
            150
        };
        self.request_bounded(method, origin, token_env, path, body, (missing_ok, timeout))
            .await
    }

    async fn request_bounded<T: DeserializeOwned>(
        &self,
        method: Method,
        origin: &str,
        token_env: &str,
        path: &str,
        body: Option<Value>,
        policy: (bool, u64),
    ) -> Result<Option<T>> {
        let (missing_ok, timeout) = policy;
        let github = origin == self.github_origin && !path.starts_with("/api/v1/");
        let credential_unavailable =
            || RemoteFailure::because(FailureKind::NotSent, "credential unavailable");
        let token = if github {
            if let Some(app) = &self.app {
                app.token(&self.client, &self.github_origin)
                    .await
                    .map_err(|error| error.context(RemoteFailure(FailureKind::NotSent)))?
            } else {
                (self.secret_source)(token_env).map_err(|_| credential_unavailable())?
            }
        } else {
            (self.secret_source)(token_env).map_err(|_| credential_unavailable())?
        };
        let mut request = self
            .client
            .request(
                method.clone(),
                format!("{}{path}", origin.trim_end_matches('/')),
            )
            .timeout(Duration::from_secs(timeout))
            .bearer_auth(token);
        if github {
            request = request
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        // Never propagate response bodies, request URLs, headers, or credential-bearing specs.
        let response = request.send().await.map_err(|error| {
            RemoteFailure::because(
                if error.is_connect() || error.is_builder() {
                    FailureKind::NotSent
                } else {
                    FailureKind::Ambiguous
                },
                transport_cause(&error),
            )
        })?;
        if response.status() == StatusCode::NOT_FOUND && missing_ok {
            return Ok(None);
        }
        if !response.status().is_success() {
            let status = response.status();
            let cause = status_cause(&response);
            if status == StatusCode::TOO_MANY_REQUESTS
                && method == Method::POST
                && path == "/v1/vms"
                && is_husker_memory_refusal(response).await
            {
                return Err(RemoteFailure(FailureKind::HostMemoryPressure).into());
            }
            return Err(RemoteFailure::because(
                if status.is_client_error()
                    && status != StatusCode::REQUEST_TIMEOUT
                    && status != StatusCode::TOO_MANY_REQUESTS
                    && status != StatusCode::CONFLICT
                {
                    FailureKind::Rejected
                } else {
                    FailureKind::Ambiguous
                },
                cause,
            ));
        }
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        Ok(Some(response.json().await.map_err(|error| {
            anyhow::anyhow!(transport_cause(&error)).context("invalid remote JSON response")
        })?))
    }

    async fn create_vm_image(&self, host: &Host, body: Value) -> Result<Vm> {
        let Ok(token) = (self.secret_source)(&host.token_env) else {
            return Err(RemoteFailure(FailureKind::NotSent).into());
        };
        let mut response = self
            .client
            .post(format!("{}{}", host.url.trim_end_matches('/'), "/v1/vms"))
            .timeout(Duration::from_secs(150))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|error| {
                RemoteFailure(if error.is_connect() || error.is_builder() {
                    FailureKind::NotSent
                } else {
                    FailureKind::Ambiguous
                })
            })?;
        let status = response.status();
        if status.is_success() {
            return response
                .json::<Vm>()
                .await
                .map_err(|_| anyhow::anyhow!("invalid remote JSON response"));
        }
        let mut bytes = Vec::new();
        let mut oversized = false;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len() + chunk.len() > 4096 {
                        oversized = true;
                        break;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => {
                    oversized = true;
                    break;
                }
            }
        }
        let error_body = if oversized {
            None
        } else {
            serde_json::from_slice::<Value>(&bytes).ok()
        };
        if status == StatusCode::TOO_MANY_REQUESTS
            && error_body.as_ref().and_then(|value| value["kind"].as_str())
                == Some("host_memory_reserve")
        {
            return Err(RemoteFailure(FailureKind::HostMemoryPressure).into());
        }
        let code = error_body
            .as_ref()
            .and_then(|value| value.pointer("/error/code"))
            .and_then(Value::as_str);
        if status == StatusCode::CONFLICT && code == Some("image_not_present") {
            return Err(ImageCreateFailure("image_unavailable").into());
        }
        if status == StatusCode::UNPROCESSABLE_ENTITY && code == Some("image_policy_unverified") {
            return Err(ImageCreateFailure("image_trust_denied").into());
        }
        Err(RemoteFailure(
            if status.is_client_error()
                && status != StatusCode::REQUEST_TIMEOUT
                && status != StatusCode::TOO_MANY_REQUESTS
                && status != StatusCode::CONFLICT
            {
                FailureKind::Rejected
            } else {
                FailureKind::Ambiguous
            },
        )
        .into())
    }

    async fn image_http(
        &self,
        host: &Host,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> ImageHttp {
        let Ok(token) = (self.secret_source)(&host.token_env) else {
            return ImageHttp::Unavailable;
        };
        let timeout = if method == Method::GET { 10 } else { 150 };
        let mut request = self
            .client
            .request(method, format!("{}{path}", host.url.trim_end_matches('/')))
            .timeout(Duration::from_secs(timeout))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let Ok(mut response) = request.send().await else {
            return ImageHttp::Transport;
        };
        let status = response.status();
        let mut bytes = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len() + chunk.len() > 1024 * 1024 {
                        return ImageHttp::Response(status, None);
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => return ImageHttp::Transport,
            }
        }
        let value = if bytes.is_empty() {
            None
        } else {
            serde_json::from_slice(&bytes).ok()
        };
        ImageHttp::Response(status, value)
    }

    async fn image_ensure_for(&self, host: &Host, profile: &Profile, retry: bool) -> ImageCall {
        let Some(reference) = profile.image.as_deref() else {
            return ImageCall::Unavailable;
        };
        let mut body = json!({"reference": reference, "retry": retry});
        if let Some(policy) = &profile.image_trust {
            body["trust_policy"] = json!(policy);
        }
        match self
            .image_http(host, Method::POST, "/v1/images/ensure", Some(body))
            .await
        {
            ImageHttp::Transport => ImageCall::Transport,
            ImageHttp::Unavailable => ImageCall::Unavailable,
            ImageHttp::Response(status, body) => {
                if status.is_success() {
                    body.as_ref()
                        .and_then(|value| value.get("image"))
                        .map(|record| parse_image_record(profile, record, false))
                        .unwrap_or(ImageCall::Unavailable)
                } else if status == StatusCode::UNAUTHORIZED
                    || status == StatusCode::FORBIDDEN
                    || status == StatusCode::NOT_FOUND
                {
                    ImageCall::Unavailable
                } else {
                    parse_image_error(status, &body)
                }
            }
        }
    }

    async fn image_status_for(&self, host: &Host, profile: &Profile) -> ImageCall {
        let Some(digest) = profile.image_digest() else {
            return ImageCall::Unavailable;
        };
        match self
            .image_http(host, Method::GET, &format!("/v1/images/{digest}"), None)
            .await
        {
            ImageHttp::Transport => ImageCall::Transport,
            ImageHttp::Unavailable => ImageCall::Unavailable,
            ImageHttp::Response(status, body) => {
                if status.is_success() {
                    body.as_ref()
                        .map(|record| parse_image_record(profile, record, true))
                        .unwrap_or(ImageCall::Unavailable)
                } else if status == StatusCode::NOT_FOUND {
                    ImageCall::MissingRecord
                } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                    ImageCall::Unavailable
                } else {
                    parse_image_error(status, &body)
                }
            }
        }
    }

    pub async fn image_ensure_profile(
        &self,
        host: &Host,
        profile: &Profile,
        retry: bool,
    ) -> ImageCall {
        self.image_ensure_for(host, profile, retry).await
    }

    pub async fn image_status_profile(&self, host: &Host, profile: &Profile) -> ImageCall {
        self.image_status_for(host, profile).await
    }

    pub async fn image_policies(&self, host: &Host) -> Result<Vec<String>> {
        match self
            .image_http(host, Method::GET, "/v1/image-policies", None)
            .await
        {
            ImageHttp::Response(status, body) if status.is_success() => {
                let body = body.context("empty image policy response")?;
                let policies = body["policies"]
                    .as_array()
                    .context("invalid image policy response")?;
                policies
                    .iter()
                    .map(|policy| {
                        policy
                            .as_str()
                            .map(str::to_owned)
                            .context("invalid image policy name")
                    })
                    .collect()
            }
            ImageHttp::Response(status, body) => Err(image_http_failure(status, &body)),
            ImageHttp::Transport | ImageHttp::Unavailable => {
                anyhow::bail!("image policy request failed: worker unavailable")
            }
        }
    }

    pub async fn list_images(&self, host: &Host) -> Result<Value> {
        let mut images = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let path = match &cursor {
                Some(cursor) => format!("/v1/images?limit=1000&cursor={cursor}"),
                None => "/v1/images?limit=1000".to_owned(),
            };
            match self.image_http(host, Method::GET, &path, None).await {
                ImageHttp::Response(status, body) if status.is_success() => {
                    let body = body.context("empty image inventory response")?;
                    let page_total = body["total"]
                        .as_u64()
                        .context("image inventory response missing total")?;
                    let page = body["images"]
                        .as_array()
                        .context("invalid image inventory response")?;
                    if page.len() > 1000 {
                        anyhow::bail!("invalid image inventory page");
                    }
                    for record in page {
                        images.push(record.clone());
                        if images.len() > 10_000 {
                            anyhow::bail!("image inventory exceeds 10000 entries");
                        }
                    }
                    match body.get("next_cursor") {
                        None | Some(Value::Null) => {
                            return Ok(json!({"images": images, "total": page_total}));
                        }
                        Some(Value::String(next))
                            if !next.is_empty() && cursor.as_deref() != Some(next) =>
                        {
                            cursor = Some(next.clone());
                        }
                        _ => anyhow::bail!("invalid image inventory cursor"),
                    }
                }
                ImageHttp::Response(status, body) => return Err(image_http_failure(status, &body)),
                ImageHttp::Transport | ImageHttp::Unavailable => {
                    anyhow::bail!("image inventory request failed: worker unavailable")
                }
            }
        }
    }

    pub async fn prune_images(
        &self,
        host: &Host,
        keep: Vec<String>,
        min_age_secs: u32,
        dry_run: bool,
    ) -> Result<Value> {
        let body = json!({"keep": keep, "min_age_secs": min_age_secs, "dry_run": dry_run});
        match self
            .image_http(host, Method::POST, "/v1/images/prune", Some(body))
            .await
        {
            ImageHttp::Response(status, body) if status.is_success() => {
                body.context("empty image prune response")
            }
            ImageHttp::Response(status, body) => Err(image_http_failure(status, &body)),
            ImageHttp::Transport | ImageHttp::Unavailable => {
                anyhow::bail!("image prune request failed: worker unavailable")
            }
        }
    }

    pub(crate) async fn husker<T: DeserializeOwned>(
        &self,
        l: &Lease,
        method: Method,
        suffix: &str,
        body: Option<Value>,
        missing_ok: bool,
    ) -> Result<Option<T>> {
        let h = Self::host(l)?;
        // Native Windows reads include a PowerShell Direct authentication handshake.
        let timeout = if method == Method::GET {
            if h.backend == crate::config::HostBackend::HyperV {
                90
            } else {
                10
            }
        } else {
            150
        };
        self.request_bounded(
            method,
            &h.url,
            &h.token_env,
            &format!("/v1/vms/{}{suffix}", l.name),
            body,
            (missing_ok, timeout),
        )
        .await
    }

    fn repository_path(l: &Lease, suffix: &str) -> String {
        format!("/repos/{}/actions/runners{suffix}", l.profile.repository)
    }
}

// Utoipa represents the flattened create request with allOf and local references.
// Bound reference traversal so malformed or recursive documents fail closed.
fn schema_required(document: &Value, schema: &Value, property: &str, depth: u8) -> bool {
    if depth > 8 {
        return false;
    }
    schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|required| required.iter().any(|name| name.as_str() == Some(property)))
        || schema
            .get("allOf")
            .and_then(Value::as_array)
            .is_some_and(|parts| {
                parts
                    .iter()
                    .any(|part| schema_required(document, part, property, depth + 1))
            })
        || schema
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|reference| reference.strip_prefix('#'))
            .and_then(|pointer| document.pointer(pointer))
            .is_some_and(|target| schema_required(document, target, property, depth + 1))
}

fn schema_property(document: &Value, schema: &Value, property: &str, depth: u8) -> bool {
    if depth > 8 {
        return false;
    }
    schema
        .get("properties")
        .and_then(|p| p.get(property))
        .is_some()
        || schema
            .get("allOf")
            .and_then(Value::as_array)
            .is_some_and(|parts| {
                parts
                    .iter()
                    .any(|part| schema_property(document, part, property, depth + 1))
            })
        || schema
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|reference| reference.strip_prefix('#'))
            .and_then(|pointer| document.pointer(pointer))
            .is_some_and(|target| schema_property(document, target, property, depth + 1))
}

#[async_trait]
impl Backend for HttpBackend {
    async fn image_ensure(&self, l: &Lease, retry: bool) -> ImageCall {
        let Some(host) = l.host.as_ref() else {
            return ImageCall::Unavailable;
        };
        self.image_ensure_for(host, &l.profile, retry).await
    }
    async fn image_status(&self, l: &Lease) -> ImageCall {
        let Some(host) = l.host.as_ref() else {
            return ImageCall::Unavailable;
        };
        self.image_status_for(host, &l.profile).await
    }
    async fn inventory(&self, host: &Host) -> Result<Vec<Vm>> {
        self.request(
            Method::GET,
            &host.url,
            &host.token_env,
            "/v1/vms",
            None,
            false,
        )
        .await?
        .context("empty VM inventory response")
    }
    async fn create_vm(&self, l: &Lease) -> Result<Vm> {
        let h = Self::host(l)?;
        let remaining = l.deadline.unwrap_or(0) - chrono::Utc::now().timestamp();
        if remaining < 30 {
            return Err(RemoteFailure(FailureKind::NotSent).into());
        }
        let mut body = json!({
            "name": l.name, "owner": l.owner, "expires_after_secs": remaining,
            "vcpu_count": l.profile.cpus, "mem_size_mib": l.profile.memory_mib,
            "network": if l.profile.standalone() { "none" } else { "nat" }
        });
        // Husker's request selector describes Linux VMM choices only. Apple
        // VZ is the Mac daemon's native backend, not an accepted `vmm` value.
        if h.backend == crate::config::HostBackend::Firecracker {
            body["vmm"] = json!(h.linux_vmm.api_name());
        }
        ensure!(
            l.profile.compatible_with(h),
            "incompatible guest and host platforms"
        );
        if let Some(volume) = &l.profile.cache_volume {
            body["volume"] = json!(volume);
        }
        if let Some(deny) = &l.profile.public_egress_deny {
            body["network"] = json!("public");
            body["public_egress_deny"] = json!(deny);
        }
        if let Some(gitea) = &l.profile.gitea
            && let Some(extra) = &gitea.egress_https
        {
            let origin = reqwest::Url::parse(&gitea.origin)?;
            let host = origin.host_str().context("Gitea origin has no host")?;
            let port = origin
                .port_or_known_default()
                .context("Gitea origin has no port")?;
            let egress: Vec<_> = std::iter::once((host, port))
                .chain(extra.iter().map(|host| (host.as_str(), 443)))
                .map(|(host, port)| json!({"host": host, "port": port, "protocol": "tcp"}))
                .collect();
            body["network"] = json!("filtered");
            body["egress"] = json!(egress);
        }
        if let Some(destinations) = &l.profile.egress_https {
            let egress: Vec<_> = destinations
                .iter()
                .map(|host| json!({"host": host, "port": 443, "protocol": "tcp"}))
                .collect();
            body["network"] = json!("filtered");
            body["egress"] = json!(egress);
        }
        match l.profile.os {
            GuestOs::Macos => body["macos_image"] = json!(l.profile.macos_image),
            GuestOs::Windows => body["windows_image"] = json!(l.profile.windows_image),
            GuestOs::Linux => {
                if l.profile.image.is_some() {
                    body["image_digest"] = json!(l.profile.image_digest());
                    if let Some(policy) = &l.profile.image_trust {
                        body["trust_policy"] = json!(policy);
                    }
                } else {
                    body["rootfs_path"] = json!(l.profile.rootfs);
                    body["kernel_path"] = json!(l.profile.kernel);
                    if let Some(initrd) = &l.profile.initrd {
                        body["initrd_path"] = json!(initrd);
                    }
                }
            }
        }
        if l.profile.image.is_some() {
            return self.create_vm_image(h, body).await;
        }
        self.request(
            Method::POST,
            &h.url,
            &h.token_env,
            "/v1/vms",
            Some(body),
            false,
        )
        .await?
        .context("empty VM creation response")
    }

    async fn vm(&self, l: &Lease) -> Result<Option<Vm>> {
        let vm = self.husker(l, Method::GET, "", None, true).await?;
        if vm.is_none() {
            ensure!(
                !self
                    .inventory(Self::host(l)?)
                    .await?
                    .iter()
                    .any(|v| v.name == l.name),
                "VM route and successful host inventory disagree"
            );
        }
        Ok(vm)
    }

    async fn egress(&self, lease: &Lease) -> Result<crate::egress::Observation> {
        self.husker(lease, Method::GET, "/egress", None, false)
            .await?
            .context("missing filtered egress observation")
    }

    async fn preflight(&self, l: &Lease) -> Result<()> {
        #[derive(Deserialize)]
        struct Output {
            exit_code: i32,
        }
        let (os, arch) = match (l.profile.os, l.profile.architecture) {
            (GuestOs::Linux, Architecture::X64) => ("Linux", "x86_64"),
            (GuestOs::Linux, Architecture::Arm64) => ("Linux", "aarch64"),
            (GuestOs::Macos, Architecture::Arm64) => ("Darwin", "arm64"),
            (GuestOs::Windows, Architecture::X64) => ("Windows", "AMD64"),
            _ => anyhow::bail!("unsupported guest platform"),
        };
        let mut preflight = if l.profile.standalone() {
            let mut script =
                format!("{PREFLIGHT}\ntest -x /usr/sbin/runuser\ntest -x /usr/bin/env");
            if !l.profile.packages.is_empty() {
                script.push_str("\ncommand -v sha256sum >/dev/null\ncommand -v mv >/dev/null");
            }
            script
        } else if l.profile.gitea.is_some() {
            format!("{PREFLIGHT}\n{}", crate::gitea::PREFLIGHT)
        } else {
            let platform = if l.profile.os == GuestOs::Macos {
                MACOS_PREFLIGHT
            } else {
                LINUX_PREFLIGHT
            };
            format!("{PREFLIGHT}\n{GITHUB_PREFLIGHT}\n{platform}")
        };
        if let Some(mib) = l.profile.disk_mib
            && l.profile.os != GuestOs::Windows
        {
            // The profile reserves space on the worker. Check the image also
            // has that much writable space on the guest root filesystem.
            preflight.push_str(&format!(
                r#"
free=$(df -Pk / | awk 'NR==2 {{print $4}}')
test "$free" -ge {}
"#,
                u64::from(mib) * 1024
            ));
        }
        let output: Output = self.husker(l, Method::POST, "/exec", Some(json!({
            "command": if l.profile.os == GuestOs::Windows { "fleet-windows-preflight" } else { "/bin/sh" },
            "args": if l.profile.os == GuestOs::Windows { Vec::<String>::new() } else { vec!["-eu".into(), "-c".into(), preflight] },
            "env": { "FLEET_USER": l.profile.runner_user, "FLEET_IMAGE": l.profile.image_marker,
                "FLEET_OS": os, "FLEET_ARCH": arch },
            "connect_timeout_secs": 5, "timeout_secs": 15
        })), false).await?.context("empty preflight response")?;
        match output.exit_code {
            0 => {}
            NO_EXIT_CODE => return Err(ImageCheckUnfinished.into()),
            _ => return Err(Unprovisioned::ImageCheck.into()),
        }
        if l.profile.sandbox {
            return Ok(());
        }
        if l.profile.direct {
            ensure!(
                self.find_job_session(l).await?.is_none(),
                "direct job image must start with an empty session inventory"
            );
            return Ok(());
        }
        if l.profile.gitea.is_some() {
            let repository = self
                .gitea_repository(&l.profile)
                .await
                .map_err(ProviderFailure::wrap)?;
            if !(repository.private && repository.actions_ready()) {
                return Err(ProviderFailure::wrap(anyhow::anyhow!(
                    "Gitea requires an active private repository"
                )));
            }
            return Ok(());
        }
        #[derive(Deserialize)]
        struct Repository {
            private: bool,
        }
        let repository: Repository = self
            .request(
                Method::GET,
                &self.github_origin,
                &l.profile.github_token_env,
                &format!("/repos/{}", l.profile.repository),
                None,
                false,
            )
            .await
            .map_err(ProviderFailure::wrap)?
            .context("empty repository metadata")
            .map_err(ProviderFailure::wrap)?;
        if !repository.private {
            return Err(ProviderFailure::wrap(anyhow::anyhow!(
                "initial pilot requires a private trusted repository"
            )));
        }
        Ok(())
    }

    async fn ready(&self, l: &Lease) -> Result<bool> {
        #[derive(Deserialize)]
        struct Ready {
            ready: bool,
        }
        let ready: Ready = self
            .husker(l, Method::GET, "/ready", None, false)
            .await?
            .context("empty guest readiness response")?;
        Ok(ready.ready)
    }

    async fn jit(&self, l: &Lease) -> Result<Jit> {
        if l.profile.gitea.is_some() {
            return self.gitea_register(l).await.map_err(ProviderFailure::wrap);
        }
        self.request(
            Method::POST,
            &self.github_origin,
            &l.profile.github_token_env,
            &Self::repository_path(l, "/generate-jitconfig"),
            Some(json!({
                "name": l.name, "runner_group_id": 1, "labels": runner_labels(&l.profile.labels),
                "work_folder": "_work"
            })),
            false,
        )
        .await
        .map_err(ProviderFailure::wrap)?
        .context("empty JIT response")
        .map_err(ProviderFailure::wrap)
    }

    async fn launch(&self, l: &Lease, jit: &str) -> Result<Session> {
        if l.profile.gitea.is_some() {
            return self.husker(
                l,
                Method::POST,
                "/session-submissions",
                Some(json!({
                    "idempotency_key": l.id,
                    "command": "/usr/sbin/runuser",
                    "args": ["-u", &l.profile.runner_user, "--", "/bin/sh", "-eu", "-c", crate::gitea::RUNNER_COMMAND],
                    "env": { "FLEET_GITEA_REGISTRATION": jit },
                    "connect_timeout_secs": 30,
                    "timeout_secs": l.profile.lifetime_secs
                })),
                false,
            )
            .await?
            .context("empty Gitea session response");
        }
        let (command, args) = match l.profile.os {
            GuestOs::Windows => ("fleet-windows-runner", vec![]),
            GuestOs::Linux => (
                "/usr/sbin/runuser",
                vec![
                    "-u",
                    l.profile.runner_user.as_str(),
                    "--",
                    "/bin/sh",
                    "-eu",
                    "-c",
                    RUNNER_COMMAND,
                ],
            ),
            GuestOs::Macos => (
                "/usr/bin/sudo",
                vec![
                    "-n",
                    "-H",
                    "--preserve-env=ACTIONS_RUNNER_INPUT_JITCONFIG",
                    "-u",
                    l.profile.runner_user.as_str(),
                    "--",
                    "/bin/sh",
                    "-eu",
                    "-c",
                    RUNNER_COMMAND,
                ],
            ),
        };
        self.husker(
            l,
            Method::POST,
            "/session-submissions",
            Some(json!({
                "idempotency_key": l.id,
                "command": command,
                "args": args,
                "env": { "ACTIONS_RUNNER_INPUT_JITCONFIG": jit, "FLEET_USER": l.profile.runner_user },
                "connect_timeout_secs": 30, "timeout_secs": l.profile.lifetime_secs
            })),
            false,
        )
        .await?
        .context("empty session response")
    }

    async fn session(&self, l: &Lease) -> Result<Session> {
        let id = l.session_id.as_deref().context("missing session ID")?;
        // Never interpolate an unvalidated remote-provided path component.
        uuid::Uuid::parse_str(id).context("invalid session ID")?;
        self.husker(l, Method::GET, &format!("/sessions/{id}"), None, false)
            .await?
            .context("empty session response")
    }

    async fn launch_job(&self, l: &Lease) -> Result<Session> {
        // A direct job is one command in a leased guest, keyed by its lease.
        let request = crate::sandbox::ExecRequest {
            key: l.id.clone(),
            command: l.command.clone().context("missing direct command")?,
            working_dir: None,
            env: Default::default(),
            timeout_secs: l
                .command_timeout_secs
                .context("missing direct command timeout")?,
        };
        Ok(self.guest_exec(l, &request).await?)
    }

    async fn find_job_session(&self, l: &Lease) -> Result<Option<Session>> {
        // The VM is dedicated to this lease. Image preflight uses a
        // synchronous exec and creates no detached session.
        let mut sessions: Vec<Session> = self
            .husker(l, Method::GET, "/sessions", None, false)
            .await?
            .context("empty session inventory")?;
        ensure!(sessions.len() <= 1, "unexpected sessions on direct job VM");
        Ok(sessions.pop())
    }

    async fn collect_job(&self, l: &Lease, session: &Session) -> Result<JobResult> {
        const MAX_ENCODED_BYTES: usize = 128 * 1024;
        const MAX_EVENTS: usize = 1024;
        let mut result = JobResult {
            state: session.state.clone(),
            exit_code: session.exit_code,
            events: Vec::new(),
            output_truncated: Some(false),
        };
        let mut remaining = MAX_ENCODED_BYTES;
        let mut cursor = 0u64;
        loop {
            let page = self.guest_exec_page(l, &session.id, cursor).await?;
            ensure!(&page.exec == session, "session changed after it ended");
            if page.output_truncated {
                result.output_truncated = Some(true);
            }
            for event in page.events {
                if event.data.len() > remaining || result.events.len() == MAX_EVENTS {
                    result.output_truncated = Some(true);
                    return Ok(result);
                }
                remaining -= event.data.len();
                result.events.push(event);
            }
            cursor = page.next_cursor;
            if !page.has_more {
                return Ok(result);
            }
        }
    }

    async fn destroy_vm(&self, l: &Lease) -> Result<()> {
        let _: Option<Value> = self.husker(l, Method::DELETE, "", None, true).await?;
        Ok(())
    }

    async fn runners(&self, l: &Lease) -> Result<Vec<Runner>> {
        if l.profile.gitea.is_some() {
            return self.gitea_runners(&l.profile).await;
        }
        #[derive(Deserialize)]
        struct Page {
            runners: Vec<Runner>,
            total_count: u64,
        }
        let suffix = format!("?name={}&per_page=100", l.name);
        let response: Page = self
            .request(
                Method::GET,
                &self.github_origin,
                &l.profile.github_token_env,
                &Self::repository_path(l, &suffix),
                None,
                false,
            )
            .await?
            .context("empty runner list")?;
        ensure!(
            response.total_count <= 100 && response.runners.len() as u64 >= response.total_count,
            "incomplete name-filtered runner lookup"
        );
        Ok(response.runners)
    }

    async fn runner(&self, l: &Lease, id: u64) -> Result<Option<Runner>> {
        if l.profile.gitea.is_some() {
            return self
                .gitea_request(
                    &l.profile,
                    Method::GET,
                    &format!("/actions/runners/{id}"),
                    true,
                )
                .await;
        }
        self.request(
            Method::GET,
            &self.github_origin,
            &l.profile.github_token_env,
            &Self::repository_path(l, &format!("/{id}")),
            None,
            true,
        )
        .await
    }

    async fn delete_runner(&self, l: &Lease, id: u64) -> Result<()> {
        if l.profile.gitea.is_some() {
            let _: Option<Value> = self
                .gitea_request(
                    &l.profile,
                    Method::DELETE,
                    &format!("/actions/runners/{id}"),
                    true,
                )
                .await?;
            return Ok(());
        }
        let _: Option<Value> = self
            .request(
                Method::DELETE,
                &self.github_origin,
                &l.profile.github_token_env,
                &Self::repository_path(l, &format!("/{id}")),
                None,
                true,
            )
            .await?;
        Ok(())
    }
}

pub(crate) fn runner_labels(custom: &[String]) -> Vec<String> {
    // JIT accepts explicit labels. Avoid generic labels that could attract jobs
    // intended for another runner while a fleet listener waits for its one job.
    custom.to_vec()
}

const PREFLIGHT: &str = r#"
test "$(id -u)" -eq 0
test "$(uname -s)" = "$FLEET_OS"
test "$(uname -m)" = "$FLEET_ARCH"
test "$(cat /etc/runner-fleet-image)" = "$FLEET_IMAGE"
test "$(id -u "$FLEET_USER")" -ne 0
"#;

const GITHUB_PREFLIGHT: &str = r#"
test -x /opt/actions-runner/run.sh
test ! -e /opt/actions-runner/.runner
test ! -e /opt/actions-runner/.credentials
test ! -e /opt/actions-runner/.credentials_rsaparams
"#;

const LINUX_PREFLIGHT: &str = r#"
test -x /usr/sbin/runuser
/usr/sbin/runuser -u "$FLEET_USER" -- test -w /opt/actions-runner
"#;

const MACOS_PREFLIGHT: &str = r#"
test -x /usr/bin/sudo
/usr/bin/sudo -n -H -u "$FLEET_USER" -- /bin/test -w /opt/actions-runner
"#;

/// Exit code of a GitHub runner whose release GitHub no longer gives jobs.
pub const RUNNER_VERSION_REFUSED: i32 = 7;
/// GitHub's `run.sh` exits 0 for a refused release unless the variable is exactly `1`.
/// The guest shell sets it, so sudo on macOS needs no further variable to preserve.
const RUNNER_COMMAND: &str = "cd /opt/actions-runner; \
    export ACTIONS_RUNNER_RETURN_VERSION_DEPRECATED_EXIT_CODE=1; exec ./run.sh";
