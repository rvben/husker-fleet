use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hosts: Vec<Host>,
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub github_app: Option<GitHubApp>,
    #[serde(default)]
    pub repository_discovery: Option<RepositoryDiscovery>,
    /// Clients allowed to lease sandboxes through the API.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_clients: Vec<ApiClient>,
    /// Named profile priorities resolved when the inventory is loaded.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub priority_classes: BTreeMap<String, u8>,
    /// Optional active-lease caps keyed by scheduler owner (`ApiClient.id`,
    /// repository `owner/name`, or profile ID for anonymous/direct work).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub owner_limits: BTreeMap<String, OwnerLimit>,
    /// When set, a quarantined host is probed after this many seconds and
    /// cleared automatically if its worker inventory answers. Drained hosts
    /// stay drained. Disabled when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_resume_quarantined_secs: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerLimit {
    /// Maximum non-queued leases this owner may hold at once.
    pub max_active: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiClient {
    pub id: String,
    /// Environment key holding this client's bearer token.
    pub token_env: String,
    /// Sandbox profiles this client may lease.
    pub profiles: Vec<String>,
    /// Queued and live sandboxes this client may hold at once.
    pub max_sandboxes: u32,
    /// Combined vCPUs of queued and live sandboxes this client may hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpus: Option<u32>,
    /// Combined memory in MiB of queued and live sandboxes this client may hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mib: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Taint {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toleration {
    pub key: String,
    /// Omitted value tolerates every value for this key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubApp {
    pub app_id: String,
    pub installation_id: u64,
    pub private_key_file: std::path::PathBuf,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryDiscovery {
    pub owner: String,
    pub template: String,
    #[serde(default)]
    pub additional_templates: Vec<String>,
}

const MAX_DISCOVERY_TEMPLATES: usize = 6;
/// A hyphen and 40 characters, so that `discovered-{repository ID}{suffix}`
/// stays within the profile ID limit for every possible repository ID.
const MAX_DISCOVERY_SUFFIX: usize = 41;

impl RepositoryDiscovery {
    fn template_ids(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.template).chain(&self.additional_templates)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub id: String,
    pub url: String,
    pub token_env: String,
    pub slots: u32,
    pub cpus: u32,
    pub memory_mib: u32,
    /// Worker disk budget or per-guest writable space reservation, in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mib: Option<u32>,
    #[serde(default)]
    pub backend: HostBackend,
    /// Controller-local JSON observation for a shared worker filesystem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_report: Option<std::path::PathBuf>,
    #[serde(default)]
    pub architecture: Architecture,
    /// Linux daemon request selector; its health API still reports firecracker.
    #[serde(default)]
    pub linux_vmm: LinuxVmm,
    /// Operator labels matched by profile placement selectors.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Hard reservations: a profile must tolerate every taint to place here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taints: Vec<Taint>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxVmm {
    #[default]
    Firecracker,
    Qemu,
}

impl LinuxVmm {
    pub fn api_name(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::Qemu => "qemu",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostBackend {
    #[default]
    Firecracker,
    AppleVz,
    HyperV,
}

impl HostBackend {
    pub fn api_name(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::AppleVz => "apple_vz",
            Self::HyperV => "hyper_v",
        }
    }
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Architecture {
    #[default]
    X64,
    Arm64,
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum GuestOs {
    #[default]
    Linux,
    Macos,
    Windows,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub direct: bool,
    /// A guest that stays up for its lifetime and takes commands and files through the API.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sandbox: bool,
    /// Operator-declared tools or features available in this sandbox image.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// Named Husker persistent volume attached to each lease and auto-mounted
    /// at `/data` inside the guest. Leases using the same volume serialize per
    /// host; create the volume on each serving worker with `husker volume create`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_volume: Option<String>,
    /// A sandbox ends unless its client renews it within this many seconds,
    /// so a client that is gone does not hold a guest for the whole lifetime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_secs: Option<u32>,
    /// Immutable downloads a client may request through Fleet.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub packages: BTreeMap<String, Package>,
    /// DNS names pinned to IPv4 addresses for TCP 443. With both network
    /// options omitted, a sandbox has no network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_https: Option<Vec<String>>,
    #[serde(default)]
    pub repository: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub github_token_env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gitea: Option<Gitea>,
    /// Request isolated public IPv4 networking and exclude these site WAN addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_egress_deny: Option<Vec<std::net::Ipv4Addr>>,
    /// Admit workflow_run events for this GitHub workflow ID on the repository's default branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_workflow_run: Option<u64>,
    pub hosts: Vec<String>,
    #[serde(default)]
    pub rootfs: String,
    #[serde(default)]
    pub kernel: String,
    #[serde(default)]
    pub os: GuestOs,
    #[serde(default)]
    pub architecture: Architecture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd: Option<String>,
    pub cpus: u32,
    pub memory_mib: u32,
    /// Worker disk budget or per-guest writable space reservation, in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mib: Option<u32>,
    pub lifetime_secs: u32,
    #[serde(default)]
    pub labels: Vec<String>,
    /// Must be a non-root account already prepared in the image.
    pub runner_user: String,
    /// Distinguishes a deliberately isolated pilot image from existing services.
    pub image_marker: String,
    /// Discover ready jobs instead of requiring an operator enqueue.
    #[serde(default)]
    pub automatic: bool,
    /// Number of pre-booted, preflight-verified standby guests to keep ready
    /// for instant claiming by sandbox, direct or CI requests.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub warm_pool: u32,
    /// Use warm_pool as an upper bound on demand-driven standby capacity.
    #[serde(default, skip_serializing_if = "is_false")]
    pub adaptive_warm_pool: bool,
    /// Scheduling priority (0..=100, higher is scheduled first). Defaults to 50.
    #[serde(
        default = "default_priority",
        skip_serializing_if = "is_default_priority"
    )]
    pub priority: u8,
    /// Named priority resolved from `[priority_classes]` when loading inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_class: Option<String>,
    /// Required host labels for placement.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub host_selector: BTreeMap<String, String>,
    /// Host taints this profile tolerates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tolerations: Vec<Toleration>,
    /// Prefer hosts without another active lease of the same owner key.
    #[serde(default, skip_serializing_if = "is_false")]
    pub spread: bool,
    /// Digest-pinned OCI boot bundle reference: `oci://registry/repo@sha256:<64hex>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Named worker trust policy required before this image may run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_trust: Option<String>,
    /// Seconds a lease may wait for image pull and policy verification (default 300).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_pull_timeout_secs: Option<u32>,
}

fn is_false(value: &bool) -> bool {
    !value
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn default_priority() -> u8 {
    50
}

fn is_default_priority(value: &u8) -> bool {
    *value == 50
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gitea {
    pub origin: String,
    /// Optional authenticated broker reached through a local transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_origin: Option<String>,
    pub api_token_env: String,
    pub registration_token_env: String,
    pub registrar: std::path::PathBuf,
    pub job_image: String,
    /// Enables filtered networking when present, even with no extra destinations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_https: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub url: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
}

impl Package {
    fn valid(&self) -> bool {
        let Ok(url) = reqwest::Url::parse(&self.url) else {
            return false;
        };
        let local = url.scheme() == "http"
            && self.token_env.is_none()
            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
        (url.scheme() == "https" || local)
            && url.host_str().is_some()
            && self.url.len() <= 2048
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && self.token_env.as_deref().is_none_or(environment_key)
    }
}

fn egress_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.parse::<std::net::IpAddr>().is_err()
        && matches!(reqwest::Url::parse(&format!("https://{name}")), Ok(url)
            if url.host_str() == Some(name))
        && name.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
}

pub fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn label_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

pub(crate) fn valid_host_labels(labels: &BTreeMap<String, String>) -> bool {
    labels.len() <= 32
        && labels
            .iter()
            .all(|(key, value)| identifier(key) && key.len() <= 63 && label_value(value))
}

pub fn tolerates(profile: &Profile, taint: &Taint) -> bool {
    profile.tolerations.iter().any(|toleration| {
        toleration.key == taint.key
            && (toleration.value.is_none()
                || taint.value.is_none()
                || toleration.value == taint.value)
    })
}

impl Host {
    /// An optional observation caps the static budget. Samples are conservative:
    /// existing reservations count even if guests have already written some data.
    pub fn disk_budget(&self) -> Option<u32> {
        let limit = self.disk_mib?;
        let Some(path) = &self.disk_report else {
            return Some(limit);
        };
        #[derive(Deserialize)]
        struct Sample {
            captured_at: i64,
            available_mib: u32,
        }
        let bytes = std::fs::read(path).ok()?;
        let sample: Sample = serde_json::from_slice(&bytes).ok()?;
        let age = chrono::Utc::now()
            .timestamp()
            .checked_sub(sample.captured_at)?;
        (0..=120)
            .contains(&age)
            .then_some(limit.min(sample.available_mib))
    }

    pub fn disk_fits(&self, reserved: u64, p: &Profile) -> bool {
        p.disk_mib.is_none_or(|amount| {
            self.disk_budget()
                .is_some_and(|budget| reserved + u64::from(amount) <= u64::from(budget))
        })
    }

    pub fn labels_match(&self, selector: &BTreeMap<String, String>) -> bool {
        selector
            .iter()
            .all(|(key, value)| self.labels.get(key) == Some(value))
    }

    pub fn taints_tolerated(&self, profile: &Profile) -> bool {
        self.taints.iter().all(|taint| tolerates(profile, taint))
    }
}

pub fn valid_image_repository(repo: &str) -> bool {
    if repo.is_empty()
        || repo.starts_with('/')
        || repo.ends_with('/')
        || repo.contains('@')
        || repo.contains("://")
        || repo.bytes().any(|b| b.is_ascii_uppercase())
        || !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:".contains(&b))
    {
        return false;
    }
    let mut parts = repo.split('/');
    let host = parts.next().unwrap_or("");
    if host.is_empty() {
        return false;
    }
    if let Some((_, port)) = host.rsplit_once(':')
        && (port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let mut has_path = false;
    for segment in parts {
        has_path = true;
        if segment.is_empty()
            || segment.contains(':')
            || !segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
            || !segment
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !segment
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
        {
            return false;
        }
    }
    has_path
}

pub fn valid_image_reference(reference: &str) -> bool {
    let rest = if let Some(rest) = reference.strip_prefix("oci://") {
        rest
    } else if let Some(rest) = reference.strip_prefix("https://") {
        rest
    } else {
        return false;
    };
    let Some((repo, digest)) = rest.rsplit_once('@') else {
        return false;
    };
    let Some(hash) = digest.strip_prefix("sha256:") else {
        return false;
    };
    valid_image_repository(repo)
        && repo.contains('/')
        && hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn valid_capabilities(names: &[String]) -> bool {
    names.len() <= 32
        && names.iter().all(|n| identifier(n))
        && names.iter().collect::<HashSet<_>>().len() == names.len()
}

fn is_linux_arm64_label(label: &str) -> bool {
    label == "fleet-linux-arm64"
        || label
            .strip_prefix("fleet-linux-arm64-")
            .is_some_and(|suffix| !suffix.is_empty())
}

impl Profile {
    /// Direct jobs and sandboxes run without a CI provider.
    pub fn standalone(&self) -> bool {
        self.direct || self.sandbox
    }

    /// The digest identity of an image profile (`sha256:<64hex>`).
    pub fn image_digest(&self) -> Option<&str> {
        self.image
            .as_deref()?
            .rsplit_once('@')
            .map(|(_, digest)| digest)
    }

    /// Seconds a lease may wait for image ensure and policy verification.
    pub fn image_timeout_secs(&self) -> u32 {
        self.image_pull_timeout_secs.unwrap_or(300)
    }

    /// Whether a job could be routed to either profile: the guest platform is
    /// the same and at least one runner label is shared.
    pub(crate) fn serves_same_jobs(&self, other: &Self) -> bool {
        self.os == other.os
            && self.architecture == other.architecture
            && self
                .labels
                .iter()
                .any(|label| other.labels.iter().any(|l| l.eq_ignore_ascii_case(label)))
    }

    /// Whether two profiles launch identical guest VMs (ignoring scheduling and
    /// operational metadata such as `warm_pool`, `priority`, `renew_secs`,
    /// `labels`, and host list order).
    pub fn guest_spec_matches(&self, other: &Self) -> bool {
        let same_hosts = self.hosts.iter().collect::<std::collections::BTreeSet<_>>()
            == other
                .hosts
                .iter()
                .collect::<std::collections::BTreeSet<_>>();
        self.id == other.id
            && self.sandbox == other.sandbox
            && self.direct == other.direct
            && same_hosts
            && self.rootfs == other.rootfs
            && self.kernel == other.kernel
            && self.initrd == other.initrd
            && self.os == other.os
            && self.architecture == other.architecture
            && self.macos_image == other.macos_image
            && self.windows_image == other.windows_image
            && self.cpus == other.cpus
            && self.memory_mib == other.memory_mib
            && self.disk_mib == other.disk_mib
            && self.lifetime_secs == other.lifetime_secs
            && self.runner_user == other.runner_user
            && self.image_marker == other.image_marker
            && self.capabilities == other.capabilities
            && self.packages == other.packages
            && self.egress_https == other.egress_https
            && self.public_egress_deny == other.public_egress_deny
            && self.cache_volume == other.cache_volume
            && self.image == other.image
            && self.image_trust == other.image_trust
            && self.image_pull_timeout_secs == other.image_pull_timeout_secs
    }

    pub(crate) fn notification_scope(&self) -> String {
        let repository = self.repository.to_ascii_lowercase();
        match &self.gitea {
            Some(g) => format!("{}/{repository}", g.origin),
            None => repository,
        }
    }

    pub(crate) fn demand_scope(&self) -> (&str, String, &str, Option<u64>) {
        let (origin, token) = self
            .gitea
            .as_ref()
            .map_or(("", self.github_token_env.as_str()), |g| {
                (g.origin.as_str(), g.api_token_env.as_str())
            });
        (
            origin,
            self.repository.to_ascii_lowercase(),
            token,
            self.github_workflow_run,
        )
    }

    pub fn compatible_with(&self, host: &Host) -> bool {
        self.architecture == host.architecture
            && (host.backend == HostBackend::Firecracker
                || (self.public_egress_deny.is_none()
                    && self.egress_https.is_none()
                    && !self
                        .gitea
                        .as_ref()
                        .is_some_and(|g| g.egress_https.is_some())))
            && matches!(
                (self.os, host.backend),
                (
                    GuestOs::Linux,
                    HostBackend::Firecracker | HostBackend::AppleVz
                ) | (GuestOs::Macos, HostBackend::AppleVz)
                    | (GuestOs::Windows, HostBackend::HyperV)
            )
    }
}

fn environment_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

pub fn worker_endpoint(origin: &str, token_env: &str) -> Result<reqwest::Url> {
    ensure!(
        environment_key(token_env),
        "invalid host token environment key"
    );
    let url = reqwest::Url::parse(origin)?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "::1"));
    ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && loopback),
        "Husker requires HTTPS or a loopback HTTP tunnel"
    );
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/",
        "Husker URL must be an origin without credentials, path, query or fragment"
    );
    Ok(url)
}

impl Config {
    /// Parse, resolve named priority classes and validate an inventory document.
    pub fn parse(text: &str) -> Result<Self> {
        let mut config: Self = toml::from_str(text)?;
        config.resolve_priority_classes()?;
        config.validate()?;
        Ok(config)
    }

    pub fn resolve_priority_classes(&mut self) -> Result<()> {
        for (name, value) in &self.priority_classes {
            ensure!(
                identifier(name) && name.len() <= 63 && *value <= 100,
                "priority classes require identifiers and priorities 0..=100"
            );
        }
        for profile in &mut self.profiles {
            let Some(name) = profile.priority_class.clone() else {
                continue;
            };
            let value = self
                .priority_classes
                .get(&name)
                .copied()
                .with_context(|| format!("unknown priority class: {name}"))?;
            ensure!(
                profile.priority == default_priority(),
                "profile {} sets both priority_class and a non-default priority",
                profile.id
            );
            profile.priority = value;
            profile.priority_class = None;
        }
        Ok(())
    }

    /// Discovery templates in configured order, each with the suffix that
    /// separates its generated profile IDs. The first template has none, the
    /// first one on another guest platform is named after that platform, and
    /// any further template on a platform is named after its own ID.
    pub(crate) fn discovery_templates(&self) -> Result<Vec<(&Profile, String)>> {
        let Some(discovery) = &self.repository_discovery else {
            return Ok(Vec::new());
        };
        let mut platforms = HashSet::new();
        discovery
            .template_ids()
            .enumerate()
            .map(|(index, id)| {
                let template = self
                    .profiles
                    .iter()
                    .find(|p| &p.id == id)
                    .context("repository discovery template missing")?;
                let first_on_platform = platforms.insert((template.os, template.architecture));
                let suffix = if index == 0 {
                    String::new()
                } else if first_on_platform {
                    format!(
                        "-{}-{}",
                        match template.os {
                            GuestOs::Macos => "macos",
                            GuestOs::Linux => "linux",
                            GuestOs::Windows => "windows",
                        },
                        match template.architecture {
                            Architecture::Arm64 => "arm64",
                            Architecture::X64 => "x64",
                        }
                    )
                } else {
                    format!("-{id}")
                };
                Ok((template, suffix))
            })
            .collect()
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.profiles.iter().filter(|p| p.automatic).count() <= 512,
            "at most 512 automatic profiles are supported per controller"
        );
        for (name, value) in &self.priority_classes {
            ensure!(
                identifier(name) && name.len() <= 63 && *value <= 100,
                "priority classes require identifiers and priorities 0..=100"
            );
        }
        for (owner, limit) in &self.owner_limits {
            ensure!(
                !owner.is_empty()
                    && owner.len() <= 255
                    && owner.chars().all(|c| c.is_ascii_graphic()),
                "owner_limits keys must be non-empty printable owner identifiers of at most 255 characters"
            );
            ensure!(
                (1..=256).contains(&limit.max_active),
                "owner_limits max_active must be 1..=256"
            );
        }
        if let Some(secs) = self.auto_resume_quarantined_secs {
            ensure!(
                (1..=86400).contains(&secs),
                "auto_resume_quarantined_secs must be 1..=86400"
            );
        }
        for profile in &self.profiles {
            if let Some(name) = &profile.priority_class {
                ensure!(
                    self.priority_classes.contains_key(name),
                    "unknown priority class: {name}"
                );
                ensure!(
                    profile.priority == default_priority(),
                    "profile {} sets both priority_class and a non-default priority",
                    profile.id
                );
            }
        }
        ensure!(
            self.profiles
                .iter()
                .filter(|p| p.automatic)
                .map(Profile::demand_scope)
                .collect::<HashSet<_>>()
                .len()
                <= 64,
            "at most 64 automatic repository credential scopes are supported per controller"
        );
        if let Some(app) = &self.github_app {
            ensure!(
                !app.app_id.is_empty()
                    && app.installation_id > 0
                    && app.private_key_file.is_absolute(),
                "invalid GitHub App configuration"
            );
        }
        if let Some(discovery) = &self.repository_discovery {
            let templates: Vec<_> = discovery.template_ids().collect();
            ensure!(
                identifier(&discovery.owner)
                    && templates.len() <= MAX_DISCOVERY_TEMPLATES
                    && templates.iter().collect::<HashSet<_>>().len() == templates.len()
                    && templates.iter().all(|id| self
                        .profiles
                        .iter()
                        .any(|p| &p.id == *id && p.automatic && p.gitea.is_none())),
                "repository discovery requires a valid owner and at most 6 distinct automatic GitHub template profiles"
            );
            let templates = self.discovery_templates()?;
            for (index, (template, _)) in templates.iter().enumerate() {
                ensure!(
                    templates[..index]
                        .iter()
                        .all(|(earlier, _)| !earlier.serves_same_jobs(template)),
                    "discovery templates for the same guest platform must not share a label"
                );
            }
            let suffixes: HashSet<_> = templates.iter().map(|(_, suffix)| suffix).collect();
            ensure!(
                suffixes.len() == templates.len()
                    && templates
                        .iter()
                        .all(|(_, suffix)| suffix.len() <= MAX_DISCOVERY_SUFFIX),
                "additional discovery templates for a repeated guest platform need distinct IDs of at most 40 characters"
            );
            ensure!(
                self.github_app.is_some(),
                "repository discovery requires a GitHub App installation"
            );
        }
        ensure!(
            !self.hosts.is_empty() && !self.profiles.is_empty(),
            "hosts and profiles are required"
        );
        let mut names = HashSet::new();
        let mut origins = HashSet::new();
        for h in &self.hosts {
            ensure!(
                h.backend == HostBackend::Firecracker || h.linux_vmm == LinuxVmm::Firecracker,
                "Linux VMM selection requires a Linux daemon"
            );
            ensure!(
                h.backend != HostBackend::AppleVz || h.architecture == Architecture::Arm64,
                "Apple VZ hosts require arm64 architecture"
            );
            ensure!(
                h.backend != HostBackend::HyperV || h.architecture == Architecture::X64,
                "Hyper-V workers require x64 architecture"
            );
            ensure!(
                identifier(&h.id) && names.insert(&h.id),
                "invalid or duplicate host ID"
            );
            ensure!(
                h.slots > 0
                    && h.cpus > 0
                    && h.memory_mib > 0
                    && h.disk_mib != Some(0)
                    && h.disk_report
                        .as_ref()
                        .is_none_or(|path| path.is_absolute() && h.disk_mib.is_some()),
                "host budgets must be positive"
            );
            ensure!(
                valid_host_labels(&h.labels),
                "host labels require identifiers of at most 63 characters and printable values"
            );
            let mut taint_keys = HashSet::new();
            ensure!(
                h.taints.len() <= 32
                    && h.taints.iter().all(|taint| {
                        identifier(&taint.key)
                            && taint.key.len() <= 63
                            && taint_keys.insert(&taint.key)
                            && taint.value.as_deref().is_none_or(label_value)
                    }),
                "host taints require unique identifier keys and printable values"
            );
            let url = worker_endpoint(&h.url, &h.token_env)?;
            ensure!(
                origins.insert(url.origin().ascii_serialization()),
                "host URLs must identify distinct daemons"
            );
        }
        let mut profiles = HashSet::new();
        let mut label_platforms = HashMap::new();
        for p in &self.profiles {
            ensure!(
                identifier(&p.id) && profiles.insert(&p.id),
                "invalid or duplicate profile ID"
            );
            ensure!(p.priority <= 100, "profile priority must be 0..=100");
            if let Some(image) = &p.image {
                ensure!(
                    valid_image_reference(image),
                    "image must be an oci://registry/repo@sha256:<64hex> or https://origin/path@sha256:<64hex> reference"
                );
            }
            if let Some(trust) = &p.image_trust {
                ensure!(p.image.is_some(), "image_trust requires an image profile");
                ensure!(
                    identifier(trust) && trust.len() <= 63,
                    "image_trust must be a policy identifier of at most 63 characters"
                );
                ensure!(
                    p.image
                        .as_deref()
                        .is_some_and(|image| image.starts_with("oci://")),
                    "image_trust requires an oci:// image reference"
                );
            }
            if let Some(timeout) = p.image_pull_timeout_secs {
                ensure!(
                    p.image.is_some(),
                    "image_pull_timeout_secs requires an image profile"
                );
                ensure!(
                    (30..=3600).contains(&timeout),
                    "image_pull_timeout_secs must be 30..=3600"
                );
            }
            ensure!(
                valid_host_labels(&p.host_selector),
                "host_selector requires identifiers of at most 63 characters and printable values"
            );
            ensure!(
                p.tolerations.len() <= 32
                    && p.tolerations.iter().all(|toleration| {
                        identifier(&toleration.key)
                            && toleration.key.len() <= 63
                            && toleration.value.as_deref().is_none_or(label_value)
                    }),
                "tolerations require identifier keys and printable values"
            );
            ensure!(
                p.capabilities.is_empty() || (p.sandbox && valid_capabilities(&p.capabilities)),
                "capabilities require a sandbox and at most 32 unique identifiers"
            );
            if let Some(volume) = &p.cache_volume {
                ensure!(
                    p.os == GuestOs::Linux && !p.sandbox,
                    "cache_volume requires a Linux direct or CI profile (never a sandbox)"
                );
                ensure!(
                    self.repository_discovery
                        .as_ref()
                        .is_none_or(|d| { !d.template_ids().any(|template| template == &p.id) }),
                    "cache_volume cannot be set on a repository discovery template"
                );
                ensure!(
                    !volume.is_empty()
                        && volume.len() <= 64
                        && !volume.starts_with('.')
                        && volume.bytes().all(|byte| byte.is_ascii_alphanumeric()
                            || matches!(byte, b'-' | b'_' | b'.')),
                    "cache_volume must be a Husker volume name of 1-64 characters ([A-Za-z0-9._-], not starting with '.')"
                );
            }
            ensure!(
                !p.adaptive_warm_pool || p.warm_pool > 0,
                "adaptive_warm_pool requires a positive warm_pool limit"
            );
            if p.warm_pool > 0 {
                ensure!(
                    p.warm_pool <= 64 && p.lifetime_secs >= 300,
                    "warm_pool requires lifetime_secs >= 300 and warm_pool <= 64"
                );
                ensure!(
                    self.repository_discovery
                        .as_ref()
                        .is_none_or(|d| { !d.template_ids().any(|template| template == &p.id) }),
                    "warm_pool cannot be set on a repository discovery template"
                );
            }
            if let Some(workflow_id) = p.github_workflow_run {
                ensure!(
                    workflow_id > 0 && p.automatic && !p.standalone() && p.gitea.is_none(),
                    "github_workflow_run requires a positive workflow ID and an automatic GitHub profile"
                );
            }
            if let Some(deny) = &p.public_egress_deny {
                ensure!(
                    !p.direct
                        && p.egress_https.is_none()
                        && p.gitea.is_none()
                        && p.os == GuestOs::Linux
                        && (1..=16).contains(&deny.len())
                        && deny.iter().copied().collect::<HashSet<_>>().len() == deny.len()
                        && deny.iter().all(|ip| {
                            !ip.is_unspecified()
                                && !ip.is_multicast()
                                && *ip != std::net::Ipv4Addr::BROADCAST
                        }),
                    "public_egress_deny requires a Linux GitHub or sandbox profile without egress_https and 1 to 16 unique IPv4 exclusions"
                );
            }
            ensure!(
                !(p.direct && p.sandbox),
                "a profile is either a direct job or a sandbox"
            );
            if let Some(window) = p.renew_secs {
                ensure!(
                    p.sandbox && (30..=p.lifetime_secs).contains(&window),
                    "renew_secs requires a sandbox profile and 30 seconds to the profile lifetime"
                );
            }
            ensure!(
                p.packages.is_empty()
                    || (p.sandbox
                        && p.packages.len() <= 64
                        && p.packages
                            .iter()
                            .all(|(name, package)| identifier(name) && package.valid())),
                "packages require a sandbox and up to 64 named, digest-pinned HTTPS downloads"
            );
            if let Some(destinations) = &p.egress_https {
                ensure!(
                    p.sandbox
                        && (1..=32).contains(&destinations.len())
                        && destinations.iter().all(|name| egress_dns_name(name))
                        && destinations.iter().collect::<HashSet<_>>().len() == destinations.len(),
                    "egress_https requires a sandbox profile and 1 to 32 unique DNS names"
                );
            }
            if p.standalone() {
                ensure!(
                    p.os == GuestOs::Linux
                        && p.repository.is_empty()
                        && p.github_token_env.is_empty()
                        && p.gitea.is_none()
                        && p.labels.is_empty()
                        && !p.automatic,
                    "direct and sandbox profiles require a Linux guest and no CI settings"
                );
            } else {
                let parts: Vec<_> = p.repository.split('/').collect();
                ensure!(
                    parts.len() == 2
                        && parts.iter().all(|s| !s.is_empty()
                            && s.len() <= 100
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
                        && !parts.contains(&".")
                        && !parts.contains(&".."),
                    "repository must be owner/repo"
                );
            }
            if let Some(gitea) = &p.gitea {
                let url = reqwest::Url::parse(&gitea.origin)?;
                let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
                ensure!(
                    (url.scheme() == "https" || (url.scheme() == "http" && loopback))
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none()
                        && url.path() == "/"
                        && gitea.origin == url.origin().ascii_serialization(),
                    "Gitea requires a canonical HTTPS origin or loopback HTTP for tests"
                );
                if let Some(endpoint) = &gitea.api_origin {
                    let api = reqwest::Url::parse(endpoint)?;
                    ensure!(
                        url.scheme() == "https"
                            && api.scheme() == "http"
                            && matches!(api.host_str(), Some("127.0.0.1" | "[::1]"))
                            && api.port().is_some_and(|port| port != 0)
                            && endpoint == &api.origin().ascii_serialization(),
                        "Gitea API broker must be a canonical loopback HTTP origin with a port"
                    );
                }
                if let Some(extra) = &gitea.egress_https {
                    let mut destinations = HashSet::new();
                    ensure!(
                        url.scheme() == "https"
                            && url.host_str().is_some_and(egress_dns_name)
                            && url.port() != Some(0)
                            && extra.len() <= 31
                            && extra.iter().all(|name| {
                                egress_dns_name(name)
                                    && (url.port().is_some() || url.host_str() != Some(name))
                                    && destinations.insert(name)
                            }),
                        "Gitea filtered egress requires an HTTPS DNS origin and unique HTTPS DNS destinations"
                    );
                }
                ensure!(
                    p.github_token_env.is_empty()
                        && environment_key(&gitea.api_token_env)
                        && environment_key(&gitea.registration_token_env)
                        && gitea.api_token_env != gitea.registration_token_env
                        && gitea.registrar.is_absolute()
                        && p.os == GuestOs::Linux,
                    "Gitea requires distinct credential keys, an absolute registrar path and a Linux guest"
                );
                ensure!(
                    gitea
                        .job_image
                        .split_once("@sha256:")
                        .is_some_and(|(image, hash)| {
                            !image.is_empty()
                                && image
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"._-:/".contains(&b))
                                && hash.len() == 64
                                && hash
                                    .bytes()
                                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        }),
                    "Gitea job image must be pinned by SHA-256 digest"
                );
            } else if !p.standalone() {
                ensure!(
                    environment_key(&p.github_token_env),
                    "invalid GitHub token environment key"
                );
            }
            ensure!(
                !p.hosts.is_empty()
                    && p.hosts.iter().all(|id| self
                        .hosts
                        .iter()
                        .any(|h| h.id == *id && p.compatible_with(h))),
                "unknown or incompatible profile host"
            );
            ensure!(
                p.os != GuestOs::Windows || p.disk_mib.is_none(),
                "Windows guests cannot verify disk reservations"
            );
            ensure!(
                p.cpus > 0
                    && p.memory_mib >= 256
                    && p.disk_mib != Some(0)
                    && (120..=86400).contains(&p.lifetime_secs),
                "invalid profile resources or lifetime"
            );
            ensure!(
                p.hosts
                    .iter()
                    .any(|id| self.hosts.iter().any(|h| h.id == *id
                        && h.cpus >= p.cpus
                        && h.memory_mib >= p.memory_mib
                        && h.disk_mib >= p.disk_mib)),
                "profile exceeds every host budget"
            );
            ensure!(
                p.hosts.iter().any(|id| self.hosts.iter().any(|h| {
                    h.id == *id
                        && h.cpus >= p.cpus
                        && h.memory_mib >= p.memory_mib
                        && h.disk_mib >= p.disk_mib
                        && h.labels_match(&p.host_selector)
                        && h.taints_tolerated(p)
                })),
                "profile host_selector or tolerations match no eligible host"
            );
            ensure!(
                identifier(&p.runner_user) && p.runner_user != "root",
                "runner account must be non-root"
            );
            ensure!(identifier(&p.image_marker), "invalid pilot image marker");
            if p.os != GuestOs::Linux {
                ensure!(
                    p.image.is_none()
                        && p.image_trust.is_none()
                        && p.image_pull_timeout_secs.is_none(),
                    "image, image_trust and image_pull_timeout_secs require a Linux profile"
                );
            }
            match p.os {
                GuestOs::Linux => {
                    ensure!(
                        p.macos_image.is_none() && p.windows_image.is_none(),
                        "Linux profile cannot use a native guest image"
                    );
                    if p.image.is_some() {
                        ensure!(
                            p.rootfs.is_empty() && p.kernel.is_empty() && p.initrd.is_none(),
                            "image profiles cannot set rootfs, kernel or initrd paths"
                        );
                    } else {
                        ensure!(
                            p.rootfs.starts_with('/') && p.kernel.starts_with('/'),
                            "image and kernel must be absolute host paths"
                        );
                    }
                }
                GuestOs::Macos => {
                    ensure!(
                        p.architecture == Architecture::Arm64
                            && p.cpus >= 2
                            && p.memory_mib >= 4096,
                        "macOS profiles require arm64, at least 2 CPUs and 4096 MiB"
                    );
                    ensure!(
                        p.windows_image.is_none()
                            && p.macos_image.as_ref().is_some_and(|s| identifier(s))
                            && p.rootfs.is_empty()
                            && p.kernel.is_empty()
                            && p.initrd.is_none(),
                        "macOS requires an installed image name and no Linux boot paths"
                    );
                }
                GuestOs::Windows => {
                    ensure!(
                        p.architecture == Architecture::X64 && p.cpus >= 2 && p.memory_mib >= 4096,
                        "Windows profiles require x64, at least 2 CPUs and 4096 MiB"
                    );
                    ensure!(
                        p.windows_image.as_ref().is_some_and(|s| identifier(s))
                            && p.macos_image.is_none()
                            && p.rootfs.is_empty()
                            && p.kernel.is_empty()
                            && p.initrd.is_none(),
                        "Windows requires an installed image name and no other boot paths"
                    );
                }
            }
            if p.os == GuestOs::Windows {
                ensure!(
                    p.labels.iter().any(|l| l == "fleet-windows-x64"),
                    "Windows profiles require fleet-windows-x64"
                );
                ensure!(
                    !p.runner_user.eq_ignore_ascii_case("administrator"),
                    "Windows runner must not be an administrator"
                );
            }
            ensure!(
                p.initrd.as_ref().is_none_or(|path| path.starts_with('/')),
                "initrd must be an absolute host path"
            );
            if p.standalone() {
                continue;
            }
            ensure!(
                !p.labels.is_empty()
                    && p.labels.len() <= 95
                    && p.labels.iter().all(|l| identifier(l)),
                "labels must be simple identifiers"
            );
            if !p.labels.iter().all(|l| l.starts_with("fleet-")) {
                bail!("profiles require dedicated fleet-* labels");
            }
            if p.architecture == Architecture::Arm64 {
                ensure!(
                    p.labels.iter().any(|label| match p.os {
                        GuestOs::Macos => label == "fleet-macos-arm64",
                        GuestOs::Linux => is_linux_arm64_label(label),
                        GuestOs::Windows => false,
                    }),
                    "ARM profiles require a platform-specific fleet label"
                );
                ensure!(
                    !p.labels.iter().any(|l| matches!(
                        l.to_ascii_lowercase().as_str(),
                        "fleet-linux" | "fleet-pilot-linux"
                    )),
                    "ARM profiles cannot advertise legacy x64 routing labels"
                );
            }
            for label in &p.labels {
                let label = label.to_ascii_lowercase();
                let platform = (p.os, p.architecture);
                if let Some(previous) = label_platforms.insert(label.clone(), platform) {
                    ensure!(
                        previous == platform,
                        "a fleet label cannot route jobs to different guest platforms"
                    );
                }
                ensure!(
                    (label != "fleet-macos-arm64"
                        || (p.os == GuestOs::Macos && p.architecture == Architecture::Arm64))
                        && (!is_linux_arm64_label(&label)
                            || (p.os == GuestOs::Linux && p.architecture == Architecture::Arm64))
                        && (label != "fleet-windows-x64"
                            || (p.os == GuestOs::Windows && p.architecture == Architecture::X64))
                        && (label != "fleet-linux-x64"
                            || (p.os == GuestOs::Linux && p.architecture == Architecture::X64)),
                    "fleet platform label does not match the guest platform"
                );
            }
        }
        let mut clients = HashSet::new();
        let mut tokens = HashSet::new();
        for client in &self.api_clients {
            ensure!(
                identifier(&client.id) && client.id.len() <= 40 && clients.insert(&client.id),
                "invalid or duplicate API client ID"
            );
            ensure!(
                environment_key(&client.token_env) && tokens.insert(&client.token_env),
                "API clients require distinct token environment keys"
            );
            ensure!(
                (1..=64).contains(&client.max_sandboxes),
                "an API client may hold 1 to 64 sandboxes"
            );
            ensure!(
                client.max_cpus.is_none_or(|limit| limit > 0)
                    && client.max_memory_mib.is_none_or(|limit| limit > 0),
                "API client resource quotas must be positive"
            );
            ensure!(
                !client.profiles.is_empty()
                    && client.profiles.iter().collect::<HashSet<_>>().len()
                        == client.profiles.len()
                    && client
                        .profiles
                        .iter()
                        .all(|id| self.profiles.iter().any(|p| &p.id == id && p.sandbox)),
                "API clients require unique sandbox profiles"
            );
        }
        Ok(())
    }
}
