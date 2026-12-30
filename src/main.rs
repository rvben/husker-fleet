use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use husker_fleet::{
    client,
    config::{Architecture, Config},
    controller::Controller,
    demand, display, health, insights, mcp, notify, ops,
    ports::{HttpBackend, ImageCall},
    publish::{ImagePublishArgs, SignAlgorithm, image_publish, render_publish_summary},
    store::Store,
    tui, ui, webhook,
};
use std::{collections::BTreeMap, num::NonZeroU32, path::PathBuf, time::Duration};

type DiscoveryTask =
    tokio::task::JoinHandle<Result<(serde_json::Value, Config, Vec<demand::Observation>)>>;
type NotificationTask = tokio::task::JoinHandle<
    Result<(
        serde_json::Value,
        Config,
        Vec<demand::Observation>,
        Vec<webhook::Hint>,
    )>,
>;
type MonitoringTask =
    tokio::task::JoinHandle<(serde_json::Value, Vec<(String, serde_json::Value)>)>;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long, default_value = "fleet.toml", global = true)]
    config: PathBuf,
    #[arg(long, global = true)]
    state: Option<PathBuf>,
    /// Force machine-readable JSON output even when attached to an interactive terminal.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize a new private ledger. Never run this to recover an existing fleet.
    Init,
    /// Discover a worker and print a proposed inventory entry using GET requests only.
    Onboard(husker_fleet::ports::Onboard),
    /// Validate the central inventory without credentials or network access.
    Check,
    /// Check remote connectivity/API contracts with GET requests only; does not allocate runners.
    Probe,
    /// Reserve a local durable request; does not contact GitHub or Husker.
    Enqueue {
        profile: String,
        #[arg(long)]
        key: String,
        /// Validate and show the plan without writing the ledger.
        #[arg(long)]
        dry_run: bool,
    },
    /// Queue a command for a disposable Linux guest.
    Submit {
        profile: String,
        #[arg(long)]
        key: String,
        /// Validate and show the plan without writing the ledger.
        #[arg(long)]
        dry_run: bool,
        /// Absolute guest executable and arguments, after --.
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<String>,
    },
    /// Read a direct job's exit code and retained stdout/stderr events as JSON.
    JobResult { id: String },
    /// Historical utilization and queue percentiles by worker, profile and architecture.
    Insights {
        /// Rolling interval in hours or days (1h through 90d).
        #[arg(long, default_value="7d", value_parser=insights::window)]
        since: i64,
    },
    /// Compare observed queue waits with overlapping reservations on each worker.
    Bottlenecks {
        #[arg(long, default_value="7d", value_parser=insights::window)]
        since: i64,
    },
    /// Estimate earlier reservations with more memory on one worker. Never changes inventory.
    Simulate {
        #[arg(long)]
        host: String,
        /// Extra MiB above each saved worker budget.
        #[arg(long)]
        add_memory: NonZeroU32,
        #[arg(long, default_value="7d", value_parser=insights::window)]
        since: i64,
    },
    /// Show local worker budgets and estimated profile placement as JSON.
    Capacity,
    /// Explain scheduling decisions for a lease as JSON.
    Explain { id: String },
    /// Describe a lease, or a host with --host, including conditions.
    Describe {
        id: String,
        /// Describe a host from the inventory instead of a lease.
        #[arg(long)]
        host: bool,
    },
    /// Print durable API and operator audit entries oldest first as JSON.
    Audit {
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=10000))]
        limit: u32,
    },
    /// Print the durable queue and lifecycle observations as JSON.
    Status,
    /// Report discovery observations and outstanding cleanup issues.
    Health {
        /// Exit unsuccessfully when operational alerts are present (JSON is still printed).
        #[arg(long)]
        check: bool,
        /// Include Prometheus metrics from this same ledger snapshot.
        #[arg(long)]
        include_metrics: bool,
    },
    /// Export a local Prometheus snapshot; never contacts workers or GitHub.
    Metrics,
    /// Write an integrity-checked online ledger snapshot into a new private directory.
    Backup { destination: PathBuf },
    /// Initialize a new private state directory from a verified backup directory.
    Restore { source: PathBuf },
    /// Serve opt-in GitHub runner decisions on loopback using the controller ledger.
    Overflow {
        #[arg(long, default_value = "127.0.0.1:8789")]
        listen: std::net::SocketAddr,
        #[arg(long)]
        policy: PathBuf,
    },
    /// Show this UTC month's routing decisions and reserved amounts by job.
    OverflowReport,
    /// Receive signed provider notifications on loopback; never allocates runners.
    Webhook {
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: std::net::SocketAddr,
        #[arg(long)]
        secret_file: PathBuf,
        /// Receive Gitea notifications for this explicitly configured instance.
        #[arg(long)]
        gitea_origin: Option<String>,
    },
    /// Serve the sandbox API on loopback for the inventory's API clients.
    Api {
        #[arg(long, default_value = "127.0.0.1:8788")]
        listen: std::net::SocketAddr,
    },
    /// Lease and use sandboxes as a client of a Husker Fleet API. Needs no inventory
    /// or state; `sandbox schema` describes the commands for a program.
    Sandbox {
        /// The API's URL: https, or http on this machine. Defaults to FLEET_API_URL.
        #[arg(long)]
        api: Option<String>,
        /// The environment variable that holds this client's API token.
        #[arg(long, default_value = "FLEET_API_TOKEN")]
        token_env: String,
        #[command(subcommand)]
        action: client::Action,
    },
    /// Discover ready private repository jobs and update the local queue.
    Discover,
    /// Request cancellation (the next live tick destroys this lease's VM).
    Cancel { id: String },
    /// Resolve an ambiguous operation only after its remote requests have settled.
    /// Performs fresh absence checks and records an audit entry; no remote writes.
    Resolve {
        id: String,
        #[arg(long)]
        remote_requests_settled: bool,
    },
    /// Stop new admissions while allowing existing leases to finish.
    Drain {
        host: String,
        /// Team or maintenance task responsible for returning the worker.
        #[arg(long, requires = "reason")]
        owner: Option<String>,
        /// Short maintenance reason, recorded in the operator audit log.
        #[arg(long, requires = "owner")]
        reason: Option<String>,
        /// End remaining leases on this host once this many seconds have passed.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=86400))]
        deadline_secs: Option<u32>,
        /// Wait until all unfinished leases assigned to this host have ended.
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait with --wait (default 300).
        #[arg(long, requires = "wait", value_parser = clap::value_parser!(u32).range(1..=86400))]
        wait_timeout_secs: Option<u32>,
    },
    /// Allow new admissions on a drained host and clear circuit and quarantine state.
    Resume { host: String },
    /// Perform one reconciliation tick. External mutations require --live.
    Tick {
        #[command(flatten)]
        boot_timeouts: BootTimeouts,
        #[arg(long)]
        live: bool,
    },
    /// Run the persistent reconciler. External mutations require --live.
    Run {
        #[command(flatten)]
        boot_timeouts: BootTimeouts,
        #[arg(long)]
        live: bool,
        #[arg(long, default_value_t = 5)]
        interval_secs: u64,
        /// Automatically maintain capacity for configured automatic profiles.
        #[arg(long)]
        discover: bool,
        #[arg(long, default_value_t = 180)]
        discovery_interval_secs: u64,
    },
    /// Open the live interactive terminal dashboard (`top`).
    Top,
    /// Serve the embedded Mission Control web console and live `/metrics` on loopback.
    Ui {
        #[arg(long, default_value = "127.0.0.1:8789")]
        listen: std::net::SocketAddr,
    },
    /// Run controller, Sandbox API, Mission Control UI and `/metrics` together under one supervisor.
    Up {
        #[command(flatten)]
        boot_timeouts: BootTimeouts,
        #[arg(long)]
        live: bool,
        #[arg(long, default_value_t = 5)]
        interval_secs: u64,
        #[arg(long)]
        discover: bool,
        #[arg(long, default_value_t = 180)]
        discovery_interval_secs: u64,
        #[arg(long, default_value = "127.0.0.1:8788")]
        api_listen: std::net::SocketAddr,
        #[arg(long, default_value = "127.0.0.1:8789")]
        ui_listen: std::net::SocketAddr,
        /// Disable the Sandbox HTTP API even when `api_clients` are configured.
        #[arg(long)]
        no_api: bool,
        /// Disable the embedded Mission Control Web UI.
        #[arg(long)]
        no_ui: bool,
        /// Initialize `--state` automatically if it does not exist yet.
        #[arg(long)]
        init: bool,
    },
    /// Serve a JSON-RPC 2.0 MCP server over stdio exposing sandbox tools to AI coding agents.
    Mcp {
        /// The API's URL: https, or http on this machine. Defaults to FLEET_API_URL.
        #[arg(long)]
        api: Option<String>,
        /// The environment variable that holds this client's API token.
        #[arg(long, default_value = "FLEET_API_TOKEN")]
        token_env: String,
    },
    /// Diagnose inventory, ledger permissions, tokens, and worker connectivity with actionable fixes.
    Doctor,
    /// Prepare and verify guest rootfs images.
    Image {
        #[command(subcommand)]
        action: ImageAction,
    },
}

#[derive(Subcommand)]
enum ImageAction {
    /// Prepare a bootable ext4 sandbox image and print a ready-to-paste `[[profiles]]` snippet.
    Build {
        /// Path to the trusted source ext4 image.
        source: PathBuf,
        /// Output path for the prepared ext4 image.
        output: PathBuf,
        /// Image marker written to /etc/runner-fleet-image.
        #[arg(long)]
        marker: String,
        /// Non-root guest user account to create or verify.
        #[arg(long, default_value = "agent")]
        user: String,
        /// Optional expected SHA-256 hex digest of the source image.
        #[arg(long)]
        sha256: Option<String>,
        /// Profile ID for the generated TOML snippet.
        #[arg(long, default_value = "agent-box")]
        profile: String,
        /// Host ID for the generated TOML snippet.
        #[arg(long, default_value = "linux-pilot")]
        host: String,
        /// Guest kernel path for the generated TOML snippet.
        #[arg(long, default_value = "/var/lib/husker/kernels/vmlinux")]
        kernel: String,
        /// Verify source digest and print the exact preparation command without running it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Package boot files into a deterministic boot-bundle tar and OCI manifest.
    Bundle {
        #[arg(long)]
        rootfs: PathBuf,
        #[arg(long)]
        kernel: PathBuf,
        #[arg(long)]
        initrd: Option<PathBuf>,
        #[arg(long)]
        marker: String,
        #[arg(long, default_value = "x64")]
        arch: Architecture,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        oci_manifest: PathBuf,
        /// Registry/repository without a digest, e.g. ghcr.io/rvben/agent-box.
        #[arg(long)]
        reference: String,
    },
    /// Publish and sign a boot bundle as an OCI artifact with a cosign simple-signing signature.
    Publish {
        /// OCI manifest file produced by `image bundle`.
        #[arg(long)]
        oci_manifest: PathBuf,
        /// Deterministic bundle tar layer produced by `image bundle`.
        #[arg(long)]
        layer: PathBuf,
        /// Registry/repository without a digest or scheme, e.g. registry.example/fleet/agent-box.
        #[arg(long)]
        reference: String,
        /// PKCS#8 PEM or DER private key used to sign the manifest digest.
        #[arg(long)]
        sign_key: PathBuf,
        /// Signing key algorithm (must match the worker trust policy).
        #[arg(long, value_enum, default_value_t = SignAlgorithm::Ed25519)]
        sign_algorithm: SignAlgorithm,
        /// Environment variable holding a static registry bearer token.
        #[arg(long, default_value = "FLEET_REGISTRY_TOKEN")]
        registry_token_env: String,
        /// Environment variable holding a registry username.
        #[arg(long, default_value = "FLEET_REGISTRY_USERNAME")]
        registry_username_env: String,
        /// Environment variable holding a registry password.
        #[arg(long, default_value = "FLEET_REGISTRY_PASSWORD")]
        registry_password_env: String,
    },
    /// List cached images across hosts serving image profiles (GET only).
    Status,
    /// Ensure or pull a profile image on its hosts. Requires --live.
    Ensure {
        #[arg(long)]
        profile: String,
        #[arg(long)]
        host: Option<String>,
        /// Clear failed pull or failed/stale policy state on the worker.
        #[arg(long)]
        retry: bool,
        #[arg(long)]
        live: bool,
    },
    /// Prune unused images on one host outside configured profiles and live leases.
    Prune {
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u32).range(0..=86400))]
        min_age_secs: u32,
        /// Delete images instead of showing the dry-run plan.
        #[arg(long)]
        live: bool,
    },
}

#[derive(clap::Args)]
struct BootTimeouts {
    /// Allow a host this many seconds to boot a Linux guest. Repeat for additional hosts.
    #[arg(long = "linux-boot-timeout", value_name = "HOST=SECONDS")]
    overrides: Vec<String>,
}

impl BootTimeouts {
    fn resolve(&self, inventory: &Config) -> Result<BTreeMap<String, NonZeroU32>> {
        let mut timeouts = BTreeMap::new();
        for value in &self.overrides {
            let (host, seconds) = value.split_once('=').context("expected HOST=SECONDS")?;
            ensure!(
                inventory.hosts.iter().any(|h| h.id == host),
                "unknown boot timeout host: {host}"
            );
            let seconds = seconds
                .parse()
                .context("boot timeout must be a positive number of seconds")?;
            ensure!(
                timeouts.insert(host.to_owned(), seconds).is_none(),
                "duplicate boot timeout host: {host}"
            );
        }
        Ok(timeouts)
    }
}

fn load(path: &std::path::Path) -> Result<Config> {
    Config::parse(&std::fs::read_to_string(path).context("read fleet inventory")?)
}

fn runtime_inventory(config: Config, store: &Store, interval: u64) -> Result<Config> {
    config.validate()?;
    store.check_host_origins(&config)?;
    ensure!(
        config
            .profiles
            .iter()
            .all(|p| interval <= u64::from(p.lifetime_secs) / 4),
        "poll interval must not exceed one quarter of any profile lifetime"
    );
    Ok(config)
}

// Telemetry failure must not interrupt cleanup or admission reconciliation.
fn record_telemetry(store: &Store, key: &str, value: &serde_json::Value) {
    if store.observation(key, value).is_err() {
        eprintln!("telemetry_observation_write_failed");
    }
}

fn image_call_state(call: &ImageCall) -> (&'static str, Option<String>) {
    match call {
        ImageCall::Verified => ("present", None),
        ImageCall::Pending | ImageCall::Reensure => ("pulling", None),
        ImageCall::MissingRecord => ("missing", Some("missing_record".into())),
        ImageCall::Retryable { code } => ("retrying", Some(code.clone())),
        ImageCall::Terminal { code } => ("failed", Some(code.clone())),
        ImageCall::Unavailable => ("failed", Some("image_unavailable".into())),
        ImageCall::Transport => ("failed", Some("worker_unavailable".into())),
    }
}

fn record_audit(store: &Store, action: &str, detail: serde_json::Value) {
    let mut entry = serde_json::json!({
        "audit": action,
        "at": chrono::Utc::now().timestamp(),
    });
    if let (Some(target), serde_json::Value::Object(detail)) = (entry.as_object_mut(), detail) {
        target.extend(detail);
    }
    if store.record_audit(&entry).is_err() {
        eprintln!("audit_write_failed");
    }
}

fn image_observation_for(
    store: &Store,
    lease: &husker_fleet::store::Lease,
) -> Result<serde_json::Value> {
    let (Some(host), Some(_)) = (lease.host.as_ref(), lease.profile.image_digest()) else {
        return Ok(serde_json::Value::Null);
    };
    Ok(store
        .observation_value(&format!("image:{}:{}", host.id, lease.profile.id))?
        .unwrap_or(serde_json::Value::Null))
}

fn describe_lease(store: &Store, id: &str, now: i64) -> Result<serde_json::Value> {
    let lease = store.lease(id)?.context("unknown lease")?;
    let mut value = serde_json::to_value(&lease)?;
    value["conditions"] =
        serde_json::to_value(husker_fleet::conditions::lease_conditions(&lease, now))?;
    value["image_observation"] = image_observation_for(store, &lease)?;
    Ok(value)
}

fn describe_host(config: &Config, store: &Store, id: &str, now: i64) -> Result<serde_json::Value> {
    let host = config
        .hosts
        .iter()
        .find(|h| h.id == id)
        .context("unknown host")?;
    let leases = store.all()?;
    let held: Vec<_> = leases
        .iter()
        .filter(|l| !l.terminal() && l.host.as_ref().is_some_and(|h| h.id == host.id))
        .collect();
    let drained = store.drained(&host.id)?;
    let quarantined = store.quarantined(&host.id)?;
    let drain_deadline = store.drain_deadline(&host.id)?;
    let circuit_open = store.host_circuit_open(&host.id, now)?;
    let reachable = health::fresh_reachability(store, &host.id, now)?;
    Ok(serde_json::json!({
        "kind": "host",
        "id": host.id,
        "url": host.url,
        "backend": host.backend,
        "architecture": host.architecture,
        "labels": host.labels,
        "taints": host.taints,
        "slots": host.slots,
        "cpus": host.cpus,
        "memory_mib": host.memory_mib,
        "used": {
            "slots": held.len(),
            "cpus": held.iter().map(|l| l.profile.cpus).sum::<u32>(),
            "memory_mib": held.iter().map(|l| l.profile.memory_mib).sum::<u32>(),
            "leases": held.iter().map(|l| l.id.clone()).collect::<Vec<_>>(),
        },
        "drained": drained,
        "quarantined": quarantined,
        "drain_deadline": drain_deadline,
        "drain_context": if drained { store.observation_value(&format!("drain:context:{id}"))? } else { None },
        "circuit_open": circuit_open,
        "circuit_failures": store.host_circuit_failures(&host.id)?,
        "reachable": reachable,
        "conditions": husker_fleet::conditions::host_conditions(reachable, drained, quarantined, circuit_open),
        "image_observations": store.observations_with_prefix(&format!("image:{}:", host.id))?,
    }))
}

fn failed_catalog(previous: Option<serde_json::Value>, now: i64) -> serde_json::Value {
    let mut catalog = previous
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    catalog["observed_at"] = now.into();
    catalog["issue"] = "catalog_unavailable_or_changed".into();
    catalog
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Command::Sandbox {
        ref api,
        ref token_env,
        ref action,
    } = cli.command
    {
        if matches!(action, client::Action::Schema) {
            println!("{}", client::schema());
            return Ok(());
        }
        // A program reads these the way it reads every other failure.
        let refuse = |code: &str| -> ! {
            eprintln!("{}", serde_json::json!({"error": code}));
            std::process::exit(client::FLEET_FAILURE)
        };
        let api = api
            .clone()
            .or_else(|| std::env::var("FLEET_API_URL").ok())
            .unwrap_or_else(|| refuse("api_url_missing"));
        let token = std::env::var(token_env)
            .ok()
            .filter(|token| !token.is_empty())
            .unwrap_or_else(|| refuse("token_missing"));
        let code = client::Client::new(&api, token)
            .unwrap_or_else(|_| refuse("api_url_invalid"))
            .run_stdio(action.clone())
            .await;
        std::process::exit(code);
    }
    if let Command::Mcp {
        ref api,
        ref token_env,
    } = cli.command
    {
        let api = api
            .clone()
            .or_else(|| std::env::var("FLEET_API_URL").ok())
            .context("FLEET_API_URL or --api is required for mcp")?;
        let token = std::env::var(token_env)
            .ok()
            .filter(|t| !t.is_empty())
            .with_context(|| format!("missing API token in {token_env}"))?;
        let client = client::Client::new(&api, token)?;
        return mcp::serve_stdio(client).await;
    }
    if matches!(cli.command, Command::Doctor) {
        let report = ops::doctor(&cli.config, cli.state.as_deref()).await;
        if cli.json || !display::stdout_is_tty() {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print!("{}", ops::render_doctor(&report, display::use_color()));
        }
        ensure!(report.passed, "doctor found blocking issues");
        return Ok(());
    }
    if let Command::Image {
        action:
            ImageAction::Build {
                ref source,
                ref output,
                ref marker,
                ref user,
                ref sha256,
                ref profile,
                ref host,
                ref kernel,
                dry_run,
            },
    } = cli.command
    {
        let summary = ops::image_build(&ops::ImageBuildArgs {
            source: source.clone(),
            output: output.clone(),
            marker: marker.clone(),
            user: user.clone(),
            expected_sha256: sha256.clone(),
            profile_id: profile.clone(),
            host: host.clone(),
            kernel: kernel.clone(),
            dry_run,
        })?;
        print!("{summary}");
        return Ok(());
    }
    if let Command::Image {
        action:
            ImageAction::Bundle {
                ref rootfs,
                ref kernel,
                ref initrd,
                ref marker,
                arch,
                ref output,
                ref oci_manifest,
                ref reference,
            },
    } = cli.command
    {
        let summary = ops::image_bundle(&ops::ImageBundleArgs {
            rootfs: rootfs.clone(),
            kernel: kernel.clone(),
            initrd: initrd.clone(),
            marker: marker.clone(),
            arch,
            output: output.clone(),
            oci_manifest: oci_manifest.clone(),
            reference: reference.clone(),
        })?;
        print!("{summary}");
        return Ok(());
    }
    if let Command::Image {
        action:
            ImageAction::Publish {
                ref oci_manifest,
                ref layer,
                ref reference,
                ref sign_key,
                sign_algorithm,
                ref registry_token_env,
                ref registry_username_env,
                ref registry_password_env,
            },
    } = cli.command
    {
        let optional_env = |name: &str| -> Result<Option<String>> {
            ensure!(
                !name.is_empty() && !name.contains('=') && !name.contains('\0'),
                "invalid environment variable name"
            );
            match std::env::var(name) {
                Ok(value) if value.is_empty() => Ok(None),
                Ok(value) => Ok(Some(value)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(std::env::VarError::NotUnicode(_)) => {
                    bail!("environment variable {name} is not valid UTF-8")
                }
            }
        };
        let registry_token = optional_env(registry_token_env)?;
        let registry_username = optional_env(registry_username_env)?;
        let registry_password = optional_env(registry_password_env)?;
        ensure!(
            registry_username.is_some() == registry_password.is_some(),
            "registry username and password environment variables must be set together"
        );
        let summary = image_publish(&ImagePublishArgs {
            oci_manifest: oci_manifest.clone(),
            layer: layer.clone(),
            reference: reference.clone(),
            sign_key: sign_key.clone(),
            sign_algorithm,
            registry_token,
            registry_username,
            registry_password,
        })
        .await?;
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            print!("{}", render_publish_summary(&summary));
        }
        return Ok(());
    }
    if let Command::Onboard(input) = cli.command {
        let hosts = if cli.config.try_exists()? {
            load(&cli.config)?.hosts
        } else {
            Vec::new()
        };
        let plan = HttpBackend::new()?.onboard(input, &hosts).await?;
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            print!(
                "{}",
                plan["toml"].as_str().context("missing inventory entry")?
            );
        }
        return Ok(());
    }
    if matches!(cli.command, Command::Check) {
        load(&cli.config)?;
        println!("Inventory valid. No external systems contacted.");
        return Ok(());
    }
    if matches!(cli.command, Command::Probe) {
        let config = load(&cli.config)?;
        let backend = HttpBackend::configured(&config)?;
        let config = backend.expand_config(&config).await?;
        let report = backend.probe(&config).await?;
        if cli.json || !display::stdout_is_tty() {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print!("{}", display::render_probe(&report, display::use_color()));
        }
        ensure!(
            report.passed(),
            "remote checks failed; probe does not verify images, spare capacity or write permissions"
        );
        return Ok(());
    }
    if matches!(
        cli.command,
        Command::Tick { live: false, .. }
            | Command::Run { live: false, .. }
            | Command::Up { live: false, .. }
    ) {
        anyhow::bail!("external mutations are disabled; pass --live only for an approved pilot");
    }
    let state = cli
        .state
        .context("--state must name an explicit absolute state directory")?;
    ensure!(state.is_absolute(), "--state must be an absolute path");
    if matches!(cli.command, Command::Init) {
        Store::init(&state)?;
        println!("Private state initialized. No external systems contacted.");
        return Ok(());
    }
    if let Command::Restore { ref source } = cli.command {
        Store::restore(source, &state)?;
        println!("Restored verified private ledger. Credentials must be restored separately.");
        return Ok(());
    }
    if matches!(cli.command, Command::Top) {
        return tui::run(&state);
    }
    if let Command::Ui { listen } = cli.command {
        let cfg = cli.config.exists().then_some(cli.config.as_path());
        return ui::serve(&state, cfg, listen, None).await;
    }
    if let Command::Overflow { listen, policy } = cli.command {
        return husker_fleet::overflow::serve(state, listen, &policy).await;
    }
    if let Command::Api { listen } = cli.command {
        return husker_fleet::api::serve(&state, &cli.config, listen).await;
    }
    if let Command::Up {
        boot_timeouts,
        live,
        interval_secs,
        discover,
        discovery_interval_secs,
        api_listen,
        ui_listen,
        no_api,
        no_ui,
        init,
    } = cli.command
    {
        if init && !state.join("fleet.sqlite3").exists() {
            Store::init(&state)?;
        }
        // Acquire the controller lock BEFORE binding UI or API ports so a second
        // `up` fails cleanly without touching ports.
        let lock = Store::controller_lock(&state)?;
        let config_preview = load(&cli.config)?;
        let start_api = !no_api && !config_preview.api_clients.is_empty();
        let start_ui = !no_ui;

        // Pre-bind listeners synchronously so any port conflict aborts `up` immediately.
        let ui_listener = if start_ui {
            Some(
                ui::bind_listener(&state, ui_listen)
                    .await
                    .with_context(|| format!("bind Mission Control UI on {ui_listen}"))?,
            )
        } else {
            None
        };
        let api_bound = if start_api {
            Some(
                husker_fleet::api::bind_listener(&state, &cli.config, api_listen)
                    .await
                    .with_context(|| format!("bind Sandbox API on {api_listen}"))?,
            )
        } else {
            None
        };

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::spawn({
            let shutdown_tx = shutdown_tx.clone();
            async move {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = terminate.recv() => {},
                }
                let _ = shutdown_tx.send(true);
            }
        });

        eprintln!("Husker Fleet up:");
        eprintln!(
            "  Controller: live (interval={}s, discover={})",
            interval_secs, discover
        );
        if let Some(l) = &ui_listener
            && let Ok(addr) = l.local_addr()
        {
            eprintln!("  Mission Control UI: http://{addr}/");
            eprintln!("  Prometheus metrics: http://{addr}/metrics");
        }
        if let Some((l, _)) = &api_bound
            && let Ok(addr) = l.local_addr()
        {
            eprintln!("  Sandbox API:        http://{addr}/v1/sandboxes");
        }

        let mut ui_task = ui_listener.map(|listener| {
            let st = state.clone();
            let cfg = cli.config.clone();
            let rx = shutdown_rx.clone();
            tokio::spawn(
                async move { ui::serve_on_listener(listener, &st, Some(&cfg), Some(rx)).await },
            )
        });
        let mut api_task = api_bound.map(|(listener, backend)| {
            let st = state.clone();
            let cfg = cli.config.clone();
            let rx = shutdown_rx.clone();
            tokio::spawn(async move {
                husker_fleet::api::serve_on_listener(listener, backend, &st, &cfg, Some(rx)).await
            })
        });

        let ctrl_fut = run_controller_loop(
            &cli.config,
            &state,
            lock,
            boot_timeouts,
            live,
            interval_secs,
            discover,
            discovery_interval_secs,
            shutdown_rx,
        );
        tokio::pin!(ctrl_fut);

        // Supervise all components: if any exits unexpectedly, signal shutdown
        // and ALWAYS let the controller finish its in-flight tick cleanly before
        // releasing `controller.lock`.
        let mut first_error: Option<anyhow::Error> = None;
        let mut ctrl_done = false;
        tokio::select! {
            res = &mut ctrl_fut => {
                ctrl_done = true;
                if let Err(err) = res {
                    first_error = Some(err);
                }
            }
            res = async {
                match ui_task.as_mut() {
                    Some(t) => t.await,
                    None => std::future::pending().await,
                }
            } => {
                ui_task = None;
                match res {
                    Ok(Err(err)) => first_error = Some(err.context("Mission Control UI exited")),
                    Err(err) => first_error = Some(anyhow::anyhow!("Mission Control UI panicked: {err}")),
                    Ok(Ok(())) => {}
                }
            }
            res = async {
                match api_task.as_mut() {
                    Some(t) => t.await,
                    None => std::future::pending().await,
                }
            } => {
                api_task = None;
                match res {
                    Ok(Err(err)) => first_error = Some(err.context("Sandbox API exited")),
                    Err(err) => first_error = Some(anyhow::anyhow!("Sandbox API panicked: {err}")),
                    Ok(Ok(())) => {}
                }
            }
        }

        let _ = shutdown_tx.send(true);
        if !ctrl_done
            && let Err(err) = ctrl_fut.await
            && first_error.is_none()
        {
            first_error = Some(err);
        }
        if let Some(t) = ui_task {
            match t.await {
                Ok(Err(err)) if first_error.is_none() => {
                    first_error = Some(err.context("Mission Control UI exited"));
                }
                Err(err) if first_error.is_none() => {
                    first_error = Some(anyhow::anyhow!("Mission Control UI panicked: {err}"));
                }
                _ => {}
            }
        }
        if let Some(t) = api_task {
            match t.await {
                Ok(Err(err)) if first_error.is_none() => {
                    first_error = Some(err.context("Sandbox API exited"));
                }
                Err(err) if first_error.is_none() => {
                    first_error = Some(anyhow::anyhow!("Sandbox API panicked: {err}"));
                }
                _ => {}
            }
        }
        if let Some(err) = first_error {
            return Err(err);
        }
        return Ok(());
    }
    if let Command::Webhook {
        listen,
        ref secret_file,
        ref gitea_origin,
    } = cli.command
    {
        let config = load(&cli.config)?;
        let gitea_origin = gitea_origin
            .as_deref()
            .map(|origin| -> Result<String> {
                let url = reqwest::Url::parse(origin)?;
                ensure!(
                    url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none()
                        && url.path() == "/",
                    "Gitea webhook origin cannot contain credentials, a path, query or fragment"
                );
                Ok(url.origin().ascii_serialization())
            })
            .transpose()?;
        ensure!(
            gitea_origin
                .as_ref()
                .map_or(config.github_app.is_some(), |origin| {
                    config.profiles.iter().any(|p| {
                        p.automatic && p.gitea.as_ref().is_some_and(|g| &g.origin == origin)
                    })
                }),
            "webhook receiver requires a GitHub App or an automatic profile for the Gitea origin"
        );
        return webhook::serve(&state, &cli.config, listen, secret_file, gitea_origin).await;
    }
    let read_only = matches!(
        cli.command,
        Command::Health { .. }
            | Command::Metrics
            | Command::Insights { .. }
            | Command::Bottlenecks { .. }
            | Command::Simulate { .. }
            | Command::OverflowReport
            | Command::Capacity
            | Command::Explain { .. }
            | Command::Describe { .. }
            | Command::Audit { .. }
            | Command::Status
            | Command::Backup { .. }
            | Command::JobResult { .. }
            | Command::Enqueue { dry_run: true, .. }
            | Command::Submit { dry_run: true, .. }
    );
    let mut store = if read_only {
        Store::open_read_only(&state)?
    } else {
        Store::open(&state)?
    };
    match cli.command {
        Command::Check
        | Command::Onboard(_)
        | Command::Probe
        | Command::Init
        | Command::Restore { .. }
        | Command::Top
        | Command::Ui { .. }
        | Command::Up { .. }
        | Command::Mcp { .. }
        | Command::Doctor
        | Command::Api { .. }
        | Command::Sandbox { .. }
        | Command::Overflow { .. }
        | Command::Webhook { .. } => unreachable!(),
        Command::Image { action } => match action {
            ImageAction::Build { .. }
            | ImageAction::Bundle { .. }
            | ImageAction::Publish { .. } => {
                unreachable!()
            }
            ImageAction::Status => {
                let config = load(&cli.config)?;
                let backend = HttpBackend::configured(&config)?;
                let now = chrono::Utc::now().timestamp();
                let mut hosts = Vec::new();
                for host in &config.hosts {
                    if !config
                        .profiles
                        .iter()
                        .any(|profile| profile.image.is_some() && profile.hosts.contains(&host.id))
                    {
                        continue;
                    }
                    let inventory = backend
                        .list_images(host)
                        .await
                        .with_context(|| format!("host {}", host.id))?;
                    hosts.push(serde_json::json!({
                        "host": host.id,
                        "images": inventory["images"],
                        "total": inventory["total"],
                    }));
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "observed_at": now,
                        "hosts": hosts,
                    }))?
                );
            }
            ImageAction::Ensure {
                profile,
                host,
                retry,
                live,
            } => {
                ensure!(
                    live,
                    "external mutations are disabled; pass --live to ensure profile images"
                );
                let config = load(&cli.config)?;
                let backend = HttpBackend::configured(&config)?;
                let target = config
                    .profiles
                    .iter()
                    .find(|candidate| candidate.id == profile)
                    .context("unknown profile")?;
                let reference = target
                    .image
                    .clone()
                    .context("profile has no image reference")?;
                let digest = target
                    .image_digest()
                    .context("profile has no image digest")?
                    .to_owned();
                let selected: Vec<&husker_fleet::config::Host> = if let Some(id) = &host {
                    let selected = config
                        .hosts
                        .iter()
                        .find(|candidate| &candidate.id == id)
                        .context("unknown host")?;
                    ensure!(
                        target.hosts.contains(id),
                        "profile does not target this host"
                    );
                    vec![selected]
                } else {
                    target
                        .hosts
                        .iter()
                        .filter_map(|id| config.hosts.iter().find(|candidate| &candidate.id == id))
                        .collect()
                };
                ensure!(!selected.is_empty(), "profile has no configured hosts");
                let mut results = Vec::new();
                let mut failed = false;
                let timeout =
                    std::time::Duration::from_secs(u64::from(target.image_timeout_secs()));
                for selected_host in selected {
                    let start = tokio::time::Instant::now();
                    let mut call = backend
                        .image_ensure_profile(selected_host, target, retry)
                        .await;
                    let mut timed_out = false;
                    while matches!(call, ImageCall::Pending | ImageCall::Reensure) {
                        if start.elapsed() >= timeout {
                            timed_out = true;
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        if start.elapsed() >= timeout {
                            timed_out = true;
                            break;
                        }
                        call = if matches!(call, ImageCall::Reensure) {
                            backend
                                .image_ensure_profile(selected_host, target, false)
                                .await
                        } else {
                            backend.image_status_profile(selected_host, target).await
                        };
                    }
                    let (state, error) = if timed_out {
                        ("failed", Some("image_pull_timed_out".to_owned()))
                    } else {
                        let (state, error) = image_call_state(&call);
                        (state, error)
                    };
                    let succeeded = !timed_out && matches!(call, ImageCall::Verified);
                    let observed_state = if succeeded {
                        Some("present")
                    } else if !timed_out && matches!(call, ImageCall::Terminal { .. }) {
                        Some("failed")
                    } else {
                        None
                    };
                    if let Some(observed_state) = observed_state {
                        let key = format!("image:{}:{}", selected_host.id, target.id);
                        let observation_code = if !timed_out
                            && observed_state == "failed"
                            && let ImageCall::Terminal { code } = &call
                        {
                            Some(husker_fleet::ports::image_failure_code(code).to_owned())
                        } else {
                            None
                        };
                        let observation = serde_json::json!({
                            "lease": null,
                            "host": selected_host.id,
                            "profile": target.id,
                            "digest": digest,
                            "trust_policy": target.image_trust,
                            "state": observed_state,
                            "code": observation_code,
                            "started_at": null,
                            "observed_at": chrono::Utc::now().timestamp(),
                        });
                        if store.observation(&key, &observation).is_err() {
                            eprintln!("image_observation_write_failed");
                        }
                    }
                    record_audit(
                        &store,
                        "image_ensure",
                        serde_json::json!({
                            "host": selected_host.id,
                            "profile": target.id,
                            "digest": digest,
                            "trust_policy": target.image_trust,
                            "retry": retry,
                            "result": error.clone().unwrap_or_else(|| state.to_owned()),
                        }),
                    );
                    if !succeeded {
                        failed = true;
                    }
                    results.push(serde_json::json!({
                        "host": selected_host.id,
                        "profile": target.id,
                        "image": reference,
                        "state": state,
                        "error": error,
                    }));
                }
                println!("{}", serde_json::to_string_pretty(&results)?);
                ensure!(!failed, "image ensure did not complete");
            }
            ImageAction::Prune {
                host,
                min_age_secs,
                live,
            } => {
                let config = load(&cli.config)?;
                let backend = HttpBackend::configured(&config)?;
                let target = config
                    .hosts
                    .iter()
                    .find(|candidate| candidate.id == host)
                    .context("unknown host")?;
                let mut keep: Vec<String> = config
                    .profiles
                    .iter()
                    .filter(|profile| profile.image.is_some() && profile.hosts.contains(&target.id))
                    .filter_map(|profile| profile.image_digest().map(str::to_owned))
                    .collect();
                for lease in store.all()?.iter().filter(|lease| !lease.terminal()) {
                    if lease
                        .host
                        .as_ref()
                        .is_some_and(|assigned| assigned.id == target.id)
                        && let Some(digest) = lease.profile.image_digest()
                    {
                        keep.push(digest.to_owned());
                    }
                }
                keep.sort();
                keep.dedup();
                let result = backend
                    .prune_images(target, keep.clone(), min_age_secs, !live)
                    .await?;
                if live {
                    record_audit(
                        &store,
                        "image_prune",
                        serde_json::json!({
                            "host": target.id,
                            "keep": keep.len(),
                            "removed": result["removed"].as_array().map_or(0, Vec::len),
                            "dry_run": false,
                        }),
                    );
                }
                println!("{}", serde_json::to_string_pretty(&result)?);
            }
        },
        Command::Insights { since } | Command::Bottlenecks { since } => {
            let report = insights::report(&store, chrono::Utc::now().timestamp(), since, None)?;
            if matches!(cli.command, Command::Bottlenecks { .. }) {
                let summary = serde_json::json!({
                    "since": report.since, "observed_at": report.observed_at,
                    "incomplete": report.incomplete, "pending": report.pending,
                    "unreserved": report.unreserved, "hosts": report.hosts,
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        }
        Command::Simulate {
            since,
            host,
            add_memory,
        } => {
            let report = insights::report(
                &store,
                chrono::Utc::now().timestamp(),
                since,
                Some((&host, add_memory.get())),
            )?;
            #[derive(serde::Serialize)]
            struct Estimate {
                since: i64,
                observed_at: i64,
                incomplete: usize,
                #[serde(flatten)]
                simulation: insights::Simulation,
            }
            let result = Estimate {
                since: report.since,
                observed_at: report.observed_at,
                incomplete: report.incomplete,
                simulation: report
                    .simulation
                    .context("no measured reservations for this worker")?,
            };
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::OverflowReport => {
            let report = store.overflow_report(chrono::Utc::now())?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Capacity => {
            let config = load(&cli.config)?;
            let report = store.capacity(&config, None, chrono::Utc::now().timestamp())?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Explain { id } => {
            let lease = store.lease(&id)?.context("unknown lease")?;
            let now = chrono::Utc::now().timestamp();
            let conditions = husker_fleet::conditions::lease_conditions(&lease, now);
            let image = image_observation_for(&store, &lease)?;
            let report = serde_json::json!({
                "id": lease.id,
                "profile": lease.profile.id,
                "phase": lease.phase,
                "requirements": lease.requirements,
                "host": lease.host.as_ref().map(|h| h.id.clone()),
                "placement": (!lease.placement.is_empty()).then_some(lease.placement),
                "issue": lease.issue,
                "enqueued_at":lease.enqueued_at, "failure":lease.failure,"failed_at":lease.failed_at,
                "decisions":lease.decisions,"decisions_truncated":lease.decisions_truncated,
                "image_verified_at":lease.image_verified_at,
                "claimed_at": lease.claimed_at,
                "reserved_at": lease.reserved_at,
                "stop_reason": lease.stop_reason,
                "conditions": conditions,
                "image": image
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Describe { id, host } => {
            let now = chrono::Utc::now().timestamp();
            let report = if host {
                let config = load(&cli.config)?;
                describe_host(&config, &store, &id, now)?
            } else {
                describe_lease(&store, &id, now)?
            };
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Audit { limit } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&store.audit_log(limit as usize)?)?
            );
        }
        Command::Status => {
            let leases = store.all()?;
            let now = chrono::Utc::now().timestamp();
            if cli.json || !display::stdout_is_tty() {
                let mut value = serde_json::to_value(&leases)?;
                if let Some(rows) = value.as_array_mut() {
                    for (row, lease) in rows.iter_mut().zip(&leases) {
                        row["conditions"] = serde_json::to_value(
                            husker_fleet::conditions::lease_conditions(lease, now),
                        )?;
                    }
                }
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                print!(
                    "{}",
                    display::render_status(
                        &leases,
                        chrono::Utc::now().timestamp(),
                        display::use_color()
                    )
                );
            }
        }
        Command::Health {
            check,
            include_metrics,
        } => {
            let report = health::report(&store, chrono::Utc::now().timestamp())?;
            if cli.json || !display::stdout_is_tty() || include_metrics {
                let mut value = serde_json::to_value(&report)?;
                if include_metrics {
                    value["metrics"] = health::metrics(&report).into();
                }
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                print!("{}", display::render_health(&report, display::use_color()));
            }
            ensure!(
                !check || report.alerts.is_empty(),
                "fleet operational checks failed; see JSON alerts"
            );
        }
        Command::Metrics => print!(
            "{}",
            health::metrics(&health::report(&store, chrono::Utc::now().timestamp())?)
        ),
        Command::Backup { destination } => {
            store.backup(&destination)?;
            println!("Verified private ledger snapshot. Credentials must be backed up separately.");
        }
        Command::Discover => {
            let _lock = Store::controller_lock(&state)?;
            let config = load(&cli.config)?;
            let source = HttpBackend::configured(&config)?;
            let config = source.expand_config(&config).await?;
            let observations = demand::observe(&config, &source).await;
            let reports = demand::apply(
                &mut store,
                &config,
                observations,
                chrono::Utc::now().timestamp(),
            )?;
            println!("{}", serde_json::to_string_pretty(&reports)?);
        }
        Command::Enqueue {
            profile,
            key,
            dry_run,
        } => {
            ensure!(
                !key.starts_with("auto:"),
                "auto: keys are reserved for automatic demand"
            );
            let config = load(&cli.config)?;
            let p = config
                .profiles
                .iter()
                .find(|p| p.id == profile)
                .context("unknown profile")?;
            if dry_run {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&store.preview_enqueue(p, &key)?)?
                );
            } else {
                let lease = store.enqueue_with_config(&config, p, &key)?;
                record_audit(
                    &store,
                    "enqueue",
                    serde_json::json!({"profile": profile, "key": key, "lease": lease.id}),
                );
                notify::wake(&state);
                println!("{}", serde_json::to_string_pretty(&lease)?);
            }
        }
        Command::Submit {
            profile,
            key,
            dry_run,
            command,
        } => {
            let config = load(&cli.config)?;
            let p = config
                .profiles
                .iter()
                .find(|p| p.id == profile)
                .context("unknown profile")?;
            if dry_run {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&store.preview_submit(p, &key, &command)?)?
                );
            } else {
                let lease = store.submit_with_config(&config, p, &key, &command)?;
                record_audit(
                    &store,
                    "submit",
                    serde_json::json!({"profile": profile, "key": key, "lease": lease.id}),
                );
                notify::wake(&state);
                println!("{}", serde_json::to_string_pretty(&lease)?);
            }
        }
        Command::JobResult { id } => {
            let result = store
                .job_result(&id)?
                .context("no retained result for this lease; see status")?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::Cancel { id } => {
            store.cancel(&id)?;
            record_audit(&store, "cancel", serde_json::json!({"lease": id}));
            notify::wake(&state);
        }
        Command::Resolve {
            id,
            remote_requests_settled,
        } => {
            ensure!(
                remote_requests_settled,
                "inspect pending worker and provider requests first, then pass --remote-requests-settled"
            );
            let _lock = Store::controller_lock(&state)?;
            let config = load(&cli.config)?;
            let mut controller = Controller {
                store,
                backend: HttpBackend::configured(&config)?,
            };
            controller
                .resolve_ambiguity(&id, chrono::Utc::now().timestamp())
                .await?;
            record_audit(
                &controller.store,
                "resolve",
                serde_json::json!({"lease": id}),
            );
        }
        Command::Drain {
            host,
            owner,
            reason,
            deadline_secs,
            wait,
            wait_timeout_secs,
        } => {
            let config = load(&cli.config)?;
            ensure!(config.hosts.iter().any(|h| h.id == host), "unknown host");
            let context = owner
                .zip(reason)
                .map(|(owner, reason)| husker_fleet::store::DrainContext { owner, reason });
            store.operator_drain(&host, deadline_secs, context)?;
            notify::wake(&state);
            if wait {
                let started = std::time::Instant::now();
                let timeout = u64::from(wait_timeout_secs.unwrap_or(300));
                loop {
                    let active = store
                        .all()?
                        .into_iter()
                        .filter(|lease| {
                            !lease.terminal()
                                && lease
                                    .host
                                    .as_ref()
                                    .is_some_and(|assigned| assigned.id == host)
                        })
                        .count();
                    if active == 0 {
                        if cli.json || !display::stdout_is_tty() {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "host": host,
                                    "active_leases": 0,
                                    "waited_seconds": started.elapsed().as_secs(),
                                }))?
                            );
                        } else {
                            println!(
                                "Host {host} is drained and has no active leases (waited {}s).",
                                started.elapsed().as_secs()
                            );
                        }
                        break;
                    }
                    ensure!(
                        started.elapsed() < std::time::Duration::from_secs(timeout),
                        "timed out waiting for {active} active lease(s) on {host}; the host remains drained"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
            }
        }
        Command::Resume { host } => {
            let config = load(&cli.config)?;
            ensure!(config.hosts.iter().any(|h| h.id == host), "unknown host");
            store.resume(&host)?;
            record_audit(&store, "resume", serde_json::json!({"host": host}));
            notify::wake(&state);
        }
        Command::Tick {
            live,
            boot_timeouts,
        } => {
            ensure!(
                live,
                "external mutations are disabled; pass --live only for an approved pilot"
            );
            let _lock = Store::controller_lock(&state)?;
            let config = load(&cli.config)?;
            let mut controller = Controller {
                store,
                backend: HttpBackend::configured(&config)?,
            };
            controller
                .reconcile(
                    &config,
                    chrono::Utc::now().timestamp(),
                    true,
                    &boot_timeouts.resolve(&config)?,
                )
                .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&controller.store.all()?)?
            );
        }
        Command::Run {
            boot_timeouts,
            live,
            interval_secs,
            discover,
            discovery_interval_secs,
        } => {
            drop(store);
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = terminate.recv() => {},
                }
                let _ = shutdown_tx.send(true);
            });
            let lock = Store::controller_lock(&state)?;
            run_controller_loop(
                &cli.config,
                &state,
                lock,
                boot_timeouts,
                live,
                interval_secs,
                discover,
                discovery_interval_secs,
                shutdown_rx,
            )
            .await?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_controller_loop(
    config_path: &std::path::Path,
    state: &std::path::Path,
    _lock: std::fs::File,
    boot_timeouts: BootTimeouts,
    live: bool,
    interval_secs: u64,
    discover: bool,
    discovery_interval_secs: u64,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    ensure!(
        live,
        "external mutations are disabled; pass --live only for an approved pilot"
    );
    ensure!(
        (1..=300).contains(&interval_secs),
        "interval must be 1-300 seconds"
    );
    ensure!(
        (30..=180).contains(&discovery_interval_secs),
        "discovery interval must be 30-180 seconds"
    );
    let store = Store::open(state)?;
    let wake = notify::WakeListener::bind(state);
    let initial_config = match load(config_path)
        .and_then(|c| runtime_inventory(c, &store, interval_secs))
    {
        Ok(config) => config,
        Err(error) => {
            let Some(saved) = store.observation_value("controller:last_valid_inventory")? else {
                return Err(error);
            };
            let saved: Config = serde_json::from_value(saved)?;
            runtime_inventory(saved, &store, interval_secs)?
        }
    };
    ensure!(
        initial_config
            .profiles
            .iter()
            .all(|p| interval_secs <= u64::from(p.lifetime_secs) / 4),
        "poll interval must not exceed one quarter of any profile lifetime"
    );
    let boot_timeouts = boot_timeouts.resolve(&initial_config)?;
    let mut current_config = initial_config.clone();
    let mut controller = Controller {
        store,
        backend: HttpBackend::configured(&initial_config)?,
    };
    let mut discovery = None;
    let mut revalidation: Option<DiscoveryTask> = None;
    let mut notifications: Option<NotificationTask> = None;
    let mut next_notification = tokio::time::Instant::now();
    let mut next_revalidation = tokio::time::Instant::now();
    let mut next_discovery = tokio::time::Instant::now();
    let mut monitoring: Option<MonitoringTask> = None;
    let mut next_monitoring = tokio::time::Instant::now();
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        // A bad edit must not stop cleanup of existing leases. Keep the
        // last accepted inventory until a safe replacement is available.
        let candidate = load(config_path).and_then(|candidate| {
            let candidate = runtime_inventory(candidate, &controller.store, interval_secs)?;
            ensure!(
                serde_json::to_value(&candidate.github_app)?
                    == serde_json::to_value(&initial_config.github_app)?,
                "GitHub App changes require a service restart"
            );
            Ok(candidate)
        });
        let admissions_enabled = candidate.is_ok();
        match candidate {
            Ok(candidate) => {
                controller.store.observation(
                    "controller:last_valid_inventory",
                    &serde_json::to_value(&candidate)?,
                )?;
                current_config = candidate;
                record_telemetry(
                    &controller.store,
                    "discovery:configuration",
                    &serde_json::json!({"observed_at":chrono::Utc::now().timestamp(),"issue":null}),
                );
            }
            Err(_) => {
                record_telemetry(
                    &controller.store,
                    "discovery:configuration",
                    &serde_json::json!({"observed_at":chrono::Utc::now().timestamp(),"issue":"configuration_rejected_using_last_valid_inventory"}),
                );
            }
        }
        let config = current_config.clone();
        if monitoring
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
            && let Some(task) = monitoring.take()
            && let Ok((baseline, observations)) = task.await
            && baseline == serde_json::to_value(&config)?
        {
            for (host, observation) in observations {
                if controller
                    .store
                    .observation(&format!("monitor:host:{host}"), &observation)
                    .is_err()
                {
                    eprintln!("monitor_observation_write_failed");
                }
            }
        }
        if monitoring.is_none() && tokio::time::Instant::now() >= next_monitoring {
            let source = controller.backend.clone();
            let inventory = config.clone();
            let baseline = serde_json::to_value(&inventory)?;
            monitoring = Some(tokio::spawn(async move {
                use futures_util::{StreamExt, stream};
                let observations = stream::iter(inventory.hosts)
                    .map(|host| {
                        let source = source.clone();
                        async move {
                            let observed_at = chrono::Utc::now().timestamp();
                            let reachable =
                                tokio::time::timeout(Duration::from_secs(12), source.host_health(&host))
                                    .await
                                    .is_ok_and(|r| r.is_ok());
                            (
                                host.id,
                                serde_json::json!({"observed_at":observed_at,"reachable":reachable}),
                            )
                        }
                    })
                    .buffer_unordered(8)
                    .collect()
                    .await;
                (baseline, observations)
            }));
            next_monitoring = tokio::time::Instant::now() + Duration::from_secs(30);
        }
        if discover && admissions_enabled {
            if notifications
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
                && let Some(task) = notifications.take()
            {
                match task.await {
                    Ok(Ok((baseline, expanded, observations, hints)))
                        if baseline == serde_json::to_value(&config)? =>
                    {
                        let failed = observations.iter().any(|o| o.snapshot.is_none());
                        let reports = demand::apply_notification_refresh(
                            &mut controller.store,
                            &expanded,
                            observations,
                            &hints,
                            chrono::Utc::now().timestamp(),
                        )?;
                        record_telemetry(
                            &controller.store,
                            "discovery:webhook",
                            &serde_json::json!({"observed_at":chrono::Utc::now().timestamp(),"issue":if failed {Some("notification_refresh_failed")} else {None}}),
                        );
                        println!("{}", serde_json::json!({"notification_discovery":reports}));
                    }
                    _ => record_telemetry(
                        &controller.store,
                        "discovery:webhook",
                        &serde_json::json!({"observed_at":chrono::Utc::now().timestamp(),"issue":"notification_refresh_failed"}),
                    ),
                }
            }
            if notifications.is_none() && tokio::time::Instant::now() >= next_notification {
                let hints = controller.store.webhook_hints()?;
                if !hints.is_empty() {
                    let source = controller.backend.clone();
                    let inventory = config.clone();
                    notifications = Some(tokio::spawn(async move {
                        let (expanded, observations) =
                            demand::notification_refresh(&inventory, &source, &hints).await?;
                        Ok((
                            serde_json::to_value(&inventory)?,
                            expanded,
                            observations,
                            hints,
                        ))
                    }));
                    next_notification = tokio::time::Instant::now() + Duration::from_secs(10);
                }
            }
            if discovery
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
                && let Some(task) = discovery.take()
            {
                match task.await {
                    Ok(Ok((baseline, expanded, observations)))
                        if baseline == serde_json::to_value(&config)? =>
                    {
                        let reports = demand::apply(
                            &mut controller.store,
                            &expanded,
                            observations,
                            chrono::Utc::now().timestamp(),
                        )?;
                        record_telemetry(
                            &controller.store,
                            "discovery:catalog",
                            &serde_json::json!({"observed_at":chrono::Utc::now().timestamp(), "profiles":expanded.profiles.len(), "profile_ids":expanded.profiles.iter().filter(|p| p.automatic).map(|p| &p.id).collect::<Vec<_>>(), "issue":null}),
                        );
                        println!("{}", serde_json::json!({"discovery": reports}));
                    }
                    _ => {
                        let previous = controller
                            .store
                            .observation_value("discovery:catalog")
                            .ok()
                            .flatten();
                        record_telemetry(
                            &controller.store,
                            "discovery:catalog",
                            &failed_catalog(previous, chrono::Utc::now().timestamp()),
                        );
                    }
                }
            }
            if revalidation
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
                && let Some(task) = revalidation.take()
            {
                match task.await {
                    Ok(Ok((baseline, expanded, observations)))
                        if baseline == serde_json::to_value(&config)? =>
                    {
                        let complete = observations
                            .iter()
                            .all(|o: &demand::Observation| o.snapshot.is_some());
                        let reports = demand::apply(
                            &mut controller.store,
                            &expanded,
                            observations,
                            chrono::Utc::now().timestamp(),
                        )?;
                        println!("{}", serde_json::json!({"admission_revalidation": reports}));
                        next_revalidation = tokio::time::Instant::now()
                            + if complete {
                                Duration::ZERO
                            } else {
                                Duration::from_secs(30)
                            };
                    }
                    _ => {
                        next_revalidation = tokio::time::Instant::now() + Duration::from_secs(30);
                    }
                }
            }
            if revalidation.is_none() && tokio::time::Instant::now() >= next_revalidation {
                let targets: Vec<String> = controller
                    .store
                    .all()?
                    .into_iter()
                    .filter(|l| l.needs_demand_revalidation(chrono::Utc::now().timestamp()))
                    .map(|l| l.profile.id)
                    .collect();
                if !targets.is_empty() {
                    let source = controller.backend.clone();
                    let inventory = config.clone();
                    revalidation = Some(tokio::spawn(async move {
                        let (expanded, observations) =
                            demand::revalidate(&inventory, &source, &targets).await?;
                        Ok::<_, anyhow::Error>((
                            serde_json::to_value(&inventory)?,
                            expanded,
                            observations,
                        ))
                    }));
                }
            }
            if discovery.is_none() && tokio::time::Instant::now() >= next_discovery {
                let source = controller.backend.clone();
                let inventory = config.clone();
                discovery = Some(tokio::spawn(async move {
                    let expanded = source.expand_config(&inventory).await?;
                    let observations = demand::observe(&expanded, &source).await;
                    Ok::<_, anyhow::Error>((
                        serde_json::to_value(&inventory)?,
                        expanded,
                        observations,
                    ))
                }));
                next_discovery =
                    tokio::time::Instant::now() + Duration::from_secs(discovery_interval_secs);
            }
        }
        ensure!(
            config
                .profiles
                .iter()
                .all(|p| interval_secs <= u64::from(p.lifetime_secs) / 4),
            "poll interval must not exceed one quarter of any profile lifetime"
        );
        let before = controller.store.standalone_work()?;
        // Finish the in-flight operation before releasing the controller lock.
        controller
            .reconcile(
                &config,
                chrono::Utc::now().timestamp(),
                admissions_enabled,
                &boot_timeouts,
            )
            .await?;
        if controller
            .store
            .observation(
                "monitor:controller",
                &serde_json::json!({"observed_at":chrono::Utc::now().timestamp(),"admissions_enabled":admissions_enabled,"discover":discover,"interval_secs":interval_secs}),
            )
            .is_err()
        {
            eprintln!("monitor_heartbeat_write_failed");
        }
        if *shutdown_rx.borrow() {
            break;
        }
        let settled = controller.store.standalone_work()?;
        let ticked = tokio::time::Instant::now();
        while ticked.elapsed() < Duration::from_secs(interval_secs) {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(250)) => {},
                _ = wake.notified() => break,
                _ = shutdown_rx.changed() => break,
            }
            let current = controller.store.standalone_work()?;
            if husker_fleet::controller::tick_due(&before, &settled, &current, ticked.elapsed()) {
                break;
            }
        }
    }
    if let Some(task) = notifications {
        task.abort();
    }
    if let Some(task) = revalidation {
        task.abort();
    }
    if let Some(task) = discovery {
        task.abort();
    }
    if let Some(task) = monitoring {
        task.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boot_timeout_cli_validates_hosts_and_positive_seconds() -> Result<()> {
        let cfg: Config = toml::from_str(include_str!("../fleet.example.toml"))?;
        let host = &cfg.hosts[0].id;
        for command in ["run", "tick"] {
            for (values, valid) in [
                (vec![format!("{host}=480")], true),
                (vec![format!("{host}=0")], false),
                (vec!["unknown-host=480".into()], false),
                (vec!["480".into()], false),
                (vec![format!("{host}=120"), format!("{host}=480")], false),
            ] {
                let mut args = vec!["husker-fleet", command, "--live"];
                for value in &values {
                    args.extend(["--linux-boot-timeout", value]);
                }
                let cli = Cli::try_parse_from(args)?;
                let (Command::Run { boot_timeouts, .. } | Command::Tick { boot_timeouts, .. }) =
                    cli.command
                else {
                    unreachable!()
                };
                assert_eq!(boot_timeouts.resolve(&cfg).is_ok(), valid);
            }
        }
        Ok(())
    }

    #[test]
    fn failed_catalog_keeps_last_successful_profile_scope() {
        let prior = serde_json::json!({"observed_at":10,"profiles":2,"profile_ids":["current"],"issue":null});
        let failed = failed_catalog(Some(prior), 20);
        assert_eq!(failed["profile_ids"], serde_json::json!(["current"]));
        assert_eq!(failed["profiles"], 2);
        assert_eq!(failed["observed_at"], 20);
        assert_eq!(failed["issue"], "catalog_unavailable_or_changed");
        assert_eq!(failed_catalog(None, 20)["observed_at"], 20);
    }
}
