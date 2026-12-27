//! The `sandbox` commands: a client of the Husker Fleet API that leases a sandbox,
//! runs commands in it with their output as it is produced, and copies files.

use crate::store::placement::Requirements;
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Subcommand;
use reqwest::Method;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    time::Duration,
};

/// Exit code when Husker Fleet, the network or a local file is the failure, so it
/// cannot be mistaken for the exit code of a command in the sandbox.
pub const FLEET_FAILURE: i32 = 125;
/// Exit code for a command that ended without one: cancelled or timed out.
pub const NO_EXIT_CODE: i32 = 124;
/// Exit code after an interrupt, which also cancels the command.
pub const INTERRUPTED: i32 = 130;

/// The most file content one API call carries.
const CHUNK: usize = 1024 * 1024;
const CALL_TIMEOUT: Duration = Duration::from_secs(90);
const RETRY_PAUSE: Duration = Duration::from_secs(1);
/// Consecutive failed attempts to follow a command before giving up on it.
const MAX_MISSES: u32 = 5;

#[derive(Clone, Subcommand)]
pub enum Action {
    /// Lease a sandbox and print it. Repeating a key returns the same sandbox.
    Create {
        /// Approved profile, or omit to match an offline sandbox by requirements.
        #[arg(
            conflicts_with = "Requirements",
            required_unless_present = "Requirements"
        )]
        profile: Option<String>,
        #[command(flatten)]
        requirements: Requirements,
        /// Identifies this sandbox among the client's own; generated when omitted.
        #[arg(long)]
        key: Option<String>,
        /// Return once the sandbox is ready, or fail when it ends first.
        #[arg(long)]
        wait: bool,
        /// How long --wait waits.
        #[arg(long, default_value_t = 120)]
        wait_secs: u64,
    },
    /// Discover approved sandboxes and their estimated availability.
    Capacity,
    /// List the client's queued and live sandboxes.
    Ls,
    /// Print one sandbox.
    Show { id: String },
    /// Inspect the sandbox network and lease-scoped packet drops.
    Explain { id: String },
    /// Download a profile-approved package to an absolute guest path.
    Fetch {
        id: String,
        package: String,
        path: String,
    },
    /// Clone a profile-approved Git bundle into a new guest directory.
    Clone {
        id: String,
        package: String,
        path: String,
    },
    /// Say the sandbox is still in use, restarting its renewal window.
    Renew { id: String },
    /// Release the sandbox; its guest is destroyed.
    Rm { id: String },
    /// Run a command in the sandbox. Its output is written as it is produced
    /// and its exit code becomes this command's exit code.
    Exec {
        id: String,
        /// Working directory in the sandbox.
        #[arg(long)]
        cwd: Option<String>,
        /// NAME=VALUE for the command's environment; repeatable.
        #[arg(long = "env", value_parser = assignment)]
        env: Vec<(String, String)>,
        /// The command is stopped after this many seconds.
        #[arg(long)]
        timeout_secs: Option<u32>,
        /// Repeating a key follows the command it already started.
        #[arg(long)]
        key: Option<String>,
        /// An absolute program path and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Copy a file (or directory with --recursive) to or from a sandbox. Exactly one side is ID:/absolute/path.
    Cp {
        /// Recursively copy a directory via tar streaming.
        #[arg(short, long)]
        recursive: bool,
        from: String,
        to: String,
    },
    /// Create an ephemeral sandbox, optionally sync a directory, run a command, pull artifacts, and destroy it.
    Run {
        /// Approved profile, or omit to match an offline sandbox by requirements.
        #[arg(
            conflicts_with = "Requirements",
            required_unless_present = "Requirements"
        )]
        profile: Option<String>,
        #[command(flatten)]
        requirements: Requirements,
        /// Upload one local file as LOCAL:/absolute/guest/path. Repeat for more files.
        #[arg(long)]
        push: Vec<String>,
        /// Milliseconds to wait before each upload or download chunk on rate-limited workers.
        #[arg(long, default_value_t = 0)]
        transfer_delay_ms: u32,
        /// Local directory to sync into the sandbox before running.
        #[arg(long)]
        sync: Option<String>,
        /// Destination directory inside the sandbox for --sync.
        #[arg(long, default_value = "/tmp/workspace")]
        dest: String,
        /// Copy a remote file back after the command finishes, as /remote/path:local/path (repeatable).
        #[arg(long = "pull")]
        pull: Vec<String>,
        /// Working directory in the sandbox.
        #[arg(long)]
        cwd: Option<String>,
        /// NAME=VALUE for the command's environment; repeatable.
        #[arg(long = "env", value_parser = assignment)]
        env: Vec<(String, String)>,
        /// Stop the command after this many seconds.
        #[arg(long)]
        timeout_secs: Option<u32>,
        /// How long to wait for the sandbox to become ready.
        #[arg(long, default_value_t = 120)]
        wait_secs: u64,
        /// Keep the sandbox running instead of destroying it on exit.
        #[arg(long)]
        keep: bool,
        /// An absolute program path and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Open an interactive command shell into a running sandbox.
    Shell {
        id: String,
        /// Initial working directory inside the sandbox.
        #[arg(long, default_value = "/")]
        cwd: String,
    },
    /// Print the machine-readable description of these commands.
    Schema,
}

fn assignment(text: &str) -> Result<(String, String), String> {
    text.split_once('=')
        .filter(|(name, _)| !name.is_empty())
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .ok_or_else(|| "expected NAME=VALUE".to_owned())
}

/// Why a command produced no result. `code` is stable; an API refusal keeps
/// the code and status the API answered with.
#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub code: String,
    pub status: Option<u16>,
    /// Populated when `create --wait` timed out after leasing a sandbox so
    /// callers like `run` and MCP can release it instead of leaking it.
    pub sandbox_id: Option<String>,
}

impl Failure {
    fn local(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            status: None,
            sandbox_id: None,
        }
    }

    /// The API or its host may answer the same request later.
    fn transient(&self) -> bool {
        matches!(
            self.code.as_str(),
            "unreachable" | "unavailable" | "host_unavailable"
        )
    }
}

/// Bounded writer that retains up to `cap` bytes while tracking total bytes written.
struct CappedBuffer {
    buf: Vec<u8>,
    cap: usize,
    total: usize,
}

impl CappedBuffer {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::new(),
            cap,
            total: 0,
        }
    }

    fn truncated(&self) -> bool {
        self.total > self.cap
    }
}

impl Write for CappedBuffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.total = self.total.saturating_add(data.len());
        let avail = self.cap.saturating_sub(self.buf.len());
        if avail > 0 {
            let take = avail.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub struct CappedExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_total: usize,
    pub stderr_total: usize,
    pub truncated: bool,
}

struct TermSignals {
    sigint: Option<tokio::signal::unix::Signal>,
    sigterm: Option<tokio::signal::unix::Signal>,
    sighup: Option<tokio::signal::unix::Signal>,
}

impl TermSignals {
    fn sigint_only() -> Self {
        Self {
            sigint: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok(),
            sigterm: None,
            sighup: None,
        }
    }

    fn run_signals() -> Self {
        Self {
            sigint: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok(),
            sigterm: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok(),
            sighup: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok(),
        }
    }

    async fn recv(&mut self) -> i32 {
        tokio::select! {
            _ = async {
                if let Some(s) = self.sigint.as_mut() {
                    s.recv().await;
                } else {
                    let _ = tokio::signal::ctrl_c().await;
                }
            } => INTERRUPTED,
            _ = async {
                if let Some(s) = self.sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => 143,
            _ = async {
                if let Some(s) = self.sighup.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => 129,
        }
    }

    /// Discard any already-buffered signals without blocking, returning the
    /// exit code of the first buffered signal if any was pending.
    fn drain_pending(&mut self) -> Option<i32> {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut first = None;
        for (slot, code) in [
            (&mut self.sigint, INTERRUPTED),
            (&mut self.sigterm, 143),
            (&mut self.sighup, 129),
        ] {
            if let Some(sig) = slot.as_mut() {
                while sig.poll_recv(&mut cx).is_ready() {
                    if first.is_none() {
                        first = Some(code);
                    }
                }
            }
        }
        first
    }
}

enum CancelTrigger<'a> {
    Signals(&'a mut TermSignals),
    Watch(tokio::sync::watch::Receiver<bool>),
    Never,
}

impl CancelTrigger<'_> {
    async fn recv(&mut self) -> i32 {
        match self {
            Self::Signals(signals) => signals.recv().await,
            Self::Watch(rx) => {
                if *rx.borrow() {
                    return INTERRUPTED;
                }
                while rx.changed().await.is_ok() {
                    if *rx.borrow() {
                        return INTERRUPTED;
                    }
                }
                std::future::pending::<i32>().await
            }
            Self::Never => std::future::pending::<i32>().await,
        }
    }
}

#[derive(Clone, Copy)]
enum CancelMode {
    /// `sandbox exec`: propagate `/cancel` errors.
    PropagateError,
    /// `sandbox shell`: ignore `/cancel` errors so Ctrl-C returns to the prompt.
    BestEffort,
    /// `sandbox run` without `--keep`: DELETE destroys the VM regardless of a
    /// stalled host, so bound post-signal cancel to `Duration` and move on to DELETE.
    BoundedForDelete(Duration),
    /// `sandbox run --keep`: `/cancel` is the only way to stop the command; allow
    /// it to finish unless a second signal breaks out after a brief head-start.
    InterruptibleOnSecondSignal,
}

enum ExecOutcome {
    Exited(i32),
    Interrupted(i32),
}

struct RunOptions {
    profile: Option<String>,
    requirements: Requirements,
    push: Vec<String>,
    transfer_delay: Duration,
    sync: Option<String>,
    dest: String,
    pull: Vec<String>,
    cwd: Option<String>,
    env: Vec<(String, String)>,
    timeout_secs: Option<u32>,
    wait_secs: u64,
    keep: bool,
    command: Vec<String>,
}

enum SinkItem {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// Client-owned diagnostic JSON (`kept`, `cleanup_failed`, `output_truncated`,
    /// final error JSON) or shell prompt. Still written to stderr even if stdout
    /// failed with EPIPE. `delivered` prevents double emission if a signal forces
    /// fallback delivery through `diag_tx` while the main writer is stalled on stdout.
    Diagnostic(Vec<u8>, std::sync::Arc<std::sync::atomic::AtomicBool>),
}

enum OutputSink<'a> {
    Direct {
        out: &'a mut (dyn Write + Send),
        err: &'a mut (dyn Write + Send),
        signaled: bool,
        error_reported: bool,
    },
    Channel {
        /// Single ordered channel drained by one OS writer thread so stdout
        /// and stderr never reorder when sharing a terminal or merged pipe (`2>&1`).
        tx: tokio::sync::mpsc::Sender<SinkItem>,
        /// Separate stderr-only OS writer thread used after a signal (when the
        /// main thread may be blocked inside a stalled stdout write) or for
        /// post-drain error reporting.
        diag_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        /// Set to `true` by the main OS writer thread immediately upon any
        /// stdout/stderr I/O failure so quiet commands notice closed pipes
        /// immediately while queued `Diagnostic` items still drain to stderr.
        broken_rx: tokio::sync::watch::Receiver<bool>,
        /// Critical client diagnostics queued on `tx` that have not yet been
        /// claimed by the main writer thread. Flushed via `diag_tx` if a signal
        /// interrupts a stalled stdout drain.
        pending_diags: Vec<(Vec<u8>, std::sync::Arc<std::sync::atomic::AtomicBool>)>,
        signaled: bool,
        error_reported: bool,
    },
}

impl OutputSink<'_> {
    fn mark_signaled(&mut self) {
        match self {
            Self::Direct { signaled, .. } => *signaled = true,
            Self::Channel {
                signaled,
                diag_tx,
                pending_diags,
                ..
            } => {
                *signaled = true;
                for (bytes, delivered) in pending_diags.drain(..) {
                    if !delivered.swap(true, std::sync::atomic::Ordering::AcqRel) {
                        let _ = diag_tx.try_send(bytes);
                    }
                }
            }
        }
    }

    fn take_pending_diags(
        &mut self,
    ) -> Vec<(Vec<u8>, std::sync::Arc<std::sync::atomic::AtomicBool>)> {
        match self {
            Self::Direct { .. } => Vec::new(),
            Self::Channel { pending_diags, .. } => std::mem::take(pending_diags),
        }
    }

    fn clear_signaled(&mut self) {
        match self {
            Self::Direct { signaled, .. } | Self::Channel { signaled, .. } => *signaled = false,
        }
    }

    fn is_signaled(&self) -> bool {
        match self {
            Self::Direct { signaled, .. } | Self::Channel { signaled, .. } => *signaled,
        }
    }

    fn mark_error_reported(&mut self) {
        match self {
            Self::Direct { error_reported, .. } | Self::Channel { error_reported, .. } => {
                *error_reported = true;
            }
        }
    }

    fn is_error_reported(&self) -> bool {
        match self {
            Self::Direct { error_reported, .. } | Self::Channel { error_reported, .. } => {
                *error_reported
            }
        }
    }

    /// Return a watch receiver that flips to `true` immediately when the main
    /// OS writer thread hits a stdout or stderr I/O failure.
    fn broken_watcher(&self) -> Option<tokio::sync::watch::Receiver<bool>> {
        match self {
            Self::Direct { .. } => None,
            Self::Channel { broken_rx, .. } => Some(broken_rx.clone()),
        }
    }

    async fn write_bytes(&mut self, is_stderr: bool, data: Vec<u8>) -> Result<(), Failure> {
        match self {
            Self::Direct { out, err, .. } => {
                let target: &mut (dyn Write + Send) = if is_stderr { *err } else { *out };
                target
                    .write_all(&data)
                    .and_then(|()| target.flush())
                    .map_err(|_| Failure::local("output_closed"))
            }
            Self::Channel { tx, broken_rx, .. } => {
                if *broken_rx.borrow() {
                    return Err(Failure::local("output_closed"));
                }
                let item = if is_stderr {
                    SinkItem::Stderr(data)
                } else {
                    SinkItem::Stdout(data)
                };
                tx.send(item)
                    .await
                    .map_err(|_| Failure::local("output_closed"))
            }
        }
    }

    async fn write_err_bytes(&mut self, data: Vec<u8>, track_for_signal: bool) {
        match self {
            Self::Direct { err, .. } => {
                let _ = err.write_all(&data);
                let _ = err.flush();
            }
            Self::Channel {
                tx,
                diag_tx,
                pending_diags,
                signaled,
                ..
            } => {
                if *signaled {
                    // After a signal, the main writer thread may be stuck inside
                    // a stalled stdout write: bypass it via the dedicated stderr
                    // thread with non-blocking try_send so signals/exit never hang
                    // while healthy stderr still receives `kept`, `cleanup_failed`,
                    // and error JSON immediately.
                    let _ = diag_tx.try_send(data);
                } else {
                    let delivered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let backup = track_for_signal.then(|| (data.clone(), delivered.clone()));
                    match tx.send(SinkItem::Diagnostic(data, delivered)).await {
                        Ok(()) => {
                            if let Some(entry) = backup {
                                pending_diags.retain(|(_, flag)| {
                                    !flag.load(std::sync::atomic::Ordering::Acquire)
                                });
                                pending_diags.push(entry);
                            }
                        }
                        Err(tokio::sync::mpsc::error::SendError(SinkItem::Diagnostic(
                            bytes,
                            flag,
                        ))) => {
                            if !flag.swap(true, std::sync::atomic::Ordering::AcqRel) {
                                let _ = diag_tx.try_send(bytes);
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    }

    async fn write_err_line(&mut self, line: impl std::fmt::Display) {
        self.write_err_bytes(format!("{line}\n").into_bytes(), true)
            .await;
    }

    async fn write_prompt_bytes(&mut self, data: Vec<u8>) {
        self.write_err_bytes(data, false).await;
    }
}

pub struct Client {
    http: reqwest::Client,
    api: String,
    token: String,
}

fn remote(side: &str) -> Option<(&str, &str)> {
    side.split_once(':')
        .filter(|(id, path)| uuid::Uuid::parse_str(id).is_ok() && path.starts_with('/'))
}

impl Client {
    /// The token is only ever sent over HTTPS or to this machine.
    pub fn new(api: &str, token: String) -> anyhow::Result<Self> {
        let url = reqwest::Url::parse(api)?;
        let local = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
        anyhow::ensure!(
            url.scheme() == "https" || (url.scheme() == "http" && local),
            "the API URL must use https, or http on this machine"
        );
        anyhow::ensure!(
            url.username().is_empty() && url.password().is_none() && url.query().is_none(),
            "the API URL must not carry credentials or a query"
        );
        // A redirect is never followed: it would send the request, with the
        // files and commands in its body, to wherever the answer points.
        let mut http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if url.scheme() == "http" {
            // Plain HTTP is for an API on this machine, and a proxy from the
            // environment would carry the token off it.
            http = http.no_proxy();
        }
        Ok(Self {
            http: http.build()?,
            api: api.trim_end_matches('/').to_owned(),
            token,
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<reqwest::Response, Failure> {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.api))
            .timeout(CALL_TIMEOUT)
            .bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|_| Failure::local("unreachable"))?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        // Anything but the API's own error object is a proxy or another
        // service answering; its body is not passed on.
        let code = response
            .json::<Value>()
            .await
            .ok()
            .and_then(|body| body["error"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "unexpected_response".to_owned());
        Err(Failure {
            code,
            status: Some(status.as_u16()),
            sandbox_id: None,
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, Failure> {
        self.send(method, path, body)
            .await?
            .json()
            .await
            .map_err(|_| Failure::local("unexpected_response"))
    }

    pub async fn create_sandbox(
        &self,
        profile: &str,
        key: Option<String>,
        wait: Option<Duration>,
    ) -> Result<(Value, i32), Failure> {
        self.create_target(Some(profile), None, key, wait).await
    }

    pub async fn capacity(&self) -> Result<Value, Failure> {
        self.call(Method::GET, "/v1/capacity", None).await
    }

    pub async fn list_sandboxes(&self) -> Result<Value, Failure> {
        self.call(Method::GET, "/v1/sandboxes", None).await
    }

    pub async fn explain(&self, id: &str) -> Result<Value, Failure> {
        self.call(Method::GET, &format!("/v1/sandboxes/{id}/egress"), None)
            .await
    }

    pub async fn fetch_package(
        &self,
        id: &str,
        package: &str,
        path: &str,
    ) -> Result<Value, Failure> {
        self.call(
            Method::POST,
            &format!("/v1/sandboxes/{id}/packages"),
            Some(json!({"package":package,"path":path})),
        )
        .await
    }

    pub async fn clone_repository(
        &self,
        id: &str,
        package: &str,
        path: &str,
    ) -> Result<Value, Failure> {
        self.call(
            Method::POST,
            &format!("/v1/sandboxes/{id}/packages"),
            Some(json!({"package":package,"path":path,"clone":true})),
        )
        .await
    }

    pub async fn show_sandbox(&self, id: &str) -> Result<Value, Failure> {
        self.call(Method::GET, &format!("/v1/sandboxes/{id}"), None)
            .await
    }

    pub async fn renew_sandbox(&self, id: &str) -> Result<Value, Failure> {
        self.call(Method::POST, &format!("/v1/sandboxes/{id}/renew"), None)
            .await
    }

    pub async fn remove_sandbox(&self, id: &str) -> Result<Value, Failure> {
        self.call(Method::DELETE, &format!("/v1/sandboxes/{id}"), None)
            .await
    }

    pub async fn exec_capture_capped(
        &self,
        id: &str,
        command: Vec<String>,
        cwd: Option<String>,
        env: std::collections::BTreeMap<String, String>,
        timeout_secs: Option<u32>,
        max_bytes: usize,
    ) -> Result<CappedExecOutput, Failure> {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        self.exec_capture_capped_cancellable(id, command, cwd, env, timeout_secs, max_bytes, rx)
            .await?
            .ok_or_else(|| Failure::local("cancelled"))
    }

    /// Execute a command in a sandbox, capturing bounded stdout/stderr, and
    /// cancelling the command server-side (`POST .../exec/{exec}/cancel`) if
    /// `cancel_rx` becomes `true` (whether before POST, during POST, or while
    /// streaming). Does NOT install any global SIGINT handler.
    #[allow(clippy::too_many_arguments)]
    pub async fn exec_capture_capped_cancellable(
        &self,
        id: &str,
        command: Vec<String>,
        cwd: Option<String>,
        env: std::collections::BTreeMap<String, String>,
        timeout_secs: Option<u32>,
        max_bytes: usize,
        cancel_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Option<CappedExecOutput>, Failure> {
        if *cancel_rx.borrow() {
            return Ok(None);
        }
        let mut request = json!({
            "command": command,
            "key": uuid::Uuid::new_v4().simple().to_string(),
            "env": env,
        });
        if let Some(cwd) = cwd {
            request["working_dir"] = cwd.into();
        }
        if let Some(timeout) = timeout_secs {
            request["timeout_secs"] = timeout.into();
        }
        let mut out = CappedBuffer::new(max_bytes);
        let mut err = CappedBuffer::new(max_bytes);
        let mut sink = OutputSink::Direct {
            out: &mut out,
            err: &mut err,
            signaled: false,
            error_reported: false,
        };
        let ExecOutcome::Exited(exit_code) = self
            .exec_with_cancel(
                id,
                request,
                &mut sink,
                &mut CancelTrigger::Watch(cancel_rx),
                CancelMode::BestEffort,
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(CappedExecOutput {
            exit_code,
            truncated: out.truncated() || err.truncated(),
            stdout_total: out.total,
            stderr_total: err.total,
            stdout: out.buf,
            stderr: err.buf,
        }))
    }

    pub async fn read_file_bytes_capped(
        &self,
        id: &str,
        path: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, u64, bool), Failure> {
        let mut offset = 0u64;
        let mut expected = None;
        let mut buf = Vec::new();
        loop {
            let remaining = max_bytes.saturating_sub(buf.len());
            if remaining == 0 {
                let total = expected.unwrap_or(offset);
                return Ok((buf, total, total > offset));
            }
            let len = (remaining as u64).min(CHUNK as u64);
            let content = self
                .call(
                    Method::POST,
                    &format!("/v1/sandboxes/{id}/files/read"),
                    Some(json!({"path": path, "offset": offset, "len": len})),
                )
                .await?;
            let data = content["data"]
                .as_str()
                .and_then(|data| STANDARD.decode(data).ok())
                .ok_or_else(|| Failure::local("unexpected_response"))?;
            let total = content["total_size"]
                .as_u64()
                .ok_or_else(|| Failure::local("unexpected_response"))?;
            let take = data.len().min(max_bytes.saturating_sub(buf.len()));
            buf.extend_from_slice(&data[..take]);
            offset += data.len() as u64;
            if *expected.get_or_insert(total) != total
                || offset > total
                || (data.is_empty() && offset < total)
            {
                return Err(Failure::local("remote_file_changed"));
            }
            if offset == total || buf.len() >= max_bytes {
                return Ok((buf, total, total > offset || take < data.len()));
            }
        }
    }

    pub async fn write_file_bytes(
        &self,
        id: &str,
        path: &str,
        content: &[u8],
        mode: Option<u32>,
    ) -> Result<Value, Failure> {
        let mut sent = 0usize;
        loop {
            let end = (sent + CHUNK).min(content.len());
            let slice = &content[sent..end];
            let mut body = json!({
                "path": path,
                "data": STANDARD.encode(slice),
                "append": sent > 0,
            });
            if let Some(m) = mode {
                body["mode"] = m.into();
            }
            self.call(
                Method::POST,
                &format!("/v1/sandboxes/{id}/files/write"),
                Some(body),
            )
            .await?;
            sent = end;
            if sent >= content.len() {
                break;
            }
        }
        Ok(json!({"sandbox": id, "path": path, "bytes": sent}))
    }

    /// Wait for a sandbox to become ready using SSE push events when available,
    /// falling back transparently to 250ms polling.
    async fn wait_events_once(&self, id: &str) -> Option<Value> {
        let response = self
            .http
            .request(
                Method::GET,
                format!("{}/v1/sandboxes/{id}/events", self.api),
            )
            .header("accept", "text/event-stream")
            .timeout(CALL_TIMEOUT)
            .bearer_auth(&self.token)
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let mut response = response;
        let mut pending = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await {
            pending.extend_from_slice(&chunk);
            while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
                let line = String::from_utf8_lossy(&pending[..pos]).trim().to_owned();
                pending.drain(..=pos);
                if let Some(data) = line.strip_prefix("data:")
                    && let Ok(sandbox) = serde_json::from_str::<Value>(data.trim())
                    && matches!(
                        sandbox["state"].as_str(),
                        Some("ready" | "ending" | "ended")
                    )
                {
                    return Some(sandbox);
                }
            }
        }
        None
    }

    pub(crate) async fn create_target(
        &self,
        profile: Option<&str>,
        requirements: Option<Requirements>,
        key: Option<String>,
        wait: Option<Duration>,
    ) -> Result<(Value, i32), Failure> {
        let key = key.unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
        let body = match (profile, requirements) {
            (Some(profile), None) => json!({"profile":profile,"key":key}),
            (None, Some(req)) if req.valid() => json!({"requirements":req,"key":key}),
            _ => return Err(Failure::local("invalid_request")),
        };
        let sandbox = self.call(Method::POST, "/v1/sandboxes", Some(body)).await?;
        let Some(wait) = wait else {
            return Ok((sandbox, 0));
        };
        self.wait_sandbox(sandbox, wait).await
    }

    /// Wait for a newly created sandbox to reach `ready` or a terminal state.
    /// Every error returned carries `sandbox_id` so callers can release the
    /// sandbox cleanly instead of leaking it on timeout or transient API errors.
    pub async fn wait_sandbox(
        &self,
        mut sandbox: Value,
        wait: Duration,
    ) -> Result<(Value, i32), Failure> {
        let id = sandbox["id"].as_str().unwrap_or_default().to_owned();
        let attach_id = |mut failure: Failure| {
            if failure.sandbox_id.is_none() && !id.is_empty() {
                failure.sandbox_id = Some(id.clone());
            }
            failure
        };
        let settled = async {
            match sandbox["state"].as_str() {
                Some("ready") => return Ok((sandbox, 0)),
                Some("ending" | "ended") => return Ok((sandbox, FLEET_FAILURE)),
                _ => {}
            }
            if let Some(pushed) = self.wait_events_once(&id).await {
                sandbox = pushed;
            }
            loop {
                match sandbox["state"].as_str() {
                    Some("ready") => return Ok((sandbox, 0)),
                    // The sandbox is printed with its outcome and failure.
                    Some("ending" | "ended") => return Ok((sandbox, FLEET_FAILURE)),
                    _ => {}
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
                sandbox = self
                    .call(Method::GET, &format!("/v1/sandboxes/{id}"), None)
                    .await
                    .map_err(&attach_id)?;
            }
        };
        // The wait ends on time even while a request is still unanswered.
        tokio::time::timeout(wait, settled)
            .await
            .unwrap_or_else(|_| Err(attach_id(Failure::local("wait_timed_out"))))
    }

    /// Follow one output stream to its closing line. Returns the command's
    /// exit code once it ended and all of its output was written.
    async fn follow(
        &self,
        path: &str,
        cursor: &mut u64,
        sink: &mut OutputSink<'_>,
    ) -> Result<Option<i32>, Failure> {
        let mut response = self
            .send(Method::GET, &format!("{path}/stream?after={cursor}"), None)
            .await?;
        let mut pending = Vec::new();
        loop {
            let chunk = response
                .chunk()
                .await
                .map_err(|_| Failure::local("unreachable"))?
                // The stream ended without its closing line.
                .ok_or_else(|| Failure::local("unreachable"))?;
            pending.extend_from_slice(&chunk);
            while let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
                let line: Value = serde_json::from_slice(&pending[..end])
                    .map_err(|_| Failure::local("unexpected_response"))?;
                pending.drain(..=end);
                if let Some(code) = line["error"].as_str() {
                    *cursor = line["next_cursor"].as_u64().unwrap_or(*cursor);
                    return Err(Failure {
                        code: code.to_owned(),
                        status: None,
                        sandbox_id: None,
                    });
                }
                if let Some(state) = line["state"].as_str() {
                    *cursor = line["next_cursor"].as_u64().unwrap_or(*cursor);
                    if state == "running" || line["has_more"] == true {
                        return Ok(None);
                    }
                    if line["output_truncated"] == true {
                        // The host kept less output than the command wrote.
                        // Sent as a diagnostic so healthy stderr still receives
                        // it even if stdout broke right before the closing line.
                        sink.write_err_line(json!({"warning": "output_truncated"}))
                            .await;
                    }
                    let code = line["exit_code"]
                        .as_i64()
                        .and_then(|code| code.try_into().ok());
                    return Ok(Some(code.unwrap_or(NO_EXIT_CODE)));
                }
                let data = line["data"]
                    .as_str()
                    .and_then(|data| STANDARD.decode(data).ok())
                    .ok_or_else(|| Failure::local("unexpected_response"))?;
                sink.write_bytes(line["stream"] == "stderr", data).await?;
                *cursor = line["sequence"].as_u64().unwrap_or(*cursor);
            }
        }
    }

    async fn exec(
        &self,
        id: &str,
        request: Value,
        sink: &mut OutputSink<'_>,
    ) -> Result<i32, Failure> {
        let mut signals = TermSignals::sigint_only();
        match self
            .exec_with_cancel(
                id,
                request,
                sink,
                &mut CancelTrigger::Signals(&mut signals),
                CancelMode::PropagateError,
            )
            .await?
        {
            ExecOutcome::Exited(code) => Ok(code),
            ExecOutcome::Interrupted(sig_code) => {
                sink.mark_signaled();
                Ok(sig_code)
            }
        }
    }

    async fn send_cancel(
        &self,
        cancel_path: &str,
        mode: CancelMode,
        trigger: &mut CancelTrigger<'_>,
    ) -> Result<(), Failure> {
        let call = self.call(Method::POST, cancel_path, None);
        match mode {
            CancelMode::PropagateError => {
                call.await?;
                Ok(())
            }
            CancelMode::BestEffort => {
                let _ = call.await;
                Ok(())
            }
            CancelMode::BoundedForDelete(limit) => {
                let _ = tokio::time::timeout(limit, call).await;
                Ok(())
            }
            CancelMode::InterruptibleOnSecondSignal => {
                tokio::pin!(call);
                // Give the cancel POST a brief head-start so it hits the wire even
                // on a rapid double Ctrl-C, then allow any second signal to break
                // out of a stalled host and print the kept sandbox ID.
                if tokio::time::timeout(Duration::from_millis(250), &mut call)
                    .await
                    .is_err()
                {
                    tokio::select! {
                        _ = &mut call => {}
                        _ = trigger.recv() => {}
                    }
                }
                Ok(())
            }
        }
    }

    async fn exec_with_cancel(
        &self,
        id: &str,
        request: Value,
        sink: &mut OutputSink<'_>,
        trigger: &mut CancelTrigger<'_>,
        cancel_mode: CancelMode,
    ) -> Result<ExecOutcome, Failure> {
        let exec_url = format!("/v1/sandboxes/{id}/exec");
        let post_fut = self.call(Method::POST, &exec_url, Some(request));
        tokio::pin!(post_fut);

        let started = tokio::select! {
            res = &mut post_fut => res?,
            sig_code = trigger.recv() => {
                sink.mark_signaled();
                // Cancellation arrived while POST .../exec was in flight: allow
                // the POST a brief window to settle so if the server accepted it
                // we still send POST .../exec/{exec}/cancel instead of orphaning it.
                let post_and_cancel = async {
                    let post_wait = match cancel_mode {
                        CancelMode::BoundedForDelete(limit) => limit,
                        _ => Duration::from_secs(5),
                    };
                    if let Ok(Ok(started)) =
                        tokio::time::timeout(post_wait, post_fut).await
                        && let Some(exec) = started["id"].as_str()
                    {
                        let cancel_path = format!("/v1/sandboxes/{id}/exec/{exec}/cancel");
                        self.send_cancel(&cancel_path, cancel_mode, trigger).await?;
                    }
                    Ok::<(), Failure>(())
                };
                match cancel_mode {
                    CancelMode::BoundedForDelete(limit) => {
                        let _ = tokio::time::timeout(limit, post_and_cancel).await;
                    }
                    _ => {
                        post_and_cancel.await?;
                    }
                }
                return Ok(ExecOutcome::Interrupted(sig_code));
            }
        };
        let exec = started["id"]
            .as_str()
            .ok_or_else(|| Failure::local("unexpected_response"))?;
        let path = format!("/v1/sandboxes/{id}/exec/{exec}");
        let mut broken_watcher = sink.broken_watcher();
        let output_closed = async {
            if let Some(ref mut rx) = broken_watcher {
                if *rx.borrow() {
                    return;
                }
                while rx.changed().await.is_ok() {
                    if *rx.borrow() {
                        return;
                    }
                }
            }
            std::future::pending::<()>().await;
        };
        let followed = async {
            let mut cursor = 0;
            let mut misses = 0;
            loop {
                match self.follow(&path, &mut cursor, sink).await {
                    Ok(Some(code)) => return Ok(ExecOutcome::Exited(code)),
                    // Still running when the stream closed: follow on.
                    Ok(None) => misses = 0,
                    Err(failure) if failure.transient() && misses < MAX_MISSES => {
                        misses += 1;
                        tokio::time::sleep(RETRY_PAUSE).await;
                    }
                    Err(failure) => return Err(failure),
                }
            }
        };
        tokio::select! {
            result = followed => result,
            () = output_closed => Err(Failure::local("output_closed")),
            sig_code = trigger.recv() => {
                sink.mark_signaled();
                self.send_cancel(&format!("{path}/cancel"), cancel_mode, trigger)
                    .await?;
                Ok(ExecOutcome::Interrupted(sig_code))
            }
        }
    }

    async fn upload(
        &self,
        local: &Path,
        id: &str,
        path: &str,
        delay: Duration,
    ) -> Result<Value, Failure> {
        let unreadable = |_| Failure::local("local_file_unreadable");
        let mut file = std::fs::File::open(local).map_err(unreadable)?;
        let mode = file.metadata().map_err(unreadable)?.permissions().mode() & 0o7777;
        let mut sent = 0u64;
        let mut chunk = vec![0; CHUNK];
        loop {
            let mut filled = 0;
            while filled < CHUNK {
                match file.read(&mut chunk[filled..]).map_err(unreadable)? {
                    0 => break,
                    read => filled += read,
                }
            }
            // An empty file is still created by its one, empty, write.
            if filled == 0 && sent > 0 {
                break;
            }
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.call(
                Method::POST,
                &format!("/v1/sandboxes/{id}/files/write"),
                Some(json!({
                    "path": path,
                    "data": STANDARD.encode(&chunk[..filled]),
                    "mode": mode,
                    "append": sent > 0,
                })),
            )
            .await?;
            sent += filled as u64;
            if filled < CHUNK {
                break;
            }
        }
        Ok(json!({"sandbox": id, "path": path, "bytes": sent}))
    }

    async fn download(
        &self,
        id: &str,
        path: &str,
        local: &Path,
        delay: Duration,
    ) -> Result<Value, Failure> {
        let unwritable = |_| Failure::local("local_file_unwritable");
        let directory = match local.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        // The local file appears only once it is complete.
        let mut file = tempfile::NamedTempFile::new_in(directory).map_err(unwritable)?;
        let mut offset = 0u64;
        let mut expected = None;
        loop {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let content = self
                .call(
                    Method::POST,
                    &format!("/v1/sandboxes/{id}/files/read"),
                    Some(json!({"path": path, "offset": offset, "len": CHUNK})),
                )
                .await?;
            let data = content["data"]
                .as_str()
                .and_then(|data| STANDARD.decode(data).ok())
                .ok_or_else(|| Failure::local("unexpected_response"))?;
            let total = content["total_size"]
                .as_u64()
                .ok_or_else(|| Failure::local("unexpected_response"))?;
            file.write_all(&data).map_err(unwritable)?;
            offset += data.len() as u64;
            // A file that changed size, or ended before its size, was written
            // to while it was read: the copy would be a mix of two versions.
            if *expected.get_or_insert(total) != total
                || offset > total
                || (data.is_empty() && offset < total)
            {
                return Err(Failure::local("remote_file_changed"));
            }
            if offset == total {
                break;
            }
        }
        file.persist(local)
            .map_err(|_| Failure::local("local_file_unwritable"))?;
        Ok(json!({"sandbox": id, "path": path, "bytes": offset}))
    }

    async fn upload_dir(
        &self,
        local: &Path,
        id: &str,
        remote_dir: &str,
        delay: Duration,
    ) -> Result<Value, Failure> {
        let archive =
            tempfile::NamedTempFile::new().map_err(|_| Failure::local("local_file_unwritable"))?;
        let status = tokio::process::Command::new("tar")
            .env("COPYFILE_DISABLE", "1")
            .arg("--exclude=.git")
            .arg("--exclude=.env")
            .arg("--exclude=.env.*")
            .arg("--exclude=._*")
            .arg("-czf")
            .arg(archive.path())
            .arg("-C")
            .arg(local)
            .arg(".")
            .status()
            .await
            .map_err(|_| Failure::local("local_file_unreadable"))?;
        if !status.success() {
            return Err(Failure::local("local_file_unreadable"));
        }
        let remote_tmp = format!("/tmp/.hf-sync-{}.tar.gz", uuid::Uuid::new_v4().simple());
        let uploaded = self.upload(archive.path(), id, &remote_tmp, delay).await?;
        let mut sink_out = Vec::new();
        let mut sink_err = Vec::new();
        let mut sink = OutputSink::Direct {
            out: &mut sink_out,
            err: &mut sink_err,
            signaled: false,
            error_reported: false,
        };
        let code = match self
            .exec_with_cancel(
                id,
                json!({
                    "command": [
                        "/bin/sh",
                        "-c",
                        "trap 'rm -f \"$2\"' EXIT; mkdir -p \"$1\" && tar -xzf \"$2\" -C \"$1\"",
                        "_",
                        remote_dir,
                        &remote_tmp,
                    ],
                    "key": uuid::Uuid::new_v4().simple().to_string(),
                    "env": {},
                }),
                &mut sink,
                &mut CancelTrigger::Never,
                CancelMode::BestEffort,
            )
            .await?
        {
            ExecOutcome::Exited(code) | ExecOutcome::Interrupted(code) => code,
        };
        if code != 0 {
            return Err(Failure::local("guest_refused"));
        }
        Ok(json!({
            "sandbox": id,
            "path": remote_dir,
            "bytes": uploaded["bytes"],
        }))
    }

    async fn download_dir(
        &self,
        id: &str,
        remote_dir: &str,
        local: &Path,
    ) -> Result<Value, Failure> {
        use tokio::io::AsyncReadExt;

        let remote_tmp = format!("/tmp/.hf-pull-{}.tar.gz", uuid::Uuid::new_v4().simple());
        let mut sink_out = Vec::new();
        let mut sink_err = Vec::new();
        let mut sink = OutputSink::Direct {
            out: &mut sink_out,
            err: &mut sink_err,
            signaled: false,
            error_reported: false,
        };
        let code = match self
            .exec_with_cancel(
                id,
                json!({
                    "command": [
                        "/bin/sh",
                        "-c",
                        "tar -czf \"$2\" -C \"$1\" .",
                        "_",
                        remote_dir,
                        &remote_tmp,
                    ],
                    "key": uuid::Uuid::new_v4().simple().to_string(),
                    "env": {},
                }),
                &mut sink,
                &mut CancelTrigger::Never,
                CancelMode::BestEffort,
            )
            .await?
        {
            ExecOutcome::Exited(code) | ExecOutcome::Interrupted(code) => code,
        };
        if code != 0 {
            // Best-effort cleanup if tar partially wrote the temp archive.
            let _ = self
                .exec_with_cancel(
                    id,
                    json!({
                        "command": ["/bin/rm", "-f", &remote_tmp],
                        "key": uuid::Uuid::new_v4().simple().to_string(),
                        "env": {},
                    }),
                    &mut sink,
                    &mut CancelTrigger::Never,
                    CancelMode::BestEffort,
                )
                .await;
            return Err(Failure::local("guest_refused"));
        }
        let archive =
            tempfile::NamedTempFile::new().map_err(|_| Failure::local("local_file_unwritable"))?;
        let downloaded = self
            .download(id, &remote_tmp, archive.path(), Duration::ZERO)
            .await;
        let _ = self
            .exec_with_cancel(
                id,
                json!({
                    "command": ["/bin/rm", "-f", &remote_tmp],
                    "key": uuid::Uuid::new_v4().simple().to_string(),
                    "env": {},
                }),
                &mut sink,
                &mut CancelTrigger::Never,
                CancelMode::BestEffort,
            )
            .await;
        let downloaded = downloaded?;

        // Decompress with a hard cap to defeat decompression bombs, then
        // validate and extract every tar entry directly in Rust (never invoke
        // host `tar -x` on guest-controlled bytes).
        let mut child = tokio::process::Command::new("gzip")
            .arg("-dc")
            .arg(archive.path())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|_| Failure::local("local_file_unwritable"))?;
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill().await;
            return Err(Failure::local("local_file_unwritable"));
        };
        let mut tar_bytes = Vec::new();
        let mut limited = stdout.take(MAX_DIR_EXTRACT_BYTES + 1);
        let read_res = limited.read_to_end(&mut tar_bytes).await;
        if read_res.is_err() || tar_bytes.len() as u64 > MAX_DIR_EXTRACT_BYTES {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(Failure::local("too_large"));
        }
        let status = child
            .wait()
            .await
            .map_err(|_| Failure::local("local_file_unwritable"))?;
        if !status.success() {
            return Err(Failure::local("unsafe_archive_entry"));
        }

        extract_tar_bytes_safely(&tar_bytes, local)?;
        Ok(json!({
            "sandbox": id,
            "path": remote_dir,
            "bytes": downloaded["bytes"],
        }))
    }

    async fn run_ephemeral(
        &self,
        opts: RunOptions,
        sink: &mut OutputSink<'_>,
    ) -> Result<i32, Failure> {
        // Validate file names before acquiring a lease.
        let mut uploads = Vec::new();
        for spec in &opts.push {
            let Some((local, remote)) = spec.rsplit_once(':') else {
                return Err(Failure::local("invalid_request"));
            };
            if !remote.starts_with('/') || !Path::new(local).is_file() {
                return Err(Failure::local("invalid_request"));
            }
            uploads.push((Path::new(local), remote));
        }
        for spec in &opts.pull {
            let Some((remote_path, local_path)) = spec.split_once(':') else {
                return Err(Failure::local("invalid_request"));
            };
            if !remote_path.starts_with('/') || local_path.is_empty() {
                return Err(Failure::local("invalid_request"));
            }
        }
        if let Some(local_dir) = &opts.sync {
            let meta = std::fs::metadata(local_dir)
                .map_err(|_| Failure::local("local_file_unreadable"))?;
            if !meta.is_dir() {
                return Err(Failure::local("invalid_request"));
            }
        }
        // Register SIGINT, SIGTERM, and SIGHUP handlers BEFORE leasing the
        // sandbox so a termination signal or closed terminal arriving
        // immediately after POST is buffered and still releases the sandbox.
        let mut signals = TermSignals::run_signals();

        // Lease the sandbox first so its ID is immediately known; then run wait,
        // upload, exec, and pull under the single signal owner so
        // SIGINT/SIGTERM/SIGHUP stops any running command cleanly (even with
        // `--keep`) and releases non-kept sandboxes.
        let (initial, _) = self
            .create_target(
                opts.profile.as_deref(),
                opts.profile.is_none().then_some(opts.requirements),
                None,
                None,
            )
            .await?;
        let id = initial["id"]
            .as_str()
            .ok_or_else(|| Failure::local("unexpected_response"))?
            .to_owned();

        let result: Result<i32, Failure> = async {
            let prep = async {
                let (sandbox, code) = self
                    .wait_sandbox(initial, Duration::from_secs(opts.wait_secs))
                    .await?;
                if code != 0 {
                    sink.write_err_line(&sandbox).await;
                    return Ok(Some(code));
                }
                if let Some(local_dir) = &opts.sync {
                    self.upload_dir(Path::new(local_dir), &id, &opts.dest, opts.transfer_delay)
                        .await?;
                }
                for (local, remote) in uploads {
                    self.upload(local, &id, remote, opts.transfer_delay).await?;
                }
                Ok(None)
            };
            let prep_res = tokio::select! {
                res = prep => res?,
                sig_code = signals.recv() => {
                    sink.mark_signaled();
                    return Ok(sig_code);
                }
            };
            if let Some(code) = prep_res {
                return Ok(code);
            }

            let effective_cwd = opts
                .cwd
                .or_else(|| opts.sync.as_ref().map(|_| opts.dest.clone()));
            let mut request = json!({
                "command": opts.command,
                "key": uuid::Uuid::new_v4().simple().to_string(),
                "env": opts.env.into_iter().collect::<std::collections::BTreeMap<_, _>>(),
            });
            if let Some(dir) = effective_cwd {
                request["working_dir"] = dir.into();
            }
            if let Some(timeout) = opts.timeout_secs {
                request["timeout_secs"] = timeout.into();
            }
            let cancel_mode = if opts.keep {
                CancelMode::InterruptibleOnSecondSignal
            } else {
                CancelMode::BoundedForDelete(Duration::from_secs(2))
            };
            let exit_code = match self
                .exec_with_cancel(
                    &id,
                    request,
                    sink,
                    &mut CancelTrigger::Signals(&mut signals),
                    cancel_mode,
                )
                .await?
            {
                ExecOutcome::Exited(code) => code,
                ExecOutcome::Interrupted(sig_code) => {
                    sink.mark_signaled();
                    return Ok(sig_code);
                }
            };

            let pull_fut = async {
                for spec in &opts.pull {
                    if let Some((remote_path, local_path)) = spec.split_once(':') {
                        self.download(&id, remote_path, Path::new(local_path), opts.transfer_delay)
                            .await?;
                    }
                }
                Ok::<_, Failure>(exit_code)
            };
            tokio::select! {
                res = pull_fut => res,
                code = signals.recv() => {
                    sink.mark_signaled();
                    Ok(code)
                }
            }
        }
        .await;

        if opts.keep {
            let line = json!({"sandbox": id, "kept": true});
            if sink.is_signaled() {
                sink.write_err_line(&line).await;
            } else {
                tokio::select! {
                    () = sink.write_err_line(&line) => {}
                    code = signals.recv() => {
                        sink.mark_signaled();
                        sink.write_err_line(&line).await;
                        return Ok(code);
                    }
                }
            }
        } else {
            let was_signaled = sink.is_signaled();
            // Discard duplicate signals buffered before DELETE starts (e.g.,
            // during a slow `/cancel`) so an old signal cannot abort a slow-but-
            // healthy DELETE or overwrite the first signal's exit code.
            let _ = signals.drain_pending();
            // Always give DELETE a guaranteed 3-second grace window so duplicate
            // signals never skip cleanup of a healthy API and leak the sandbox.
            // If DELETE still hangs past the grace window, any signal arriving
            // during DELETE breaks out promptly and reports the sandbox ID.
            let delete = self.remove_sandbox(&id);
            tokio::pin!(delete);
            let mut cleanup_sig_code = None;
            let cleanup_res = match tokio::time::timeout(Duration::from_secs(3), &mut delete).await
            {
                Ok(res) => {
                    // If a signal arrived while DELETE was running after a normal
                    // finish, mark the sink signaled so a stalled stdout drain
                    // breaks out promptly AND return that signal's exit code
                    // (130/143/129) so truncated output is never reported as exit 0.
                    if let Some(sig_code) = signals.drain_pending() {
                        if !was_signaled {
                            cleanup_sig_code = Some(sig_code);
                        }
                        sink.mark_signaled();
                    }
                    res
                }
                Err(_) => tokio::select! {
                    res = &mut delete => res,
                    sig_code = signals.recv() => {
                        if !was_signaled {
                            cleanup_sig_code = Some(sig_code);
                        }
                        sink.mark_signaled();
                        Err(Failure::local("cleanup_interrupted"))
                    }
                },
            };
            if let Err(cleanup_err) = cleanup_res {
                let line = json!({
                    "warning": "cleanup_failed",
                    "sandbox": id,
                    "error": cleanup_err.code,
                    "status": cleanup_err.status,
                });
                if sink.is_signaled() {
                    sink.write_err_line(&line).await;
                } else {
                    tokio::select! {
                        () = sink.write_err_line(&line) => {}
                        code = signals.recv() => {
                            sink.mark_signaled();
                            sink.write_err_line(&line).await;
                            return Ok(code);
                        }
                    }
                }
            }
            if let Some(code) = cleanup_sig_code {
                return Ok(code);
            }
        }
        result
    }

    async fn interactive_shell(
        &self,
        id: &str,
        initial_cwd: String,
        sink: &mut OutputSink<'_>,
    ) -> Result<i32, Failure> {
        // Verify sandbox exists and is ready before entering prompt loop.
        let sandbox = self.show_sandbox(id).await?;
        if sandbox["state"].as_str() != Some("ready") {
            return Err(Failure {
                code: "sandbox_not_ready".to_owned(),
                status: Some(409),
                sandbox_id: None,
            });
        }
        let short = id.get(..8).unwrap_or(id);
        let mut cwd = initial_cwd;
        let mut last_code = 0i32;
        // Single SIGINT owner for the entire shell session: cancels a running
        // command (returning to the prompt without killing the shell) or exits
        // 130 when pressed at the idle prompt.
        let mut signals = TermSignals::sigint_only();
        loop {
            tokio::select! {
                () = sink.write_prompt_bytes(format!("husker:{short}:{cwd}$ ").into_bytes()) => {}
                sig_code = signals.recv() => {
                    sink.mark_signaled();
                    sink.write_prompt_bytes(b"\n".to_vec()).await;
                    return Ok(sig_code);
                }
            }
            let read_fut = tokio::task::spawn_blocking(|| {
                let mut buf = String::new();
                let n = std::io::stdin().read_line(&mut buf)?;
                Ok::<_, std::io::Error>((n, buf))
            });
            let line = tokio::select! {
                res = read_fut => res
                    .map_err(|_| Failure::local("output_closed"))?
                    .map_err(|_| Failure::local("output_closed"))?,
                sig_code = signals.recv() => {
                    sink.mark_signaled();
                    sink.write_prompt_bytes(b"\n".to_vec()).await;
                    return Ok(sig_code);
                }
            };
            if line.0 == 0 {
                break;
            }
            let cmd = line.1.trim();
            if cmd.is_empty() {
                continue;
            }
            if cmd == "exit" || cmd == "quit" {
                break;
            }
            // Only treat a bare `cd <dir>` (no shell operators) as a directory switch.
            if let Some(target) = bare_cd_target(cmd) {
                let mut probe_out = Vec::new();
                let mut probe_err = Vec::new();
                let mut probe_sink = OutputSink::Direct {
                    out: &mut probe_out,
                    err: &mut probe_err,
                    signaled: false,
                    error_reported: false,
                };
                let code = match self
                    .exec_with_cancel(
                        id,
                        json!({
                            "command": ["/bin/sh", "-c", "cd \"$1\" && pwd", "_", target],
                            "working_dir": cwd,
                            "key": uuid::Uuid::new_v4().simple().to_string(),
                            "env": {},
                        }),
                        &mut probe_sink,
                        &mut CancelTrigger::Signals(&mut signals),
                        CancelMode::BestEffort,
                    )
                    .await?
                {
                    ExecOutcome::Exited(code) | ExecOutcome::Interrupted(code) => code,
                };
                last_code = code;
                let _ = signals.drain_pending();
                if code == 0 {
                    let resolved = String::from_utf8_lossy(&probe_out).trim().to_owned();
                    if resolved.starts_with('/') {
                        cwd = resolved;
                    }
                } else if !probe_err.is_empty() {
                    sink.write_prompt_bytes(probe_err).await;
                }
                continue;
            }
            last_code = match self
                .exec_with_cancel(
                    id,
                    json!({
                        "command": ["/bin/sh", "-c", cmd],
                        "working_dir": cwd,
                        "key": uuid::Uuid::new_v4().simple().to_string(),
                        "env": {},
                    }),
                    sink,
                    &mut CancelTrigger::Signals(&mut signals),
                    CancelMode::BestEffort,
                )
                .await?
            {
                ExecOutcome::Exited(code) | ExecOutcome::Interrupted(code) => code,
            };
            // Cancelling one command returns to the shell prompt and must NOT
            // leave the session marked signaled or let a buffered duplicate
            // Ctrl-C immediately close the shell at the next prompt.
            let _ = signals.drain_pending();
            sink.clear_signaled();
        }
        Ok(last_code)
    }

    async fn act(&self, action: Action, sink: &mut OutputSink<'_>) -> Result<i32, Failure> {
        let (printed, code) = match action {
            Action::Schema => (schema(), 0),
            Action::Capacity => (self.capacity().await?, 0),
            Action::Create {
                profile,
                requirements,
                key,
                wait,
                wait_secs,
            } => {
                self.create_target(
                    profile.as_deref(),
                    profile.is_none().then_some(requirements),
                    key,
                    wait.then(|| Duration::from_secs(wait_secs)),
                )
                .await?
            }
            Action::Ls => (self.call(Method::GET, "/v1/sandboxes", None).await?, 0),
            Action::Explain { id } => (self.explain(&id).await?, 0),
            Action::Clone { id, package, path } => {
                (self.clone_repository(&id, &package, &path).await?, 0)
            }
            Action::Fetch { id, package, path } => {
                (self.fetch_package(&id, &package, &path).await?, 0)
            }
            Action::Show { id } => (
                self.call(Method::GET, &format!("/v1/sandboxes/{id}"), None)
                    .await?,
                0,
            ),
            Action::Renew { id } => (
                self.call(Method::POST, &format!("/v1/sandboxes/{id}/renew"), None)
                    .await?,
                0,
            ),
            Action::Rm { id } => (
                self.call(Method::DELETE, &format!("/v1/sandboxes/{id}"), None)
                    .await?,
                0,
            ),
            Action::Exec {
                id,
                cwd,
                env,
                timeout_secs,
                key,
                command,
            } => {
                let mut request = json!({
                    "command": command,
                    // A key of its own lets a repeated call follow the same command.
                    "key": key.unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string()),
                    "env": env.into_iter().collect::<std::collections::BTreeMap<_, _>>(),
                });
                if let Some(cwd) = cwd {
                    request["working_dir"] = cwd.into();
                }
                if let Some(timeout) = timeout_secs {
                    request["timeout_secs"] = timeout.into();
                }
                return self.exec(&id, request, sink).await;
            }
            Action::Cp {
                recursive,
                from,
                to,
            } => (
                match (remote(&from), remote(&to)) {
                    (None, Some((id, path))) => {
                        let local = Path::new(&from);
                        if recursive || local.is_dir() {
                            self.upload_dir(local, id, path, Duration::ZERO).await?
                        } else {
                            self.upload(local, id, path, Duration::ZERO).await?
                        }
                    }
                    (Some((id, path)), None) => {
                        let local = Path::new(&to);
                        if recursive {
                            self.download_dir(id, path, local).await?
                        } else {
                            self.download(id, path, local, Duration::ZERO).await?
                        }
                    }
                    _ => return Err(Failure::local("one_side_must_be_a_sandbox_path")),
                },
                0,
            ),
            Action::Run {
                profile,
                requirements,
                push,
                transfer_delay_ms,
                sync,
                dest,
                pull,
                cwd,
                env,
                timeout_secs,
                wait_secs,
                keep,
                command,
            } => {
                return self
                    .run_ephemeral(
                        RunOptions {
                            profile,
                            requirements,
                            push,
                            transfer_delay: Duration::from_millis(transfer_delay_ms.into()),
                            sync,
                            dest,
                            pull,
                            cwd,
                            env,
                            timeout_secs,
                            wait_secs,
                            keep,
                            command,
                        },
                        sink,
                    )
                    .await;
            }
            Action::Shell { id, cwd } => {
                return self.interactive_shell(&id, cwd, sink).await;
            }
        };
        sink.write_bytes(false, format!("{printed}\n").into_bytes())
            .await?;
        Ok(code)
    }

    async fn run_with_sink(&self, action: Action, sink: &mut OutputSink<'_>) -> i32 {
        let is_run = matches!(action, Action::Run { .. });
        let is_sigint_cmd = matches!(
            action,
            Action::Run { .. } | Action::Exec { .. } | Action::Shell { .. }
        );
        match self.act(action, sink).await {
            Ok(code) => code,
            Err(failure) => {
                let mut report = json!({"error": failure.code});
                if let Some(status) = failure.status {
                    report["status"] = status.into();
                }
                if sink.is_signaled() || !is_sigint_cmd {
                    sink.write_err_line(&report).await;
                    sink.mark_error_reported();
                } else {
                    let mut sigint =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                            .ok();
                    let mut sigterm = is_run
                        .then(|| {
                            tokio::signal::unix::signal(
                                tokio::signal::unix::SignalKind::terminate(),
                            )
                            .ok()
                        })
                        .flatten();
                    let mut sighup = is_run
                        .then(|| {
                            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                                .ok()
                        })
                        .flatten();
                    tokio::select! {
                        () = sink.write_err_line(&report) => {
                            sink.mark_error_reported();
                        }
                        sig_code = async {
                            tokio::select! {
                                _ = async {
                                    if let Some(s) = sigint.as_mut() {
                                        s.recv().await;
                                    } else {
                                        std::future::pending::<()>().await;
                                    }
                                } => INTERRUPTED,
                                _ = async {
                                    if let Some(s) = sigterm.as_mut() {
                                        s.recv().await;
                                    } else {
                                        std::future::pending::<()>().await;
                                    }
                                } => 143,
                                _ = async {
                                    if let Some(s) = sighup.as_mut() {
                                        s.recv().await;
                                    } else {
                                        std::future::pending::<()>().await;
                                    }
                                } => 129,
                            }
                        } => {
                            sink.mark_signaled();
                            sink.write_err_line(&report).await;
                            sink.mark_error_reported();
                            return sig_code;
                        }
                    }
                }
                FLEET_FAILURE
            }
        }
    }

    /// Run one command and return its exit code. A result is one JSON value
    /// on `out`; a failure is one JSON object on `err`. `exec` writes the
    /// command's own output to both instead.
    pub async fn run(
        &self,
        action: Action,
        out: &mut (dyn Write + Send),
        err: &mut (dyn Write + Send),
    ) -> i32 {
        let mut sink = OutputSink::Direct {
            out,
            err,
            signaled: false,
            error_reported: false,
        };
        self.run_with_sink(action, &mut sink).await
    }

    /// Run one command wired to real process stdout/stderr via a single
    /// ordered OS writer thread behind a bounded channel (plus a dedicated
    /// stderr diagnostic thread for post-signal / post-error delivery), so:
    /// - stdout and stderr preserve exact event order on merged destinations (`2>&1`);
    /// - a stalled pipe never blocks signals (`SIGINT`/`SIGTERM`/`SIGHUP`) or cleanup;
    /// - closed pipes are detected immediately even when the remote command is quiet;
    /// - client diagnostics (`kept`, `cleanup_failed`, error JSON) still reach
    ///   healthy stderr even when stdout is stalled or closed;
    /// - normal completion waits without a timeout for slow readers to drain
    ///   every byte and surfaces any stdout/stderr I/O failure as exit 125.
    pub async fn run_stdio(&self, action: Action) -> i32 {
        let is_run = matches!(action, Action::Run { .. });
        let is_sigint_cmd = matches!(
            action,
            Action::Run { .. } | Action::Exec { .. } | Action::Shell { .. }
        );

        let (tx, mut rx) = tokio::sync::mpsc::channel::<SinkItem>(64);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<std::io::Result<()>>();
        let (broken_tx, broken_rx) = tokio::sync::watch::channel(false);

        let (diag_tx, mut diag_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let (diag_done_tx, diag_done_rx) = tokio::sync::oneshot::channel::<()>();

        std::thread::spawn(move || {
            let mut stdout = std::io::stdout();
            let mut stderr = std::io::stderr();
            let mut status = Ok(());
            let mut stdout_broken = false;
            let mut stderr_broken = false;
            while let Some(item) = rx.blocking_recv() {
                match item {
                    SinkItem::Stdout(bytes) => {
                        if stdout_broken {
                            continue;
                        }
                        if let Err(err) = stdout.write_all(&bytes).and_then(|()| stdout.flush()) {
                            stdout_broken = true;
                            if status.is_ok() {
                                status = Err(err);
                            }
                            let _ = broken_tx.send(true);
                        }
                    }
                    SinkItem::Stderr(bytes) => {
                        if stderr_broken {
                            continue;
                        }
                        if let Err(err) = stderr.write_all(&bytes).and_then(|()| stderr.flush()) {
                            stderr_broken = true;
                            if status.is_ok() {
                                status = Err(err);
                            }
                            let _ = broken_tx.send(true);
                        }
                    }
                    SinkItem::Diagnostic(bytes, delivered) => {
                        if delivered.swap(true, std::sync::atomic::Ordering::AcqRel)
                            || stderr_broken
                        {
                            continue;
                        }
                        if stderr
                            .write_all(&bytes)
                            .and_then(|()| stderr.flush())
                            .is_err()
                        {
                            stderr_broken = true;
                        }
                    }
                }
            }
            let _ = done_tx.send(status);
        });

        std::thread::spawn(move || {
            let mut stderr = std::io::stderr();
            while let Some(bytes) = diag_rx.blocking_recv() {
                if stderr
                    .write_all(&bytes)
                    .and_then(|()| stderr.flush())
                    .is_err()
                {
                    break;
                }
            }
            let _ = diag_done_tx.send(());
        });

        let diag_fallback = diag_tx.clone();
        let mut sink = OutputSink::Channel {
            tx,
            diag_tx,
            broken_rx,
            pending_diags: Vec::new(),
            signaled: false,
            error_reported: false,
        };
        let code = self.run_with_sink(action, &mut sink).await;
        let signaled = sink.is_signaled();
        let error_reported = sink.is_error_reported();
        let pending_diags = sink.take_pending_diags();
        drop(sink);

        if signaled {
            // Already interrupted by a signal: bound final drain so a stalled
            // stdout reader cannot hang exit, while `diag_done_rx` flushes
            // `kept` / `cleanup_failed` / error JSON to healthy stderr immediately.
            drop(diag_fallback);
            let _ = tokio::join!(
                tokio::time::timeout(Duration::from_secs(1), done_rx),
                tokio::time::timeout(Duration::from_secs(1), diag_done_rx),
            );
            return code;
        }

        // Normal completion: wait for ALL queued stdout/stderr bytes to be
        // written and flushed (even for slow readers), while still honoring
        // signals if one arrives during the drain.
        let mut drain_sigint = is_sigint_cmd
            .then(|| tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok())
            .flatten();
        let mut drain_sigterm = is_run
            .then(|| tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok())
            .flatten();
        let mut drain_sighup = is_run
            .then(|| tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok())
            .flatten();

        let sig_fut = async {
            tokio::select! {
                _ = async {
                    if let Some(s) = drain_sigint.as_mut() {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => INTERRUPTED,
                _ = async {
                    if let Some(s) = drain_sigterm.as_mut() {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => 143,
                _ = async {
                    if let Some(s) = drain_sighup.as_mut() {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => 129,
            }
        };

        let mut done_rx = done_rx;
        let io_res = tokio::select! {
            res = &mut done_rx => res,
            sig_code = sig_fut => {
                // If the main writer thread was stuck in a stalled stdout write,
                // deliver any queued diagnostics (`kept`, `cleanup_failed`, error)
                // directly through the stderr thread before exiting. Also give
                // `done_rx` a bounded window so any diagnostic already claimed by
                // the main writer thread finishes flushing to stderr before exit.
                for (bytes, delivered) in pending_diags {
                    if !delivered.swap(true, std::sync::atomic::Ordering::AcqRel) {
                        let _ = diag_fallback.try_send(bytes);
                    }
                }
                drop(diag_fallback);
                let _ = tokio::join!(
                    tokio::time::timeout(Duration::from_secs(1), done_rx),
                    tokio::time::timeout(Duration::from_secs(1), diag_done_rx),
                );
                return sig_code;
            }
        };

        if matches!(io_res, Ok(Err(_))) && !error_reported {
            // Stdout/stderr write failed and no client error JSON was emitted yet;
            // send via the non-blocking diagnostic stderr thread so even a stalled
            // stderr cannot hang exit or block signals.
            let msg = format!("{}\n", json!({"error": "output_closed"})).into_bytes();
            let _ = diag_fallback.try_send(msg);
            drop(diag_fallback);
            let _ = tokio::time::timeout(Duration::from_secs(1), diag_done_rx).await;
            return FLEET_FAILURE;
        }
        drop(diag_fallback);
        let _ = tokio::time::timeout(Duration::from_secs(1), diag_done_rx).await;
        code
    }
}

/// The contract of the `sandbox` commands, for a program that drives them.
pub fn schema() -> Value {
    let id = json!({"name": "id", "type": "string", "required": true, "description": "Sandbox ID, as printed by create"});
    let sandbox = json!([
        {"name": "id", "type": "string", "description": "Sandbox ID"},
        {"name": "key", "type": "string", "description": "The client's own key for it"},
        {"name": "profile", "type": "string", "description": "Profile it was leased from"},
        {"name": "state", "type": "string", "description": "queued, starting, ready, ending or ended; commands and files need ready"},
        {"name": "outcome", "type": "string", "description": "Once ending: released, expired, preempted, drained, sandbox_vm_stopped, sandbox_vm_replaced or failed"},
        {"name": "failure", "type": "string", "description": "With outcome failed: create_rejected, image_check_failed, egress_unverified, boot_timed_out, image_digest_mismatch, image_manifest_invalid, image_trust_denied, image_pull_failed, image_unavailable, image_pull_timed_out or provisioning_failed"},
        {"name": "created_at", "type": "integer", "description": "Unix seconds"},
        {"name": "expires_at", "type": "integer", "description": "Unix seconds at which it ends unless renewed or released; known once placed on a host"},
        {"name": "conditions", "type": "array", "description": "Scheduled and Ready conditions with status (True/False), reason, message and last_transition_at"},
    ]);
    let copied = json!([
        {"name": "sandbox", "type": "string", "description": "Sandbox ID"},
        {"name": "path", "type": "string", "description": "Path in the sandbox"},
        {"name": "bytes", "type": "integer", "description": "Bytes copied"},
    ]);
    let with_target = |extra: Value| {
        let mut args = json!([
                    {"name": "profile", "type": "string", "required": false, "description": "Approved profile. Omit for an offline sandbox matching one or more requirements."},
                    {"name":"--os","type":"string","required":false,"description":"Guest OS (sandboxes support linux)"},
                    {"name":"--arch","type":"string","required":false,"description":"x64 or arm64"},
                    {"name":"--cpus","type":"integer","required":false,"description":"Minimum vCPUs"},
                    {"name":"--memory","type":"string","required":false,"description":"Minimum MiB or size such as 2G"},
                    {"name":"--disk","type":"string","required":false,"description":"Minimum writable disk in MiB or size such as 4G"},
                    {"name":"--capability","type":"string","required":false,"repeatable":true,"description":"Required image feature"},
        ]);
        args.as_array_mut()
            .expect("target arguments")
            .extend_from_slice(extra.as_array().expect("option list"));
        args
    };
    json!({
        "clispec": "0.3",
        "name": "husker-fleet sandbox",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Lease disposable Linux sandboxes from a Husker Fleet API, run commands in them and copy files.",
        "output": {"piped": "json", "tty": "json"},
        "notes": "Every command but exec prints one JSON value on standard output. A failure prints one JSON object {error, status?} on standard error and exits 125. The API URL comes from --api or FLEET_API_URL and the token from the variable named by --token-env (default FLEET_API_TOKEN); schema needs neither. Over HTTP, GET /v1/watch streams this client's sandbox list as Server-Sent Events whenever it changes.",
        "global_args": [
            {"name": "--api", "type": "string", "required": false, "description": "API URL; https, or http on this machine. Defaults to FLEET_API_URL"},
            {"name": "--token-env", "type": "string", "required": false, "default": "FLEET_API_TOKEN", "description": "Environment variable that holds the client's API token"},
        ],
        "commands": [
            {
                "name": "create", "mutating": true, "effects": "remote_write", "cardinality": "single",
                "description": "Lease a sandbox. Repeating a key returns the same sandbox, so a retry never leases a second one.",
                "notes": "With --wait, exits 0 once state is ready and 125 with the sandbox printed when it ended first (read failure).",
                "args": with_target(json!([
                    {"name": "--key", "type": "string", "required": false, "description": "Letters, digits, dash and underscore, at most 64; generated when omitted"},
                    {"name": "--wait", "type": "boolean", "required": false, "description": "Return once the sandbox is ready"},
                    {"name": "--wait-secs", "type": "integer", "required": false, "default": 120, "description": "How long --wait waits before failing with wait_timed_out"},
                ])),
                "output_fields": sandbox,
                "example": {"args": ["create", "agent-box", "--key", "task-1", "--wait"]},
            },
            {"name":"capacity","mutating":false,"effects":"read_only","cardinality":"list","description":"Allowed sandbox profiles and ledger availability estimates.","args":[],"output_fields":[
                {"name":"profile","type":"string"},{"name":"os","type":"string"},{"name":"architecture","type":"string"},
                {"name":"cpus","type":"integer"},{"name":"memory_mib","type":"integer"},{"name":"disk_mib","type":"integer","nullable":true},{"name":"capabilities","type":"array"},
                {"name":"network","type":"string"},{"name":"enforcement","type":"string"},{"name":"destinations","type":"array"},{"name":"packages","type":"array"},{"name":"lifetime_secs","type":"integer"},{"name":"renew_secs","type":"integer"},
                {"name":"availability","type":"string","description":"warm, fits or queued"}
            ]},
            {"name": "ls", "mutating": false, "effects": "read_only", "cardinality": "list", "description": "The client's queued and live sandboxes.", "args": [], "output_fields": sandbox},
            {"name": "show", "mutating": false, "effects": "read_only", "cardinality": "single", "description": "One sandbox, also after it ended.", "args": [id], "output_fields": sandbox},
            {"name":"explain","mutating":false,"effects":"read_only","cardinality":"single","description":"Effective networking and packet drops since readiness; unavailable counts are null.","args":[id],"output_fields":[{"name":"enforcement","type":"string"},{"name":"denied_packets","type":"integer"},{"name":"observed_at","type":"string"},{"name":"baseline_at","type":"string"},{"name":"rules","type":"array"}]},
            {"name":"fetch","mutating":true,"effects":"remote_write","cardinality":"single","description":"Copy an approved package into the guest.","args":[id,{"name":"package","type":"string","required":true},{"name":"path","type":"string","required":true}],"output_fields":[{"name":"package","type":"string"},{"name":"path","type":"string"},{"name":"bytes_written","type":"integer"},{"name":"sha256","type":"string"}]},
            {"name":"clone","mutating":true,"effects":"remote_write","cardinality":"single","description":"Clone an approved Git bundle into a new guest directory.","args":[id,{"name":"package","type":"string","required":true},{"name":"path","type":"string","required":true}],"output_fields":[{"name":"package","type":"string"},{"name":"path","type":"string"},{"name":"sha256","type":"string"}]},
            {"name": "renew", "mutating": true, "effects": "remote_write", "cardinality": "single", "description": "Say the sandbox is still in use. A profile with a renewal window ends a sandbox that is not renewed within it; expires_at shows the deadline. Never extends the profile lifetime.", "args": [id], "output_fields": sandbox},
            {"name": "rm", "mutating": true, "effects": "remote_write", "cardinality": "single", "description": "Release the sandbox; its guest and everything in it is destroyed. Safe to repeat.", "args": [id], "output_fields": sandbox},
            {
                "name": "exec", "mutating": true, "effects": "remote_write", "cardinality": "stream",
                "description": "Run a command in the sandbox as its unprivileged user. Standard output and standard error of the command are written to the same streams here as they are produced.",
                "notes": "The exit code is the command's own. 124: the command ended without an exit code (timed out or cancelled). 125: Husker Fleet could not start or follow it. 130: interrupted, and the command was cancelled. When the host kept less output than the command wrote, the last line on standard error is {\"warning\": \"output_truncated\"}. No shell is implied: use -- /bin/sh -c '...' for shell syntax.",
                "args": [
                    id,
                    {"name": "--cwd", "type": "string", "required": false, "description": "Absolute working directory in the sandbox"},
                    {"name": "--env", "type": "string", "required": false, "description": "NAME=VALUE, repeatable; set for this command only"},
                    {"name": "--timeout-secs", "type": "integer", "required": false, "description": "The command is stopped after this long; at most the profile lifetime, and without it 600 or the profile lifetime when that is shorter"},
                    {"name": "--key", "type": "string", "required": false, "description": "Repeating a key with the same command follows the command it already started and replays its output"},
                    {"name": "command", "type": "string[]", "required": true, "description": "After --: an absolute program path and its arguments"},
                ],
                "example": {"args": ["exec", "SANDBOX_ID", "--", "/bin/sh", "-c", "echo hello"]},
            },
            {
                "name": "cp", "mutating": true, "effects": "remote_write", "cardinality": "single",
                "description": "Copy a file (or directory contents with --recursive) to or from a sandbox. Exactly one of the two sides is SANDBOX_ID:/absolute/path; the other is a local path.",
                "notes": "A file copied in is owned by the sandbox user and keeps its permission bits. A file copied out gets the permissions of any new local file and appears only once it is complete; one that is written to in the sandbox while it is copied fails with remote_file_changed. With --recursive, directory contents are synced into the target directory (.git, .env, .env.* and ._* are excluded on upload; downloads are strictly validated for path traversal, symlinks and size limits).",
                "args": [
                    {"name": "--recursive", "type": "boolean", "required": false, "description": "Recursively sync directory contents via validated tar streaming"},
                    {"name": "from", "type": "string", "required": true, "description": "Source"},
                    {"name": "to", "type": "string", "required": true, "description": "Destination path"},
                ],
                "output_fields": copied,
            },
            {
                "name": "run", "mutating": true, "effects": "remote_write", "cardinality": "stream",
                "description": "Create an ephemeral sandbox, optionally sync a local directory, execute a command streaming output, pull artifacts, and destroy the sandbox on exit.",
                "notes": "Handles SIGINT (exit 130), SIGTERM (exit 143), and SIGHUP (exit 129): cancels any running guest command and destroys the sandbox unless --keep is passed.",
                "args": with_target(json!([
                    {"name":"--transfer-delay-ms","type":"integer","required":false,"description":"Milliseconds to wait before each upload or download chunk (default 0)"},
                    {"name":"--push","type":"string","required":false,"repeatable":true,"description":"Upload LOCAL:/absolute/guest/path before execution"},
                    {"name": "--sync", "type": "string", "required": false, "description": "Local directory to sync into the sandbox before running"},
                    {"name": "--dest", "type": "string", "required": false, "default": "/tmp/workspace", "description": "Destination path in the sandbox for --sync"},
                    {"name": "--pull", "type": "string", "required": false, "description": "Copy a remote file back after the command finishes, as /remote/path:local/path (repeatable)"},
                    {"name": "--cwd", "type": "string", "required": false, "description": "Absolute working directory in the sandbox"},
                    {"name": "--env", "type": "string", "required": false, "description": "NAME=VALUE, repeatable"},
                    {"name": "--timeout-secs", "type": "integer", "required": false, "description": "Stop the command after this many seconds"},
                    {"name": "--wait-secs", "type": "integer", "required": false, "default": 120, "description": "How long to wait for the sandbox to become ready"},
                    {"name": "--keep", "type": "boolean", "required": false, "description": "Keep the sandbox running instead of destroying it on exit"},
                    {"name": "command", "type": "string[]", "required": true, "description": "After --: an absolute program path and its arguments"},
                ])),
                "example": {"args": ["run", "agent-box", "--sync", ".", "--", "/bin/sh", "-c", "ls -la"]},
            },
            {
                "name": "shell", "mutating": true, "effects": "remote_write", "cardinality": "stream",
                "description": "Line-oriented interactive command runner in a ready sandbox (non-PTY; tracks bare `cd` across lines and returns the last exit status).",
                "args": [
                    id,
                    {"name": "--cwd", "type": "string", "required": false, "default": "/", "description": "Initial working directory in the sandbox"},
                ],
            },
            {"name": "schema", "mutating": false, "effects": "read_only", "cardinality": "single", "description": "Print this description.", "args": []},
        ],
        "errors": [
            {"kind": "unauthorized", "exit_code": 125, "retryable": false, "message": "The token is not one of the API's clients", "hint": "Check --token-env"},
            {"kind": "profile_not_allowed", "exit_code": 125, "retryable": false, "message": "Not a sandbox profile this client may lease"},
            {"kind":"no_matching_profile","exit_code":125,"retryable":false,"message":"No approved offline profile matches the requirements","hint":"Inspect sandbox capacity"},
            {"kind": "quota_exceeded", "exit_code": 125, "retryable": true, "message": "The client reached its sandbox, CPU or memory quota", "hint": "rm one, or wait for one to end"},
            {"kind": "key_conflict", "exit_code": 125, "retryable": false, "message": "The key belongs to a sandbox of another profile"},
            {"kind": "not_found", "exit_code": 125, "retryable": false, "message": "No such sandbox of this client, command or file"},
            {"kind":"package_not_allowed","exit_code":125,"retryable":false,"message":"No current grant for this package"},
            {"kind":"package_digest_mismatch","exit_code":125,"retryable":false,"message":"Package content did not match the pinned digest"},
            {"kind":"package_unavailable","exit_code":125,"retryable":true,"message":"The package source was unavailable or exceeded its limit"},
            {"kind": "sandbox_not_ready", "exit_code": 125, "retryable": true, "message": "The sandbox is not ready yet, or is ending", "hint": "show the sandbox; create --wait waits for ready"},
            {"kind": "invalid_request", "exit_code": 125, "retryable": false, "message": "The API rejected an argument, such as a relative path or a timeout beyond the profile lifetime"},
            {"kind": "conflict", "exit_code": 125, "retryable": false, "message": "The exec key was used for a different command"},
            {"kind": "guest_refused", "exit_code": 125, "retryable": false, "message": "The sandbox could not do it: no such file, a directory, a missing parent directory"},
            {"kind": "path_not_allowed", "exit_code": 125, "retryable": false, "message": "The host's file policy excludes this path"},
            {"kind": "too_large", "exit_code": 125, "retryable": false, "message": "The host's size policy excludes this transfer"},
            {"kind": "host_unavailable", "exit_code": 125, "retryable": true, "message": "The sandbox's host did not answer"},
            {"kind": "unavailable", "exit_code": 125, "retryable": true, "message": "The API is busy or cannot reach its state"},
            {"kind": "unreachable", "exit_code": 125, "retryable": true, "message": "No answer from the API URL"},
            {"kind": "unexpected_response", "exit_code": 125, "retryable": false, "message": "Something other than the Husker Fleet API answered", "hint": "Check --api and the proxy in front of it"},
            {"kind": "wait_timed_out", "exit_code": 125, "retryable": true, "message": "The sandbox was not ready within --wait-secs; it stays leased"},
            {"kind": "one_side_must_be_a_sandbox_path", "exit_code": 125, "retryable": false, "message": "cp needs exactly one SANDBOX_ID:/absolute/path"},
            {"kind": "local_file_unreadable", "exit_code": 125, "retryable": false, "message": "cp could not read the local source"},
            {"kind": "local_file_unwritable", "exit_code": 125, "retryable": false, "message": "cp could not write the local destination"},
            {"kind": "remote_file_changed", "exit_code": 125, "retryable": true, "message": "The file in the sandbox was written to while cp read it; nothing was copied"},
            {"kind": "unsafe_archive_entry", "exit_code": 125, "retryable": false, "message": "The downloaded directory archive contained an unsafe path, symlink, hardlink, device node, or exceeded entry limits"},
            {"kind": "api_url_missing", "exit_code": 125, "retryable": false, "message": "Neither --api nor FLEET_API_URL names the API"},
            {"kind": "api_url_invalid", "exit_code": 125, "retryable": false, "message": "The API URL is not https, or http on this machine, or carries credentials or a query"},
            {"kind": "token_missing", "exit_code": 125, "retryable": false, "message": "The variable named by --token-env holds no token"},
            {"kind": "output_closed", "exit_code": 125, "retryable": false, "message": "Standard output or standard error was closed"},
            {"kind": "usage", "exit_code": 2, "retryable": false, "message": "Invalid arguments"},
        ],
    })
}

const MAX_DIR_EXTRACT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_DIR_EXTRACT_ENTRIES: usize = 4096;

/// Recognize a bare `cd <dir>` line without shell operators so `cd x && ls`
/// runs intact in `/bin/sh -c` instead of being mis-parsed as a `cd` target.
fn bare_cd_target(cmd: &str) -> Option<&str> {
    let target = cmd.strip_prefix("cd ")?.trim();
    if target.is_empty()
        || target.contains("&&")
        || target.contains("||")
        || target.contains(';')
        || target.contains('|')
        || target.contains('`')
        || target.contains("$(")
        || target.contains('\n')
    {
        return None;
    }
    Some(target)
}

fn parse_tar_octal(field: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(field)
        .ok()?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn verify_tar_checksum(header: &[u8; 512]) -> bool {
    let Some(expected) = parse_tar_octal(&header[148..156]) else {
        return false;
    };
    let mut unsigned_sum = 0u64;
    for (i, &b) in header.iter().enumerate() {
        unsigned_sum += if (148..156).contains(&i) {
            u64::from(b' ')
        } else {
            u64::from(b)
        };
    }
    unsigned_sum == expected
}

fn tar_cstr(field: &[u8]) -> Option<&str> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).ok()
}

fn validate_tar_rel_path(raw: &str) -> Result<Option<std::path::PathBuf>, Failure> {
    if raw.len() > 4096 || raw.contains('\0') || raw.contains('\\') {
        return Err(Failure::local("unsafe_archive_entry"));
    }
    let trimmed = raw.trim_start_matches("./");
    if trimmed.is_empty() || trimmed == "." {
        return Ok(None);
    }
    if raw.starts_with('/') {
        return Err(Failure::local("unsafe_archive_entry"));
    }
    let mut clean = std::path::PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            std::path::Component::Normal(part) => clean.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(Failure::local("unsafe_archive_entry"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

/// Parse POSIX.1-2001 PAX extended header records (`<len> <key>=<value>\n`),
/// extracting `path` and `size` overrides and rejecting malformed records.
fn parse_pax_header(data: &[u8]) -> Result<(Option<String>, Option<u64>), Failure> {
    let mut path = None;
    let mut size = None;
    let mut pos = 0usize;
    while pos < data.len() {
        let rest = &data[pos..];
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            return Err(Failure::local("unsafe_archive_entry"));
        };
        let len_str =
            std::str::from_utf8(&rest[..sp]).map_err(|_| Failure::local("unsafe_archive_entry"))?;
        let rec_len: usize = len_str
            .parse()
            .map_err(|_| Failure::local("unsafe_archive_entry"))?;
        if rec_len < sp + 2 || rec_len > rest.len() || rest[rec_len - 1] != b'\n' {
            return Err(Failure::local("unsafe_archive_entry"));
        }
        let kv = &rest[sp + 1..rec_len - 1];
        let Some(eq) = kv.iter().position(|&b| b == b'=') else {
            return Err(Failure::local("unsafe_archive_entry"));
        };
        let key = &kv[..eq];
        let val = &kv[eq + 1..];
        if key == b"path" {
            if val.len() > 4096 {
                return Err(Failure::local("unsafe_archive_entry"));
            }
            let s = std::str::from_utf8(val).map_err(|_| Failure::local("unsafe_archive_entry"))?;
            path = Some(s.to_owned());
        } else if key == b"size" {
            let s = std::str::from_utf8(val).map_err(|_| Failure::local("unsafe_archive_entry"))?;
            let n: u64 = s
                .parse()
                .map_err(|_| Failure::local("unsafe_archive_entry"))?;
            size = Some(n);
        }
        pos += rec_len;
    }
    Ok((path, size))
}

/// Validate and extract an uncompressed POSIX/ustar/PAX tar byte stream into `dest`
/// without invoking external `tar`. Rejects absolute paths, `..`, symlinks (both
/// in the archive and already present in `dest`), hardlinks, device nodes, invalid
/// checksums, >4096 entries, and >128 MiB total. Extracts into a private sibling
/// temp directory first and writes files atomically via temp file + rename.
pub fn extract_tar_bytes_safely(tar_bytes: &[u8], dest: &Path) -> Result<u64, Failure> {
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent).map_err(|_| Failure::local("local_file_unwritable"))?;
    let stage =
        tempfile::tempdir_in(parent).map_err(|_| Failure::local("local_file_unwritable"))?;

    let mut offset = 0usize;
    let mut entries = 0usize;
    let mut total_bytes = 0u64;
    let mut pending_long_name: Option<String> = None;
    let mut pending_pax_path: Option<String> = None;
    let mut pending_pax_size: Option<u64> = None;
    let mut global_pax_path: Option<String> = None;
    let mut global_pax_size: Option<u64> = None;
    let mut staged_modes: std::collections::HashMap<std::path::PathBuf, u32> =
        std::collections::HashMap::new();

    while offset + 512 <= tar_bytes.len() {
        let header: &[u8; 512] = tar_bytes[offset..offset + 512]
            .try_into()
            .map_err(|_| Failure::local("unsafe_archive_entry"))?;
        offset += 512;

        if header.iter().all(|&b| b == 0) {
            break;
        }
        if !verify_tar_checksum(header) {
            return Err(Failure::local("unsafe_archive_entry"));
        }
        let typeflag = header[156];
        let header_size = parse_tar_octal(&header[124..136])
            .ok_or_else(|| Failure::local("unsafe_archive_entry"))?;
        let is_meta_header = matches!(typeflag, b'L' | b'x' | b'g');
        let size = if is_meta_header {
            header_size
        } else {
            pending_pax_size
                .take()
                .or(global_pax_size)
                .unwrap_or(header_size)
        };
        if size > MAX_DIR_EXTRACT_BYTES {
            return Err(Failure::local("too_large"));
        }
        let padded = size
            .checked_add(511)
            .map(|v| (v / 512) * 512)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| Failure::local("too_large"))?;
        let size_usize = usize::try_from(size).map_err(|_| Failure::local("too_large"))?;
        if offset
            .checked_add(padded)
            .is_none_or(|end| end > tar_bytes.len())
        {
            return Err(Failure::local("unsafe_archive_entry"));
        }
        let payload = &tar_bytes[offset..offset + size_usize];
        offset += padded;

        // GNU LongName extension
        if typeflag == b'L' {
            if size_usize > 4096 {
                return Err(Failure::local("unsafe_archive_entry"));
            }
            let name = tar_cstr(payload).ok_or_else(|| Failure::local("unsafe_archive_entry"))?;
            pending_long_name = Some(name.to_owned());
            continue;
        }
        // PAX extended headers (per-entry 'x' and global 'g'): apply `path` and `size`.
        if typeflag == b'x' || typeflag == b'g' {
            if size_usize > 65_536 {
                return Err(Failure::local("unsafe_archive_entry"));
            }
            let (pax_path, pax_size) = parse_pax_header(payload)?;
            if typeflag == b'x' {
                if pax_path.is_some() {
                    pending_pax_path = pax_path;
                }
                if pax_size.is_some() {
                    pending_pax_size = pax_size;
                }
            } else {
                if pax_path.is_some() {
                    global_pax_path = pax_path;
                }
                if pax_size.is_some() {
                    global_pax_size = pax_size;
                }
            }
            continue;
        }

        entries += 1;
        if entries > MAX_DIR_EXTRACT_ENTRIES {
            return Err(Failure::local("unsafe_archive_entry"));
        }

        let raw_name = if let Some(pax) = pending_pax_path.take() {
            let _ = pending_long_name.take();
            pax
        } else if let Some(long) = pending_long_name.take() {
            long
        } else if let Some(global) = &global_pax_path {
            global.clone()
        } else {
            let name =
                tar_cstr(&header[0..100]).ok_or_else(|| Failure::local("unsafe_archive_entry"))?;
            let prefix = tar_cstr(&header[345..500])
                .ok_or_else(|| Failure::local("unsafe_archive_entry"))?;
            if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            }
        };

        let rel = validate_tar_rel_path(&raw_name)?;
        match typeflag {
            b'5' => {
                if let Some(rel_path) = rel {
                    std::fs::create_dir_all(stage.path().join(rel_path))
                        .map_err(|_| Failure::local("local_file_unwritable"))?;
                }
            }
            0 | b'0' => {
                let Some(rel_path) = rel else {
                    return Err(Failure::local("unsafe_archive_entry"));
                };
                total_bytes = total_bytes
                    .checked_add(size)
                    .ok_or_else(|| Failure::local("too_large"))?;
                if total_bytes > MAX_DIR_EXTRACT_BYTES {
                    return Err(Failure::local("too_large"));
                }
                let out_path = stage.path().join(rel_path);
                if let Some(p) = out_path.parent() {
                    std::fs::create_dir_all(p)
                        .map_err(|_| Failure::local("local_file_unwritable"))?;
                }
                let mut file = std::fs::File::create(&out_path)
                    .map_err(|_| Failure::local("local_file_unwritable"))?;
                file.write_all(payload)
                    .map_err(|_| Failure::local("local_file_unwritable"))?;
                if let Some(mode) = parse_tar_octal(&header[100..108]) {
                    // Strip setuid/setgid/sticky bits; keep staged file readable
                    // until copied into place so write-only/0000 files still copy cleanly.
                    let safe_mode = (mode as u32) & 0o0777;
                    staged_modes.insert(out_path.clone(), safe_mode);
                }
            }
            // Reject symlinks ('2'), hardlinks ('1'), char/block/fifo ('3','4','6'), and any unknown type.
            _ => return Err(Failure::local("unsafe_archive_entry")),
        }
    }

    match std::fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(Failure::local("unsafe_archive_entry"));
            }
            if !meta.is_dir() {
                return Err(Failure::local("local_file_unwritable"));
            }
            verify_dest_has_no_symlinks(stage.path(), dest)?;
            copy_dir_contents(stage.path(), dest, &staged_modes)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Create `dest` with standard umask permissions (not tempdir's 0700)
            // and populate atomically; remove on failure so no partial dir leaks.
            std::fs::create_dir(dest).map_err(|_| Failure::local("local_file_unwritable"))?;
            if let Err(err) = copy_dir_contents(stage.path(), dest, &staged_modes) {
                let _ = std::fs::remove_dir_all(dest);
                return Err(err);
            }
        }
        Err(_) => return Err(Failure::local("local_file_unwritable")),
    }
    Ok(total_bytes)
}

/// Pre-flight check ensuring no existing path in `dst` that the extracted tree
/// will touch is a symlink (directory or file), aborting cleanly before any write.
fn verify_dest_has_no_symlinks(src: &Path, dst: &Path) -> Result<(), Failure> {
    let entries = std::fs::read_dir(src).map_err(|_| Failure::local("local_file_unwritable"))?;
    for entry in entries {
        let entry = entry.map_err(|_| Failure::local("local_file_unwritable"))?;
        let target = dst.join(entry.file_name());
        match std::fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(Failure::local("unsafe_archive_entry"));
                }
                let ty = entry
                    .file_type()
                    .map_err(|_| Failure::local("local_file_unwritable"))?;
                if ty.is_dir() {
                    if !meta.is_dir() {
                        return Err(Failure::local("local_file_unwritable"));
                    }
                    verify_dest_has_no_symlinks(&entry.path(), &target)?;
                } else if ty.is_file() && !meta.is_file() {
                    return Err(Failure::local("local_file_unwritable"));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Failure::local("local_file_unwritable")),
        }
    }
    Ok(())
}

fn copy_dir_contents(
    src: &Path,
    dst: &Path,
    staged_modes: &std::collections::HashMap<std::path::PathBuf, u32>,
) -> Result<(), Failure> {
    let entries = std::fs::read_dir(src).map_err(|_| Failure::local("local_file_unwritable"))?;
    for entry in entries {
        let entry = entry.map_err(|_| Failure::local("local_file_unwritable"))?;
        let target = dst.join(entry.file_name());
        let ty = entry
            .file_type()
            .map_err(|_| Failure::local("local_file_unwritable"))?;
        match std::fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Failure::local("unsafe_archive_entry"));
            }
            Ok(meta) if ty.is_dir() && !meta.is_dir() => {
                return Err(Failure::local("local_file_unwritable"));
            }
            Ok(meta) if ty.is_file() && !meta.is_file() => {
                return Err(Failure::local("local_file_unwritable"));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if ty.is_dir() {
                    std::fs::create_dir(&target)
                        .map_err(|_| Failure::local("local_file_unwritable"))?;
                }
            }
            Err(_) => return Err(Failure::local("local_file_unwritable")),
        }
        if ty.is_dir() {
            copy_dir_contents(&entry.path(), &target, staged_modes)?;
        } else if ty.is_file() {
            // Write via a private temp file in `dst` and atomically rename into
            // place so even a concurrent symlink swap cannot redirect writes.
            let src_path = entry.path();
            let mut src_file = std::fs::File::open(&src_path)
                .map_err(|_| Failure::local("local_file_unwritable"))?;
            let mut tmp = tempfile::NamedTempFile::new_in(dst)
                .map_err(|_| Failure::local("local_file_unwritable"))?;
            std::io::copy(&mut src_file, tmp.as_file_mut())
                .map_err(|_| Failure::local("local_file_unwritable"))?;
            let final_mode = staged_modes.get(&src_path).copied().unwrap_or(0o644);
            let _ = tmp
                .as_file()
                .set_permissions(std::fs::Permissions::from_mode(final_mode));
            tmp.as_file()
                .flush()
                .map_err(|_| Failure::local("local_file_unwritable"))?;
            tmp.persist(&target)
                .map_err(|_| Failure::local("local_file_unwritable"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tar_entry(name: &str, typeflag: u8, data: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = typeflag;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let csum: u64 = header.iter().map(|&b| u64::from(b)).sum();
        let csum_str = format!("{csum:06o}\0 ");
        header[148..156].copy_from_slice(csum_str.as_bytes());
        let mut out = header.to_vec();
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
        out
    }

    #[test]
    fn safe_tar_extractor_blocks_traversal_absolute_and_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Traversal attempt
        let mut bad_dotdot = make_tar_entry("../escape.txt", b'0', b"pwn");
        bad_dotdot.extend(std::iter::repeat_n(0u8, 1024));
        assert_eq!(
            extract_tar_bytes_safely(&bad_dotdot, &dir.path().join("out1"))
                .expect_err("must reject traversal")
                .code,
            "unsafe_archive_entry"
        );

        // Absolute path
        let mut bad_abs = make_tar_entry("/etc/passwd", b'0', b"pwn");
        bad_abs.extend(std::iter::repeat_n(0u8, 1024));
        assert_eq!(
            extract_tar_bytes_safely(&bad_abs, &dir.path().join("out2"))
                .expect_err("must reject absolute path")
                .code,
            "unsafe_archive_entry"
        );

        // Symlink
        let mut bad_sym = make_tar_entry("link", b'2', b"");
        bad_sym.extend(std::iter::repeat_n(0u8, 1024));
        assert_eq!(
            extract_tar_bytes_safely(&bad_sym, &dir.path().join("out3"))
                .expect_err("must reject symlink")
                .code,
            "unsafe_archive_entry"
        );

        // Legitimate archive extracts cleanly
        let mut good = make_tar_entry("sub/hello.txt", b'0', b"world");
        good.extend(std::iter::repeat_n(0u8, 1024));
        let target = dir.path().join("good");
        let bytes = extract_tar_bytes_safely(&good, &target).expect("valid tar");
        assert_eq!(bytes, 5);
        assert_eq!(
            std::fs::read_to_string(target.join("sub/hello.txt")).expect("read"),
            "world"
        );
    }

    #[test]
    fn safe_tar_extractor_blocks_existing_symlinks_in_destination() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).expect("outside dir");
        let outside_file = outside.join("rc");
        std::fs::write(&outside_file, b"original").expect("write outside");

        let dest = dir.path().join("dest");
        std::fs::create_dir_all(&dest).expect("dest dir");
        std::os::unix::fs::symlink(&outside, dest.join("link")).expect("dir symlink");
        std::os::unix::fs::symlink(&outside_file, dest.join("flink")).expect("file symlink");

        // Directory symlink escape must be refused before any write.
        let mut dir_attack = make_tar_entry("link/planted", b'0', b"evil");
        dir_attack.extend(std::iter::repeat_n(0u8, 1024));
        assert_eq!(
            extract_tar_bytes_safely(&dir_attack, &dest)
                .expect_err("must reject existing dir symlink in dest")
                .code,
            "unsafe_archive_entry"
        );
        assert!(!outside.join("planted").exists());

        // File symlink overwrite must be refused before any write.
        let mut file_attack = make_tar_entry("flink", b'0', b"overwritten");
        file_attack.extend(std::iter::repeat_n(0u8, 1024));
        assert_eq!(
            extract_tar_bytes_safely(&file_attack, &dest)
                .expect_err("must reject existing file symlink in dest")
                .code,
            "unsafe_archive_entry"
        );
        assert_eq!(
            std::fs::read_to_string(&outside_file).expect("read"),
            "original"
        );

        // Symlink as destination itself must be refused.
        let dest_link = dir.path().join("dest-link");
        std::os::unix::fs::symlink(&outside, &dest_link).expect("dest symlink");
        let mut normal = make_tar_entry("hello.txt", b'0', b"hi");
        normal.extend(std::iter::repeat_n(0u8, 1024));
        assert_eq!(
            extract_tar_bytes_safely(&normal, &dest_link)
                .expect_err("must reject symlink destination")
                .code,
            "unsafe_archive_entry"
        );
        assert!(!outside.join("hello.txt").exists());
    }

    #[test]
    fn safe_tar_extractor_honors_pax_long_path_and_blocks_pax_traversal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let make_pax = |key: &str, val: &str| -> Vec<u8> {
            let body = format!(" {key}={val}\n");
            let mut len = body.len() + 1;
            loop {
                let s = format!("{len}{body}");
                if s.len() == len {
                    return s.into_bytes();
                }
                len = s.len();
            }
        };

        // 120-character path in PAX extended header with truncated ustar name.
        let long_name = format!("nested/{}.txt", "a".repeat(109));
        assert_eq!(long_name.len(), 120);
        let pax_payload = make_pax("path", &long_name);
        let mut archive = make_tar_entry("PaxHeader/long", b'x', &pax_payload);
        archive.extend(make_tar_entry(&long_name[..98], b'0', b"pax-content"));
        archive.extend(std::iter::repeat_n(0u8, 1024));

        let out = dir.path().join("pax-out");
        let bytes = extract_tar_bytes_safely(&archive, &out).expect("extract pax");
        assert_eq!(bytes, 11);
        assert!(out.join(&long_name).is_file());
        assert!(!out.join(&long_name[..98]).exists());
        assert_eq!(
            std::fs::read_to_string(out.join(&long_name)).expect("read"),
            "pax-content"
        );

        // PAX path traversal must be rejected.
        let bad_pax = make_pax("path", "../pwned.txt");
        let mut bad_archive = make_tar_entry("PaxHeader/bad", b'x', &bad_pax);
        bad_archive.extend(make_tar_entry("innocent.txt", b'0', b"evil"));
        bad_archive.extend(std::iter::repeat_n(0u8, 1024));
        assert_eq!(
            extract_tar_bytes_safely(&bad_archive, &dir.path().join("pax-bad"))
                .expect_err("must reject PAX traversal")
                .code,
            "unsafe_archive_entry"
        );
    }

    #[test]
    fn safe_tar_extractor_preserves_umask_dest_and_handles_write_only_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut archive = make_tar_entry("secret.bin", b'0', b"payload");
        // Set entry mode to 0o0200 (write-only, no owner read bit) and recompute checksum.
        archive[100..108].copy_from_slice(b"0000200\0");
        archive[148..156].copy_from_slice(b"        ");
        let csum: u64 = archive[..512].iter().map(|&b| u64::from(b)).sum();
        let csum_str = format!("{csum:06o}\0 ");
        archive[148..156].copy_from_slice(csum_str.as_bytes());
        archive.extend(std::iter::repeat_n(0u8, 1024));

        let dest = dir.path().join("fresh-dest");
        let bytes = extract_tar_bytes_safely(&archive, &dest).expect("extract write-only entry");
        assert_eq!(bytes, 7);
        let file_mode = std::fs::metadata(dest.join("secret.bin"))
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o200);
        // Fresh dest dir is created with normal umask (not tempfile's 0700 unless umask is 0077).
        assert!(dest.is_dir());
    }

    #[test]
    fn bare_cd_target_ignores_compound_commands() {
        assert_eq!(bare_cd_target("cd /tmp"), Some("/tmp"));
        assert_eq!(bare_cd_target("cd /tmp && ls"), None);
        assert_eq!(bare_cd_target("cd /tmp; pwd"), None);
        assert_eq!(bare_cd_target("cd /tmp || echo fail"), None);
        assert_eq!(bare_cd_target("echo cd /tmp"), None);
    }
}
