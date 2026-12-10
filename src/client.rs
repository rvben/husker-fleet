//! The `sandbox` commands: a client of the Husker Fleet API that leases a sandbox,
//! runs commands in it with their output as it is produced, and copies files.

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
        profile: String,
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
    /// List the client's queued and live sandboxes.
    Ls,
    /// Print one sandbox.
    Show { id: String },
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
    /// Copy one file to or from a sandbox. Exactly one side is ID:/absolute/path.
    Cp { from: String, to: String },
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
}

impl Failure {
    fn local(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            status: None,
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

    async fn create(
        &self,
        profile: &str,
        key: Option<String>,
        wait: Option<Duration>,
    ) -> Result<(Value, i32), Failure> {
        let key = key.unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
        let mut sandbox = self
            .call(
                Method::POST,
                "/v1/sandboxes",
                Some(json!({"profile": profile, "key": key})),
            )
            .await?;
        let Some(wait) = wait else {
            return Ok((sandbox, 0));
        };
        let id = sandbox["id"].as_str().unwrap_or_default().to_owned();
        let settled = async {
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
                    .await?;
            }
        };
        // The wait ends on time even while a request is still unanswered.
        tokio::time::timeout(wait, settled)
            .await
            .unwrap_or_else(|_| Err(Failure::local("wait_timed_out")))
    }

    /// Follow one output stream to its closing line. Returns the command's
    /// exit code once it ended and all of its output was written.
    async fn follow(
        &self,
        path: &str,
        cursor: &mut u64,
        out: &mut (dyn Write + Send),
        err: &mut (dyn Write + Send),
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
                    });
                }
                if let Some(state) = line["state"].as_str() {
                    *cursor = line["next_cursor"].as_u64().unwrap_or(*cursor);
                    if state == "running" || line["has_more"] == true {
                        return Ok(None);
                    }
                    if line["output_truncated"] == true {
                        // The host kept less output than the command wrote.
                        let _ = writeln!(err, "{}", json!({"warning": "output_truncated"}));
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
                let target: &mut (dyn Write + Send) =
                    if line["stream"] == "stderr" { err } else { out };
                target
                    .write_all(&data)
                    .and_then(|()| target.flush())
                    .map_err(|_| Failure::local("output_closed"))?;
                *cursor = line["sequence"].as_u64().unwrap_or(*cursor);
            }
        }
    }

    async fn exec(
        &self,
        id: &str,
        request: Value,
        out: &mut (dyn Write + Send),
        err: &mut (dyn Write + Send),
    ) -> Result<i32, Failure> {
        let started = self
            .call(
                Method::POST,
                &format!("/v1/sandboxes/{id}/exec"),
                Some(request),
            )
            .await?;
        let exec = started["id"]
            .as_str()
            .ok_or_else(|| Failure::local("unexpected_response"))?;
        let path = format!("/v1/sandboxes/{id}/exec/{exec}");
        let followed = async {
            let mut cursor = 0;
            let mut misses = 0;
            loop {
                match self.follow(&path, &mut cursor, out, err).await {
                    Ok(Some(code)) => return Ok(code),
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
            _ = tokio::signal::ctrl_c() => {
                self.call(Method::POST, &format!("{path}/cancel"), None).await?;
                Ok(INTERRUPTED)
            }
        }
    }

    async fn upload(&self, local: &Path, id: &str, path: &str) -> Result<Value, Failure> {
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

    async fn download(&self, id: &str, path: &str, local: &Path) -> Result<Value, Failure> {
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

    async fn act(
        &self,
        action: Action,
        out: &mut (dyn Write + Send),
        err: &mut (dyn Write + Send),
    ) -> Result<i32, Failure> {
        let (printed, code) = match action {
            Action::Schema => (schema(), 0),
            Action::Create {
                profile,
                key,
                wait,
                wait_secs,
            } => {
                self.create(&profile, key, wait.then(|| Duration::from_secs(wait_secs)))
                    .await?
            }
            Action::Ls => (self.call(Method::GET, "/v1/sandboxes", None).await?, 0),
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
                return self.exec(&id, request, out, err).await;
            }
            Action::Cp { from, to } => (
                match (remote(&from), remote(&to)) {
                    (None, Some((id, path))) => self.upload(Path::new(&from), id, path).await?,
                    (Some((id, path)), None) => self.download(id, path, Path::new(&to)).await?,
                    _ => return Err(Failure::local("one_side_must_be_a_sandbox_path")),
                },
                0,
            ),
        };
        writeln!(out, "{printed}").map_err(|_| Failure::local("output_closed"))?;
        Ok(code)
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
        match self.act(action, out, err).await {
            Ok(code) => code,
            Err(failure) => {
                let mut report = json!({"error": failure.code});
                if let Some(status) = failure.status {
                    report["status"] = status.into();
                }
                let _ = writeln!(err, "{report}");
                FLEET_FAILURE
            }
        }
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
        {"name": "outcome", "type": "string", "description": "Once ending: released, expired, sandbox_vm_stopped, sandbox_vm_replaced or failed"},
        {"name": "failure", "type": "string", "description": "With outcome failed: create_rejected, image_check_failed, boot_timed_out or provisioning_failed"},
        {"name": "created_at", "type": "integer", "description": "Unix seconds"},
        {"name": "expires_at", "type": "integer", "description": "Unix seconds at which it ends unless renewed or released; known once placed on a host"},
    ]);
    let copied = json!([
        {"name": "sandbox", "type": "string", "description": "Sandbox ID"},
        {"name": "path", "type": "string", "description": "Path in the sandbox"},
        {"name": "bytes", "type": "integer", "description": "Bytes copied"},
    ]);
    json!({
        "clispec": "0.3",
        "name": "husker-fleet sandbox",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Lease disposable Linux sandboxes from a Husker Fleet API, run commands in them and copy files.",
        "output": {"piped": "json", "tty": "json"},
        "notes": "Every command but exec prints one JSON value on standard output. A failure prints one JSON object {error, status?} on standard error and exits 125. The API URL comes from --api or FLEET_API_URL and the token from the variable named by --token-env (default FLEET_API_TOKEN); schema needs neither.",
        "global_args": [
            {"name": "--api", "type": "string", "required": false, "description": "API URL; https, or http on this machine. Defaults to FLEET_API_URL"},
            {"name": "--token-env", "type": "string", "required": false, "default": "FLEET_API_TOKEN", "description": "Environment variable that holds the client's API token"},
        ],
        "commands": [
            {
                "name": "create", "mutating": true, "effects": "remote_write", "cardinality": "single",
                "description": "Lease a sandbox. Repeating a key returns the same sandbox, so a retry never leases a second one.",
                "notes": "With --wait, exits 0 once state is ready and 125 with the sandbox printed when it ended first (read failure).",
                "args": [
                    {"name": "profile", "type": "string", "required": true, "description": "A sandbox profile this client may lease"},
                    {"name": "--key", "type": "string", "required": false, "description": "Letters, digits, dash and underscore, at most 64; generated when omitted"},
                    {"name": "--wait", "type": "boolean", "required": false, "description": "Return once the sandbox is ready"},
                    {"name": "--wait-secs", "type": "integer", "required": false, "default": 120, "description": "How long --wait waits before failing with wait_timed_out"},
                ],
                "output_fields": sandbox,
                "example": {"args": ["create", "agent-box", "--key", "task-1", "--wait"]},
            },
            {"name": "ls", "mutating": false, "effects": "read_only", "cardinality": "list", "description": "The client's queued and live sandboxes.", "args": [], "output_fields": sandbox},
            {"name": "show", "mutating": false, "effects": "read_only", "cardinality": "single", "description": "One sandbox, also after it ended.", "args": [id], "output_fields": sandbox},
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
                "description": "Copy one file to or from a sandbox. Exactly one of the two sides is SANDBOX_ID:/absolute/path; the other is a local path.",
                "notes": "A file copied in is owned by the sandbox user and keeps its permission bits. A file copied out gets the permissions of any new local file and appears only once it is complete; one that is written to in the sandbox while it is copied fails with remote_file_changed. Directories are not copied; send an archive and unpack it with exec.",
                "args": [
                    {"name": "from", "type": "string", "required": true, "description": "Source"},
                    {"name": "to", "type": "string", "required": true, "description": "Destination file path, not a directory"},
                ],
                "output_fields": copied,
            },
            {"name": "schema", "mutating": false, "effects": "read_only", "cardinality": "single", "description": "Print this description.", "args": []},
        ],
        "errors": [
            {"kind": "unauthorized", "exit_code": 125, "retryable": false, "message": "The token is not one of the API's clients", "hint": "Check --token-env"},
            {"kind": "profile_not_allowed", "exit_code": 125, "retryable": false, "message": "Not a sandbox profile this client may lease"},
            {"kind": "quota_exceeded", "exit_code": 125, "retryable": true, "message": "The client holds its maximum of sandboxes", "hint": "rm one, or wait for one to end"},
            {"kind": "key_conflict", "exit_code": 125, "retryable": false, "message": "The key belongs to a sandbox of another profile"},
            {"kind": "not_found", "exit_code": 125, "retryable": false, "message": "No such sandbox of this client, command or file"},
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
            {"kind": "api_url_missing", "exit_code": 125, "retryable": false, "message": "Neither --api nor FLEET_API_URL names the API"},
            {"kind": "api_url_invalid", "exit_code": 125, "retryable": false, "message": "The API URL is not https, or http on this machine, or carries credentials or a query"},
            {"kind": "token_missing", "exit_code": 125, "retryable": false, "message": "The variable named by --token-env holds no token"},
            {"kind": "output_closed", "exit_code": 125, "retryable": false, "message": "Standard output or standard error was closed"},
            {"kind": "usage", "exit_code": 2, "retryable": false, "message": "Invalid arguments"},
        ],
    })
}
