//! Commands and files in a leased guest, for the controller's direct jobs and
//! for the API client that leased a sandbox.
//!
//! No caller sees the host's credential or a Husker response body. Every
//! outcome is reduced to a typed result, a failure kind or a bounded refusal.

use crate::{
    ports::{FailureKind, HttpBackend, RemoteFailure, Session},
    store::{Lease, LogEvent},
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};

/// Why a sandbox call produced no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The guest, command or file does not exist.
    Missing,
    /// The host's file policy does not allow this path.
    Forbidden,
    /// The host's size policy does not allow this transfer.
    TooLarge,
    /// The request conflicts with an earlier one, such as a reused command key.
    Conflict,
    /// The host rejected the request as malformed.
    Invalid,
    /// The guest could not do it: no such file, a directory, a symlink in the
    /// path. The host and the guest are healthy.
    Guest,
    /// The host could not be reached or did not give a usable answer.
    Unavailable,
}

#[derive(Debug, Serialize)]
pub struct ExecPage {
    #[serde(flatten)]
    pub exec: Session,
    pub output_truncated: bool,
    pub events: Vec<LogEvent>,
    pub next_cursor: u64,
    pub has_more: bool,
}

pub struct ExecRequest {
    pub key: String,
    pub command: Vec<String>,
    pub working_dir: Option<String>,
    pub env: BTreeMap<String, String>,
    pub timeout_secs: u32,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct FileContent {
    /// Base64-encoded bytes.
    pub data: String,
    pub size: u64,
    /// The whole file's size, which tells a reader whether to read on.
    pub total_size: u64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct FileWritten {
    pub bytes_written: u64,
}

pub struct FileWrite {
    pub path: String,
    /// Base64-encoded bytes.
    pub data: String,
    pub mode: Option<u32>,
    pub append: bool,
}

/// Why a guest call produced no result, before either caller interprets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallError {
    /// The request never left this process.
    NotSent,
    /// The host answered with this non-success status.
    Status(StatusCode),
    /// The host reached the guest, and the guest's agent could not do it.
    Guest,
    /// The request may have been applied; no usable answer came back.
    Ambiguous,
    /// The host answered successfully with something other than the contract.
    Invalid,
}

impl From<CallError> for Refusal {
    fn from(error: CallError) -> Self {
        match error {
            CallError::Status(StatusCode::NOT_FOUND) => Refusal::Missing,
            CallError::Status(StatusCode::FORBIDDEN) => Refusal::Forbidden,
            CallError::Status(StatusCode::PAYLOAD_TOO_LARGE) => Refusal::TooLarge,
            CallError::Status(StatusCode::CONFLICT) => Refusal::Conflict,
            CallError::Status(StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY) => {
                Refusal::Invalid
            }
            CallError::Guest => Refusal::Guest,
            _ => Refusal::Unavailable,
        }
    }
}

impl From<CallError> for anyhow::Error {
    fn from(error: CallError) -> Self {
        match error {
            CallError::NotSent => RemoteFailure(FailureKind::NotSent).into(),
            // A timeout, throttle or conflict does not say whether an earlier
            // attempt was applied.
            CallError::Status(status)
                if status.is_client_error()
                    && status != StatusCode::REQUEST_TIMEOUT
                    && status != StatusCode::TOO_MANY_REQUESTS
                    && status != StatusCode::CONFLICT =>
            {
                RemoteFailure(FailureKind::Rejected).into()
            }
            // A command the agent could not start may still have left a session.
            CallError::Status(_) | CallError::Guest | CallError::Ambiguous => {
                RemoteFailure(FailureKind::Ambiguous).into()
            }
            CallError::Invalid => anyhow::anyhow!("invalid guest command response"),
        }
    }
}

/// The ID becomes a URL path segment, so only a canonical UUID is one.
pub(crate) fn exec_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.hyphenated().to_string() == id)
}

const PUBLISH_PACKAGE: &str = r#"trap 'rm -f -- "$1"' EXIT
sum=$(sha256sum < "$1")
test "${sum%% *}" = "$3"
if [ "$0" = clone ]; then
    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL=file
    git bundle list-heads "$1" HEAD | grep -q ' HEAD$'
    work=$(mktemp -d -- "$1.XXXXXXXX")
    trap 'rm -f -- "$1"; rm -rf -- "$work"' EXIT
    git clone --quiet --template= -- "$1" "$work/repo"
    git -C "$work/repo" rev-parse --verify 'HEAD^{commit}' >/dev/null
    git -C "$work/repo" remote remove origin
    mv -nT -- "$work/repo" "$2"
    test ! -e "$work/repo"
else
    mv -fT -- "$1" "$2"
fi"#;

/// Commands and files in a leased guest. A direct job and an API client's
/// sandbox both run their commands through `guest_exec` and read the output
/// through `guest_exec_page`.
impl HttpBackend {
    async fn guest_call<T: DeserializeOwned>(
        &self,
        lease: &Lease,
        method: Method,
        suffix: &str,
        body: Option<Value>,
    ) -> Result<T, CallError> {
        let host = lease.host.as_ref().ok_or(CallError::NotSent)?;
        let token = (self.secret_source)(&host.token_env).map_err(|_| CallError::NotSent)?;
        let mut request = self
            .client
            .request(
                method,
                format!(
                    "{}/v1/vms/{}{suffix}",
                    host.url.trim_end_matches('/'),
                    lease.name
                ),
            )
            .timeout(Duration::from_secs(30))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        // Never propagate response bodies, request URLs, headers or credentials.
        let response = request.send().await.map_err(|error| {
            if error.is_connect() || error.is_builder() {
                CallError::NotSent
            } else {
                CallError::Ambiguous
            }
        })?;
        let status = response.status();
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            // Only the failure's kind is read; its message stays on the host.
            #[derive(Deserialize)]
            struct Kind {
                kind: String,
            }
            let small = response.content_length().is_some_and(|len| len <= 4096);
            if small
                && let Ok(body) = response.json::<Kind>().await
                && body.kind == "agent_error"
            {
                return Err(CallError::Guest);
            }
            return Err(CallError::Status(status));
        }
        if !status.is_success() {
            return Err(CallError::Status(status));
        }
        response.json().await.map_err(|_| CallError::Invalid)
    }

    /// Start a command as the profile's unprivileged user. Repeating a key
    /// returns the command it already started.
    ///
    /// The request's environment is set after the switch to that user, so it
    /// never reaches a process running as root.
    pub(crate) async fn guest_exec(
        &self,
        lease: &Lease,
        request: &ExecRequest,
    ) -> Result<Session, CallError> {
        let mut args = vec![
            "-u".to_owned(),
            lease.profile.runner_user.clone(),
            "--".to_owned(),
        ];
        if !request.env.is_empty() {
            args.push("/usr/bin/env".to_owned());
            args.extend(
                request
                    .env
                    .iter()
                    .map(|(name, value)| format!("{name}={value}")),
            );
        }
        args.extend(request.command.iter().cloned());
        let mut body = json!({
            "idempotency_key": request.key,
            "command": "/usr/sbin/runuser",
            "args": args,
            "connect_timeout_secs": 5,
            "timeout_secs": request.timeout_secs,
        });
        if let Some(directory) = &request.working_dir {
            body["working_dir"] = json!(directory);
        }
        let exec: Session = self
            .guest_call(lease, Method::POST, "/session-submissions", Some(body))
            .await?;
        if !exec_id(&exec.id) {
            return Err(CallError::Invalid);
        }
        Ok(exec)
    }

    /// Read a command's state and the output events after `cursor`.
    pub(crate) async fn guest_exec_page(
        &self,
        lease: &Lease,
        id: &str,
        cursor: u64,
    ) -> Result<ExecPage, CallError> {
        #[derive(Deserialize)]
        struct RemoteSession {
            #[serde(flatten)]
            exec: Session,
            output_truncated: bool,
        }
        #[derive(Deserialize)]
        struct Remote {
            session: RemoteSession,
            events: Vec<LogEvent>,
            next_cursor: u64,
            has_more: bool,
        }
        const MAX_ENCODED_BYTES: usize = 2 * 1024 * 1024;
        if !exec_id(id) {
            return Err(CallError::Status(StatusCode::NOT_FOUND));
        }
        let page: Remote = self
            .guest_call(
                lease,
                Method::GET,
                &format!("/sessions/{id}/events?after={cursor}"),
                None,
            )
            .await?;
        let mut last = cursor;
        let mut encoded = 0usize;
        for event in &page.events {
            encoded = encoded.saturating_add(event.data.len());
            if last.checked_add(1) != Some(event.sequence)
                || !matches!(event.stream.as_str(), "stdout" | "stderr")
            {
                return Err(CallError::Invalid);
            }
            last = event.sequence;
        }
        if page.session.exec.id != id
            || page.next_cursor != last
            || (page.has_more && page.events.is_empty())
            || encoded > MAX_ENCODED_BYTES
        {
            return Err(CallError::Invalid);
        }
        Ok(ExecPage {
            exec: page.session.exec,
            output_truncated: page.session.output_truncated,
            events: page.events,
            next_cursor: page.next_cursor,
            has_more: page.has_more,
        })
    }

    async fn sandbox_call<T: DeserializeOwned>(
        &self,
        lease: &Lease,
        method: Method,
        suffix: &str,
        body: Option<Value>,
    ) -> Result<T, Refusal> {
        Ok(self.guest_call(lease, method, suffix, body).await?)
    }

    pub async fn sandbox_exec(
        &self,
        lease: &Lease,
        request: &ExecRequest,
    ) -> Result<Session, Refusal> {
        Ok(self.guest_exec(lease, request).await?)
    }

    pub async fn sandbox_exec_page(
        &self,
        lease: &Lease,
        id: &str,
        cursor: u64,
    ) -> Result<ExecPage, Refusal> {
        Ok(self.guest_exec_page(lease, id, cursor).await?)
    }

    pub async fn sandbox_exec_cancel(&self, lease: &Lease, id: &str) -> Result<Session, Refusal> {
        if !exec_id(id) {
            return Err(CallError::Status(StatusCode::NOT_FOUND).into());
        }
        let exec: Session = self
            .sandbox_call(lease, Method::POST, &format!("/sessions/{id}/cancel"), None)
            .await?;
        if exec.id != id {
            return Err(Refusal::Unavailable);
        }
        Ok(exec)
    }

    pub async fn sandbox_read(
        &self,
        lease: &Lease,
        path: &str,
        offset: u64,
        len: u64,
    ) -> Result<FileContent, Refusal> {
        let body = json!({"path": path, "offset": offset, "len": len, "connect_timeout_secs": 5});
        self.sandbox_call(lease, Method::POST, "/files/read", Some(body))
            .await
    }

    /// Only publish a complete file. Run as the assigned user, with all
    /// caller input in positional arguments so paths stay literal.
    pub(crate) async fn publish_package(
        &self,
        lease: &Lease,
        temp: &str,
        dest: &str,
        digest: &str,
        clone: bool,
    ) -> Result<(), Refusal> {
        #[derive(Deserialize)]
        struct Output {
            exit_code: i32,
        }
        self.hand_over_file(lease, temp).await?;
        let action = if clone { "clone" } else { "fetch" };
        let body = json!({
            "command": "/usr/sbin/runuser",
            "args": ["-u", lease.profile.runner_user, "--", "/bin/sh", "-eu", "-c",
                     PUBLISH_PACKAGE, action, temp, dest, digest],
            "connect_timeout_secs": 5, "timeout_secs": 15
        });
        let result: Output = self
            .sandbox_call(lease, Method::POST, "/exec", Some(body))
            .await?;
        if result.exit_code != 0 {
            return Err(Refusal::Guest);
        }
        Ok(())
    }

    /// Write a file and hand it to the profile's unprivileged user, because
    /// the guest agent creates files as root.
    pub async fn sandbox_write(
        &self,
        lease: &Lease,
        write: &FileWrite,
    ) -> Result<FileWritten, Refusal> {
        let written = self.write_chunk(lease, write).await?;
        self.hand_over_file(lease, &write.path).await?;
        Ok(written)
    }

    /// Keep a staged file owned by the agent until all appends finish.
    /// Linux can refuse a reopen after chown in a sticky directory like /tmp.
    pub(crate) async fn write_chunk(
        &self,
        lease: &Lease,
        write: &FileWrite,
    ) -> Result<FileWritten, Refusal> {
        let mut body = json!({
            "path": write.path,
            "data": write.data,
            "append": write.append,
            "connect_timeout_secs": 5,
        });
        if let Some(mode) = write.mode {
            body["mode"] = json!(mode);
        }
        self.sandbox_call(lease, Method::POST, "/files/write", Some(body))
            .await
    }

    async fn hand_over_file(&self, lease: &Lease, path: &str) -> Result<(), Refusal> {
        #[derive(Deserialize)]
        struct Output {
            exit_code: i32,
        }
        let user = &lease.profile.runner_user;
        let owner: Output = self
            .sandbox_call(
                lease,
                Method::POST,
                "/exec",
                Some(json!({
                    "command": "/bin/chown",
                    // A link put in the file's place is itself handed over,
                    // never the file it points at.
                    "args": ["-h", format!("{user}:"), "--", path],
                    "connect_timeout_secs": 5,
                    "timeout_secs": 10,
                })),
            )
            .await?;
        if owner.exit_code != 0 {
            return Err(Refusal::Unavailable);
        }
        Ok(())
    }
}

// Exercise the guest script with the same GNU mv semantics as the Linux image.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::PUBLISH_PACKAGE;
    use std::{fs, process::Command};

    #[test]
    fn clone_checks_the_bundle_and_leaves_no_remote() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let git = |args: &[&str]| -> anyhow::Result<Vec<u8>> {
            let output = Command::new("git")
                .current_dir(root)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .output()?;
            anyhow::ensure!(output.status.success(), "{output:?}");
            Ok(output.stdout)
        };
        git(&["init", "--template=", "source"])?;
        fs::write(root.join("source/readme"), "approved")?;
        git(&["-C", "source", "add", "readme"])?;
        git(&[
            "-C",
            "source",
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.org",
            "commit",
            "-m",
            "fixture",
        ])?;
        let bundle = root.join("source.bundle");
        git(&[
            "-C",
            "source",
            "bundle",
            "create",
            "../source.bundle",
            "HEAD",
        ])?;
        let dest = root.join("checkout ' $(false)");
        let staged = root.join(".fleet-test.part");
        let complete = fs::read(&bundle)?;
        let digest = crate::publish::sha256_hex(&complete);
        let clone = |sha: &str| -> anyhow::Result<bool> {
            fs::copy(&bundle, &staged)?;
            let output = Command::new("/bin/sh")
                .current_dir(root)
                .args(["-eu", "-c", PUBLISH_PACKAGE, "clone"])
                .arg(&staged)
                .arg(&dest)
                .arg(sha)
                .output()?;
            assert!(!staged.exists());
            Ok(output.status.success())
        };
        assert!(!clone(&"0".repeat(64))?);
        assert!(!dest.exists());
        git(&[
            "-C",
            "source",
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.org",
            "commit",
            "--allow-empty",
            "-m",
            "next",
        ])?;
        git(&[
            "-C",
            "source",
            "bundle",
            "create",
            "../source.bundle",
            "HEAD~1..HEAD",
        ])?;
        assert!(!clone(&crate::publish::sha256_hex(&fs::read(&bundle)?))?);
        assert!(!dest.exists());
        fs::write(&bundle, complete)?;
        assert!(clone(&digest)?);
        assert_eq!(fs::read_to_string(dest.join("readme"))?, "approved");
        assert!(git(&["-C", "checkout ' $(false)", "remote"])?.is_empty());
        fs::write(dest.join("readme"), "local")?;
        assert!(!clone(&digest)?);
        assert_eq!(fs::read_to_string(dest.join("readme"))?, "local");
        Ok(())
    }
}
