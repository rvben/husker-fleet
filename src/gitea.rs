use crate::{
    config::Profile,
    demand::{Job, Snapshot},
    ports::{FailureKind, HttpBackend, Jit, RemoteFailure, Runner},
    store::Lease,
};
use anyhow::{Context, Result, ensure};
use reqwest::Method;
use serde::{Deserialize, de::DeserializeOwned};
use std::{collections::HashSet, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};

pub(crate) const PREFLIGHT: &str = r#"
test -x /usr/sbin/runuser
test -x /usr/local/bin/gitea-runner
test -r /etc/runner-fleet-gitea.yaml
/usr/sbin/runuser -u "$FLEET_USER" -- test ! -w /usr/local/bin/gitea-runner
/usr/sbin/runuser -u "$FLEET_USER" -- test ! -w /etc/runner-fleet-gitea.yaml
/usr/sbin/runuser -u "$FLEET_USER" -- /usr/bin/docker info >/dev/null
"#;

pub(crate) const RUNNER_COMMAND: &str = r#"
umask 077
work="$(mktemp -d)"
cd "$work"
printf '%s' "$FLEET_GITEA_REGISTRATION" >.runner
unset FLEET_GITEA_REGISTRATION
exec /usr/local/bin/gitea-runner --config /etc/runner-fleet-gitea.yaml daemon
"#;

#[derive(Deserialize)]
struct RunnerList {
    runners: Vec<GiteaRunner>,
    total_count: usize,
}

#[derive(Deserialize)]
struct GiteaRunner {
    #[serde(flatten)]
    runner: Runner,
    status: String,
    busy: bool,
    disabled: bool,
}

#[derive(Deserialize)]
struct JobPage {
    jobs: Vec<QueuedJob>,
    total_count: usize,
}

#[derive(Deserialize)]
struct QueuedJob {
    #[serde(flatten)]
    job: Job,
    status: String,
}

#[derive(Deserialize)]
struct Registration {
    #[serde(flatten)]
    runner: Runner,
    address: String,
    ephemeral: bool,
    labels: Vec<String>,
    token: String,
}

#[derive(Deserialize)]
pub(crate) struct Repository {
    pub private: bool,
    archived: bool,
    has_actions: bool,
}

impl Repository {
    pub(crate) fn actions_ready(&self) -> bool {
        !self.archived && self.has_actions
    }
}

impl HttpBackend {
    pub(crate) async fn gitea_request<T: DeserializeOwned>(
        &self,
        profile: &Profile,
        method: Method,
        suffix: &str,
        missing_ok: bool,
    ) -> Result<Option<T>> {
        let gitea = profile
            .gitea
            .as_ref()
            .context("Gitea configuration missing")?;
        self.request(
            method,
            gitea.api_origin.as_deref().unwrap_or(&gitea.origin),
            &gitea.api_token_env,
            &format!("/api/v1/repos/{}{suffix}", profile.repository),
            None,
            missing_ok,
        )
        .await
    }

    pub(crate) async fn gitea_repository(&self, profile: &Profile) -> Result<Repository> {
        self.gitea_request(profile, Method::GET, "", false)
            .await?
            .context("missing Gitea repository")
    }

    async fn gitea_inventory(&self, profile: &Profile) -> Result<Vec<GiteaRunner>> {
        const PAGE_LIMIT: usize = 50;
        const MAX_PAGES: usize = 20;
        let mut runners = Vec::new();
        let mut ids = HashSet::new();
        let mut total = None;
        for page in 1..=MAX_PAGES {
            let response: RunnerList = self
                .gitea_request(
                    profile,
                    Method::GET,
                    &format!("/actions/runners?page={page}&limit={PAGE_LIMIT}"),
                    false,
                )
                .await?
                .context("empty Gitea runner inventory response")?;
            ensure!(
                response.total_count <= PAGE_LIMIT * MAX_PAGES
                    && *total.get_or_insert(response.total_count) == response.total_count
                    && response.runners.len() <= PAGE_LIMIT,
                "incomplete Gitea runner inventory"
            );
            let empty = response.runners.is_empty();
            for row in response.runners {
                ensure!(
                    row.runner.id > 0 && ids.insert(row.runner.id),
                    "unstable Gitea runner inventory"
                );
                runners.push(row);
            }
            if runners.len() == response.total_count {
                return Ok(runners);
            }
            ensure!(
                !empty && runners.len() < response.total_count,
                "incomplete Gitea runner inventory"
            );
        }
        anyhow::bail!("Gitea runner pagination limit exceeded")
    }

    pub(crate) async fn gitea_runners(&self, profile: &Profile) -> Result<Vec<Runner>> {
        Ok(self
            .gitea_inventory(profile)
            .await?
            .into_iter()
            .map(|row| row.runner)
            .collect())
    }

    pub(crate) async fn gitea_snapshot(&self, profile: &Profile) -> Result<Snapshot> {
        const PAGE_LIMIT: usize = 50;
        const MAX_PAGES: usize = 20;
        let repository = self.gitea_repository(profile).await?;
        ensure!(
            repository.private && repository.actions_ready(),
            "Gitea demand requires an active private repository"
        );
        let mut jobs = Vec::new();
        let mut ids = HashSet::new();
        let mut total = None;
        for page in 1..=MAX_PAGES {
            let response: JobPage = self
                .gitea_request(
                    profile,
                    Method::GET,
                    &format!("/actions/jobs?status=queued&page={page}&limit={PAGE_LIMIT}"),
                    false,
                )
                .await?
                .context("empty Gitea job list response")?;
            ensure!(
                response.total_count <= PAGE_LIMIT * MAX_PAGES
                    && *total.get_or_insert(response.total_count) == response.total_count
                    && response.jobs.len() <= PAGE_LIMIT,
                "incomplete Gitea job observation"
            );
            let empty = response.jobs.is_empty();
            for row in response.jobs {
                ensure!(
                    row.status == "queued" && row.job.id > 0 && ids.insert(row.job.id),
                    "unstable Gitea job observation"
                );
                jobs.push(row.job);
            }
            if jobs.len() == response.total_count {
                let inventory = if jobs.is_empty() {
                    Vec::new()
                } else {
                    self.gitea_inventory(profile).await?
                };
                return Ok(Snapshot {
                    jobs,
                    busy_runner_ids: inventory
                        .iter()
                        .filter(|r| r.busy)
                        .map(|r| r.runner.id)
                        .collect(),
                    idle_runner_ids: inventory
                        .iter()
                        .filter(|r| !r.disabled && !r.busy && r.status == "online")
                        .map(|r| r.runner.id)
                        .collect(),
                });
            }
            ensure!(
                !empty && jobs.len() < response.total_count,
                "incomplete Gitea job page"
            );
        }
        anyhow::bail!("Gitea job pagination limit exceeded");
    }

    pub(crate) async fn gitea_register(&self, lease: &Lease) -> Result<Jit> {
        let profile = &lease.profile;
        let gitea = profile
            .gitea
            .as_ref()
            .context("Gitea configuration missing")?;
        let token = (self.secret_source)(&gitea.registration_token_env)
            .map_err(|_| RemoteFailure(FailureKind::NotSent))?;
        let dir = tempfile::tempdir().map_err(|_| RemoteFailure(FailureKind::NotSent))?;
        let labels: Vec<_> = profile
            .labels
            .iter()
            .map(|label| format!("{label}:docker://{}", gitea.job_image))
            .collect();
        let mut child = Command::new(&gitea.registrar)
            .current_dir(dir.path())
            .env_clear()
            // The registrar resolves its cache from HOME even during registration.
            .env("HOME", dir.path())
            .args([
                "register",
                "--no-interactive",
                "--ephemeral",
                "--instance",
                &gitea.origin,
                "--name",
                &lease.name,
                "--labels",
                &labels.join(","),
                "--token-file",
                "/dev/stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| RemoteFailure(FailureKind::NotSent))?;
        tokio::time::timeout(Duration::from_secs(25), async {
            let mut stdin = child.stdin.take().context("registrar stdin unavailable")?;
            stdin.write_all(token.as_bytes()).await?;
            drop(stdin);
            ensure!(child.wait().await?.success(), "Gitea registrar failed");
            Ok::<_, anyhow::Error>(())
        })
        .await
        .map_err(|_| RemoteFailure(FailureKind::Ambiguous))?
        .map_err(|_| RemoteFailure(FailureKind::Ambiguous))?;
        let path = dir.path().join(".runner");
        ensure!(
            tokio::fs::metadata(&path).await?.len() <= 65536,
            "Gitea registration too large"
        );
        let credential = tokio::fs::read_to_string(path).await?;
        let registration: Registration = serde_json::from_str(&credential)
            .map_err(|_| anyhow::anyhow!("invalid Gitea registration"))?;
        ensure!(
            registration.runner.name == lease.name
                && registration.runner.id > 0
                && registration.address == gitea.origin
                && registration.ephemeral
                && registration.labels == labels
                && !registration.token.is_empty()
                && registration.token != token,
            "Gitea returned an invalid one-job registration"
        );
        // A bootstrap token for another scope can still register successfully.
        // Only hand the credential to a guest once the configured repo owns it.
        let scoped: Runner = self
            .gitea_request(
                profile,
                Method::GET,
                &format!("/actions/runners/{}", registration.runner.id),
                true,
            )
            .await
            .map_err(|error| error.context(RemoteFailure(FailureKind::Ambiguous)))?
            .context("Gitea registration does not belong to the configured repository")?;
        ensure!(
            scoped.id == registration.runner.id && scoped.name == registration.runner.name,
            "Gitea repository registration identity mismatch"
        );
        Ok(Jit {
            runner: registration.runner,
            encoded_jit_config: credential,
        })
    }
}
