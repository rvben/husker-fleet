use crate::config::{Config, Host, Profile};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    path::Path,
    time::Duration,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lease {
    pub id: String,
    pub key: String,
    #[serde(default)]
    pub enqueued_at: i64,
    #[serde(default)]
    pub demand_valid_until: Option<i64>,
    #[serde(default)]
    pub demand_observed_at: Option<i64>,
    #[serde(default)]
    pub reserved_at: Option<i64>,
    #[serde(default)]
    pub failed_at: Option<i64>,
    #[serde(default)]
    pub running_since: Option<i64>,
    #[serde(default)]
    pub phase_changed_at: Option<i64>,
    #[serde(default)]
    pub finished_at: Option<i64>,
    pub name: String,
    pub owner: String,
    pub profile: Profile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_timeout_secs: Option<u32>,
    /// The API client that leased this sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    pub host: Option<Host>,
    pub phase: String,
    pub deadline: Option<i64>,
    pub vm_id: Option<String>,
    pub runner_id: Option<u64>,
    pub session_id: Option<String>,
    pub create_uncertain: bool,
    #[serde(default)]
    pub registration_uncertain: bool,
    pub cancelled: bool,
    pub outcome: Option<String>,
    pub issue: Option<String>,
    /// Why provisioning failed, as a bounded code the lease's owner may see.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    /// A sandbox whose profile asks for renewal ends at this time unless its
    /// client renews it first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_by: Option<i64>,
    /// When an API client claimed this lease from a pre-warmed standby pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_at: Option<i64>,
}

/// Why a sandbox request was refused without changing the ledger.
#[derive(Debug, PartialEq, Eq)]
pub enum SandboxRefusal {
    Quota,
    KeyConflict,
}

impl std::fmt::Display for SandboxRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Quota => "the client already holds its maximum number of sandboxes",
            Self::KeyConflict => "request key already used for a different profile",
        })
    }
}

impl std::error::Error for SandboxRefusal {}

#[derive(Debug, Deserialize, Serialize)]
pub struct LogEvent {
    pub sequence: u64,
    pub stream: String,
    /// Base64-encoded bytes.
    pub data: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct JobResult {
    pub state: String,
    pub exit_code: Option<i32>,
    /// Unknown until Husker's session events have been read.
    pub output_truncated: Option<bool>,
    pub events: Vec<LogEvent>,
}

impl Lease {
    pub fn needs_demand_revalidation(&self, now: i64) -> bool {
        self.key.starts_with("auto:")
            && self.phase == "reserved"
            && !self.cancelled
            && self.reserved_at.is_none_or(|reserved| {
                self.demand_observed_at.is_none_or(|observed| {
                    observed <= reserved || now.saturating_sub(observed) > 30
                })
            })
    }

    pub fn terminal(&self) -> bool {
        self.phase == "finished"
    }

    /// When the lease ends by itself: its hard deadline, or sooner when its
    /// client has to renew it.
    pub fn ends_at(&self) -> Option<i64> {
        match (self.deadline, self.renew_by) {
            (Some(deadline), Some(renew_by)) => Some(deadline.min(renew_by)),
            (deadline, renew_by) => deadline.or(renew_by),
        }
    }

    /// A sandbox that takes commands now: running, not released, not expired.
    pub fn usable(&self, now: i64) -> bool {
        self.phase == "running" && !self.cancelled && self.ends_at().is_some_and(|end| now < end)
    }

    /// Where a sandbox is in its life, as its client and the operator see it.
    pub fn sandbox_state(&self, now: i64) -> &'static str {
        if self.terminal() {
            "ended"
        } else if self.usable(now) {
            "ready"
        } else if self.cancelled
            || self.ends_at().is_some_and(|end| now >= end)
            || self.phase == "cleaning"
        {
            "ending"
        } else if self.phase == "queued" {
            "queued"
        } else {
            "starting"
        }
    }
}

/// Unfinished standalone leases as (ID, phase, cancelled).
pub type Work = Vec<(String, String, bool)>;

pub struct Store {
    pub(crate) conn: Connection,
}

/// Its first condition is the one the `leases_unfinished` index is built on,
/// so the finished leases, which only ever grow in number, are never read.
const STANDALONE_WORK: &str =
    "SELECT id, json_extract(payload,'$.phase'), json_extract(payload,'$.cancelled')
     FROM leases
     WHERE json_extract(payload,'$.phase') != 'finished'
       AND (json_extract(payload,'$.profile.sandbox') OR json_extract(payload,'$.profile.direct'))
     ORDER BY seq";

const UNFINISHED_SANDBOXES: &str = "SELECT id, payload
     FROM leases
     WHERE json_extract(payload,'$.phase') != 'finished'
       AND json_extract(payload,'$.profile.sandbox')
     ORDER BY seq";

impl Store {
    pub fn init(directory: &Path) -> Result<Self> {
        ensure!(
            !directory.join("fleet.sqlite3").exists(),
            "state is already initialized"
        );
        Self::open_internal(directory, true)
    }

    pub fn open(directory: &Path) -> Result<Self> {
        ensure!(
            directory.join("fleet.sqlite3").exists(),
            "state is not initialized; run init explicitly"
        );
        Self::open_internal(directory, false)
    }

    pub fn open_read_only(directory: &Path) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let directory_meta = std::fs::symlink_metadata(directory)?;
        let path = directory.join("fleet.sqlite3");
        let file_meta = std::fs::symlink_metadata(&path)?;
        ensure!(
            directory_meta.is_dir() && directory_meta.permissions().mode() & 0o077 == 0,
            "state directory must be private and not a symlink"
        );
        ensure!(
            file_meta.is_file() && file_meta.permissions().mode() & 0o077 == 0,
            "database must be a private regular file"
        );
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let version: String =
            conn.query_row("SELECT value FROM meta WHERE key='schema'", [], |r| {
                r.get(0)
            })?;
        ensure!(version == "1", "unsupported state schema");
        Ok(Self { conn })
    }

    pub fn consistent_read<T>(&self, read: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        let transaction = self.conn.unchecked_transaction()?;
        let value = read(self)?;
        transaction.commit()?;
        Ok(value)
    }

    fn open_internal(directory: &Path, create: bool) -> Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        if !directory.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(directory)?;
        }
        let meta = std::fs::symlink_metadata(directory)?;
        ensure!(
            meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
            "state directory must be private (0700) and not a symlink"
        );
        let path = directory.join("fleet.sqlite3");
        if path.exists() {
            let meta = std::fs::symlink_metadata(&path)?;
            ensure!(
                meta.is_file() && meta.permissions().mode() & 0o077 == 0,
                "database must be a private regular file"
            );
        } else {
            ensure!(create, "state database is missing");
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
        }
        Self::from_connection(Connection::open(path)?)
    }

    pub fn memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS leases (
                seq INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, request_key TEXT UNIQUE NOT NULL,
                payload TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS drains (host TEXT PRIMARY KEY, drained INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS webhook_deliveries (
                delivery TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, received_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS webhook_hints (
                repository TEXT PRIMARY KEY, generation INTEGER NOT NULL, pending_since INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS leases_unfinished ON leases (seq)
                WHERE json_extract(payload,'$.phase') != 'finished';",
        )?;
        let version: Option<String> = conn
            .query_row("SELECT value FROM meta WHERE key='schema'", [], |r| {
                r.get(0)
            })
            .optional()?;
        ensure!(
            version.as_deref().is_none_or(|v| v == "1"),
            "unsupported state schema"
        );
        conn.execute("INSERT OR IGNORE INTO meta VALUES ('schema','1')", [])?;
        conn.execute(
            "INSERT OR IGNORE INTO meta VALUES ('instance',?1)",
            [uuid::Uuid::new_v4().to_string()],
        )?;
        Ok(Self { conn })
    }

    pub fn controller_lock(directory: &Path) -> Result<File> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(directory.join("controller.lock"))?;
        file.try_lock()
            .context("another controller owns this state directory")?;
        Ok(file)
    }

    /// Create and verify a transactionally consistent snapshot without stopping
    /// the live controller. The destination is a new private directory; an
    /// interrupted copy is never promoted to fleet.sqlite3.
    pub fn backup(&self, directory: &Path) -> Result<()> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        ensure!(
            directory.is_absolute(),
            "backup destination must be absolute"
        );
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .context("backup destination must be a new directory")?;
        let partial = directory.join("snapshot.partial");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&partial)?;
        self.conn.execute(
            "VACUUM INTO ?1",
            [partial.to_str().context("backup path must be UTF-8")?],
        )?;
        let copy =
            Connection::open_with_flags(&partial, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let integrity: String = copy.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        ensure!(integrity == "ok", "backup integrity check failed");
        let identity = |c: &Connection| -> rusqlite::Result<String> {
            c.query_row("SELECT value FROM meta WHERE key='instance'", [], |r| {
                r.get(0)
            })
        };
        ensure!(
            identity(&copy)? == identity(&self.conn)?,
            "backup identity mismatch"
        );
        drop(copy);
        File::open(&partial)?.sync_all()?;
        std::fs::rename(&partial, directory.join("fleet.sqlite3"))?;
        File::open(directory)?.sync_all()?;
        Ok(())
    }

    pub fn enqueue(&mut self, profile: &Profile, key: &str) -> Result<Lease> {
        ensure!(!profile.direct, "use submit for direct job profiles");
        ensure!(!profile.sandbox, "sandboxes are leased through the API");
        ensure!(
            !key.starts_with("warm:"),
            "warm: keys are reserved for warm standby pools"
        );
        self.enqueue_request(profile, key, None, None)
    }

    /// Queue a sandbox for an API client. The key is scoped to the client, so
    /// two clients can use the same key without seeing each other's lease.
    /// When a pre-warmed standby sandbox for this profile is already ready, it
    /// is claimed atomically in the same transaction for sub-100ms readiness.
    pub fn sandbox(
        &mut self,
        profile: &Profile,
        client: &crate::config::ApiClient,
        key: &str,
    ) -> Result<Lease> {
        ensure!(profile.sandbox, "sandbox requires a sandbox profile");
        ensure!(
            crate::config::identifier(key) && key.len() <= 64,
            "sandbox key must be an identifier of at most 64 characters"
        );
        self.claim_or_enqueue_sandbox(profile, client, key, chrono::Utc::now().timestamp())
    }

    /// Queue a pre-warmed standby sandbox owned by the controller until an API
    /// client claims it.
    pub fn enqueue_warm(&mut self, profile: &Profile) -> Result<Lease> {
        ensure!(profile.sandbox, "warm pool requires a sandbox profile");
        let key = format!("warm:{}:{}", profile.id, uuid::Uuid::new_v4().simple());
        self.enqueue_request(profile, &key, None, None)
    }

    /// Minimum remaining lifetime required before an unclaimed warm standby VM
    /// can be handed to a client: half of the profile lifetime (at least 120s).
    /// Leaves generous headroom for boot time while preventing clients from
    /// claiming near-expiry VMs.
    pub fn warm_min_remaining(profile: &Profile) -> i64 {
        let life = i64::from(profile.lifetime_secs);
        (life / 2).max(120).min(life)
    }

    /// Cancel a lease ONLY if it is still an unclaimed warm standby VM.
    /// Prevents preemption or drift cleanup from cancelling a sandbox that an
    /// API client just claimed concurrently.
    pub fn cancel_unclaimed_warm(&mut self, id: &str) -> Result<bool> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<String> = tx
            .query_row("SELECT payload FROM leases WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        let Some(old) = old else {
            return Ok(false);
        };
        let mut lease: Lease = serde_json::from_str(&old)?;
        if lease.terminal()
            || lease.cancelled
            || lease.client.is_some()
            || !lease.key.starts_with("warm:")
        {
            return Ok(false);
        }
        lease.cancelled = true;
        tx.execute(
            "UPDATE leases SET payload=?1 WHERE id=?2",
            params![serde_json::to_string(&lease)?, id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    fn claim_or_enqueue_sandbox(
        &mut self,
        profile: &Profile,
        client: &crate::config::ApiClient,
        key: &str,
        now: i64,
    ) -> Result<Lease> {
        let scoped_key = format!("api:{}:{key}", client.id);
        let min_remaining = Self::warm_min_remaining(profile);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(old) = tx
            .query_row(
                "SELECT payload FROM leases WHERE request_key=?1",
                [&scoped_key],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            let lease: Lease = serde_json::from_str(&old)?;
            if lease.profile.id != profile.id || lease.client.as_deref() != Some(&client.id) {
                return Err(SandboxRefusal::KeyConflict.into());
            }
            return Ok(lease);
        }

        // Enforce client quota across unfinished sandboxes using the partial
        // `leases_unfinished` index so claims stay O(active) even with a large
        // ledger of finished leases.
        let mut held = 0u32;
        let mut warm_candidate: Option<(String, Lease)> = None;
        {
            let mut stmt = tx.prepare(UNFINISHED_SANDBOXES)?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (id, payload) = row?;
                let lease: Lease = serde_json::from_str(&payload)?;
                if lease.client.as_deref() == Some(&client.id) {
                    held += 1;
                } else if warm_candidate.is_none()
                    && lease.client.is_none()
                    && lease.key.starts_with("warm:")
                    && lease.profile.guest_spec_matches(profile)
                    && lease.usable(now)
                    && lease
                        .deadline
                        .is_some_and(|d| d >= now.saturating_add(min_remaining))
                    && let Some(host) = &lease.host
                {
                    let drained: bool = tx
                        .query_row(
                            "SELECT drained FROM drains WHERE host=?1",
                            [&host.id],
                            |r| r.get(0),
                        )
                        .optional()?
                        .unwrap_or(false);
                    if !drained && !Self::circuit_open_on(&tx, &host.id, now)? {
                        warm_candidate = Some((id, lease));
                    }
                }
            }
        }
        if held >= client.max_sandboxes {
            return Err(SandboxRefusal::Quota.into());
        }

        if let Some((id, mut lease)) = warm_candidate {
            // Preserve original `enqueued_at` and `running_since` so boot
            // telemetry stays accurate; record client acquisition in `claimed_at`,
            // and adopt any updated non-guest profile metadata (`renew_secs`, `priority`).
            lease.key = scoped_key.clone();
            lease.client = Some(client.id.clone());
            lease.profile = profile.clone();
            lease.claimed_at = Some(now);
            lease.renew_by = profile.renew_secs.map(|window| now + i64::from(window));
            tx.execute(
                "UPDATE leases SET request_key=?1, payload=?2 WHERE id=?3",
                params![scoped_key, serde_json::to_string(&lease)?, id],
            )?;
            tx.commit()?;
            return Ok(lease);
        }
        drop(tx);

        self.enqueue_request(
            profile,
            &scoped_key,
            None,
            Some((client.id.as_str(), client.max_sandboxes)),
        )
    }

    pub fn lease(&self, id: &str) -> Result<Option<Lease>> {
        let payload: Option<String> = self
            .conn
            .query_row("SELECT payload FROM leases WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        payload.map(|p| Ok(serde_json::from_str(&p)?)).transpose()
    }

    pub fn submit(&mut self, profile: &Profile, key: &str, command: &[String]) -> Result<Lease> {
        ensure!(profile.direct, "submit requires a direct job profile");
        ensure!(
            !key.starts_with("auto:") && !key.starts_with("warm:"),
            "auto: and warm: keys are reserved"
        );
        ensure!(
            command
                .first()
                .is_some_and(|program| program.starts_with('/'))
                && command.len() <= 128
                && command.iter().all(|arg| !arg.contains('\0'))
                && command.iter().map(|arg| arg.len()).sum::<usize>() <= 16_384,
            "direct command requires an absolute guest executable and at most 128 arguments totaling 16 KiB"
        );
        self.enqueue_request(profile, key, Some(command), None)
    }

    fn enqueue_request(
        &mut self,
        profile: &Profile,
        key: &str,
        command: Option<&[String]>,
        client: Option<(&str, u32)>,
    ) -> Result<Lease> {
        ensure!(
            !key.is_empty() && key.len() <= 128 && !key.chars().any(char::is_control),
            "request key must contain 1-128 printable characters"
        );
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<String> = tx
            .query_row(
                "SELECT payload FROM leases WHERE request_key=?1",
                [key],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(old) = old {
            let lease: Lease = serde_json::from_str(&old)?;
            if let Some((id, _)) = client {
                // The lease keeps the profile as it was when the client asked,
                // so a retry matches on the profile's name alone.
                if lease.profile.id != profile.id || lease.client.as_deref() != Some(id) {
                    return Err(SandboxRefusal::KeyConflict.into());
                }
                return Ok(lease);
            }
            ensure!(
                &lease.profile == profile
                    && lease.command.as_deref() == command
                    && lease.client.as_deref() == client.map(|(id, _)| id),
                "request key already used for a different profile or command"
            );
            return Ok(lease);
        }
        if let Some((id, limit)) = client {
            let mut stmt = tx.prepare("SELECT payload FROM leases")?;
            let mut held = 0u32;
            for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
                let lease: Lease = serde_json::from_str(&row?)?;
                if !lease.terminal() && lease.client.as_deref() == Some(id) {
                    held += 1;
                }
            }
            if held >= limit {
                return Err(SandboxRefusal::Quota.into());
            }
        }
        let instance: String =
            tx.query_row("SELECT value FROM meta WHERE key='instance'", [], |r| {
                r.get(0)
            })?;
        let id = uuid::Uuid::new_v4().to_string();
        let lease = Lease {
            name: format!("rf-{}", uuid::Uuid::parse_str(&id)?.simple()),
            owner: format!("runner-fleet/{instance}/{id}"),
            id,
            key: key.into(),
            enqueued_at: chrono::Utc::now().timestamp(),
            demand_valid_until: None,
            demand_observed_at: None,
            reserved_at: None,
            failed_at: None,
            running_since: None,
            phase_changed_at: Some(chrono::Utc::now().timestamp()),
            finished_at: None,
            profile: profile.clone(),
            command: command.map(<[String]>::to_vec),
            command_timeout_secs: None,
            client: client.map(|(id, _)| id.into()),
            host: None,
            phase: "queued".into(),
            deadline: None,
            vm_id: None,
            runner_id: None,
            session_id: None,
            create_uncertain: false,
            registration_uncertain: false,
            cancelled: false,
            outcome: None,
            issue: None,
            failure: None,
            renew_by: None,
            claimed_at: None,
        };
        tx.execute(
            "INSERT INTO leases(id,request_key,payload) VALUES (?1,?2,?3)",
            params![lease.id, key, serde_json::to_string(&lease)?],
        )?;
        tx.commit()?;
        Ok(lease)
    }

    /// The unfinished sandboxes and direct jobs, read without decoding every
    /// lease: the controller looks at this several times a second.
    pub fn standalone_work(&self) -> Result<Work> {
        let mut stmt = self.conn.prepare_cached(STANDALONE_WORK)?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn all(&self) -> Result<Vec<Lease>> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM leases ORDER BY seq")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }

    pub fn observation(&self, key: &str, value: &serde_json::Value) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value.to_string()],
        )?;
        Ok(())
    }

    pub fn observation_value(&self, key: &str) -> Result<Option<serde_json::Value>> {
        let value: Option<String> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
            .optional()?;
        value.map(|v| Ok(serde_json::from_str(&v)?)).transpose()
    }

    pub fn observations(&self) -> Result<serde_json::Value> {
        self.observations_with_prefix("discovery:")
    }

    pub fn observations_with_prefix(&self, prefix: &str) -> Result<serde_json::Value> {
        let mut stmt = self
            .conn
            .prepare("SELECT key,value FROM meta WHERE substr(key,1,length(?1))=?1 ORDER BY key")?;
        let rows = stmt.query_map([prefix], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut result = serde_json::Map::new();
        for row in rows {
            let (key, value) = row?;
            result.insert(key, serde_json::from_str(&value)?);
        }
        Ok(serde_json::Value::Object(result))
    }

    pub fn save(&self, lease: &Lease) -> Result<()> {
        self.save_at(lease, chrono::Utc::now().timestamp())
    }

    pub fn save_at(&self, lease: &Lease, now: i64) -> Result<()> {
        self.save_transition(lease, now, None, None)
    }

    pub fn job_result(&self, id: &str) -> Result<Option<JobResult>> {
        self.observation_value(&format!("job-result:{id}"))?
            .map(|value| Ok(serde_json::from_value(value)?))
            .transpose()
    }

    pub(crate) fn save_job_result(
        &self,
        lease: &Lease,
        result: &JobResult,
        now: i64,
    ) -> Result<()> {
        self.save_transition(lease, now, Some(result), None)
    }

    pub(crate) fn save_memory_refusal(&self, lease: &Lease, worker: &Host, now: i64) -> Result<()> {
        self.save_transition(lease, now, None, Some(worker))
    }

    fn save_transition(
        &self,
        lease: &Lease,
        now: i64,
        result: Option<&JobResult>,
        memory_refusal: Option<&Host>,
    ) -> Result<()> {
        // Preserve a cancellation or a renewal that another process posted
        // while remote I/O was in progress.
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let old: String =
            tx.query_row("SELECT payload FROM leases WHERE id=?1", [&lease.id], |r| {
                r.get(0)
            })?;
        let mut updated = lease.clone();
        let old: Lease = serde_json::from_str(&old)?;
        // Preserve a concurrent warm-pool claim made while the controller was
        // awaiting remote I/O on the unclaimed warm lease.
        if old.client.is_some() && updated.client.is_none() && updated.key.starts_with("warm:") {
            updated.key = old.key.clone();
            updated.client = old.client.clone();
            updated.profile = old.profile.clone();
            updated.claimed_at = old.claimed_at;
        }
        updated.cancelled |= old.cancelled;
        // A renewal only ever moves the time forward, so the later one stands.
        updated.renew_by = updated.renew_by.max(old.renew_by);
        updated.phase_changed_at = if updated.phase == old.phase {
            old.phase_changed_at
        } else {
            Some(now)
        };
        updated.finished_at = old
            .finished_at
            .or_else(|| (updated.terminal() && !old.terminal()).then_some(now));
        tx.execute(
            "UPDATE leases SET payload=?1 WHERE id=?2",
            params![serde_json::to_string(&updated)?, lease.id],
        )?;
        if let Some(worker) = memory_refusal {
            let pressure = serde_json::json!({
                "origin": worker.url,
                "memory_mib": lease.profile.memory_mib,
                "retry_at": now.saturating_add(60),
            });
            tx.execute(
                "INSERT INTO meta VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![format!("admission:memory:{}", worker.id), pressure.to_string()],
            )?;
        }
        if let Some(result) = result {
            tx.execute(
                "INSERT INTO meta VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![
                    format!("job-result:{}", lease.id),
                    serde_json::to_string(result)?
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn cancel(&mut self, id: &str) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<String> = tx
            .query_row("SELECT payload FROM leases WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        let mut lease: Lease = serde_json::from_str(&old.context("unknown lease")?)?;
        ensure!(!lease.terminal(), "lease already finished");
        lease.cancelled = true;
        tx.execute(
            "UPDATE leases SET payload=?1 WHERE id=?2",
            params![serde_json::to_string(&lease)?, id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Start ending a lease that was cancelled or whose time is up, deciding
    /// on the stored lease so a renewal committed a moment ago is honoured.
    /// Returns the lease when it is now ending.
    pub fn end_if_due(&self, id: &str, now: i64) -> Result<Option<Lease>> {
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let old: String =
            tx.query_row("SELECT payload FROM leases WHERE id=?1", [id], |r| r.get(0))?;
        let mut lease: Lease = serde_json::from_str(&old)?;
        if lease.terminal() || !(lease.cancelled || lease.ends_at().is_some_and(|end| now >= end)) {
            return Ok(None);
        }
        if lease.outcome.is_none() {
            lease.outcome = Some(
                match (lease.cancelled, lease.profile.sandbox) {
                    (true, true) => "released",
                    (true, false) => "cancelled",
                    (false, _) => "expired",
                }
                .into(),
            );
        }
        if lease.phase != "cleaning" {
            lease.phase = "cleaning".into();
            lease.phase_changed_at = Some(chrono::Utc::now().timestamp());
        }
        tx.execute(
            "UPDATE leases SET payload=?1 WHERE id=?2",
            params![serde_json::to_string(&lease)?, id],
        )?;
        tx.commit()?;
        Ok(Some(lease))
    }

    /// Give a running sandbox its full renewal window again. A sandbox that
    /// is not running, or whose profile asks for no renewal, is left as it is.
    pub fn renew(&mut self, id: &str, now: i64) -> Result<Lease> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<String> = tx
            .query_row("SELECT payload FROM leases WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        let mut lease: Lease = serde_json::from_str(&old.context("unknown lease")?)?;
        if let Some(window) = lease.profile.renew_secs
            && lease.phase == "running"
            && !lease.cancelled
            && lease.ends_at().is_some_and(|end| now < end)
        {
            lease.renew_by = Some(now + i64::from(window));
            tx.execute(
                "UPDATE leases SET payload=?1 WHERE id=?2",
                params![serde_json::to_string(&lease)?, id],
            )?;
        }
        tx.commit()?;
        Ok(lease)
    }

    pub fn drain(&self, host: &str, drained: bool) -> Result<()> {
        self.conn.execute("INSERT INTO drains VALUES (?1,?2) ON CONFLICT(host) DO UPDATE SET drained=excluded.drained", params![host, drained])?;
        Ok(())
    }

    pub fn drained(&self, host: &str) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT drained FROM drains WHERE host=?1", [host], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or(false))
    }

    pub fn clear_host_circuit(&self, host: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM meta WHERE key=?1",
            params![format!("health:circuit:{host}")],
        )?;
        Ok(())
    }

    /// Record a consecutive provisioning failure for `host`. After 3 consecutive
    /// failures, opens a temporary circuit breaker with exponential backoff
    /// (30s -> 60s -> 120s -> 240s, capped at 300s). Returns whether the circuit
    /// is now open.
    pub fn record_host_failure(&self, host: &str, now: i64) -> Result<bool> {
        let key = format!("health:circuit:{host}");
        let prev = self.observation_value(&key)?;
        let failures = prev
            .as_ref()
            .and_then(|v| v["failures"].as_u64())
            .unwrap_or(0)
            .saturating_add(1);
        let open_until = if failures >= 3 {
            let shift = (failures - 3).min(4) as u32;
            let backoff = (30i64.saturating_mul(1i64 << shift)).min(300);
            Some(now.saturating_add(backoff))
        } else {
            None
        };
        self.observation(
            &key,
            &serde_json::json!({
                "failures": failures,
                "open_until": open_until,
                "updated_at": now,
            }),
        )?;
        Ok(open_until.is_some())
    }

    pub fn host_circuit_open(&self, host: &str, now: i64) -> Result<bool> {
        Self::circuit_open_on(&self.conn, host, now)
    }

    pub fn host_circuit_failures(&self, host: &str) -> Result<u64> {
        let key = format!("health:circuit:{host}");
        Ok(self
            .observation_value(&key)?
            .and_then(|v| v["failures"].as_u64())
            .unwrap_or(0))
    }

    pub(crate) fn queue_owner_key(lease: &Lease) -> &str {
        if lease.key.starts_with("warm:") && lease.client.is_none() {
            return "__warm_pool__";
        }
        lease
            .client
            .as_deref()
            .filter(|c| !c.is_empty())
            .or_else(|| {
                (!lease.profile.repository.is_empty()).then_some(lease.profile.repository.as_str())
            })
            .unwrap_or(&lease.profile.id)
    }

    fn circuit_open_on(conn: &Connection, host: &str, now: i64) -> Result<bool> {
        let open_until: Option<i64> = conn
            .query_row(
                "SELECT json_extract(value, '$.open_until') FROM meta WHERE key=?1",
                [format!("health:circuit:{host}")],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        Ok(open_until.is_some_and(|until| now < until))
    }

    pub(crate) fn clear_memory_refusal(&self, host: &Host) -> Result<()> {
        self.conn.execute(
            "DELETE FROM meta WHERE key=?1 AND json_extract(value, '$.origin')=?2",
            params![format!("admission:memory:{}", host.id), host.url],
        )?;
        Ok(())
    }

    pub(crate) fn worker_memory_blocked(
        &self,
        host: &Host,
        memory_mib: u32,
        now: i64,
    ) -> Result<bool> {
        Self::memory_blocked(&self.conn, host, memory_mib, now)
    }

    fn memory_blocked(conn: &Connection, host: &Host, memory_mib: u32, now: i64) -> Result<bool> {
        let pressure: Option<(String, Option<u32>, Option<i64>)> = conn
            .query_row(
                "SELECT json_extract(value, '$.origin'), json_extract(value, '$.memory_mib'),
                        json_extract(value, '$.retry_at') FROM meta WHERE key=?1",
                [format!("admission:memory:{}", host.id)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        Ok(pressure.is_some_and(|(origin, refused_mib, retry_at)| {
            origin == host.url
                && refused_mib.is_some_and(|refused| memory_mib >= refused)
                && retry_at.is_some_and(|retry| now < retry)
        }))
    }

    pub fn admit(&mut self, config: &Config, now: i64) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut leases: Vec<Lease> = {
            let mut stmt = tx.prepare("SELECT payload FROM leases ORDER BY seq")?;
            stmt.query_map([], |r| r.get::<_, String>(0))?
                .map(|r| Ok(serde_json::from_str(&r?)?))
                .collect::<Result<_>>()?
        };
        // Order queued leases dynamically across each placement: real demand
        // ahead of warm pool replenishment, then higher priority first, then
        // live fair-share count per client/repository (updated as slots are
        // awarded in this pass), then FIFO sequence order.
        let mut active_by_owner: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for lease in &leases {
            if !lease.terminal() && lease.phase != "queued" {
                *active_by_owner
                    .entry(Self::queue_owner_key(lease).to_owned())
                    .or_default() += 1;
            }
        }
        let mut remaining: Vec<usize> = (0..leases.len())
            .filter(|&i| leases[i].phase == "queued" && !leases[i].cancelled)
            .collect();
        while !remaining.is_empty() {
            remaining.sort_by_key(|&i| {
                let l = &leases[i];
                let is_warm = l.key.starts_with("warm:");
                let owner_active = active_by_owner
                    .get(Self::queue_owner_key(l))
                    .copied()
                    .unwrap_or(0);
                (
                    is_warm,
                    std::cmp::Reverse(l.profile.priority),
                    owner_active,
                    i,
                )
            });
            let i = remaining.remove(0);
            let mut best: Option<(&Host, (u64, u64))> = None;
            for h in &config.hosts {
                if !leases[i].profile.hosts.contains(&h.id) || !leases[i].profile.compatible_with(h)
                {
                    continue;
                }
                let drained: bool = tx
                    .query_row("SELECT drained FROM drains WHERE host=?1", [&h.id], |r| {
                        r.get(0)
                    })
                    .optional()?
                    .unwrap_or(false);
                if drained
                    || Self::circuit_open_on(&tx, &h.id, now)?
                    || Self::memory_blocked(&tx, h, leases[i].profile.memory_mib, now)?
                {
                    continue;
                }
                let held: Vec<_> = leases
                    .iter()
                    .filter(|l| !l.terminal() && l.host.as_ref().is_some_and(|v| v.id == h.id))
                    .collect();
                let cpu: u64 = held.iter().map(|l| u64::from(l.profile.cpus)).sum();
                let mem: u64 = held.iter().map(|l| u64::from(l.profile.memory_mib)).sum();
                let p = &leases[i].profile;
                if held.len() >= h.slots as usize
                    || cpu + u64::from(p.cpus) > u64::from(h.cpus)
                    || mem + u64::from(p.memory_mib) > u64::from(h.memory_mib)
                    || (p.os == crate::config::GuestOs::Macos
                        && held
                            .iter()
                            .filter(|l| l.profile.os == crate::config::GuestOs::Macos)
                            .count()
                            >= 2)
                {
                    continue;
                }
                // Minimize the dominant projected reservation fraction. Compare
                // exact ratios so differently sized hosts share work in proportion
                // to their budgets. Cleanup and uncertain operations still count.
                let score = [
                    (held.len() as u64 + 1, u64::from(h.slots)),
                    (cpu + u64::from(p.cpus), u64::from(h.cpus)),
                    (mem + u64::from(p.memory_mib), u64::from(h.memory_mib)),
                ]
                .into_iter()
                .max_by(|a, b| reservation_cmp(*a, *b))
                .expect("three resource fractions");
                if best.is_none_or(|(current, current_score)| {
                    reservation_cmp(score, current_score)
                        .then_with(|| h.id.cmp(&current.id))
                        .is_lt()
                }) {
                    best = Some((h, score));
                }
            }
            if let Some((h, _)) = best {
                leases[i].host = Some(h.clone());
                // VM lifetime starts immediately before creation, not while waiting reserved.
                leases[i].deadline = None;
                leases[i].phase = "reserved".into();
                leases[i].phase_changed_at = Some(now);
                leases[i].reserved_at = Some(now);
                leases[i].issue = None;
                *active_by_owner
                    .entry(Self::queue_owner_key(&leases[i]).to_owned())
                    .or_default() += 1;
                tx.execute(
                    "UPDATE leases SET payload=?1 WHERE id=?2",
                    params![serde_json::to_string(&leases[i])?, leases[i].id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn check_host_origins(&self, config: &Config) -> Result<()> {
        for l in self.all()?.iter().filter(|l| !l.terminal()) {
            if let Some(h) = &l.host {
                let origin = reqwest::Url::parse(&h.url)?.origin();
                let Some(current) = config.hosts.iter().find(|v| v.id == h.id) else {
                    bail!("cannot remove or rename a host with outstanding reservations");
                };
                ensure!(
                    reqwest::Url::parse(&current.url)?.origin() == origin,
                    "cannot repoint a host with outstanding reservations"
                );
                ensure!(
                    current.token_env == h.token_env,
                    "cannot rename host credentials with outstanding reservations"
                );
                ensure!(
                    current.backend == h.backend
                        && current.architecture == h.architecture
                        && current.linux_vmm == h.linux_vmm,
                    "cannot change host platform with outstanding reservations"
                );
                for other in config.hosts.iter().filter(|v| v.id != h.id) {
                    ensure!(
                        reqwest::Url::parse(&other.url)?.origin() != origin,
                        "cannot duplicate a reserved daemon under another host ID"
                    );
                }
            }
        }
        Ok(())
    }
}

fn reservation_cmp(a: (u64, u64), b: (u64, u64)) -> std::cmp::Ordering {
    (u128::from(a.0) * u128::from(b.1)).cmp(&(u128::from(b.0) * u128::from(a.1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_idle_poll_reads_only_unfinished_leases() -> Result<()> {
        let store = Store::memory()?;
        let plan: String = store.conn.query_row(
            &format!("EXPLAIN QUERY PLAN {STANDALONE_WORK}"),
            [],
            |row| row.get(3),
        )?;
        assert_eq!(plan, "SCAN leases USING INDEX leases_unfinished");
        let claim_plan: String = store.conn.query_row(
            &format!("EXPLAIN QUERY PLAN {UNFINISHED_SANDBOXES}"),
            [],
            |row| row.get(3),
        )?;
        assert_eq!(claim_plan, "SCAN leases USING INDEX leases_unfinished");
        Ok(())
    }
}
