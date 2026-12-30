pub mod placement;
use crate::config::{Config, Host, Profile};
use placement::{Placement, Requirements};

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    path::Path,
    time::Duration,
};

enum Selection<'a> {
    Named(&'a Profile),
    Matching(&'a Config, Requirements),
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_verified_at: Option<i64>,
    #[serde(default)]
    pub phase_changed_at: Option<i64>,
    #[serde(default)]
    pub finished_at: Option<i64>,
    pub name: String,
    pub owner: String,
    pub profile: Profile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirements: Option<Requirements>,
    #[serde(default, skip_serializing_if = "Placement::is_empty")]
    pub placement: Placement,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<placement::Decision>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub decisions_truncated: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<crate::egress::Observation>,
    pub runner_id: Option<u64>,
    pub session_id: Option<String>,
    pub create_uncertain: bool,
    #[serde(default)]
    pub registration_uncertain: bool,
    pub cancelled: bool,
    pub outcome: Option<String>,
    pub issue: Option<String>,
    /// Why provisioning or the runner failed, as a bounded code the lease's owner may see.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    /// A sandbox whose profile asks for renewal ends at this time unless its
    /// client renews it first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_by: Option<i64>,
    /// When an API client claimed this lease from a pre-warmed standby pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_at: Option<i64>,
    /// Why the controller stopped this lease before its natural end:
    /// `preempted` or `drained`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    /// When this lease first began waiting for image ensure/policy verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_started_at: Option<i64>,
    /// Next scheduled poll or retry for image ensure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_retry_at: Option<i64>,
    /// Number of failed image waits observed for this lease.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub image_retries: u32,
    /// Consecutive image status polls that returned 404.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub image_missing_polls: u8,
    /// The next image request is a status GET while true, ensure POST while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub image_polling: bool,
    /// The next ensure call should send `retry: true`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub image_retry_requested: bool,
    /// When to repeat an image check that ran out of time in the guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_check_retry_at: Option<i64>,
    /// Completed image pull/policy wait duration for this lease, once verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_pull_seconds: Option<u64>,
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}

/// Why a sandbox request was refused without changing the ledger.
#[derive(Debug, PartialEq, Eq)]
pub enum SandboxRefusal {
    Quota,
    KeyConflict,
    NoMatch,
}

impl std::fmt::Display for SandboxRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoMatch => "no matching sandbox profile",
            Self::Quota => "the client has reached its sandbox quota",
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
        self.phase == "running"
            && !self.cancelled
            && self.ends_at().is_some_and(|end| now < end)
            && (self.profile.egress_https.is_none() || self.egress.is_some())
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
    directory: Option<std::path::PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DrainPolicy {
    require_context: Vec<String>,
}

#[derive(Serialize)]
pub struct DrainContext {
    pub owner: String,
    pub reason: String,
}

/// Its first condition is the one the `leases_unfinished` index is built on,
/// so the finished leases, which only ever grow in number, are never read.
const STANDALONE_WORK: &str =
    "SELECT id, json_extract(payload,'$.phase'), json_extract(payload,'$.cancelled')
     FROM leases
     WHERE json_extract(payload,'$.phase') != 'finished'
       AND (json_extract(payload,'$.profile.sandbox') OR json_extract(payload,'$.profile.direct'))
     ORDER BY seq";

const UNFINISHED: &str = "SELECT payload
     FROM leases
     WHERE json_extract(payload,'$.phase') != 'finished'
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
        Ok(Self {
            conn,
            directory: Some(directory.to_owned()),
        })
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
        Self::from_connection(Connection::open(path)?, Some(directory))
    }

    pub fn memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?, None)
    }

    fn from_connection(conn: Connection, directory: Option<&Path>) -> Result<Self> {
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
            CREATE TABLE IF NOT EXISTS overflow_routes (
                job TEXT NOT NULL, run_id INTEGER NOT NULL, attempt INTEGER NOT NULL,
                month TEXT NOT NULL, reason TEXT NOT NULL, reserved_cents INTEGER NOT NULL,
                PRIMARY KEY (job,run_id,attempt));
            CREATE INDEX IF NOT EXISTS overflow_month ON overflow_routes(month);
            CREATE TABLE IF NOT EXISTS audit (
                seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, entry TEXT NOT NULL);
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
        Ok(Self {
            conn,
            directory: directory.map(Path::to_owned),
        })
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

    /// Initialize a new private state directory from a verified backup directory.
    /// Refuses an existing destination, symlinks, corrupt backups and unknown schemas.
    pub fn restore(source: &Path, destination: &Path) -> Result<()> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        ensure!(
            destination.is_absolute(),
            "restore destination must be absolute"
        );
        let source_meta = std::fs::symlink_metadata(source)
            .context("backup directory must exist and not be a symlink")?;
        ensure!(
            source_meta.is_dir() && !source_meta.file_type().is_symlink(),
            "backup directory must be a real directory"
        );
        let backup = source.join("fleet.sqlite3");
        let backup_meta = std::fs::symlink_metadata(&backup).context("backup ledger is missing")?;
        ensure!(
            backup_meta.is_file() && backup_meta.permissions().mode() & 0o077 == 0,
            "backup ledger must be a private regular file"
        );
        let source_conn =
            Connection::open_with_flags(&backup, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let integrity: String =
            source_conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        ensure!(integrity == "ok", "backup integrity check failed");
        let schema: String = source_conn
            .query_row("SELECT value FROM meta WHERE key='schema'", [], |r| {
                r.get(0)
            })
            .context("backup ledger has no schema version")?;
        ensure!(schema == "1", "unsupported backup schema version");
        let instance: String = source_conn
            .query_row("SELECT value FROM meta WHERE key='instance'", [], |r| {
                r.get(0)
            })
            .context("backup ledger has no instance identity")?;
        ensure!(
            !instance.is_empty(),
            "backup ledger has an empty instance identity"
        );
        drop(source_conn);
        ensure!(!destination.exists(), "restore destination must not exist");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(destination)
            .context("create private restore destination")?;
        let partial = destination.join("fleet.sqlite3.partial");
        let result = (|| -> Result<()> {
            let mut src = File::open(&backup)?;
            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&partial)?;
            std::io::copy(&mut src, &mut dst)?;
            dst.sync_all()?;
            drop(dst);
            std::fs::rename(&partial, destination.join("fleet.sqlite3"))?;
            File::open(destination)?.sync_all()?;
            let restored = Store::open_read_only(destination)?;
            let restored_schema: String =
                restored
                    .conn
                    .query_row("SELECT value FROM meta WHERE key='schema'", [], |r| {
                        r.get(0)
                    })?;
            ensure!(restored_schema == "1", "restored schema mismatch");
            let restored_instance: String = restored.conn.query_row(
                "SELECT value FROM meta WHERE key='instance'",
                [],
                |r| r.get(0),
            )?;
            ensure!(restored_instance == instance, "restored instance mismatch");
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&partial);
            let _ = std::fs::remove_file(destination.join("fleet.sqlite3"));
            let _ = std::fs::remove_dir(destination);
        }
        result
    }

    pub fn enqueue(&mut self, profile: &Profile, key: &str) -> Result<Lease> {
        self.enqueue_inner(None, profile, key)
    }

    /// Queue a job while enforcing configured owner limits and claiming a
    /// matching ready warm standby when the owner has capacity.
    pub fn enqueue_with_config(
        &mut self,
        config: &Config,
        profile: &Profile,
        key: &str,
    ) -> Result<Lease> {
        self.enqueue_inner(Some(config), profile, key)
    }

    fn enqueue_inner(
        &mut self,
        config: Option<&Config>,
        profile: &Profile,
        key: &str,
    ) -> Result<Lease> {
        ensure!(!profile.direct, "use submit for direct job profiles");
        Self::check_enqueue_key(profile, key)?;
        self.enqueue_request(config, profile, key, None)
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
        self.sandbox_inner(None, profile, client, key)
    }

    /// Queue or claim a sandbox while honoring configured owner limits.
    pub fn sandbox_with_config(
        &mut self,
        config: &Config,
        profile: &Profile,
        client: &crate::config::ApiClient,
        key: &str,
    ) -> Result<Lease> {
        self.sandbox_inner(Some(config), profile, client, key)
    }

    fn sandbox_inner(
        &mut self,
        config: Option<&Config>,
        profile: &Profile,
        client: &crate::config::ApiClient,
        key: &str,
    ) -> Result<Lease> {
        ensure!(profile.sandbox, "sandbox requires a sandbox profile");
        ensure!(
            crate::config::identifier(key) && key.len() <= 64,
            "sandbox key must be an identifier of at most 64 characters"
        );
        self.claim_or_enqueue_sandbox(
            config,
            Selection::Named(profile),
            client,
            key,
            chrono::Utc::now().timestamp(),
        )
    }

    pub fn sandbox_matching(
        &mut self,
        config: &Config,
        client: &crate::config::ApiClient,
        key: &str,
        mut requirements: Requirements,
    ) -> Result<Lease> {
        ensure!(
            requirements.valid() && crate::config::identifier(key) && key.len() <= 64,
            "invalid sandbox request"
        );
        requirements.capabilities.sort();
        self.claim_or_enqueue_sandbox(
            Some(config),
            Selection::Matching(config, requirements),
            client,
            key,
            chrono::Utc::now().timestamp(),
        )
    }

    /// Queue a pre-warmed standby guest owned by the controller until an API
    /// client or matched job request claims it.
    pub fn enqueue_warm(&mut self, profile: &Profile) -> Result<Lease> {
        let key = format!("warm:{}:{}", profile.id, uuid::Uuid::new_v4().simple());
        self.enqueue_request(None, profile, &key, None)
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
        config: Option<&Config>,
        selection: Selection<'_>,
        client: &crate::config::ApiClient,
        key: &str,
        now: i64,
    ) -> Result<Lease> {
        let scoped_key = format!("api:{}:{key}", client.id);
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
            let same = match &selection {
                Selection::Named(profile) => {
                    lease.requirements.is_none() && lease.profile.id == profile.id
                }
                Selection::Matching(config, req) => {
                    lease.requirements.as_ref() == Some(req)
                        && client.profiles.contains(&lease.profile.id)
                        && config
                            .profiles
                            .iter()
                            .any(|p| p.sandbox && p.id == lease.profile.id)
                }
            };
            if !same || lease.client.as_deref() != Some(&client.id) {
                return Err(SandboxRefusal::KeyConflict.into());
            }
            return Ok(lease);
        }
        let active = placement::active(&tx)?;
        let (profile, requirements) = match selection {
            Selection::Named(profile) => {
                if !quota_allows(&active, client, profile) {
                    return Err(SandboxRefusal::Quota.into());
                }
                (profile, None)
            }
            Selection::Matching(config, req) => {
                let mut candidates = Vec::new();
                let mut matched = false;
                for p in &config.profiles {
                    if client.profiles.contains(&p.id) && req.matches(p) {
                        matched = true;
                        if !quota_allows(&active, client, p) {
                            continue;
                        }
                        let (availability, _) =
                            placement::availability(&tx, config, &active, p, now)?;
                        candidates
                            .push(((availability, p.memory_mib, p.cpus, p.disk_mib, &p.id), p));
                    }
                }
                let Some((_, p)) = candidates.into_iter().min_by_key(|(rank, _)| *rank) else {
                    return Err(if matched {
                        SandboxRefusal::Quota
                    } else {
                        SandboxRefusal::NoMatch
                    }
                    .into());
                };
                (p, Some(req))
            }
        };
        if Self::owner_limit_allows(config, &active, &client.id)
            && let Some(mut lease) = placement::warm(&tx, &active, profile, now)?.cloned()
        {
            lease.requirements = requirements;
            // Keep the standby pins for comparison. The booted step verifies
            // the live rules again and captures a fresh client baseline.
            if profile.egress_https.is_some() {
                lease.phase = "booted".into();
                lease.phase_changed_at = Some(now);
                lease.running_since = None;
            }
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
                params![scoped_key, serde_json::to_string(&lease)?, lease.id],
            )?;
            tx.commit()?;
            return Ok(lease);
        }
        Self::insert_request(
            tx,
            profile,
            &scoped_key,
            None,
            Some(&client.id),
            requirements,
        )
    }

    pub fn lease(&self, id: &str) -> Result<Option<Lease>> {
        let payload: Option<String> = self
            .conn
            .query_row("SELECT payload FROM leases WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        payload.map(|p| Ok(serde_json::from_str(&p)?)).transpose()
    }

    fn check_key_format(key: &str) -> Result<()> {
        ensure!(
            !key.is_empty() && key.len() <= 128 && !key.chars().any(char::is_control),
            "request key must contain 1-128 printable characters"
        );
        Ok(())
    }

    fn check_enqueue_key(profile: &Profile, key: &str) -> Result<()> {
        ensure!(!profile.direct, "use submit for direct job profiles");
        ensure!(!profile.sandbox, "sandboxes are leased through the API");
        ensure!(
            !key.starts_with("warm:"),
            "warm: keys are reserved for warm standby pools"
        );
        Self::check_key_format(key)
    }

    fn check_request_key(key: &str) -> Result<()> {
        ensure!(
            !key.starts_with("auto:") && !key.starts_with("warm:"),
            "auto: and warm: keys are reserved"
        );
        Self::check_key_format(key)
    }

    fn check_direct_command(command: &[String]) -> Result<()> {
        ensure!(
            command
                .first()
                .is_some_and(|program| program.starts_with('/'))
                && command.len() <= 128
                && command.iter().all(|arg| !arg.contains('\0'))
                && command.iter().map(|arg| arg.len()).sum::<usize>() <= 16_384,
            "direct command requires an absolute guest executable and at most 128 arguments totaling 16 KiB"
        );
        Ok(())
    }

    fn existing_request(&self, key: &str) -> Result<Option<Lease>> {
        let payload: Option<String> = self
            .conn
            .query_row(
                "SELECT payload FROM leases WHERE request_key=?1",
                [key],
                |r| r.get(0),
            )
            .optional()?;
        payload.map(|p| Ok(serde_json::from_str(&p)?)).transpose()
    }

    /// Validate a queued request and report its plan without writing the ledger.
    pub fn preview_enqueue(&self, profile: &Profile, key: &str) -> Result<serde_json::Value> {
        Self::check_enqueue_key(profile, key)?;
        let existing = self.existing_request(key)?;
        if let Some(lease) = &existing {
            ensure!(
                &lease.profile == profile && lease.command.is_none() && lease.client.is_none(),
                "request key already used for a different profile or command"
            );
        }
        Ok(serde_json::json!({
            "dry_run": true,
            "action": "enqueue",
            "profile": profile.id,
            "key": key,
            "existing": existing.is_some(),
            "lease": existing,
        }))
    }

    /// Validate a direct job submission and report its plan without writing the ledger.
    pub fn preview_submit(
        &self,
        profile: &Profile,
        key: &str,
        command: &[String],
    ) -> Result<serde_json::Value> {
        ensure!(profile.direct, "submit requires a direct job profile");
        Self::check_request_key(key)?;
        Self::check_direct_command(command)?;
        let existing = self.existing_request(key)?;
        if let Some(lease) = &existing {
            ensure!(
                &lease.profile == profile
                    && lease.command.as_deref() == Some(command)
                    && lease.client.is_none(),
                "request key already used for a different profile or command"
            );
        }
        Ok(serde_json::json!({
            "dry_run": true,
            "action": "submit",
            "profile": profile.id,
            "key": key,
            "existing": existing.is_some(),
            "lease": existing,
        }))
    }

    pub fn submit(&mut self, profile: &Profile, key: &str, command: &[String]) -> Result<Lease> {
        self.submit_inner(None, profile, key, command)
    }

    /// Submit a direct job while honoring configured owner limits and claiming
    /// a matching ready warm standby when the owner has capacity.
    pub fn submit_with_config(
        &mut self,
        config: &Config,
        profile: &Profile,
        key: &str,
        command: &[String],
    ) -> Result<Lease> {
        self.submit_inner(Some(config), profile, key, command)
    }

    fn submit_inner(
        &mut self,
        config: Option<&Config>,
        profile: &Profile,
        key: &str,
        command: &[String],
    ) -> Result<Lease> {
        ensure!(profile.direct, "submit requires a direct job profile");
        Self::check_request_key(key)?;
        Self::check_direct_command(command)?;
        self.enqueue_request(config, profile, key, Some(command))
    }

    fn enqueue_request(
        &mut self,
        config: Option<&Config>,
        profile: &Profile,
        key: &str,
        command: Option<&[String]>,
    ) -> Result<Lease> {
        Self::check_key_format(key)?;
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
            ensure!(
                &lease.profile == profile
                    && lease.command.as_deref() == command
                    && lease.client.is_none(),
                "request key already used for a different profile or command"
            );
            return Ok(lease);
        }
        if !key.starts_with("warm:") {
            let now = chrono::Utc::now().timestamp();
            let active = placement::active(&tx)?;
            let owner = if profile.repository.is_empty() {
                profile.id.as_str()
            } else {
                profile.repository.as_str()
            };
            if Self::owner_limit_allows(config, &active, owner)
                && let Some(warm) = placement::warm(&tx, &active, profile, now)?.cloned()
            {
                let mut lease = warm;
                lease.key = key.to_owned();
                lease.profile = profile.clone();
                lease.command = command.map(<[String]>::to_vec);
                lease.client = None;
                lease.requirements = None;
                lease.claimed_at = Some(now);
                lease.running_since = None;
                lease.phase = "booted".into();
                lease.phase_changed_at = Some(now);
                lease.issue = None;
                lease.image_started_at = None;
                lease.image_retry_at = None;
                lease.image_retries = 0;
                lease.image_missing_polls = 0;
                lease.image_polling = false;
                lease.image_retry_requested = false;
                tx.execute(
                    "UPDATE leases SET request_key=?1, payload=?2 WHERE id=?3",
                    params![key, serde_json::to_string(&lease)?, lease.id],
                )?;
                tx.commit()?;
                return Ok(lease);
            }
        }
        Self::insert_request(tx, profile, key, command, None, None)
    }

    fn insert_request(
        tx: rusqlite::Transaction<'_>,
        profile: &Profile,
        key: &str,
        command: Option<&[String]>,
        client: Option<&str>,
        requirements: Option<Requirements>,
    ) -> Result<Lease> {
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
            image_verified_at: None,
            image_check_retry_at: None,
            phase_changed_at: Some(chrono::Utc::now().timestamp()),
            finished_at: None,
            profile: profile.clone(),
            requirements,
            placement: Placement::new(),
            decisions: Vec::new(),
            decisions_truncated: false,
            command: command.map(<[String]>::to_vec),
            command_timeout_secs: None,
            client: client.map(str::to_owned),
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
            stop_reason: None,
            image_started_at: None,
            image_retry_at: None,
            image_retries: 0,
            image_missing_polls: 0,
            image_polling: false,
            image_retry_requested: false,
            image_pull_seconds: None,
            egress: None,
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

    pub fn clear_observation(&self, key: &str) -> Result<()> {
        self.conn.execute("DELETE FROM meta WHERE key=?1", [key])?;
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
        if old.claimed_at.is_some()
            && updated.claimed_at.is_none()
            && updated.key.starts_with("warm:")
        {
            updated = old.clone();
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

    /// Stop an unfinished lease for a recorded reason (`preempted` or `drained`).
    /// Returns false when the lease is already finished or cancelled.
    pub fn stop_with_reason(&mut self, id: &str, reason: &str) -> Result<bool> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<String> = tx
            .query_row("SELECT payload FROM leases WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        let mut lease: Lease = serde_json::from_str(&old.context("unknown lease")?)?;
        if lease.terminal() || lease.cancelled {
            return Ok(false);
        }
        lease.cancelled = true;
        lease.stop_reason = Some(reason.into());
        tx.execute(
            "UPDATE leases SET payload=?1 WHERE id=?2",
            params![serde_json::to_string(&lease)?, id],
        )?;
        tx.commit()?;
        Ok(true)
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
                match (
                    lease.cancelled,
                    lease.stop_reason.as_deref(),
                    lease.profile.sandbox,
                ) {
                    (true, Some("preempted"), _) => "preempted",
                    (true, Some("drained"), _) => "drained",
                    (true, _, true) => "released",
                    (true, _, false) => "cancelled",
                    (false, _, _) => "expired",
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
        self.drain_with_deadline(host, drained, None)
    }

    /// Stop new admissions on a host and optionally record when its remaining
    /// leases should be ended. A plain drain clears any previous deadline.
    pub fn drain_with_deadline(
        &self,
        host: &str,
        drained: bool,
        deadline: Option<i64>,
    ) -> Result<()> {
        self.set_drain(host, drained, deadline, None, None)
    }

    pub fn operator_drain(
        &self,
        host: &str,
        deadline_secs: Option<u32>,
        context: Option<DrainContext>,
    ) -> Result<()> {
        let at = chrono::Utc::now().timestamp();
        let entry = serde_json::json!({
            "at": at, "audit": "drain", "actor": "cli", "host": host,
            "deadline_secs": deadline_secs,
            "owner": context.as_ref().map(|c| &c.owner),
            "reason": context.as_ref().map(|c| &c.reason),
        });
        self.set_drain(
            host,
            true,
            deadline_secs.map(|s| at + i64::from(s)),
            context,
            Some(entry),
        )
    }

    fn set_drain(
        &self,
        host: &str,
        drained: bool,
        deadline: Option<i64>,
        context: Option<DrainContext>,
        audit: Option<serde_json::Value>,
    ) -> Result<()> {
        if drained && let Some(directory) = &self.directory {
            let path = directory.join("drain-policy.toml");
            if path.is_symlink() || path.try_exists()? {
                ensure!(
                    !path.is_symlink() && path.is_file(),
                    "expected a regular drain-policy.toml file"
                );
                let policy: DrainPolicy = toml::from_str(&std::fs::read_to_string(path)?)?;
                ensure!(
                    context.is_some() || !policy.require_context.iter().any(|id| id == host),
                    "use drain {host} --owner TEAM --reason TEXT for this worker"
                );
            }
        }
        if let Some(c) = &context {
            for (name, value, limit) in [("owner", &c.owner, 64), ("reason", &c.reason, 256)] {
                ensure!(
                    !value.trim().is_empty()
                        && value.len() <= limit
                        && !value.contains(char::is_control),
                    "drain {name} must be nonempty, single-line and at most {limit} bytes"
                );
            }
        }
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let context_key = format!("drain:context:{host}");
        if let Some(c) = context {
            tx.execute(
                "INSERT INTO meta VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![context_key, serde_json::to_string(&c)?],
            )?;
        } else {
            tx.execute("DELETE FROM meta WHERE key=?1", [context_key])?;
        }
        if let Some(entry) = audit {
            Self::append_audit(&tx, &entry)?;
        }
        tx.execute(
            "INSERT INTO drains VALUES (?1,?2) ON CONFLICT(host) DO UPDATE SET drained=excluded.drained",
            params![host, drained],
        )?;
        let key = format!("drain:deadline:{host}");
        if drained && let Some(deadline) = deadline {
            tx.execute(
                "INSERT INTO meta VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![key, deadline.to_string()],
            )?;
        } else {
            tx.execute("DELETE FROM meta WHERE key=?1", [&key])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn drain_deadline(&self, host: &str) -> Result<Option<i64>> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key=?1",
                [format!("drain:deadline:{host}")],
                |r| r.get(0),
            )
            .optional()?;
        Ok(value.and_then(|v| v.parse().ok()))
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

    /// Lift drain, drain deadline, circuit breaker and quarantine in one
    /// transaction so every resume path applies the same semantics.
    pub fn resume(&self, host: &str) -> Result<()> {
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM drains WHERE host=?1", [host])?;
        tx.execute(
            "DELETE FROM meta WHERE key=?1",
            [format!("drain:context:{host}")],
        )?;
        tx.execute(
            "DELETE FROM meta WHERE key IN (?1,?2,?3)",
            params![
                format!("drain:deadline:{host}"),
                format!("health:circuit:{host}"),
                format!("health:quarantine:{host}"),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn clear_host_circuit(&self, host: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM meta WHERE key=?1",
            params![format!("health:circuit:{host}")],
        )?;
        Ok(())
    }

    pub fn quarantined(&self, host: &str) -> Result<bool> {
        Self::quarantined_on(&self.conn, host)
    }

    pub fn quarantine_since(&self, host: &str) -> Result<Option<i64>> {
        Ok(self
            .observation_value(&format!("health:quarantine:{host}"))?
            .and_then(|value| value["since"].as_i64()))
    }

    pub(crate) fn quarantined_on(conn: &Connection, host: &str) -> Result<bool> {
        Ok(conn
            .query_row(
                "SELECT 1 FROM meta WHERE key=?1",
                [format!("health:quarantine:{host}")],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub fn clear_quarantine(&self, host: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM meta WHERE key=?1",
            params![format!("health:quarantine:{host}")],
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
        if failures >= 5 && !self.quarantined(host)? {
            self.observation(
                &format!("health:quarantine:{host}"),
                &serde_json::json!({"since": now, "failures": failures}),
            )?;
        }
        Ok(open_until.is_some())
    }

    pub fn record_audit(&self, entry: &serde_json::Value) -> Result<()> {
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        Self::append_audit(&tx, entry)?;
        tx.commit()?;
        Ok(())
    }

    fn append_audit(tx: &rusqlite::Transaction<'_>, entry: &serde_json::Value) -> Result<()> {
        let at = entry["at"]
            .as_i64()
            .unwrap_or_else(|| chrono::Utc::now().timestamp());
        tx.execute(
            "INSERT INTO audit(at, entry) VALUES (?1,?2)",
            params![at, entry.to_string()],
        )?;
        let max: i64 = tx.query_row("SELECT COALESCE(MAX(seq),0) FROM audit", [], |r| r.get(0))?;
        if max > 10_000 {
            tx.execute("DELETE FROM audit WHERE seq <= ?1", [max - 10_000])?;
        }
        Ok(())
    }

    pub fn audit_log(&self, limit: usize) -> Result<Vec<serde_json::Value>> {
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit')",
            [],
            |r| r.get(0),
        )?;
        if !exists {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT entry FROM audit ORDER BY seq DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit as i64], |r| r.get::<_, String>(0))?;
        let raw: Vec<String> = rows.collect::<rusqlite::Result<_>>()?;
        let mut entries: Vec<serde_json::Value> = raw
            .iter()
            .map(|row| Ok(serde_json::from_str(row)?))
            .collect::<Result<_>>()?;
        entries.reverse();
        Ok(entries)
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
        self.admit_with_exclusions(config, now, &Default::default())
    }

    pub(crate) fn admit_with_exclusions(
        &mut self,
        config: &Config,
        now: i64,
        excluded: &std::collections::BTreeMap<String, &'static str>,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut leases = placement::active(&tx)?;
        // Order queued leases dynamically across each placement. Real demand comes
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
        let mut pending: Vec<Option<&Profile>> = vec![None; leases.len()];
        let mut rejected = vec![std::collections::BTreeMap::new(); leases.len()];
        let mut runs = None;
        // Only attribute queue order when an award actually removes a fit.
        let mut displaced = std::collections::HashMap::new();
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
                    std::cmp::Reverse(pending[i].unwrap_or(&l.profile).priority),
                    owner_active,
                    i,
                )
            });
            let i = remaining.remove(0);
            let owner = Self::queue_owner_key(&leases[i]).to_owned();
            let is_warm = leases[i].key.starts_with("warm:");
            if !is_warm
                && config.owner_limits.get(&owner).is_some_and(|limit| {
                    active_by_owner.get(&owner).copied().unwrap_or(0) >= limit.max_active as usize
                })
            {
                let decisions = placement::owner_limit(pending[i].unwrap_or(&leases[i].profile));
                leases[i].placement = decisions;
                let alternatives = std::mem::take(&mut rejected[i]);
                if leases[i].record_decision(now, alternatives) {
                    tx.execute(
                        "UPDATE leases SET payload=?1 WHERE id=?2",
                        params![serde_json::to_string(&leases[i])?, leases[i].id],
                    )?;
                }
                continue;
            }
            let candidate = pending[i].take();
            let claimed_profile = candidate.unwrap_or(&leases[i].profile).clone();
            if !is_warm
                && let Some(warm_id) = placement::warm(&tx, &leases, &claimed_profile, now)?
                    .map(|lease| lease.id.clone())
                && let Some(warm_index) = leases.iter().position(|lease| lease.id == warm_id)
            {
                let mut warm = leases[warm_index].clone();
                let mut updated = leases[i].clone();
                updated.profile = claimed_profile.clone();
                updated.name = warm.name.clone();
                updated.owner = warm.owner.clone();
                updated.host = warm.host.clone();
                updated.vm_id = warm.vm_id.clone();
                updated.deadline = warm.deadline;
                updated.reserved_at = Some(now);
                updated.phase = "booted".into();
                updated.phase_changed_at = Some(now);
                updated.claimed_at = Some(now);
                updated.running_since = None;
                updated.issue = None;
                updated.image_started_at = None;
                updated.image_retry_at = None;
                updated.image_retries = 0;
                updated.image_missing_polls = 0;
                updated.image_polling = false;
                updated.image_retry_requested = false;
                updated.placement = placement::warm_claim(
                    &claimed_profile,
                    warm.host
                        .as_ref()
                        .map(|host| host.id.as_str())
                        .unwrap_or_default(),
                );
                let alternatives = std::mem::take(&mut rejected[i]);
                updated.record_decision(now, alternatives);

                warm.phase = "finished".into();
                warm.outcome = Some("claimed".into());
                warm.finished_at = Some(now);
                warm.phase_changed_at = Some(now);
                warm.issue = None;

                tx.execute(
                    "UPDATE leases SET payload=?1 WHERE id=?2",
                    params![serde_json::to_string(&warm)?, warm.id],
                )?;
                tx.execute(
                    "UPDATE leases SET payload=?1 WHERE id=?2",
                    params![serde_json::to_string(&updated)?, updated.id],
                )?;
                if let Some(count) = active_by_owner.get_mut("__warm_pool__") {
                    *count = count.saturating_sub(1);
                }
                *active_by_owner
                    .entry(Self::queue_owner_key(&updated).to_owned())
                    .or_default() += 1;
                leases[warm_index] = warm;
                leases[i] = updated;
                continue;
            }
            let (best, decisions) = placement::evaluate(
                &tx,
                config,
                &leases,
                candidate.unwrap_or(&leases[i].profile),
                now,
                excluded,
                Some(&owner),
            )?;
            let mut alternatives = std::mem::take(&mut rejected[i]);
            if best.is_none() {
                // Capacity can only decrease within this transaction. Re-sort a
                // viable alternative at its priority, but keep the saved profile
                // until that alternative actually gets the reservation.
                for p in leases[i].alternatives(config) {
                    let (fit, reasons) =
                        placement::evaluate(&tx, config, &leases, p, now, excluded, Some(&owner))?;
                    if fit.is_some() {
                        pending[i] = Some(p);
                        break;
                    }
                    alternatives.insert(p.id.clone(), reasons);
                }
                if pending[i].is_some() {
                    if candidate.is_none() {
                        alternatives.insert(leases[i].profile.id.clone(), decisions);
                    }
                    rejected[i] = alternatives;
                    remaining.push(i);
                    continue;
                }
            }
            let mut decisions = if best.is_none() && candidate.is_some() {
                alternatives.remove(&leases[i].profile.id);
                placement::evaluate(
                    &tx,
                    config,
                    &leases,
                    &leases[i].profile,
                    now,
                    excluded,
                    Some(&owner),
                )?
                .1
            } else {
                decisions
            };
            for (id, info) in &mut decisions {
                if matches!(
                    info.reason.as_str(),
                    "no_slots" | "insufficient_cpu" | "insufficient_memory" | "macos_limit"
                ) {
                    info.precedence = displaced.get(&(i, id.as_str())).cloned().or_else(|| {
                        leases[i]
                            .placement
                            .get(id)
                            .filter(|old| old.reason == info.reason)
                            .and_then(|old| old.precedence.clone())
                    });
                }
            }
            let best = if best.is_some()
                && !leases[i].key.starts_with("warm:")
                && decisions
                    .values()
                    .filter(|d| d.projected_load.is_some())
                    .count()
                    > 1
            {
                let pinned = remaining
                    .iter()
                    .map(|&j| &leases[j])
                    .filter(|l| !l.key.starts_with("warm:") && l.requirements.is_none())
                    .map(|l| &l.profile);
                if runs.is_none() {
                    runs = Some(placement::recent_runs(&tx, now)?);
                }
                placement::choose(
                    config,
                    &leases,
                    candidate.unwrap_or(&leases[i].profile),
                    &mut decisions,
                    runs.as_deref().expect("loaded above"),
                    pinned,
                )
            } else {
                best
            };
            leases[i].placement = decisions;
            if let Some(h) = best {
                if let Some(p) = candidate {
                    leases[i].profile = p.clone();
                }
                let before = placement::usage(&leases, h);
                leases[i].host = Some(h.clone());
                let after = placement::usage(&leases, h);
                let winner = &leases[i];
                let share = |l: &Lease| {
                    active_by_owner
                        .get(Self::queue_owner_key(l))
                        .copied()
                        .unwrap_or(0)
                };
                for &j in &remaining {
                    let other = &leases[j];
                    let p = &other.profile;
                    if pending[j].is_some()
                        || !p.hosts.contains(&h.id)
                        || !before.fits(h, p)
                        || after.fits(h, p)
                    {
                        continue;
                    }
                    let reason =
                        if !winner.key.starts_with("warm:") && other.key.starts_with("warm:") {
                            "real_demand"
                        } else if winner.profile.priority > p.priority {
                            "priority"
                        } else if share(winner) < share(other) {
                            "fair_share"
                        } else {
                            "fifo"
                        };
                    displaced.insert((j, h.id.as_str()), reason.to_owned());
                }
                // VM lifetime starts immediately before creation, not while waiting reserved.
                leases[i].deadline = None;
                leases[i].phase = "reserved".into();
                leases[i].phase_changed_at = Some(now);
                leases[i].reserved_at = Some(now);
                leases[i].issue = None;
                *active_by_owner
                    .entry(Self::queue_owner_key(&leases[i]).to_owned())
                    .or_default() += 1;
            }
            if leases[i].record_decision(now, alternatives) || best.is_some() {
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

impl Store {
    pub(crate) fn owner_limit_allows(
        config: Option<&Config>,
        active: &[Lease],
        owner: &str,
    ) -> bool {
        config
            .and_then(|config| config.owner_limits.get(owner))
            .is_none_or(|limit| {
                active
                    .iter()
                    .filter(|lease| {
                        !lease.terminal()
                            && lease.phase != "queued"
                            && Self::queue_owner_key(lease) == owner
                    })
                    .count()
                    < limit.max_active as usize
            })
    }
}

fn quota_allows(active: &[Lease], client: &crate::config::ApiClient, profile: &Profile) -> bool {
    let (mut count, mut cpus, mut memory) = (0usize, 0u64, 0u64);
    for lease in active
        .iter()
        .filter(|l| l.client.as_deref() == Some(client.id.as_str()))
    {
        count += 1;
        cpus += u64::from(lease.profile.cpus);
        memory += u64::from(lease.profile.memory_mib);
    }
    count < client.max_sandboxes as usize
        && client
            .max_cpus
            .is_none_or(|limit| cpus + u64::from(profile.cpus) <= u64::from(limit))
        && client
            .max_memory_mib
            .is_none_or(|limit| memory + u64::from(profile.memory_mib) <= u64::from(limit))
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
        let claim_plan: String =
            store
                .conn
                .query_row(&format!("EXPLAIN QUERY PLAN {UNFINISHED}"), [], |row| {
                    row.get(3)
                })?;
        assert_eq!(claim_plan, "SCAN leases USING INDEX leases_unfinished");
        Ok(())
    }
}
