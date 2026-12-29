//! Decide before GitHub queues a job. Only the workflow chooses runner labels.
use crate::{
    config::{Config, Profile, identifier},
    health::fresh_reachability_from,
    store::{Store, placement},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use chrono::{DateTime, Utc};
use ring::digest;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    monthly_limit_cents: u32,
    jobs: BTreeMap<String, Job>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    profile: String,
    repository: String,
    token_sha256: String,
    queue_secs: u32,
    reserve_cents: u32,
}

impl Job {
    fn profile<'a>(&self, config: &'a Config) -> Result<&'a Profile> {
        config
            .profiles
            .iter()
            .find(|p| {
                p.id == self.profile
                    && p.repository == self.repository
                    && p.automatic
                    && p.gitea.is_none()
                    && !p.standalone()
            })
            .context("expected an automatic GitHub profile for this repository")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    repository: String,
    job: String,
    run_id: i64,
    attempt: u32,
}

fn inventory(store: &Store) -> Result<Config> {
    let saved = store
        .observation_value("controller:last_valid_inventory")?
        .context("no controller inventory")?;
    Ok(serde_json::from_value(saved)?)
}

impl Store {
    fn overflow_reason(&self, job: &Job, now: i64) -> Result<&'static str> {
        let config = inventory(self)?;
        let profile = job.profile(&config)?;
        let monitor = self.observations_with_prefix("monitor:")?;
        let controller = &monitor["monitor:controller"];
        let cadence = controller["interval_secs"]
            .as_i64()
            .context("missing controller cadence")?;
        let heartbeat = controller["observed_at"]
            .as_i64()
            .context("missing heartbeat")?;
        ensure!((1..=300).contains(&cadence), "invalid controller cadence");
        ensure!(
            (0..=300.max(2 * cadence + 30)).contains(&now.saturating_sub(heartbeat))
                && controller["admissions_enabled"] == true
                && controller["discover"] == true,
            "controller unavailable"
        );
        let active = placement::active(&self.conn)?;
        // A newly freed slot may already have older work waiting for admission.
        let waiting = active.iter().any(|lease| {
            lease.profile == *profile
                && lease.phase == "queued"
                && !lease.cancelled
                && lease.key.starts_with("auto:")
                && lease.demand_valid_until.is_some_and(|end| end > now)
                && lease.enqueued_at > 0
                && now.saturating_sub(lease.enqueued_at) >= i64::from(job.queue_secs)
        });
        if waiting {
            return Ok("queue_threshold");
        }
        let (_, candidates) = placement::evaluate(
            &self.conn,
            &config,
            &active,
            profile,
            now,
            &BTreeMap::new(),
            None,
        )?;
        // A busy worker is still a valid queue destination. A worker excluded by
        // maintenance or health policy cannot take the job even after slots free up.
        let mut online = false;
        let mut fits = false;
        let mut unknown = false;
        for (host, candidate) in candidates {
            let worker = config
                .hosts
                .iter()
                .find(|h| h.id == host)
                .context("unknown worker")?;
            if worker.cpus < profile.cpus
                || worker.memory_mib < profile.memory_mib
                || worker.disk_mib < profile.disk_mib
                || matches!(
                    candidate.reason.as_str(),
                    "quarantined"
                        | "drained"
                        | "circuit_open"
                        | "incompatible"
                        | "host_label_mismatch"
                        | "tainted"
                )
            {
                continue;
            }
            match fresh_reachability_from(&monitor, &host, now) {
                Some(true) => {
                    online = true;
                    fits |= candidate.projected_load.is_some();
                }
                Some(false) => {}
                None => unknown = true,
            }
        }
        if !online {
            ensure!(!unknown, "no fresh worker health");
            return Ok("unavailable");
        }
        if Store::owner_limit_allows(Some(&config), &active, &profile.repository)
            && (fits
                || (profile.warm_pool > 0
                    && placement::warm(&self.conn, &active, profile, now)?
                        .and_then(|l| l.host.as_ref())
                        .is_some_and(|h| {
                            fresh_reachability_from(&monitor, &h.id, now) == Some(true)
                        })))
        {
            return Ok("available");
        }
        ensure!(!unknown, "incomplete worker health");
        Ok("busy")
    }

    fn decide(
        &self,
        policy: &Policy,
        job: &Job,
        request: &Request,
        clock: impl FnOnce() -> DateTime<Utc>,
    ) -> Result<Value> {
        // Serialize the budget check and insert across simultaneous workflow runs.
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let at = clock();
        let month = at.format("%Y-%m").to_string();
        let saved: Option<(String, u32)> = tx
            .query_row(
                "SELECT reason,reserved_cents FROM overflow_routes
                 WHERE job=?1 AND run_id=?2 AND attempt=?3",
                params![request.job, request.run_id, request.attempt],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (reason, cents) = if let Some(saved) = saved {
            saved
        } else {
            let mut reason = self.overflow_reason(job, at.timestamp())?;
            let mut cents = 0;
            if matches!(reason, "unavailable" | "queue_threshold") {
                let spent: i64 = tx.query_row(
                    "SELECT COALESCE(SUM(reserved_cents),0) FROM overflow_routes WHERE month=?1",
                    [&month],
                    |r| r.get(0),
                )?;
                if spent + i64::from(job.reserve_cents) <= i64::from(policy.monthly_limit_cents) {
                    cents = job.reserve_cents;
                } else {
                    reason = "budget_limit";
                }
            }
            tx.execute(
                "INSERT INTO overflow_routes(job,run_id,attempt,month,reason,reserved_cents)
                VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    request.job,
                    request.run_id,
                    request.attempt,
                    month,
                    reason,
                    cents
                ],
            )?;
            (reason.to_owned(), cents)
        };
        tx.commit()?;
        Ok(json!({"hosted": cents > 0, "reason": reason, "reserved_cents": cents}))
    }

    pub fn overflow_report(&self, at: DateTime<Utc>) -> Result<Value> {
        let month = at.format("%Y-%m").to_string();
        let mut stmt = self.conn.prepare(
            "SELECT job,reason,COUNT(*),SUM(reserved_cents)
            FROM overflow_routes WHERE month=?1 GROUP BY job,reason ORDER BY job,reason",
        )?;
        let mut rows = stmt.query([&month])?;
        let mut total = 0i64;
        let mut groups = Vec::new();
        while let Some(row) = rows.next()? {
            let cents: i64 = row.get(3)?;
            total += cents;
            groups.push(
                json!({"job":row.get::<_, String>(0)?, "reason":row.get::<_,String>(1)?,
                "count":row.get::<_,i64>(2)?, "reserved_cents":cents}),
            );
        }
        Ok(json!({"month":month,"reserved_cents":total,"decisions":groups}))
    }
}

struct Service {
    state: PathBuf,
    policy: Policy,
    permits: Arc<tokio::sync::Semaphore>,
}

async fn route(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(request): Json<Request>,
) -> Result<Json<Value>, StatusCode> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| {
            (32..=256).contains(&s.len()) && headers.get_all("authorization").iter().count() == 1
        })
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let hash: String = digest::digest(&digest::SHA256, token.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    service
        .policy
        .jobs
        .get(&request.job)
        .filter(|job| job.repository == request.repository && job.token_sha256 == hash)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if request.run_id <= 0 || request.attempt == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let permit = service
        .permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let job = &service.policy.jobs[&request.job];
        Store::open(&service.state)?.decide(&service.policy, job, &request, Utc::now)
    })
    .await
    .ok()
    .and_then(Result::ok)
    .map(Json)
    .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

pub fn router(state: PathBuf, policy: &str) -> Result<Router> {
    let policy: Policy = toml::from_str(policy)?;
    let config = inventory(&Store::open(&state)?)?;
    ensure!(
        !policy.jobs.is_empty(),
        "expected at least one overflow job"
    );
    let mut keys = HashSet::new();
    for (name, job) in &policy.jobs {
        ensure!(
            identifier(name)
                && job.reserve_cents > 0
                && job.queue_secs > 0
                && job.token_sha256.len() == 64
                && job
                    .token_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && keys.insert(&job.token_sha256),
            "invalid job or duplicate token for {name}"
        );
        job.profile(&config)?;
    }
    Ok(Router::new()
        .route("/v1/github/route", post(route))
        .layer(DefaultBodyLimit::max(2048))
        .with_state(Arc::new(Service {
            state,
            policy,
            permits: Arc::new(tokio::sync::Semaphore::new(4)),
        })))
}

pub async fn serve(state: PathBuf, listen: SocketAddr, policy: &Path) -> Result<()> {
    ensure!(
        listen.ip().is_loopback(),
        "overflow listener must be loopback"
    );
    let app = router(state, &std::fs::read_to_string(policy)?)?;
    axum::serve(tokio::net::TcpListener::bind(listen).await?, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn reservations_share_a_utc_month_and_survive_retries_across_midnight() -> Result<()> {
        let store = Store::memory()?;
        let config = Config::parse(include_str!("../deploy/fleet.app.example.toml"))?;
        store.observation("controller:last_valid_inventory", &json!(config))?;
        store.drain("linux", true)?;
        let december = Utc
            .with_ymd_and_hms(2026, 12, 31, 23, 59, 59)
            .single()
            .context("date")?;
        let january = december + chrono::Duration::seconds(1);
        store.observation(
            "monitor:controller",
            &json!({"observed_at":december.timestamp(),
            "interval_secs":5,"discover":true,"admissions_enabled":true}),
        )?;
        let policy = Policy {
            monthly_limit_cents: 10,
            jobs: BTreeMap::new(),
        };
        let job = Job {
            profile: "private-linux".into(),
            repository: "example/private-pilot".into(),
            queue_secs: 90,
            reserve_cents: 10,
            token_sha256: "unused".into(),
        };
        let mut request = Request {
            job: "tests".into(),
            repository: job.repository.clone(),
            run_id: 1,
            attempt: 1,
        };
        let decision = store.decide(&policy, &job, &request, || december)?;
        assert_eq!(decision["hosted"], true);
        request.job = "other".into();
        assert_eq!(
            store.decide(&policy, &job, &request, || december)?["reason"],
            "budget_limit"
        );
        request.job = "tests".into();
        assert_eq!(store.decide(&policy, &job, &request, || january)?, decision);
        assert_eq!(store.overflow_report(january)?["reserved_cents"], 0);
        request.attempt = 2;
        assert_eq!(
            store.decide(&policy, &job, &request, || january)?["hosted"],
            true
        );
        assert_eq!(store.overflow_report(january)?["reserved_cents"], 10);
        Ok(())
    }
}
