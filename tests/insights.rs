#![allow(clippy::unwrap_used)]
use husker_fleet::{
    config::Config,
    store::{Lease, Store},
};
use serde_json::{Value, json};
use std::process::Command;

fn sample() -> Lease {
    let c: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    let mut store = Store::memory().unwrap();
    let mut lease = store.enqueue(&c.profiles[0], "job").unwrap();
    let mut host = c.hosts[0].clone();
    host.slots = 3;
    host.cpus = 6;
    host.memory_mib = 3072;
    lease.host = Some(host);
    lease.profile.memory_mib = 2048;
    lease.phase = "finished".into();
    lease
}

fn interval(start: i64, reserved: i64, end: i64) -> Lease {
    let mut lease = sample();
    lease.enqueued_at = start;
    lease.reserved_at = Some(reserved);
    lease.finished_at = Some(end);
    lease
}

#[test]
fn cli_reports_and_models_without_a_config_or_writer() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let mut store = Store::init(&state).unwrap();
    let t = chrono::Utc::now().timestamp() - 1200;
    for (i, mut l) in [interval(t, t, t + 600), interval(t + 100, t + 600, t + 900)]
        .into_iter()
        .enumerate()
    {
        l.key = format!("r-{i}");
        l.id = store.enqueue(&l.profile, &l.key).unwrap().id;
        store.save_at(&l, l.finished_at.unwrap()).unwrap();
    }
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .current_dir(tmp.path())
            .arg("--state")
            .arg(&state)
            .args(args)
            .output()
            .unwrap()
    };
    let read = |args: &[&str]| {
        let out = run(args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let report = read(&["insights", "--since", "7d", "--json"]);
    assert_eq!(report["total"]["queue"]["p95_seconds"], 500);
    assert_eq!(report["hosts"][0]["busy_seconds"], 900);
    assert_eq!(report["total"]["cpu_seconds"], 1800);
    assert_eq!(read(&["bottlenecks"])["hosts"][0]["wait"]["memory"], 500);
    let sim = read(&["simulate", "--host", "linux-pilot", "--add-memory", "1024"]);
    assert_eq!(sim["saved_seconds"], 500);
    assert_eq!(sim["estimated"]["p95_seconds"], 0);
    assert_eq!(sim["incomplete"], 0);
    assert_eq!(
        sim["observed_at"].as_i64().unwrap() - sim["since"].as_i64().unwrap(),
        604800
    );
    for args in [
        vec!["insights", "--since", "0d"],
        vec!["insights", "--since", "999999999999999999999h"],
        vec!["simulate", "--host", "absent", "--add-memory", "1024"],
        vec!["simulate", "--host", "linux-pilot", "--add-memory", "0"],
    ] {
        assert!(!run(&args).status.success());
    }
    assert_eq!(store.all().unwrap().len(), 2);
    assert_eq!(read(&["insights"])["total"], report["total"]);
    assert!(!report.to_string().contains("token_env"));
    assert!(!report.to_string().contains("example/pilot"));
    assert_eq!(report["total"]["queue"]["count"], json!(2));
}

const NOW: i64 = 2_000_000_000;
const BEGIN: i64 = NOW - 3600;
fn history(items: Vec<Lease>) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let store = Store::init(&state).unwrap();
    let db = rusqlite::Connection::open(state.join("fleet.sqlite3")).unwrap();
    for (i, mut l) in items.into_iter().enumerate() {
        l.id = i.to_string();
        l.key = format!("{}-{i}", l.key);
        db.execute(
            "INSERT INTO leases(id,request_key,payload) VALUES (?1,?2,?3)",
            rusqlite::params![l.id, l.key, serde_json::to_string(&l).unwrap()],
        )
        .unwrap();
    }
    drop(db);
    (dir, store)
}

fn replay(rows: Vec<Lease>, extra: u32) -> Value {
    let (_dir, store) = history(rows);
    let r =
        husker_fleet::insights::report(&store, NOW, 3600, Some(("linux-pilot", extra))).unwrap();
    serde_json::to_value(r).unwrap()
}

#[test]
fn older_waiters_compete_for_memory_without_becoming_new_samples() {
    let r = replay(
        vec![
            interval(BEGIN - 300, BEGIN - 200, BEGIN + 600),
            interval(BEGIN - 60, BEGIN + 600, BEGIN + 700),
            interval(BEGIN + 10, BEGIN + 700, BEGIN + 990),
        ],
        1024,
    );
    assert_eq!(r["total"]["queue"]["count"], 1);
    assert_eq!(r["simulation"]["saved_seconds"], 100);
    assert_eq!(r["simulation"]["estimated"]["p95_seconds"], 590);
}

#[test]
fn prior_pending_and_missing_history_are_visible_even_when_no_new_job_arrives() {
    let mut missing = interval(BEGIN - 900, BEGIN - 600, BEGIN + 120);
    missing.finished_at = None;
    let mut pending = interval(BEGIN - 120, BEGIN, NOW);
    pending.host = None;
    pending.reserved_at = None;
    pending.phase = "queued".into();
    pending.finished_at = None;
    let (_dir, store) = history(vec![pending, missing]);
    let r = husker_fleet::insights::report(&store, NOW, 3600, None).unwrap();
    assert_eq!(r.incomplete, 1);
    assert_eq!(r.pending, 1);
    assert!(r.total.queue.is_none());
}

#[test]
fn warm_and_active_occupancy_is_clipped_and_claims_count_once() {
    let mut warm = interval(BEGIN - 300, BEGIN - 200, BEGIN + 200);
    warm.key = "warm:standby".into();
    warm.profile.id = "standby".into();
    let mut claim = interval(BEGIN - 100, BEGIN - 50, BEGIN + 70);
    claim.claimed_at = Some(BEGIN + 50);
    let mut active = interval(NOW - 100, NOW - 100, NOW);
    active.phase = "running".into();
    active.finished_at = None;
    let r = replay(vec![warm, claim, active], 4096);
    let total = &r["total"];
    assert_eq!(total["busy_seconds"], 300);
    assert_eq!(total["slot_seconds"], 370);
    assert_eq!(total["memory_mib_seconds"], 370 * 2048);
    assert_eq!(total["queue"]["count"], 2);
    assert_eq!(total["queue"]["sum_seconds"], 0);
    assert_eq!(r["profiles"][1]["name"], "standby");
    assert!(r["profiles"][1]["queue"].is_null());
    assert_eq!(r["architectures"][0]["busy_seconds"], 300);
    assert_eq!(r["simulation"]["earlier_reservations"], 0);
}

#[test]
fn each_second_has_one_cause_and_only_the_final_memory_block_can_move() {
    let mut holder = interval(BEGIN, BEGIN, BEGIN + 100);
    holder.host.as_mut().unwrap().memory_mib = 8192;
    let second = interval(BEGIN + 30, BEGIN + 30, BEGIN + 60);
    let mut queued = interval(BEGIN, BEGIN + 100, BEGIN + 120);
    queued.host.as_mut().unwrap().slots = 2;
    let r = replay(vec![holder, second, queued], 4096);
    assert_eq!(r["total"]["wait"]["multiple"], 30);
    assert_eq!(r["total"]["wait"]["memory"], 70);
    assert_eq!(r["simulation"]["saved_seconds"], 40);
    assert_eq!(r["simulation"]["estimated"]["p95_seconds"], 60);
}

#[test]
fn idle_time_and_other_resources_are_never_credited_to_memory() {
    let holder = interval(BEGIN + 10, BEGIN + 10, BEGIN + 100);
    for (slots, cpus, cause) in [
        (1, 6, "slots"),
        (3, 2, "cpu"),
        (1, 2, "multiple"),
        (3, 6, "unexplained"),
    ] {
        let mut queued = interval(BEGIN, BEGIN + 100, BEGIN + 150);
        let host = queued.host.as_mut().unwrap();
        host.memory_mib = 4096;
        host.slots = slots;
        host.cpus = cpus;
        let r = replay(vec![holder.clone(), queued], 4096);
        assert_eq!(
            r["total"]["wait"][cause],
            if cause == "unexplained" { 100 } else { 90 }
        );
        assert_eq!(r["simulation"]["saved_seconds"], 0);
    }
}

#[tokio::test]
async fn dashboard_requires_auth_and_rejects_invalid_or_unanswerable_queries() {
    let t = chrono::Utc::now().timestamp() - 1200;
    let (dir, _store) = history(vec![
        interval(t, t, t + 600),
        interval(t + 100, t + 600, t + 900),
    ]);
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let app = husker_fleet::ui::router_with_options(
        dir.path().join("state"),
        None,
        rx,
        Some("local-test".into()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!(
        "http://{}/api/insights?since=",
        listener.local_addr().unwrap()
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::new();
    let get = |q: &str| client.get(format!("{base}{q}"));
    assert_eq!(get("7d").send().await.unwrap().status(), 401);
    let auth = |q: &str| get(q).bearer_auth("local-test");
    for q in [
        "0d",
        "91d",
        "24h&host=linux-pilot",
        "7d&add_memory=1",
        "7d&host=linux-pilot&add_memory=0",
    ] {
        assert_eq!(auth(q).send().await.unwrap().status(), 400);
    }
    assert_eq!(
        auth("7d&host=unknown&add_memory=1")
            .send()
            .await
            .unwrap()
            .status(),
        422
    );
    let data: Value = auth("24h&host=linux-pilot&add_memory=1024")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(data["total"]["queue"]["p95_seconds"], 500);
    assert_eq!(data["simulation"]["saved_seconds"], 500);
    assert!(!data.to_string().contains("job-0"));
    assert!(!data.to_string().contains("token_env"));
    server.abort();
}

#[test]
fn unknown_duration_is_not_reported_as_an_idle_worker() {
    let mut broken = interval(BEGIN, BEGIN + 10, NOW);
    broken.finished_at = None;
    let (_dir, store) = history(vec![broken]);
    let r = husker_fleet::insights::report(&store, NOW, 3600, None).unwrap();
    assert_eq!(r.incomplete, 1);
    assert!(r.hosts.is_empty());
    assert!(
        husker_fleet::insights::report(&store, NOW, 3600, Some(("linux-pilot", 1024))).is_err()
    );
}
