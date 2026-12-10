#![allow(clippy::unwrap_used)]
use husker_fleet::{config::Config, health, store::Store};
use serde_json::json;
const NOW: i64 = 2_000_000_000;

fn healthy() -> (Store, Config) {
    let s = Store::memory().unwrap();
    let c: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    s.observation(
        "controller:last_valid_inventory",
        &serde_json::to_value(&c).unwrap(),
    )
    .unwrap();
    s.observation(
        "monitor:controller",
        &json!({"observed_at":NOW,"admissions_enabled":true,"discover":true}),
    )
    .unwrap();
    s.observation(
        "monitor:host:linux-pilot",
        &json!({"observed_at":NOW,"reachable":true}),
    )
    .unwrap();
    s.observation(
        "discovery:catalog",
        &json!({"observed_at":NOW,"profiles":1,"profile_ids":["linux-smoke"],"issue":null}),
    )
    .unwrap();
    s.observation(
        "discovery:linux-smoke",
        &json!({"observed_at":NOW,"issue":null}),
    )
    .unwrap();
    (s, c)
}

fn codes(s: &Store, now: i64) -> Vec<&'static str> {
    health::report(s, now)
        .unwrap()
        .alerts
        .into_iter()
        .map(|a| a.code)
        .collect()
}

#[test]
fn missing_or_stale_observations_never_look_healthy_and_recovery_clears_alerts() {
    assert!(codes(&Store::memory().unwrap(), NOW).contains(&"controller_heartbeat_stale"));
    let (s, _) = healthy();
    assert!(codes(&s, NOW).is_empty());
    let stale = codes(&s, NOW + 601);
    for code in [
        "controller_heartbeat_stale",
        "host_observation_stale",
        "discovery_stale",
    ] {
        assert!(stale.contains(&code));
    }
    s.observation(
        "monitor:host:linux-pilot",
        &json!({"observed_at":NOW,"reachable":false}),
    )
    .unwrap();
    assert!(codes(&s, NOW).contains(&"host_unreachable"));
    s.drain("linux-pilot", true).unwrap();
    assert!(!codes(&s, NOW).contains(&"host_unreachable"));
    s.drain("linux-pilot", false).unwrap();
    s.observation(
        "monitor:host:linux-pilot",
        &json!({"observed_at":NOW,"reachable":true}),
    )
    .unwrap();
    assert!(codes(&s, NOW).is_empty());
}

#[test]
fn failed_and_obsolete_discovery_are_distinguished() {
    let (s, _) = healthy();
    s.observation(
        "discovery:removed-profile",
        &json!({"observed_at":0,"issue":"unavailable"}),
    )
    .unwrap();
    assert!(codes(&s, NOW).is_empty());
    s.observation(
        "discovery:linux-smoke",
        &json!({"observed_at":NOW,"issue":"discovery_unavailable"}),
    )
    .unwrap();
    assert_eq!(codes(&s, NOW), ["discovery_issue"]);
    s.observation(
        "monitor:controller",
        &json!({"observed_at":NOW,"admissions_enabled":false}),
    )
    .unwrap();
    assert!(codes(&s, NOW).contains(&"admissions_disabled"));
}

#[test]
fn cleanup_reservations_and_failed_observations_keep_consuming_capacity() {
    let (mut s, c) = healthy();
    s.enqueue(&c.profiles[0], "cleanup").unwrap();
    s.admit(&c, NOW).unwrap();
    let mut l = s.all().unwrap().remove(0);
    l.phase = "cleaning".into();
    l.issue = Some("cleanup_pending".into());
    l.deadline = Some(NOW - 1000);
    s.save_at(&l, NOW - 200).unwrap();
    let r = health::report(&s, NOW).unwrap();
    assert_eq!(r.hosts[0].slots_used, 1);
    assert_eq!(r.hosts[0].cpus_used, u64::from(l.profile.cpus));
    assert!(r.alerts.iter().any(|a| a.code == "cleanup_stalled"));
    assert!(
        r.alerts
            .iter()
            .any(|a| a.code == "expired_lease_not_cleaned")
    );
    l.phase = "finished".into();
    l.issue = None;
    s.save_at(&l, NOW).unwrap();
    assert_eq!(health::report(&s, NOW).unwrap().hosts[0].slots_used, 0);
}

#[test]
fn old_queue_and_reservation_alert_without_misclassifying_normal_booting() {
    let (mut s, c) = healthy();
    let mut l = s.enqueue(&c.profiles[0], "waiting").unwrap();
    l.enqueued_at = NOW - 901;
    s.save_at(&l, NOW).unwrap();
    assert!(codes(&s, NOW).contains(&"queue_wait_exceeded"));
    s.admit(&c, NOW - 121).unwrap();
    assert!(codes(&s, NOW).contains(&"reservation_stalled"));
    l = s.all().unwrap().remove(0);
    l.phase = "booted".into();
    l.issue = Some("guest_booting".into());
    s.save_at(&l, NOW).unwrap();
    assert!(codes(&s, NOW).is_empty());
}

#[test]
fn timing_metrics_are_listener_timings_and_do_not_invent_legacy_samples() {
    let (mut s, c) = healthy();
    let mut l = s.enqueue(&c.profiles[0], "timed").unwrap();
    l.enqueued_at = NOW - 100;
    s.save_at(&l, NOW - 100).unwrap();
    s.admit(&c, NOW - 90).unwrap();
    l = s.all().unwrap().remove(0);
    l.phase = "running".into();
    l.running_since = Some(NOW - 10);
    l.deadline = Some(NOW - 80 + i64::from(l.profile.lifetime_secs));
    s.save_at(&l, NOW - 10).unwrap();
    let r = health::report(&s, NOW).unwrap();
    assert_eq!(r.timings["enqueue_to_reservation"].p95_seconds, 10);
    assert_eq!(r.timings["vm_create_to_listener"].p95_seconds, 70);
    let metrics = health::metrics(&r);
    assert!(metrics.contains("runner_fleet_healthy 1\n"));
    assert!(metrics.contains("runner_fleet_host_slots_reserved{host=\"linux-pilot\"} 1\n"));
    assert!(!metrics.contains("example/pilot"));
    assert!(!metrics.contains("FLEET_GITHUB_TOKEN"));
}

#[test]
fn transition_time_survives_repeated_saves_and_failure_alert_expires() {
    let (mut s, c) = healthy();
    let mut l = s.enqueue(&c.profiles[0], "failed").unwrap();
    l.phase = "cleaning".into();
    s.save_at(&l, NOW - 30).unwrap();
    s.save_at(&l, NOW - 20).unwrap();
    assert_eq!(s.all().unwrap()[0].phase_changed_at, Some(NOW - 30));
    l.phase = "finished".into();
    l.outcome = Some("runner_failed".into());
    s.save_at(&l, NOW - 10).unwrap();
    s.save_at(&l, NOW).unwrap();
    assert_eq!(s.all().unwrap()[0].finished_at, Some(NOW - 10));
    assert!(codes(&s, NOW).contains(&"recent_runner_failure"));
    assert!(!codes(&s, NOW + 901).contains(&"recent_runner_failure"));
}

#[test]
fn online_backup_includes_wal_preserves_identity_and_never_overwrites() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let mut s = Store::init(&root.path().join("live")).unwrap();
    let c: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    let l = s.enqueue(&c.profiles[0], "live-wal").unwrap();
    s.drain(&c.hosts[0].id, true).unwrap();
    s.observation("discovery:catalog", &json!({"issue":null}))
        .unwrap();
    assert!(
        std::fs::metadata(root.path().join("live/fleet.sqlite3-wal"))
            .unwrap()
            .len()
            > 0
    );
    let copy = root.path().join("backup");
    let reader = Store::open_read_only(&root.path().join("live")).unwrap();
    assert!(reader.observation("must_not_write", &json!({})).is_err());
    reader.backup(&copy).unwrap();
    assert_eq!(std::fs::read_dir(&copy).unwrap().count(), 1);
    assert!(s.backup(&copy).is_err());
    let restored = Store::open(&copy).unwrap();
    assert_eq!(restored.all().unwrap()[0].id, l.id);
    assert!(restored.drained(&c.hosts[0].id).unwrap());
    assert_eq!(restored.observations().unwrap(), s.observations().unwrap());
    // Identity preservation is verified inside backup(); no new ledger is initialized.
    for path in [&copy, &copy.join("fleet.sqlite3")] {
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o077,
            0
        );
    }
    s.cancel(&l.id).unwrap();
    assert!(!restored.all().unwrap()[0].cancelled);
}

#[test]
fn disabled_discovery_ignores_old_profile_issues_but_reports_invalid_configuration() {
    let (s, _) = healthy();
    s.observation(
        "discovery:linux-smoke",
        &json!({"observed_at":0,"issue":"unavailable"}),
    )
    .unwrap();
    s.observation(
        "monitor:controller",
        &json!({"observed_at":NOW,"admissions_enabled":true,"discover":false}),
    )
    .unwrap();
    assert!(codes(&s, NOW).is_empty());
    s.observation(
        "discovery:configuration",
        &json!({"observed_at":NOW,"issue":"configuration_rejected"}),
    )
    .unwrap();
    assert_eq!(codes(&s, NOW), ["discovery_issue"]);
}

#[test]
fn legacy_queue_timestamp_is_unknown_instead_of_a_fabricated_wait() {
    let (mut s, c) = healthy();
    let mut l = s.enqueue(&c.profiles[0], "legacy").unwrap();
    l.enqueued_at = 0;
    s.save_at(&l, NOW).unwrap();
    let report = health::report(&s, NOW).unwrap();
    assert_eq!(report.oldest_queue_seconds, 0);
    assert_eq!(codes(&s, NOW), ["queue_age_unknown"]);
    assert_eq!(report.timings["enqueue_to_reservation"].count, 0);
}

#[test]
fn sandboxes_are_reported_by_client_state_failure_and_time_to_ready() {
    let (mut s, c) = healthy();
    let mut lease = |key: &str, sandbox: bool| {
        let mut lease = s.enqueue(&c.profiles[0], key).unwrap();
        lease.profile.sandbox = sandbox;
        lease
    };
    let queued = lease("queued", true);
    let mut ready = lease("ready", true);
    let mut expired = lease("expired", true);
    let mut failed = lease("failed", true);
    // A runner lease never counts as a sandbox, whatever its phase.
    let mut runner = lease("runner", false);
    ready.phase = "running".into();
    ready.running_since = Some(ready.enqueued_at + 3);
    ready.deadline = Some(NOW + 600);
    expired.phase = "running".into();
    expired.running_since = Some(expired.enqueued_at + 5);
    expired.deadline = Some(NOW - 1);
    failed.phase = "finished".into();
    failed.outcome = Some("failed".into());
    failed.failure = Some("create_rejected".into());
    runner.phase = "running".into();
    runner.running_since = Some(runner.enqueued_at + 40);
    runner.deadline = Some(NOW + 600);
    for l in [&queued, &ready, &expired, &failed, &runner] {
        s.save_at(l, NOW).unwrap();
    }
    let report = health::report(&s, NOW).unwrap();
    assert_eq!(
        report.sandboxes,
        [("ending", 1), ("queued", 1), ("ready", 1)].into()
    );
    assert_eq!(
        report.sandbox_failures,
        [("create_rejected".to_owned(), 1)].into()
    );
    let ready_in = &report.timings["sandbox_request_to_ready"];
    assert_eq!((ready_in.count, ready_in.max_seconds), (2, 5));
    let metrics = health::metrics(&report);
    for line in [
        "runner_fleet_sandboxes{state=\"queued\"} 1",
        "runner_fleet_sandboxes{state=\"starting\"} 0",
        "runner_fleet_sandboxes{state=\"ready\"} 1",
        "runner_fleet_sandboxes{state=\"ending\"} 1",
        "runner_fleet_sandbox_failures{failure=\"create_rejected\"} 1",
        "runner_fleet_lifecycle_seconds_count{stage=\"sandbox_request_to_ready\"} 2",
    ] {
        assert!(metrics.lines().any(|l| l == line), "{line}\n{metrics}");
    }
}
