#![allow(clippy::unwrap_used)]
use husker_fleet::{
    config::{Config, OwnerLimit},
    demand::{self, Job, Observation, Snapshot},
    store::Store,
};

const NOW: i64 = 2_000_000_000;

fn config() -> Config {
    let mut c: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    c.hosts[0].id = "a".into();
    c.hosts[0].slots = 4;
    c.hosts[0].cpus = 8;
    c.hosts[0].memory_mib = 12288;
    let mut b = c.hosts[0].clone();
    b.id = "b".into();
    b.url = "http://127.0.0.1:27777".into();
    c.hosts.push(b);
    c.profiles[0].hosts = vec!["a".into(), "b".into()];
    c.profiles[0].automatic = true;
    c.validate().unwrap();
    c
}

fn placements(s: &Store) -> Vec<String> {
    s.all()
        .unwrap()
        .iter()
        .filter_map(|l| l.host.as_ref().map(|h| h.id.clone()))
        .collect()
}

#[test]
fn spreads_cross_repository_burst_instead_of_filling_first_host() {
    let mut c = config();
    // Configuration order must not select the winning host.
    c.hosts.reverse();
    let mut s = Store::memory().unwrap();
    for n in 0..6 {
        let mut p = c.profiles[0].clone();
        p.repository = format!("example/repo-{n}");
        s.enqueue(&p, &format!("request-{n}")).unwrap();
    }
    s.admit(&c, NOW).unwrap();
    assert_eq!(placements(&s), ["a", "b", "a", "b", "a", "b"]);
}

#[test]
fn placement_prefers_worker_with_cached_profile_image() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let image = format!("oci://registry.example/fleet/agent@{digest}");
    let mut c = config();
    c.profiles[0].image = Some(image.clone());
    let mut s = Store::memory().unwrap();
    s.observation(
        &format!("image:b:{}", c.profiles[0].id),
        &serde_json::json!({"digest": digest, "state": "present"}),
    )
    .unwrap();
    s.enqueue(&c.profiles[0], "cached").unwrap();
    s.admit(&c, NOW).unwrap();
    let lease = s.all().unwrap().pop().unwrap();
    assert_eq!(lease.host.as_ref().unwrap().id, "b");
    assert_eq!(lease.placement["b"].reason, "selected");
    assert_eq!(
        lease.placement["b"].selection.as_deref(),
        Some("image_cached")
    );
    assert!(lease.placement["b"].image_cached);

    // An observation for a different digest is not a cache hit.
    let mut c2 = config();
    c2.profiles[0].image = Some(image);
    let mut s2 = Store::memory().unwrap();
    s2.observation(
        &format!("image:b:{}", c2.profiles[0].id),
        &serde_json::json!({
            "digest": format!("sha256:{}", "b".repeat(64)),
            "state": "present"
        }),
    )
    .unwrap();
    s2.enqueue(&c2.profiles[0], "not-cached").unwrap();
    s2.admit(&c2, NOW).unwrap();
    assert_eq!(
        s2.all().unwrap().pop().unwrap().host.unwrap().id,
        "a",
        "tie returns to deterministic host order when the cached digest differs"
    );
}

#[test]
fn cache_volume_serializes_leases_on_one_host_without_blocking_other_profiles() {
    let mut c = config();
    let mut cached = c.profiles[0].clone();
    cached.cache_volume = Some("cargo-cache".into());
    cached.hosts = vec!["a".into()];
    let mut other = cached.clone();
    other.id = "other-profile".into();
    other.cache_volume = None;
    c.profiles = vec![cached.clone(), other.clone()];
    let mut s = Store::memory().unwrap();
    let first = s.enqueue(&cached, "first").unwrap();
    let second = s.enqueue(&cached, "second").unwrap();
    s.enqueue(&other, "other").unwrap();
    s.admit(&c, NOW).unwrap();
    let first = s.lease(&first.id).unwrap().unwrap();
    let second = s.lease(&second.id).unwrap().unwrap();
    assert_eq!(first.phase, "reserved");
    assert_eq!(second.phase, "queued");
    assert_eq!(second.placement["a"].reason, "cache_volume_busy");
    let other = s.all().unwrap().pop().unwrap();
    assert_eq!(other.phase, "reserved");

    let mut finished = first;
    finished.phase = "finished".into();
    finished.outcome = Some("runner_exited".into());
    s.save(&finished).unwrap();
    s.admit(&c, NOW + 1).unwrap();
    assert_eq!(s.lease(&second.id).unwrap().unwrap().phase, "reserved");
}

#[test]
fn owner_limits_cap_active_repository_leases_and_unblock_when_one_finishes() {
    let mut c = config();
    c.owner_limits
        .insert("example/pilot".into(), OwnerLimit { max_active: 1 });
    let mut s = Store::memory().unwrap();
    let first = s.enqueue(&c.profiles[0], "first").unwrap();
    let second = s.enqueue(&c.profiles[0], "second").unwrap();
    s.admit(&c, NOW).unwrap();
    let first = s.lease(&first.id).unwrap().unwrap();
    let second = s.lease(&second.id).unwrap().unwrap();
    assert_eq!(first.phase, "reserved");
    assert_eq!(second.phase, "queued");
    assert_eq!(second.placement["a"].reason, "owner_limit");
    assert_eq!(second.placement["b"].reason, "owner_limit");

    let mut finished = first.clone();
    finished.phase = "finished".into();
    finished.outcome = Some("runner_exited".into());
    s.save(&finished).unwrap();
    s.admit(&c, NOW + 1).unwrap();
    assert_eq!(
        s.lease(&second.id).unwrap().unwrap().phase,
        "reserved",
        "queued owner work must proceed after an active lease finishes"
    );
}

#[test]
fn larger_hosts_take_proportional_share_and_overflow_stays_queued() {
    let mut c = config();
    c.hosts[0].slots = 2;
    c.hosts[0].cpus = 4;
    c.hosts[0].memory_mib = 6144;
    let mut s = Store::memory().unwrap();
    for n in 0..7 {
        s.enqueue(&c.profiles[0], &format!("request-{n}")).unwrap();
    }
    s.admit(&c, NOW).unwrap();
    assert_eq!(placements(&s), ["b", "a", "b", "b", "a", "b"]);
    assert_eq!(s.all().unwrap()[6].phase, "queued");
}

#[test]
fn balancing_accounts_for_cpu_and_memory_not_just_runner_count() {
    for memory_bound in [false, true] {
        let c = config();
        let mut s = Store::memory().unwrap();
        let mut large = c.profiles[0].clone();
        large.cpus = if memory_bound { 1 } else { 6 };
        large.memory_mib = if memory_bound { 9216 } else { 256 };
        let mut held = s.enqueue(&large, "large").unwrap();
        held.host = Some(c.hosts[0].clone());
        held.phase = "running".into();
        s.save(&held).unwrap();
        let mut small = c.profiles[0].clone();
        small.cpus = 1;
        small.memory_mib = 256;
        let mut other = s.enqueue(&small, "small").unwrap();
        other.host = Some(c.hosts[1].clone());
        other.phase = "running".into();
        s.save(&other).unwrap();
        s.enqueue(&small, "new").unwrap();
        s.admit(&c, NOW).unwrap();
        assert_eq!(placements(&s)[2], "b");
    }
}

#[test]
fn restart_preserves_cleanup_reservations_and_respects_drains_and_eligibility() {
    let c = config();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    {
        let mut s = Store::init(&path).unwrap();
        let mut uncertain = s.enqueue(&c.profiles[0], "uncertain").unwrap();
        uncertain.host = Some(c.hosts[0].clone());
        uncertain.phase = "cleaning".into();
        uncertain.create_uncertain = true;
        s.save(&uncertain).unwrap();
        s.enqueue(&c.profiles[0], "new").unwrap();
    }
    let mut s = Store::open(&path).unwrap();
    s.admit(&c, NOW).unwrap();
    assert_eq!(placements(&s), ["a", "b"]);
    s.drain("b", true).unwrap();
    s.enqueue(&c.profiles[0], "drained").unwrap();
    s.admit(&c, NOW).unwrap();
    assert_eq!(placements(&s)[2], "a");
    let mut restricted = c.profiles[0].clone();
    restricted.hosts = vec!["b".into()];
    s.enqueue(&restricted, "restricted").unwrap();
    s.admit(&c, NOW).unwrap();
    assert_eq!(s.all().unwrap()[3].phase, "queued");
    s.drain("b", false).unwrap();
    s.admit(&c, NOW).unwrap();
    assert_eq!(placements(&s)[3], "b");
}

#[test]
fn automatic_burst_scales_across_hosts_then_withdraws_unsent_capacity() {
    let c = config();
    let mut s = Store::memory().unwrap();
    let observation = |count| Observation {
        profile: c.profiles[0].clone(),
        observed_at: NOW,
        failure: None,
        snapshot: Some(Snapshot {
            jobs: (1..=count)
                .map(|id| Job {
                    id,
                    labels: c.profiles[0].labels.clone(),
                })
                .collect(),
            ..Snapshot::default()
        }),
    };
    let report = demand::apply(&mut s, &c, vec![observation(4)], NOW).unwrap();
    assert_eq!(report[0].added, 4);
    s.admit(&c, NOW).unwrap();
    assert_eq!(placements(&s), ["a", "b", "a", "b"]);
    // Re-observing the same jobs must not launch duplicate runners.
    assert_eq!(
        demand::apply(&mut s, &c, vec![observation(4)], NOW).unwrap()[0].added,
        0
    );
    let mut running = s.all().unwrap()[0].clone();
    running.phase = "running".into();
    running.runner_id = Some(42);
    s.save(&running).unwrap();
    let report = demand::apply(&mut s, &c, vec![observation(0)], NOW).unwrap();
    assert_eq!(report[0].cancelled, 3);
    let rows = s.all().unwrap();
    assert!(!rows[0].cancelled); // Executing work survives scale-down.
    assert!(rows[1..].iter().all(|l| l.cancelled));
}

#[test]
fn public_egress_configuration_rejects_empty_unsafe_or_incompatible_requests() {
    let source = include_str!("../fleet.example.toml");
    let mut cfg: Config = toml::from_str(source).unwrap();
    for addresses in [vec![], vec!["0.0.0.0"], vec!["203.0.113.9", "203.0.113.9"]] {
        cfg.profiles[0].public_egress_deny =
            Some(addresses.iter().map(|ip| ip.parse().unwrap()).collect());
        assert!(cfg.validate().is_err());
    }
    cfg.profiles[0].public_egress_deny = Some(vec!["203.0.113.9".parse().unwrap()]);
    assert!(cfg.validate().is_ok());
    cfg.hosts[0].backend = husker_fleet::config::HostBackend::AppleVz;
    cfg.hosts[0].architecture = husker_fleet::config::Architecture::Arm64;
    cfg.profiles[0].architecture = husker_fleet::config::Architecture::Arm64;
    assert!(
        cfg.validate()
            .unwrap_err()
            .to_string()
            .contains("incompatible profile host")
    );
}

#[test]
fn placement_records_drain_pressure_and_projected_load_at_decision_time() {
    let c = config();
    let mut store = Store::memory().unwrap();
    store.drain("b", true).unwrap();
    let mut p = c.profiles[0].clone();
    p.memory_mib = 8192;
    let first = store.enqueue(&p, "one").unwrap();
    let second = store.enqueue(&p, "two").unwrap();
    store.admit(&c, NOW).unwrap();
    let decision = |store: &Store, id: &str| {
        let row = store.lease(id).unwrap().unwrap();
        serde_json::to_value(row).unwrap()["placement"].clone()
    };
    let original = decision(&store, &first.id);
    assert_eq!(original["a"]["reason"], "selected");
    assert_eq!(
        original["a"]["projected_load"],
        serde_json::json!([8192, 12288])
    );
    assert_eq!(
        decision(&store, &second.id)["a"]["reason"],
        "insufficient_memory"
    );
    assert_eq!(decision(&store, &second.id)["b"]["reason"], "drained");
    store.drain("b", false).unwrap();
    store.admit(&c, NOW + 1).unwrap();
    assert_eq!(decision(&store, &second.id)["b"]["reason"], "selected");
    assert_eq!(decision(&store, &first.id), original);
}

#[test]
fn admission_history_survives_restart_and_reports_who_won_the_last_slot() {
    let mut c = config();
    c.hosts[0].slots = 1;
    c.profiles[0].hosts = vec!["a".into()];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let mut s = Store::init(&path).unwrap();
    let waiting = s.enqueue(&c.profiles[0], "waiting").unwrap();
    s.drain("a", true).unwrap();
    s.admit(&c, NOW).unwrap();
    s.admit(&c, NOW + 1).unwrap();
    s.drain("a", false).unwrap();
    let mut urgent = c.profiles[0].clone();
    urgent.priority = 99;
    let winner = s.enqueue(&urgent, "urgent").unwrap();
    s.admit(&c, NOW + 2).unwrap();
    let mut held = s.lease(&winner.id).unwrap().unwrap();
    held.phase = "finished".into();
    s.save_at(&held, NOW + 10).unwrap();
    s.admit(&c, NOW + 10).unwrap();
    drop(s);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .arg("--state")
        .arg(path)
        .args(["explain", &waiting.id])
        .output()
        .unwrap();
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let events = report["decisions"].as_array().expect("decision history");
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["at"], NOW);
    assert_eq!(events[0]["placement"]["a"]["reason"], "drained");
    assert_eq!(events[1]["placement"]["a"]["reason"], "no_slots");
    assert_eq!(events[1]["placement"]["a"]["precedence"], "priority");
    assert_eq!(events[2]["placement"]["a"]["reason"], "selected");
    assert_eq!(events[2]["at"], NOW + 10);
    assert!(!report.to_string().contains(&winner.id));
}

#[test]
fn flexible_work_preserves_the_only_available_worker_for_a_restricted_job() {
    let mut c = config();
    for h in &mut c.hosts {
        h.slots = 1;
    }
    let mut s = Store::memory().unwrap();
    s.enqueue(&c.profiles[0], "flexible").unwrap();
    let mut special = c.profiles[0].clone();
    special.hosts = vec!["a".into()];
    s.enqueue(&special, "restricted").unwrap();
    s.admit(&c, NOW).unwrap();
    assert_eq!(placements(&s), ["b", "a"]);
    let first = serde_json::to_value(&s.all().unwrap()[0]).unwrap();
    assert_eq!(first["placement"]["b"]["selection"], "preserve_capacity");
}

#[test]
fn comparable_successes_break_load_ties_without_overriding_availability() {
    for (count, drained, expected) in [(2, false, "a"), (3, false, "b"), (3, true, "a")] {
        let c = config();
        let mut s = Store::memory().unwrap();
        for host in &c.hosts {
            for n in 0..count {
                let mut l = s
                    .enqueue(&c.profiles[0], &format!("{}-{n}", host.id))
                    .unwrap();
                l.host = Some(host.clone());
                l.phase = "finished".into();
                l.outcome = Some("runner_exited".into());
                let duration = if host.id == "a" { 90 } else { 30 };
                l.running_since = Some(NOW - 100 - duration);
                l.reserved_at = Some(NOW - 110 - duration);
                s.save_at(&l, NOW - 100).unwrap();
            }
        }
        s.drain("b", drained).unwrap();
        let job = s.enqueue(&c.profiles[0], "job").unwrap();
        s.admit(&c, NOW).unwrap();
        let lease = s.lease(&job.id).unwrap().unwrap();
        assert_eq!(lease.host.as_ref().unwrap().id, expected);
        if expected == "b" {
            let d = serde_json::to_value(&lease.placement).unwrap();
            assert_eq!(d["b"]["median_seconds"], 30);
            assert_eq!(d["b"]["selection"], "shorter_runtime");
        }
    }
}

#[test]
fn flexible_work_preserves_capacity_for_a_burst_of_pinned_jobs() {
    let mut c = config();
    for h in &mut c.hosts {
        h.slots = 2;
    }
    let mut s = Store::memory().unwrap();
    s.enqueue(&c.profiles[0], "flexible").unwrap();
    let mut pinned = c.profiles[0].clone();
    pinned.hosts = vec!["a".into()];
    s.enqueue(&pinned, "first").unwrap();
    s.enqueue(&pinned, "second").unwrap();
    s.admit(&c, NOW).unwrap();
    assert_eq!(placements(&s), ["b", "a", "a"]);
}

#[test]
fn host_labels_and_taints_filter_placement_with_explanations() {
    use husker_fleet::config::{Taint, Toleration};
    let mut c = config();
    c.hosts[0].labels.insert("zone".into(), "east".into());
    c.hosts[1].labels.insert("zone".into(), "west".into());
    c.profiles[0]
        .host_selector
        .insert("zone".into(), "east".into());
    let mut s = Store::memory().unwrap();
    s.enqueue(&c.profiles[0], "labelled").unwrap();
    s.admit(&c, NOW).unwrap();
    let labels = s.all().unwrap();
    assert_eq!(labels[0].host.as_ref().unwrap().id, "a");
    assert_eq!(labels[0].placement["b"].reason, "host_label_mismatch");

    c.hosts[0].taints.push(Taint {
        key: "gpu".into(),
        value: Some("a100".into()),
    });
    let mut s = Store::memory().unwrap();
    s.enqueue(&c.profiles[0], "untolerated").unwrap();
    s.admit(&c, NOW).unwrap();
    let untolerated = s.all().unwrap();
    assert!(untolerated[0].host.is_none());
    assert_eq!(untolerated[0].placement["a"].reason, "tainted");

    c.profiles[0].tolerations.push(Toleration {
        key: "gpu".into(),
        value: Some("h100".into()),
    });
    let mut s = Store::memory().unwrap();
    s.enqueue(&c.profiles[0], "wrong-value").unwrap();
    s.admit(&c, NOW).unwrap();
    assert_eq!(s.all().unwrap()[0].placement["a"].reason, "tainted");

    c.profiles[0].tolerations[0].value = Some("a100".into());
    let mut s = Store::memory().unwrap();
    s.enqueue(&c.profiles[0], "exact").unwrap();
    s.admit(&c, NOW).unwrap();
    assert_eq!(s.all().unwrap()[0].host.as_ref().unwrap().id, "a");

    // A valueless toleration matches any value and a valueless taint matches any toleration key.
    let mut p = c.profiles[0].clone();
    p.tolerations = vec![Toleration {
        key: "gpu".into(),
        value: None,
    }];
    assert!(husker_fleet::config::tolerates(
        &p,
        &Taint {
            key: "gpu".into(),
            value: Some("any".into()),
        }
    ));
    p.tolerations = vec![Toleration {
        key: "maintenance".into(),
        value: Some("anything".into()),
    }];
    assert!(husker_fleet::config::tolerates(
        &p,
        &Taint {
            key: "maintenance".into(),
            value: None,
        }
    ));
}

#[test]
fn spread_keeps_an_owner_off_a_host_when_another_is_free() {
    let c = config();
    let mut held_profile = c.profiles[0].clone();
    held_profile.repository = "example/other".into();
    let mut store = Store::memory().unwrap();
    let mut held = store.enqueue(&held_profile, "held").unwrap();
    held.host = Some(c.hosts[1].clone());
    held.phase = "running".into();
    store.save(&held).unwrap();

    let mut spread = c.profiles[0].clone();
    spread.repository = "example/spread".into();
    spread.spread = true;
    for n in 0..3 {
        store.enqueue(&spread, &format!("request-{n}")).unwrap();
    }
    store.admit(&c, NOW).unwrap();
    let leases = store.all().unwrap();
    assert_eq!(
        leases
            .iter()
            .map(|l| l.host.as_ref().map(|h| h.id.as_str()))
            .collect::<Vec<_>>(),
        [Some("b"), Some("a"), Some("b"), Some("a")]
    );
    // The second owner lease picks the conflict-free host even though it is more loaded.
    assert_eq!(leases[2].placement["a"].reason, "owner_spread");
    assert_eq!(leases[2].placement["a"].owner_leases, Some(1));
    assert_eq!(leases[2].placement["b"].reason, "selected");
    assert_eq!(leases[2].placement["b"].owner_leases, Some(0));
    // Once every eligible host has an owner lease, normal load placement resumes.
    assert_eq!(leases[3].placement["a"].reason, "selected");
    assert_eq!(leases[3].placement["b"].reason, "eligible");
    assert_eq!(leases[3].placement["a"].owner_leases, Some(1));
}

#[test]
fn repeated_worker_changes_leave_bounded_history_and_a_visible_cutoff() {
    let c = config();
    let mut store = Store::memory().unwrap();
    let mut job = c.profiles[0].clone();
    job.hosts = vec!["a".into()];
    job.memory_mib = 16384;
    let id = store.enqueue(&job, "waiting").unwrap().id;
    for n in 0..35 {
        store.drain("a", n % 2 == 0).unwrap();
        store.admit(&c, NOW + n).unwrap();
    }
    let record = store.lease(&id).unwrap().unwrap();
    assert!(record.decisions_truncated);
    assert_eq!(record.decisions.len(), 32);
    assert_eq!(record.decisions[0].at, NOW + 3);
    assert_eq!(record.decisions[31].at, NOW + 34);
    assert_eq!(record.placement["a"].reason, "drained");
}
