#![allow(clippy::unwrap_used)]
use husker_fleet::{
    config::Config,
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
