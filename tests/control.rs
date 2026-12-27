#![allow(clippy::unwrap_used)]
use husker_fleet::{
    config::{ApiClient, Config, OwnerLimit},
    store::{SandboxRefusal, Store},
};
use serde_json::json;

const NOW: i64 = 2_000_000_000;

fn example() -> Config {
    Config::parse(include_str!("../fleet.example.toml")).unwrap()
}

fn sandbox_profile(config: &mut Config) -> husker_fleet::config::Profile {
    let p = &mut config.profiles[0];
    p.sandbox = true;
    p.direct = false;
    p.repository.clear();
    p.github_token_env.clear();
    p.labels.clear();
    p.automatic = false;
    p.clone()
}

fn client(profiles: Vec<&str>, max_sandboxes: u32) -> ApiClient {
    ApiClient {
        id: "agents".into(),
        token_env: "TOK".into(),
        profiles: profiles.into_iter().map(str::to_owned).collect(),
        max_sandboxes,
        max_cpus: None,
        max_memory_mib: None,
    }
}

#[test]
fn priority_classes_resolve_on_parse_and_reject_conflicts() {
    let base = include_str!("../fleet.example.toml");
    let text = format!(
        "{}\n[priority_classes]\ninteractive = 90\nbatch = 10\n",
        base.replace(
            "image_marker = \"fleet-linux-v1\"",
            "image_marker = \"fleet-linux-v1\"\npriority_class = \"batch\""
        )
    );
    let config = Config::parse(&text).unwrap();
    assert_eq!(config.profiles[0].priority, 10);
    assert_eq!(config.profiles[0].priority_class, None);

    let conflict = format!(
        "{}\n[priority_classes]\nbatch = 10\n",
        base.replace(
            "image_marker = \"fleet-linux-v1\"",
            "image_marker = \"fleet-linux-v1\"\npriority = 60\npriority_class = \"batch\""
        )
    );
    assert!(
        Config::parse(&conflict)
            .err()
            .unwrap()
            .to_string()
            .contains("both priority_class")
    );

    let unknown = format!(
        "{}\n[priority_classes]\nbatch = 10\n",
        base.replace(
            "image_marker = \"fleet-linux-v1\"",
            "image_marker = \"fleet-linux-v1\"\npriority_class = \"missing\""
        )
    );
    assert!(
        Config::parse(&unknown)
            .err()
            .unwrap()
            .to_string()
            .contains("unknown priority class")
    );

    let invalid = format!("{}\n[priority_classes]\nbatch = 101\n", base);
    assert!(
        Config::parse(&invalid)
            .err()
            .unwrap()
            .to_string()
            .contains("0..=100")
    );
}

#[test]
fn owner_limits_cap_api_client_leases_across_profiles() {
    let mut config = example();
    let profile = sandbox_profile(&mut config);
    config.hosts[0].slots = 4;
    config.hosts[0].cpus = 8;
    config.hosts[0].memory_mib = 8192;
    config
        .owner_limits
        .insert("agents".into(), OwnerLimit { max_active: 1 });
    let agents = client(vec!["linux-smoke"], 8);
    let mut store = Store::memory().unwrap();
    let first = store.sandbox(&profile, &agents, "first").unwrap();
    let second = store.sandbox(&profile, &agents, "second").unwrap();
    store.admit(&config, 2_000_000_000).unwrap();
    let first = store.lease(&first.id).unwrap().unwrap();
    let second = store.lease(&second.id).unwrap().unwrap();
    assert_eq!(first.phase, "reserved");
    assert_eq!(second.phase, "queued");
    assert_eq!(second.placement["linux-pilot"].reason, "owner_limit");
}

#[test]
fn owner_limits_block_warm_claim_until_capacity_frees() {
    let now = chrono::Utc::now().timestamp();
    let mut config = example();
    let profile = sandbox_profile(&mut config);
    let mut warmed = profile.clone();
    warmed.warm_pool = 1;
    config.hosts[0].slots = 4;
    config.hosts[0].cpus = 8;
    config.hosts[0].memory_mib = 8192;
    config
        .owner_limits
        .insert("agents".into(), OwnerLimit { max_active: 1 });
    let agents = client(vec!["linux-smoke"], 8);
    let mut store = Store::memory().unwrap();
    let active = store.sandbox(&profile, &agents, "active").unwrap();
    let mut active = store.lease(&active.id).unwrap().unwrap();
    active.phase = "running".into();
    active.host = Some(config.hosts[0].clone());
    store.save(&active).unwrap();
    let mut warm = store.enqueue_warm(&warmed).unwrap();
    warm.phase = "running".into();
    warm.host = Some(config.hosts[0].clone());
    warm.deadline = Some(now + i64::from(warmed.lifetime_secs));
    warm.running_since = Some(now);
    store.save(&warm).unwrap();

    let second = store
        .sandbox_with_config(&config, &profile, &agents, "second")
        .unwrap();
    assert_ne!(second.id, warm.id);
    assert_eq!(second.phase, "queued");
    assert_eq!(
        store.lease(&warm.id).unwrap().unwrap().key,
        warm.key,
        "capped owner must not claim an unassigned standby lease"
    );

    active.phase = "finished".into();
    active.outcome = Some("released".into());
    store.save(&active).unwrap();
    let third = store
        .sandbox_with_config(&config, &profile, &agents, "third")
        .unwrap();
    assert_eq!(third.id, warm.id);
    assert!(third.claimed_at.is_some());
}

#[test]
fn cache_volume_config_validation_rejects_unsafe_names() {
    let mut config = example();
    config.profiles[0].cache_volume = Some("cargo-cache".into());
    config.validate().unwrap();
    for bad in ["", ".hidden", "has/slash", "has space", &"x".repeat(65)] {
        config.profiles[0].cache_volume = Some(bad.into());
        assert!(config.validate().is_err(), "{bad}");
    }
    config.profiles[0].cache_volume = Some("cargo-cache".into());
    config.profiles[0].sandbox = true;
    config.profiles[0].direct = false;
    config.profiles[0].repository.clear();
    config.profiles[0].github_token_env.clear();
    config.profiles[0].labels.clear();
    config.profiles[0].automatic = false;
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("cache_volume"), "{err}");
}

#[test]
fn owner_limit_config_validation_and_limits() {
    let mut config = example();
    config
        .owner_limits
        .insert("agents".into(), OwnerLimit { max_active: 0 });
    assert!(config.validate().is_err());
    config
        .owner_limits
        .insert("".into(), OwnerLimit { max_active: 1 });
    assert!(config.validate().is_err());
    config.owner_limits.clear();
    config
        .owner_limits
        .insert("agents".into(), OwnerLimit { max_active: 2 });
    config.validate().unwrap();
}

#[test]
fn client_resource_quotas_apply_to_explicit_and_matching_requests() {
    let mut config = example();
    let mut profile = sandbox_profile(&mut config);
    profile.cpus = 1;
    profile.memory_mib = 512;
    let mut store = Store::memory().unwrap();
    let mut limited = client(vec!["linux-smoke"], 5);
    limited.max_cpus = Some(2);
    limited.max_memory_mib = Some(1024);
    for key in ["first", "second"] {
        store.sandbox(&profile, &limited, key).unwrap();
    }
    let refused = store.sandbox(&profile, &limited, "third").unwrap_err();
    assert_eq!(
        refused.downcast_ref::<SandboxRefusal>(),
        Some(&SandboxRefusal::Quota)
    );
    let mut memory_limited = client(vec!["linux-smoke"], 5);
    memory_limited.max_memory_mib = Some(1024);
    let mut memory_store = Store::memory().unwrap();
    for key in ["m1", "m2"] {
        memory_store
            .sandbox(&profile, &memory_limited, key)
            .unwrap();
    }
    assert_eq!(
        memory_store
            .sandbox(&profile, &memory_limited, "m3")
            .unwrap_err()
            .downcast_ref::<SandboxRefusal>(),
        Some(&SandboxRefusal::Quota)
    );

    // Matching requests skip profiles that exceed quota, and report quota
    // exhaustion only when profiles matched the requirements.
    let mut large = profile.clone();
    large.id = "large".into();
    large.cpus = 2;
    large.memory_mib = 512;
    large.egress_https = None;
    large.public_egress_deny = None;
    let mut small = profile.clone();
    small.id = "small".into();
    small.cpus = 1;
    small.memory_mib = 1024;
    small.egress_https = None;
    small.public_egress_deny = None;
    config.profiles = vec![large, small];
    let mut match_client = client(vec!["large", "small"], 5);
    match_client.max_cpus = Some(1);
    match_client.max_memory_mib = Some(4096);
    let mut matching_store = Store::memory().unwrap();
    let req = husker_fleet::store::placement::Requirements {
        cpus: Some(1),
        memory_mib: Some(512),
        ..Default::default()
    };
    let chosen = matching_store
        .sandbox_matching(&config, &match_client, "skip-large", req.clone())
        .unwrap();
    assert_eq!(chosen.profile.id, "small");
    // With both profiles quota-blocked the same request reports quota.
    let mut tiny_store = Store::memory().unwrap();
    let mut tight = client(vec!["large", "small"], 5);
    tight.max_cpus = Some(1);
    tight.max_memory_mib = Some(512);
    assert_eq!(
        tiny_store
            .sandbox_matching(&config, &tight, "no-room", req)
            .unwrap_err()
            .downcast_ref::<SandboxRefusal>(),
        Some(&SandboxRefusal::Quota)
    );
    // Requirements that match nothing still report no match.
    let none = husker_fleet::store::placement::Requirements {
        cpus: Some(99),
        ..Default::default()
    };
    assert_eq!(
        tiny_store
            .sandbox_matching(&config, &tight, "none", none)
            .unwrap_err()
            .downcast_ref::<SandboxRefusal>(),
        Some(&SandboxRefusal::NoMatch)
    );
}

#[test]
fn quota_configuration_must_be_positive() {
    let mut config = example();
    let mut bad = client(vec!["linux-smoke"], 1);
    bad.max_cpus = Some(0);
    config.api_clients = vec![bad];
    assert!(config.validate().is_err());
    config.api_clients[0].max_cpus = Some(1);
    config.api_clients[0].max_memory_mib = Some(0);
    assert!(config.validate().is_err());
}

#[test]
fn capacity_host_conditions_use_fresh_reachability_observations() {
    let config = example();
    let store = Store::memory().unwrap();
    store
        .observation(
            "monitor:controller",
            &json!({"observed_at": NOW, "interval_secs": 5}),
        )
        .unwrap();
    store
        .observation(
            "monitor:host:linux-pilot",
            &json!({"observed_at": NOW, "reachable": true}),
        )
        .unwrap();
    let fresh = store.capacity(&config, None, NOW + 10).unwrap();
    assert_eq!(fresh["hosts"][0]["reachable"], true);
    assert_eq!(fresh["hosts"][0]["conditions"][0]["reason"], "Reachable");
    let stale = store.capacity(&config, None, NOW + 1000).unwrap();
    assert!(stale["hosts"][0]["reachable"].is_null());
    assert_eq!(stale["hosts"][0]["conditions"][0]["reason"], "NotObserved");
}

#[test]
fn host_labels_and_taints_are_validated() {
    let mut config = example();
    config.hosts[0].labels.insert("bad key".into(), "x".into());
    assert!(config.validate().is_err());
    let mut config = example();
    config.hosts[0].labels.insert("zone".into(), "".into());
    assert!(config.validate().is_err());
    let mut config = example();
    config.hosts[0].taints.push(husker_fleet::config::Taint {
        key: "gpu".into(),
        value: Some("a100".into()),
    });
    config.hosts[0].taints.push(husker_fleet::config::Taint {
        key: "gpu".into(),
        value: None,
    });
    assert!(config.validate().is_err());
    let mut config = example();
    config.hosts[0].taints.push(husker_fleet::config::Taint {
        key: "gpu".into(),
        value: Some("a100".into()),
    });
    assert!(
        config
            .validate()
            .err()
            .unwrap()
            .to_string()
            .contains("selector or tolerations")
    );
}

#[test]
fn audit_log_is_ordered_bounded_and_safe_on_old_ledgers() {
    let store = Store::memory().unwrap();
    for (index, action) in ["submit", "drain", "resume"].into_iter().enumerate() {
        store
            .record_audit(&json!({"audit": action, "at": NOW + index as i64, "lease": index}))
            .unwrap();
    }
    let entries = store.audit_log(10).unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|e| e["audit"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["submit", "drain", "resume"]
    );
    assert_eq!(store.audit_log(1).unwrap().len(), 1);
    assert_eq!(store.audit_log(1).unwrap()[0]["audit"], "resume");

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let store = Store::init(&state).unwrap();
    drop(store);
    let conn = rusqlite::Connection::open(state.join("fleet.sqlite3")).unwrap();
    conn.execute("DROP TABLE audit", []).unwrap();
    drop(conn);
    let old = Store::open_read_only(&state).unwrap();
    assert!(old.audit_log(10).unwrap().is_empty());
}

#[test]
fn audit_log_keeps_the_newest_ten_thousand_entries() {
    let store = Store::memory().unwrap();
    for index in 0..10_050 {
        store
            .record_audit(&json!({"audit": "exec", "at": NOW, "index": index}))
            .unwrap();
    }
    let entries = store.audit_log(20_000).unwrap();
    assert_eq!(entries.len(), 10_000);
    assert_eq!(entries.first().unwrap()["index"], 50);
    assert_eq!(entries.last().unwrap()["index"], 10_049);
}

#[test]
fn verified_restore_creates_private_state_and_refuses_unsafe_sources() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let live = root.path().join("live");
    let mut store = Store::init(&live).unwrap();
    let config = example();
    let lease = store.enqueue(&config.profiles[0], "restored-one").unwrap();
    store.drain(&config.hosts[0].id, true).unwrap();
    store
        .record_audit(&json!({"audit": "enqueue", "at": NOW, "lease": lease.id}))
        .unwrap();
    let backup = root.path().join("backup");
    store.backup(&backup).unwrap();
    let destination = root.path().join("restored");
    Store::restore(&backup, &destination).unwrap();
    assert_eq!(
        std::fs::metadata(&destination)
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
    assert_eq!(
        std::fs::metadata(destination.join("fleet.sqlite3"))
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
    let restored = Store::open(&destination).unwrap();
    assert_eq!(restored.all().unwrap()[0].id, lease.id);
    assert!(restored.drained(&config.hosts[0].id).unwrap());
    assert_eq!(restored.audit_log(10).unwrap().len(), 1);
    // An existing destination is never overwritten.
    assert!(Store::restore(&backup, &destination).is_err());

    // A symlinked backup directory and a non-private backup file are refused.
    let link = root.path().join("backup-link");
    std::os::unix::fs::symlink(&backup, &link).unwrap();
    assert!(Store::restore(&link, &root.path().join("from-link")).is_err());
    let exposed = root.path().join("exposed");
    std::fs::create_dir(&exposed).unwrap();
    std::fs::copy(backup.join("fleet.sqlite3"), exposed.join("fleet.sqlite3")).unwrap();
    std::fs::set_permissions(
        exposed.join("fleet.sqlite3"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(Store::restore(&exposed, &root.path().join("from-exposed")).is_err());

    // Corrupt bytes and an unknown schema version are refused without leaving state.
    let corrupt = root.path().join("corrupt");
    std::fs::create_dir(&corrupt).unwrap();
    std::fs::set_permissions(&corrupt, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(corrupt.join("fleet.sqlite3"), b"not a database").unwrap();
    std::fs::set_permissions(
        corrupt.join("fleet.sqlite3"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let target = root.path().join("from-corrupt");
    assert!(Store::restore(&corrupt, &target).is_err());
    assert!(!target.exists());

    let future = root.path().join("future");
    std::fs::create_dir(&future).unwrap();
    std::fs::set_permissions(&future, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::copy(backup.join("fleet.sqlite3"), future.join("fleet.sqlite3")).unwrap();
    std::fs::set_permissions(
        future.join("fleet.sqlite3"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let conn = rusqlite::Connection::open(future.join("fleet.sqlite3")).unwrap();
    conn.execute("UPDATE meta SET value='2' WHERE key='schema'", [])
        .unwrap();
    drop(conn);
    let target = root.path().join("from-future");
    assert!(Store::restore(&future, &target).is_err());
    assert!(!target.exists());
}

#[test]
fn quotas_and_spread_work_together_across_hosts() {
    let mut config = example();
    config.hosts[0].slots = 2;
    let mut second = config.hosts[0].clone();
    second.id = "linux-two".into();
    second.url = "http://127.0.0.1:27778".into();
    config.hosts.push(second);
    let mut profile = sandbox_profile(&mut config);
    profile.id = "spread-box".into();
    profile.hosts = vec!["linux-pilot".into(), "linux-two".into()];
    profile.spread = true;
    profile.cpus = 1;
    profile.memory_mib = 512;
    config.profiles = vec![profile.clone()];
    let mut spread_client = client(vec!["spread-box"], 2);
    spread_client.max_cpus = Some(2);
    spread_client.max_memory_mib = Some(1024);
    let mut store = Store::memory().unwrap();
    let first = store.sandbox(&profile, &spread_client, "one").unwrap();
    let second = store.sandbox(&profile, &spread_client, "two").unwrap();
    let refused = store
        .sandbox(&profile, &spread_client, "three")
        .unwrap_err();
    assert_eq!(
        refused.downcast_ref::<SandboxRefusal>(),
        Some(&SandboxRefusal::Quota)
    );
    store.admit(&config, NOW).unwrap();
    let a = store.lease(&first.id).unwrap().unwrap();
    let b = store.lease(&second.id).unwrap().unwrap();
    let host_a = a.host.expect("first placed").id;
    let host_b = b.host.expect("second placed").id;
    assert_ne!(
        host_a, host_b,
        "spread places each owner lease on another host"
    );
    assert_eq!(a.phase, "reserved");
    assert_eq!(b.phase, "reserved");
    assert_eq!(
        store.audit_log(10).unwrap().len(),
        0,
        "quota refusal and admission leave no implicit audit entries"
    );
}

#[test]
fn backup_under_concurrent_writes_restores_a_consistent_snapshot() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let live = root.path().join("live");
    let store = Store::init(&live)?;
    let config = example();
    let profile = config.profiles[0].clone();
    let writer_state = live.clone();
    let writer_profile = profile.clone();
    let writer = std::thread::spawn(move || -> anyhow::Result<()> {
        let mut writer_store = Store::open(&writer_state)?;
        for index in 0..40 {
            writer_store.enqueue(&writer_profile, &format!("load-{index}"))?;
            writer_store.record_audit(&json!({
                "audit": "enqueue",
                "at": NOW + index,
                "lease": index,
            }))?;
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        Ok(())
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while store.all()?.is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "concurrent writer made no progress"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let backup = root.path().join("backup");
    store.backup(&backup)?;
    writer
        .join()
        .map_err(|_| anyhow::anyhow!("writer thread panicked"))??;
    let restored_dir = root.path().join("restored");
    Store::restore(&backup, &restored_dir)?;
    let restored = Store::open(&restored_dir)?;
    let live_leases = store.all()?;
    let snapshot_leases = restored.all()?;
    assert!(!snapshot_leases.is_empty());
    assert!(snapshot_leases.len() <= live_leases.len());
    let live_ids: std::collections::HashSet<_> =
        live_leases.iter().map(|lease| lease.id.clone()).collect();
    assert!(
        snapshot_leases
            .iter()
            .all(|lease| live_ids.contains(&lease.id))
    );
    let live_audit = store.audit_log(1000)?;
    let restored_audit = restored.audit_log(1000)?;
    assert!(
        restored_audit
            .iter()
            .all(|entry| live_audit.contains(entry))
    );
    assert_eq!(live_leases.len(), 40);
    assert_eq!(live_audit.len(), 40);
    Ok(())
}

#[test]
fn resume_lifts_drain_deadline_circuit_and_quarantine_together() {
    let store = Store::memory().unwrap();
    store
        .drain_with_deadline("h1", true, Some(NOW + 30))
        .unwrap();
    for n in 0..5 {
        let _ = store.record_host_failure("h1", NOW + n).unwrap();
    }
    assert!(store.drained("h1").unwrap());
    assert_eq!(store.drain_deadline("h1").unwrap(), Some(NOW + 30));
    assert!(store.quarantined("h1").unwrap());
    assert!(store.host_circuit_open("h1", NOW + 5).unwrap());
    store.resume("h1").unwrap();
    assert!(!store.drained("h1").unwrap());
    assert_eq!(store.drain_deadline("h1").unwrap(), None);
    assert!(!store.quarantined("h1").unwrap());
    assert!(!store.host_circuit_open("h1", NOW + 5).unwrap());
}

#[test]
fn controller_lock_fences_concurrent_controllers_in_the_same_state() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let _store = Store::init(&state).unwrap();
    let lock = Store::controller_lock(&state).unwrap();
    assert!(Store::controller_lock(&state).is_err());
    drop(lock);
    let _again = Store::controller_lock(&state).unwrap();
}

#[test]
fn disk_requirements_and_reservations_follow_the_whole_profile() {
    let mut config = example();
    let mut profile = sandbox_profile(&mut config);
    let agent = client(vec!["linux-smoke"], 4);
    let mut store = Store::memory().unwrap();
    let request = |size| {
        serde_json::from_value(json!({
            "os":"linux", "architecture":"x64", "cpus":1, "memory_mib":512, "disk_mib":size
        }))
        .unwrap()
    };
    assert!(
        store
            .sandbox_matching(&config, &agent, "unknown", request(1))
            .is_err()
    );
    config.hosts.truncate(1);
    let mut host = serde_json::to_value(&config.hosts[0]).unwrap();
    host["disk_mib"] = json!(4096);
    host["slots"] = json!(4);
    host["cpus"] = json!(8);
    host["memory_mib"] = json!(8192);
    config.hosts[0] = serde_json::from_value(host).unwrap();
    profile.memory_mib = 1024;
    profile.cpus = 2;
    let mut p = serde_json::to_value(&profile).unwrap();
    p["disk_mib"] = json!(4096);
    config.profiles = vec![serde_json::from_value(p).unwrap()];
    assert!(
        store
            .sandbox_matching(&config, &agent, "large", request(4097))
            .is_err()
    );
    assert!(
        store
            .sandbox_matching(&config, &agent, "zero", request(0))
            .is_err()
    );
    let first = store
        .sandbox_matching(&config, &agent, "first", request(1))
        .unwrap();
    let second = store
        .sandbox_matching(&config, &agent, "second", request(4096))
        .unwrap();
    store.admit(&config, NOW).unwrap();
    let rows = store.all().unwrap();
    assert_eq!(rows.iter().filter(|l| l.phase == "reserved").count(), 1);
    let waiting = rows.iter().find(|l| l.phase == "queued").unwrap();
    assert!(waiting.id == first.id || waiting.id == second.id);
    assert_eq!(waiting.placement["linux-pilot"].reason, "insufficient_disk");
    let summary = store.capacity(&config, None, NOW).unwrap();
    assert_eq!(summary["hosts"][0]["used"]["disk_mib"], 4096);
    assert_eq!(summary["profiles"][0]["disk_mib"], 4096);
}
