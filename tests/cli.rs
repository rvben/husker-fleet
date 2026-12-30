#![allow(clippy::unwrap_used)]
use serde_json::Value;
use std::{
    path::Path,
    process::{Command, Output},
};

struct Running(std::process::Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn invalid_inventory_preserves_cleanup_process_and_recovers_across_restart() {
    use husker_fleet::store::Store;
    let dir = tempfile::tempdir().unwrap();
    assert!(cli(dir.path(), &["init"]).status.success());
    let config = dir.path().join("inventory.toml");
    let valid = include_str!("../fleet.example.toml");
    std::fs::write(&config, valid).unwrap();
    let start = || {
        Running(
            Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
                .args([
                    "--state",
                    dir.path().join("state").to_str().unwrap(),
                    "--config",
                    config.to_str().unwrap(),
                    "run",
                    "--live",
                    "--interval-secs",
                    "1",
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    let wait_for = |rejected: bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
        loop {
            let store = Store::open(&dir.path().join("state")).unwrap();
            if let Some(value) = store.observation_value("discovery:configuration").unwrap()
                && value["issue"].is_null() != rejected
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "configuration state did not converge"
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    let mut process = start();
    wait_for(false);
    std::fs::write(&config, "invalid = [").unwrap();
    wait_for(true);
    assert!(process.0.try_wait().unwrap().is_none());
    process.0.kill().unwrap();
    process.0.wait().unwrap();
    let mut process = start();
    // Wait beyond startup and its first tick: cached inventory survives restart.
    std::thread::sleep(std::time::Duration::from_millis(1200));
    assert!(process.0.try_wait().unwrap().is_none());
    std::fs::write(&config, valid).unwrap();
    wait_for(false);
    unsafe {
        libc::kill(process.0.id() as i32, libc::SIGTERM);
    }
    assert!(process.0.wait().unwrap().success());
    // A syntactically valid edit can still fail runtime admission checks. The
    // same cached inventory must protect cleanup after a fresh process starts.
    std::fs::write(
        &config,
        valid.replace("lifetime_secs = 1800", "lifetime_secs = 120"),
    )
    .unwrap();
    let mut process = Running(
        Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .args([
                "--state",
                dir.path().join("state").to_str().unwrap(),
                "--config",
                config.to_str().unwrap(),
                "run",
                "--live",
                "--interval-secs",
                "31",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for(true);
    assert!(process.0.try_wait().unwrap().is_none());
    unsafe {
        libc::kill(process.0.id() as i32, libc::SIGTERM);
    }
    assert!(process.0.wait().unwrap().success());
}

fn cli(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .current_dir(root)
        .arg("--state")
        .arg(root.join("state"))
        .args([
            "--config",
            concat!(env!("CARGO_MANIFEST_DIR"), "/fleet.example.toml"),
        ])
        .args(args)
        .env_remove("FLEET_GITHUB_TOKEN")
        .env_remove("FLEET_HUSKER_TOKEN")
        .output()
        .unwrap()
}

#[test]
fn attributed_drains_require_complete_context_and_keep_history() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(cli(root, &["init"]).status.success());
    std::fs::write(
        root.join("state/drain-policy.toml"),
        "require_context = ['linux-pilot']",
    )
    .unwrap();
    let store = husker_fleet::store::Store::open(&root.join("state")).unwrap();
    assert!(store.drain("linux-pilot", true).is_err());
    store.drain("other", true).unwrap();
    assert!(store.drained("other").unwrap());
    for extra in [
        vec![],
        vec!["--owner", "ops"],
        vec!["--reason", "maintenance"],
        vec!["--owner", " ", "--reason", "maintenance"],
        vec!["--owner", "ops", "--reason", "two\nlines"],
    ] {
        let out = cli(root, &[&["drain", "linux-pilot"][..], &extra].concat());
        assert!(!out.status.success(), "accepted {extra:?}");
        assert!(!store.drained("linux-pilot").unwrap());
    }
    let out = cli(
        root,
        &[
            "drain",
            "linux-pilot",
            "--owner",
            "ops",
            "--reason",
            "kernel upgrade",
            "--deadline-secs",
            "60",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let describe = || {
        serde_json::from_slice::<Value>(&cli(root, &["describe", "linux-pilot", "--host"]).stdout)
            .unwrap()
    };
    let row = describe();
    assert_eq!(row["drain_context"]["owner"], "ops");
    assert_eq!(row["drain_context"]["reason"], "kernel upgrade");
    assert!(row["drain_deadline"].is_number());
    assert!(cli(root, &["resume", "linux-pilot"]).status.success());
    assert!(describe()["drain_context"].is_null());
    let entries = store.audit_log(10).unwrap();
    assert_eq!(entries[0]["owner"], "ops");
    assert_eq!(entries[0]["reason"], "kernel upgrade");
    assert_eq!(entries[0]["deadline_secs"], 60);
    assert_eq!(entries.len(), 2);
    std::fs::write(root.join("state/drain-policy.toml"), "misspelled = []").unwrap();
    assert!(!cli(root, &["drain", "linux-pilot"]).status.success());
    assert!(!store.drained("linux-pilot").unwrap());
    std::fs::remove_file(root.join("state/drain-policy.toml")).unwrap();
    std::os::unix::fs::symlink("missing", root.join("state/drain-policy.toml")).unwrap();
    assert!(!cli(root, &["drain", "linux-pilot"]).status.success());
}

#[test]
fn failed_audit_does_not_leave_an_unattributed_drain() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(cli(root, &["init"]).status.success());
    let db = rusqlite::Connection::open(root.join("state/fleet.sqlite3")).unwrap();
    db.execute_batch("CREATE TRIGGER reject_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'no audit'); END;").unwrap();
    assert!(!cli(root, &["drain", "linux-pilot"]).status.success());
    assert!(
        !husker_fleet::store::Store::open(&root.join("state"))
            .unwrap()
            .drained("linux-pilot")
            .unwrap()
    );
}

#[test]
fn drain_wait_times_out_and_then_returns_after_active_leases_finish() {
    use husker_fleet::store::Store;
    let dir = tempfile::tempdir().unwrap();
    assert!(cli(dir.path(), &["init"]).status.success());
    let submitted = cli(dir.path(), &["enqueue", "linux-smoke", "--key", "active"]);
    assert!(submitted.status.success());
    let lease: Value = serde_json::from_slice(&submitted.stdout).unwrap();
    let id = lease["id"].as_str().unwrap();
    let config: husker_fleet::config::Config =
        toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    let mut store = Store::open(&dir.path().join("state")).unwrap();
    store.admit(&config, 2_000_000_000).unwrap();

    let timed_out = cli(
        dir.path(),
        &[
            "drain",
            "linux-pilot",
            "--wait",
            "--wait-timeout-secs",
            "1",
            "--json",
        ],
    );
    assert!(!timed_out.status.success());
    assert!(
        String::from_utf8_lossy(&timed_out.stderr).contains("timed out waiting for 1 active lease"),
        "{}",
        String::from_utf8_lossy(&timed_out.stderr)
    );
    assert!(store.drained("linux-pilot").unwrap());

    let mut finished = store.lease(id).unwrap().unwrap();
    finished.phase = "finished".into();
    finished.outcome = Some("runner_exited".into());
    store.save(&finished).unwrap();
    let waited = cli(
        dir.path(),
        &[
            "drain",
            "linux-pilot",
            "--wait",
            "--wait-timeout-secs",
            "2",
            "--json",
        ],
    );
    assert!(
        waited.status.success(),
        "{}",
        String::from_utf8_lossy(&waited.stderr)
    );
    let summary: Value = serde_json::from_slice(&waited.stdout).unwrap();
    assert_eq!(summary["host"], "linux-pilot");
    assert_eq!(summary["active_leases"], 0);
    assert!(store.drained("linux-pilot").unwrap());
}

#[test]
fn inventory_validation_does_not_create_state_or_need_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let out = cli(dir.path(), &["check"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.path().join("state").exists());
}

#[test]
fn probe_without_credentials_reports_failures_without_creating_state() {
    let dir = tempfile::tempdir().unwrap();
    let out = cli(dir.path(), &["probe"]);
    assert!(!out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["hosts"][0]["inventory_accessible"], false);
    assert!(report["profiles"][0]["repository_private"].is_null());
    assert!(!dir.path().join("state").exists());
}

#[test]
fn queue_is_durable_idempotent_and_cancellable_from_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    assert!(cli(dir.path(), &["init"]).status.success());
    let first = cli(dir.path(), &["enqueue", "linux-smoke", "--key", "cli-1"]);
    assert!(first.status.success());
    let first: Value = serde_json::from_slice(&first.stdout).unwrap();
    let second = cli(dir.path(), &["enqueue", "linux-smoke", "--key", "cli-1"]);
    assert!(second.status.success());
    let second: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(first["id"], second["id"]);
    assert!(
        cli(dir.path(), &["cancel", first["id"].as_str().unwrap()])
            .status
            .success()
    );
    let status = cli(dir.path(), &["status"]);
    assert!(status.status.success());
    let rows: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["cancelled"], true);
}

#[test]
fn live_reconciliation_is_disabled_unless_explicitly_enabled() {
    let dir = tempfile::tempdir().unwrap();
    for args in [vec!["tick"], vec!["run"]] {
        let out = cli(dir.path(), &args);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("external mutations are disabled"));
    }
}

#[test]
fn operational_commands_fail_closed_without_a_daemon_and_backup_is_private() {
    let dir = tempfile::tempdir().unwrap();
    assert!(cli(dir.path(), &["init"]).status.success());
    let health = cli(dir.path(), &["health", "--check"]);
    assert!(!health.status.success());
    let report: Value = serde_json::from_slice(&health.stdout).unwrap();
    assert_eq!(report["status"], "degraded");
    assert_eq!(report["discovery"], serde_json::json!({}));
    assert_eq!(report["issues"], serde_json::json!([]));
    let metrics = cli(dir.path(), &["metrics"]);
    assert!(metrics.status.success());
    assert!(
        String::from_utf8(metrics.stdout)
            .unwrap()
            .contains("runner_fleet_healthy 0\n")
    );
    let snapshot = dir.path().join("snapshot");
    assert!(
        cli(dir.path(), &["backup", snapshot.to_str().unwrap()])
            .status
            .success()
    );
    assert!(husker_fleet::store::Store::open(&snapshot).is_ok());
    assert!(
        !cli(dir.path(), &["backup", snapshot.to_str().unwrap()])
            .status
            .success()
    );
}

#[test]
fn state_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    assert!(cli(dir.path(), &["init"]).status.success());
    assert!(cli(dir.path(), &["status"]).status.success());
    for name in ["state", "state/fleet.sqlite3"] {
        assert_eq!(
            std::fs::metadata(dir.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
}

#[test]
fn dry_run_describe_audit_and_drain_deadline_work_from_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| -> Value {
        let out = cli(dir.path(), args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    assert!(cli(dir.path(), &["init"]).status.success());

    for args in [
        vec!["enqueue", "linux-smoke", "--key", "auto:reserved"],
        vec![
            "enqueue",
            "linux-smoke",
            "--key",
            "auto:reserved",
            "--dry-run",
        ],
    ] {
        let out = cli(dir.path(), &args);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("auto:"));
    }
    let preview = run(&["enqueue", "linux-smoke", "--key", "preview", "--dry-run"]);
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["existing"], false);
    assert_eq!(run(&["status"]), serde_json::json!([]));
    let created = run(&["enqueue", "linux-smoke", "--key", "preview"]);
    let id = created["id"].as_str().unwrap();
    let repeated = run(&["enqueue", "linux-smoke", "--key", "preview", "--dry-run"]);
    assert_eq!(repeated["existing"], true);
    assert_eq!(repeated["lease"]["id"], id);

    let lease = run(&["describe", id]);
    let conditions = lease["conditions"].as_array().unwrap();
    assert_eq!(conditions.len(), 2);
    assert_eq!(conditions[0]["type"], "Scheduled");
    assert_eq!(conditions[0]["reason"], "Queued");
    assert_eq!(conditions[1]["type"], "Ready");
    let host = run(&["describe", "linux-pilot", "--host"]);
    assert_eq!(host["kind"], "host");
    assert_eq!(host["conditions"][1]["reason"], "Eligible");

    assert!(
        !cli(
            dir.path(),
            &["drain", "linux-pilot", "--deadline-secs", "0"]
        )
        .status
        .success()
    );
    assert!(
        !cli(
            dir.path(),
            &["drain", "linux-pilot", "--deadline-secs", "90000"]
        )
        .status
        .success()
    );
    assert!(
        cli(
            dir.path(),
            &["drain", "linux-pilot", "--deadline-secs", "30"]
        )
        .status
        .success()
    );
    let drained = run(&["describe", "linux-pilot", "--host"]);
    assert_eq!(drained["drained"], true);
    assert!(drained["drain_deadline"].as_i64().is_some());
    assert_eq!(drained["conditions"][1]["reason"], "Drained");
    assert!(cli(dir.path(), &["resume", "linux-pilot"]).status.success());
    let resumed = run(&["describe", "linux-pilot", "--host"]);
    assert_eq!(resumed["drained"], false);
    assert!(resumed["drain_deadline"].is_null());
    assert_eq!(resumed["conditions"][1]["reason"], "Eligible");

    let audit = run(&["audit"]);
    let actions: Vec<_> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["audit"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["enqueue", "drain", "resume"]);
    let latest = run(&["audit", "--limit", "1"]);
    assert_eq!(latest.as_array().unwrap().len(), 1);
    assert_eq!(latest[0]["audit"], "resume");
    assert!(!cli(dir.path(), &["audit", "--limit", "0"]).status.success());
}

#[test]
fn dry_run_submit_and_restore_work_from_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let config = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/direct.toml");
    let run = |state: &Path, config: &str, args: &[&str]| -> Output {
        Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
            .arg("--state")
            .arg(state)
            .args(["--config", config])
            .args(args)
            .output()
            .unwrap()
    };
    let state = dir.path().join("state");
    assert!(run(&state, config, &["init"]).status.success());
    let out = run(
        &state,
        config,
        &[
            "submit",
            "first-job",
            "--key",
            "dry",
            "--dry-run",
            "--",
            "/bin/uname",
            "-s",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let preview: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["existing"], false);
    let status: Value = serde_json::from_slice(&run(&state, config, &["status"]).stdout).unwrap();
    assert_eq!(status, serde_json::json!([]));
    let invalid = run(
        &state,
        config,
        &[
            "submit",
            "first-job",
            "--key",
            "dry",
            "--dry-run",
            "--",
            "uname",
        ],
    );
    assert!(!invalid.status.success());

    let submitted = run(
        &state,
        config,
        &[
            "submit",
            "first-job",
            "--key",
            "job",
            "--",
            "/bin/uname",
            "-s",
        ],
    );
    assert!(submitted.status.success());
    let lease: Value = serde_json::from_slice(&submitted.stdout).unwrap();
    let snapshot = dir.path().join("snapshot");
    assert!(
        run(&state, config, &["backup", snapshot.to_str().unwrap()])
            .status
            .success()
    );
    let restored = dir.path().join("restored");
    let out = run(&restored, config, &["restore", snapshot.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows: Value = serde_json::from_slice(&run(&restored, config, &["status"]).stdout).unwrap();
    assert_eq!(rows[0]["id"], lease["id"]);
    assert_eq!(rows[0]["conditions"][0]["type"], "Scheduled");
    assert!(
        !run(&restored, config, &["restore", snapshot.to_str().unwrap()])
            .status
            .success()
    );
}

#[test]
fn polling_interval_must_allow_enough_time_for_the_profile_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    assert!(cli(dir.path(), &["init"]).status.success());
    let config = dir.path().join("short.toml");
    std::fs::write(
        &config,
        include_str!("../fleet.example.toml")
            .replace("lifetime_secs = 1800", "lifetime_secs = 120"),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_husker-fleet"))
        .arg("--state")
        .arg(dir.path().join("state"))
        .arg("--config")
        .arg(&config)
        .args(["run", "--live", "--interval-secs", "60"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("one quarter"));
}

#[test]
fn operator_capacity_and_explain_read_the_ledger_without_contacting_workers() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let out = cli(dir.path(), args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    assert!(cli(dir.path(), &["init"]).status.success());
    let first = run(&["capacity", "--json"]);
    assert_eq!(first["hosts"][0]["used"]["slots"], 0);
    assert_eq!(first["profiles"][0]["availability"], "fits");
    assert!(!first.to_string().contains("FLEET_HUSKER_TOKEN"));
    let row = run(&["enqueue", "linux-smoke", "--key", "one"]);
    let id = row["id"].as_str().unwrap();
    assert!(run(&["explain", id])["placement"].is_null());
    assert!(!cli(dir.path(), &["explain", "missing"]).status.success());
    let cfg = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    husker_fleet::store::Store::open(&dir.path().join("state"))
        .unwrap()
        .admit(&cfg, 2000000000)
        .unwrap();
    let report = run(&["capacity"]);
    assert_eq!(report["hosts"][0]["used"]["slots"], 1);
    assert_eq!(
        report["profiles"][0]["placement"]["linux-pilot"]["reason"],
        "no_slots"
    );
    assert_eq!(
        run(&["explain", id])["placement"]["linux-pilot"]["reason"],
        "selected"
    );
}
