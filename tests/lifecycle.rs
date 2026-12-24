#![allow(clippy::unwrap_used)]
use anyhow::{Result, bail};
use async_trait::async_trait;
use husker_fleet::{
    config::Config,
    controller::Controller,
    ports::{Backend, Jit, Runner, Session, Vm},
    store::{Lease, Store},
};
use std::sync::{Arc, Mutex};

const NOW: i64 = 2_000_000_000;

#[tokio::test]
async fn expired_automatic_demand_and_rejected_inventory_cannot_start_a_vm() {
    let cfg = config();
    let remote = Fake::default();
    let mut store = Store::memory().unwrap();
    let mut lease = store.enqueue(&cfg.profiles[0], "auto:stale").unwrap();
    lease.demand_valid_until = Some(NOW - 1);
    store.save(&lease).unwrap();
    let mut c = Controller {
        store,
        backend: remote.clone(),
    };
    c.tick(&cfg, NOW).await.unwrap();
    assert_eq!(c.store.all().unwrap()[0].phase, "finished");
    c.store.enqueue(&cfg.profiles[0], "manual").unwrap();
    c.store.admit(&cfg, NOW).unwrap();
    c.tick_with_admissions(&cfg, NOW, false).await.unwrap();
    assert_eq!(c.store.all().unwrap()[1].phase, "reserved");
    assert!(remote.0.lock().unwrap().calls.is_empty());
}

#[tokio::test]
async fn ambiguous_resolution_requires_expiry_and_verified_absence_and_is_audited() {
    let cfg = config();
    let remote = Fake::default();
    let mut store = Store::memory().unwrap();
    let mut lease = store.enqueue(&cfg.profiles[0], "ambiguous").unwrap();
    lease.host = Some(cfg.hosts[0].clone());
    lease.phase = "cleaning".into();
    lease.deadline = Some(NOW);
    lease.create_uncertain = true;
    store.save(&lease).unwrap();
    let mut c = Controller {
        store,
        backend: remote.clone(),
    };
    assert!(c.resolve_ambiguity(&lease.id, NOW + 119).await.is_err());
    remote.0.lock().unwrap().github_fails = true;
    assert!(c.resolve_ambiguity(&lease.id, NOW + 120).await.is_err());
    assert!(!c.store.all().unwrap()[0].terminal());
    remote.0.lock().unwrap().github_fails = false;
    c.resolve_ambiguity(&lease.id, NOW + 120).await.unwrap();
    assert_eq!(
        c.store.all().unwrap()[0].outcome.as_deref(),
        Some("operator_resolved")
    );
    assert!(
        c.store
            .observation_value(&format!("resolution:{}", lease.id))
            .unwrap()
            .is_some()
    );
}

pub fn config() -> Config {
    toml::from_str(include_str!("../fleet.example.toml")).unwrap()
}

#[derive(Default)]
struct Remote {
    vm: Option<Vm>,
    runner: Option<Runner>,
    session: Option<Session>,
    calls: Vec<String>,
    create_lost: bool,
    create_invisible: bool,
    jit_lost: bool,
    launch_lost: bool,
    destroy_fails: bool,
    observation_fails: bool,
    github_fails: bool,
    preflight_fails: bool,
    create_rejected: bool,
    jit_invisible: bool,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Remote>>);

#[async_trait]
impl Backend for Fake {
    async fn inventory(&self, _: &husker_fleet::config::Host) -> Result<Vec<Vm>> {
        let r = self.0.lock().unwrap();
        if r.observation_fails {
            bail!("offline");
        }
        Ok(r.vm.clone().into_iter().collect())
    }
    async fn create_vm(&self, l: &Lease) -> Result<Vm> {
        let mut r = self.0.lock().unwrap();
        r.calls.push("create".into());
        if r.create_rejected {
            return Err(husker_fleet::ports::RemoteFailure(
                husker_fleet::ports::FailureKind::Rejected,
            )
            .into());
        }
        let vm = Vm {
            id: "vm-generation-1".into(),
            name: l.name.clone(),
            owner: Some(l.owner.clone()),
            state: None,
            public_egress_deny: None,
            expires_at: Some(
                chrono::DateTime::from_timestamp(l.deadline.unwrap(), 0)
                    .unwrap()
                    .to_rfc3339(),
            ),
        };
        if !r.create_invisible {
            r.vm = Some(vm.clone());
        }
        if r.create_lost {
            bail!("lost response SECRET");
        }
        Ok(vm)
    }
    async fn vm(&self, _: &Lease) -> Result<Option<Vm>> {
        let mut r = self.0.lock().unwrap();
        r.calls.push("observe_vm".into());
        if r.observation_fails {
            bail!("offline");
        }
        Ok(r.vm.clone())
    }
    async fn preflight(&self, _: &Lease) -> Result<()> {
        let mut r = self.0.lock().unwrap();
        r.calls.push("preflight".into());
        if r.preflight_fails {
            bail!("bad image");
        }
        Ok(())
    }
    async fn jit(&self, l: &Lease) -> Result<Jit> {
        let mut r = self.0.lock().unwrap();
        r.calls.push("jit".into());
        let runner = Runner {
            id: 42,
            name: l.name.clone(),
        };
        if !r.jit_invisible {
            r.runner = Some(runner.clone());
        }
        if r.jit_lost {
            bail!("accepted but response lost SECRET");
        }
        Ok(Jit {
            runner,
            encoded_jit_config: "SECRET-JIT-NEVER-IN-LEDGER".into(),
        })
    }
    async fn launch(&self, _: &Lease, _: &str) -> Result<Session> {
        let mut r = self.0.lock().unwrap();
        r.calls.push("launch".into());
        let session = Session {
            id: uuid::Uuid::new_v4().to_string(),
            state: "running".into(),
            exit_code: None,
        };
        r.session = Some(session.clone());
        if r.launch_lost {
            bail!("accepted but response lost SECRET");
        }
        Ok(session)
    }
    async fn session(&self, _: &Lease) -> Result<Session> {
        Ok(self.0.lock().unwrap().session.clone().unwrap())
    }
    async fn destroy_vm(&self, _: &Lease) -> Result<()> {
        let mut r = self.0.lock().unwrap();
        r.calls.push("destroy".into());
        if r.destroy_fails {
            bail!("destroy failed");
        }
        r.vm = None;
        Ok(())
    }
    async fn runners(&self, _: &Lease) -> Result<Vec<Runner>> {
        let mut r = self.0.lock().unwrap();
        r.calls.push("list_runners".into());
        if r.github_fails {
            bail!("GitHub unavailable");
        }
        Ok(r.runner.clone().into_iter().collect())
    }
    async fn runner(&self, _: &Lease, id: u64) -> Result<Option<Runner>> {
        let r = self.0.lock().unwrap();
        if r.github_fails {
            bail!("GitHub unavailable");
        }
        Ok(r.runner.clone().filter(|r| r.id == id))
    }
    async fn delete_runner(&self, _: &Lease, _: u64) -> Result<()> {
        let mut r = self.0.lock().unwrap();
        r.calls.push("delete_runner".into());
        r.runner = None;
        Ok(())
    }
}

fn setup() -> (Config, Controller<Fake>, Fake) {
    let config = config();
    config.validate().unwrap();
    let fake = Fake::default();
    let mut store = Store::memory().unwrap();
    store.enqueue(&config.profiles[0], "request-1").unwrap();
    (
        config,
        Controller {
            store,
            backend: fake.clone(),
        },
        fake,
    )
}

async fn running(c: &mut Controller<Fake>, cfg: &Config) {
    for n in 0..3 {
        c.tick(cfg, NOW + n).await.unwrap();
    }
    assert_eq!(c.store.all().unwrap()[0].phase, "running");
}

#[tokio::test]
async fn one_vm_one_jit_one_session_and_verified_cleanup() {
    let (cfg, mut c, remote) = setup();
    running(&mut c, &cfg).await;
    c.tick(&cfg, NOW + 3).await.unwrap();
    remote.0.lock().unwrap().session.as_mut().unwrap().state = "completed".into();
    remote.0.lock().unwrap().session.as_mut().unwrap().exit_code = Some(0);
    c.tick(&cfg, NOW + 4).await.unwrap();
    assert_eq!(c.store.all().unwrap()[0].phase, "cleaning");
    c.tick(&cfg, NOW + 5).await.unwrap();
    let l = &c.store.all().unwrap()[0];
    assert!(l.terminal());
    assert_eq!(l.outcome.as_deref(), Some("runner_exited"));
    assert!(!serde_json::to_string(l).unwrap().contains("SECRET"));
    let r = remote.0.lock().unwrap();
    for name in ["create", "jit", "launch", "destroy", "delete_runner"] {
        assert_eq!(
            r.calls.iter().filter(|c| c.as_str() == name).count(),
            1,
            "{name}"
        );
    }
    assert!(
        r.calls.iter().position(|c| c == "destroy")
            < r.calls.iter().position(|c| c == "delete_runner")
    );
}

#[tokio::test]
async fn warm_pool_prewarms_ci_runner_and_registers_only_after_claim() {
    let mut cfg = config();
    cfg.profiles[0].warm_pool = 1;
    let remote = Fake::default();
    let mut c = Controller {
        store: Store::memory().unwrap(),
        backend: remote.clone(),
    };
    c.tick(&cfg, NOW).await.unwrap();
    c.tick(&cfg, NOW + 1).await.unwrap();
    c.tick(&cfg, NOW + 2).await.unwrap();
    let warm = c
        .store
        .all()
        .unwrap()
        .into_iter()
        .find(|l| l.key.starts_with("warm:"))
        .unwrap();
    assert_eq!(warm.phase, "running");
    assert!(warm.runner_id.is_none());
    assert!(
        !remote
            .0
            .lock()
            .unwrap()
            .calls
            .iter()
            .any(|call| matches!(call.as_str(), "jit" | "launch")),
        "a standby CI guest must not mint a runner registration before claim"
    );

    let claimed = c
        .store
        .enqueue_with_config(&cfg, &cfg.profiles[0], "ci-job-1")
        .unwrap();
    assert_eq!(claimed.id, warm.id);
    assert_eq!(claimed.phase, "booted");
    assert!(claimed.claimed_at.is_some());
    assert!(claimed.command.is_none());

    c.tick(&cfg, NOW + 3).await.unwrap();
    let after = c.store.lease(&claimed.id).unwrap().unwrap();
    assert_eq!(after.phase, "running");
    assert!(after.runner_id.is_some());
    assert!(after.session_id.is_some());
    let r = remote.0.lock().unwrap();
    assert_eq!(r.calls.iter().filter(|call| *call == "jit").count(), 1);
    assert_eq!(r.calls.iter().filter(|call| *call == "launch").count(), 1);
}

#[tokio::test]
async fn queued_ci_job_claims_standby_when_it_finishes_booting() {
    let mut cfg = config();
    cfg.profiles[0].warm_pool = 1;
    let remote = Fake::default();
    let mut c = Controller {
        store: Store::memory().unwrap(),
        backend: remote.clone(),
    };
    c.tick(&cfg, NOW).await.unwrap();
    c.tick(&cfg, NOW + 1).await.unwrap();
    let warm = c
        .store
        .all()
        .unwrap()
        .into_iter()
        .find(|lease| lease.key.starts_with("warm:"))
        .unwrap();
    assert_eq!(warm.phase, "booted");
    let queued = c
        .store
        .enqueue_with_config(&cfg, &cfg.profiles[0], "waiting-ci-job")
        .unwrap();
    assert_eq!(queued.phase, "queued");
    assert_ne!(queued.id, warm.id);

    c.tick(&cfg, NOW + 2).await.unwrap();
    let claimed = c.store.lease(&queued.id).unwrap().unwrap();
    assert_eq!(claimed.phase, "booted");
    assert_eq!(claimed.name, warm.name);
    assert_eq!(claimed.owner, warm.owner);
    assert_eq!(
        claimed.host.as_ref().map(|h| h.id.as_str()),
        Some("linux-pilot")
    );
    assert!(claimed.claimed_at.is_some());
    assert_eq!(claimed.placement["linux-pilot"].reason, "warm_claim");
    let retired = c.store.lease(&warm.id).unwrap().unwrap();
    assert!(retired.terminal());
    assert_eq!(retired.outcome.as_deref(), Some("claimed"));
    assert!(
        !remote
            .0
            .lock()
            .unwrap()
            .calls
            .iter()
            .any(|call| matches!(call.as_str(), "jit" | "launch")),
        "claiming a standby must happen before runner registration"
    );

    c.tick(&cfg, NOW + 3).await.unwrap();
    let running = c.store.lease(&queued.id).unwrap().unwrap();
    assert_eq!(running.phase, "running");
    assert!(running.runner_id.is_some());
    assert!(running.session_id.is_some());
    let calls = remote.0.lock().unwrap().calls.clone();
    assert_eq!(calls.iter().filter(|call| *call == "jit").count(), 1);
    assert_eq!(calls.iter().filter(|call| *call == "launch").count(), 1);
}

#[tokio::test]
async fn cancellation_of_queued_work_never_contacts_external_services() {
    let (cfg, mut c, remote) = setup();
    let id = c.store.all().unwrap()[0].id.clone();
    c.store.cancel(&id).unwrap();
    c.tick(&cfg, NOW).await.unwrap();
    assert!(c.store.all().unwrap()[0].terminal());
    assert!(remote.0.lock().unwrap().calls.is_empty());
}

#[tokio::test]
async fn cancellation_during_job_keeps_capacity_until_destruction_is_proven() {
    let (cfg, mut c, remote) = setup();
    running(&mut c, &cfg).await;
    c.store.enqueue(&cfg.profiles[0], "request-2").unwrap();
    c.store.cancel(&c.store.all().unwrap()[0].id).unwrap();
    remote.0.lock().unwrap().destroy_fails = true;
    c.tick(&cfg, NOW + 5).await.unwrap();
    let leases = c.store.all().unwrap();
    assert_eq!(leases[0].phase, "cleaning");
    assert_eq!(leases[1].phase, "queued");
    assert!(remote.0.lock().unwrap().runner.is_some());
    remote.0.lock().unwrap().destroy_fails = false;
    c.tick(&cfg, NOW + 6).await.unwrap();
    let leases = c.store.all().unwrap();
    assert!(leases[0].terminal());
    assert_eq!(leases[1].phase, "reserved");
}

#[tokio::test]
async fn expired_disconnected_host_holds_capacity_and_recovers() {
    let (cfg, mut c, remote) = setup();
    running(&mut c, &cfg).await;
    c.store.enqueue(&cfg.profiles[0], "request-2").unwrap();
    remote.0.lock().unwrap().observation_fails = true;
    c.tick(&cfg, NOW + 2000).await.unwrap();
    assert_eq!(c.store.all().unwrap()[0].phase, "cleaning");
    assert_eq!(c.store.all().unwrap()[1].phase, "queued");
    remote.0.lock().unwrap().observation_fails = false;
    c.tick(&cfg, NOW + 2001).await.unwrap();
    assert!(c.store.all().unwrap()[0].terminal());
}

#[tokio::test]
async fn ambiguous_create_is_cleaned_without_a_second_create() {
    let (cfg, mut c, remote) = setup();
    remote.0.lock().unwrap().create_lost = true;
    for n in 0..4 {
        c.tick(&cfg, NOW + n).await.unwrap();
    }
    assert!(c.store.all().unwrap()[0].terminal());
    assert_eq!(
        remote
            .0
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|v| *v == "create")
            .count(),
        1
    );
    assert!(
        !serde_json::to_string(&c.store.all().unwrap())
            .unwrap()
            .contains("SECRET")
    );
}

#[tokio::test]
async fn ambiguous_create_with_no_observed_vm_quarantines_the_slot() {
    let (cfg, mut c, remote) = setup();
    {
        let mut r = remote.0.lock().unwrap();
        r.create_lost = true;
        r.create_invisible = true;
    }
    c.store.enqueue(&cfg.profiles[0], "request-2").unwrap();
    for n in [0, 1, 2, 10000] {
        c.tick(&cfg, NOW + n).await.unwrap();
    }
    let leases = c.store.all().unwrap();
    assert_eq!(
        leases[0].issue.as_deref(),
        Some("ambiguous_create_requires_inspection")
    );
    assert_eq!(leases[1].phase, "queued");
}

#[tokio::test]
async fn jit_response_loss_removes_the_orphan_by_exact_name() {
    let (cfg, mut c, remote) = setup();
    remote.0.lock().unwrap().jit_lost = true;
    for n in 0..3 {
        c.tick(&cfg, NOW + n).await.unwrap();
    }
    assert!(c.store.all().unwrap()[0].runner_id.is_none());
    c.tick(&cfg, NOW + 3).await.unwrap();
    let l = &c.store.all().unwrap()[0];
    assert!(l.terminal());
    assert_eq!(l.runner_id, Some(42));
    let r = remote.0.lock().unwrap();
    assert!(r.runner.is_none());
    assert!(!r.calls.contains(&"launch".into()));
}

#[tokio::test]
async fn launch_response_loss_destroys_guest_instead_of_replaying_credentials() {
    let (cfg, mut c, remote) = setup();
    remote.0.lock().unwrap().launch_lost = true;
    for n in 0..4 {
        c.tick(&cfg, NOW + n).await.unwrap();
    }
    assert!(c.store.all().unwrap()[0].terminal());
    assert_eq!(
        remote
            .0
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|v| *v == "launch")
            .count(),
        1
    );
}

#[tokio::test]
async fn bad_image_never_receives_github_credentials() {
    let (cfg, mut c, remote) = setup();
    remote.0.lock().unwrap().preflight_fails = true;
    for n in 0..4 {
        c.tick(&cfg, NOW + n).await.unwrap();
    }
    assert!(c.store.all().unwrap()[0].terminal());
    assert!(!remote.0.lock().unwrap().calls.contains(&"jit".into()));
}

#[tokio::test]
async fn replacing_vm_generation_is_never_deleted() {
    let (cfg, mut c, remote) = setup();
    running(&mut c, &cfg).await;
    remote.0.lock().unwrap().vm.as_mut().unwrap().id = "somebody-elses-generation".into();
    c.store.cancel(&c.store.all().unwrap()[0].id).unwrap();
    c.tick(&cfg, NOW + 5).await.unwrap();
    assert_eq!(c.store.all().unwrap()[0].phase, "cleaning");
    assert!(!remote.0.lock().unwrap().calls.contains(&"destroy".into()));
}

#[tokio::test]
async fn github_outage_after_vm_destruction_keeps_cleanup_retryable() {
    let (cfg, mut c, remote) = setup();
    running(&mut c, &cfg).await;
    c.store.cancel(&c.store.all().unwrap()[0].id).unwrap();
    remote.0.lock().unwrap().github_fails = true;
    c.tick(&cfg, NOW + 5).await.unwrap();
    assert!(remote.0.lock().unwrap().vm.is_none());
    assert_eq!(c.store.all().unwrap()[0].phase, "cleaning");
    remote.0.lock().unwrap().github_fails = false;
    c.tick(&cfg, NOW + 6).await.unwrap();
    assert!(c.store.all().unwrap()[0].terminal());
}

#[tokio::test]
async fn drain_prevents_admissions_but_running_work_continues() {
    let (cfg, mut c, remote) = setup();
    running(&mut c, &cfg).await;
    c.store.drain("linux-pilot", true).unwrap();
    c.store.enqueue(&cfg.profiles[0], "request-2").unwrap();
    c.tick(&cfg, NOW + 5).await.unwrap();
    let leases = c.store.all().unwrap();
    assert_eq!(leases[0].phase, "running");
    assert_eq!(leases[1].phase, "queued");
    assert!(!remote.0.lock().unwrap().calls.contains(&"destroy".into()));
}

#[test]
fn cross_repository_admission_obeys_all_shared_budgets() {
    for resource in ["slots", "cpus", "memory"] {
        let mut cfg = config();
        cfg.hosts[0].slots = 10;
        cfg.hosts[0].cpus = 20;
        cfg.hosts[0].memory_mib = 30720;
        match resource {
            "slots" => cfg.hosts[0].slots = 1,
            "cpus" => cfg.hosts[0].cpus = 3,
            _ => cfg.hosts[0].memory_mib = 4000,
        }
        let mut store = Store::memory().unwrap();
        let mut second = cfg.profiles[0].clone();
        second.repository = "other/repo".into();
        store.enqueue(&cfg.profiles[0], "first").unwrap();
        store.enqueue(&second, "second").unwrap();
        store.admit(&cfg, NOW).unwrap();
        let rows = store.all().unwrap();
        assert_eq!(rows[0].phase, "reserved", "{resource}");
        assert_eq!(rows[1].phase, "queued", "{resource}");
    }
}

#[test]
fn durable_requests_are_idempotent_but_changed_specifications_are_rejected() {
    let cfg = config();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let id = {
        let mut store = Store::init(&path).unwrap();
        let first = store.enqueue(&cfg.profiles[0], "request").unwrap();
        assert_eq!(
            first.id,
            store.enqueue(&cfg.profiles[0], "request").unwrap().id
        );
        first.id
    };
    let mut store = Store::open(&path).unwrap();
    assert_eq!(store.all().unwrap()[0].id, id);
    let mut changed = cfg.profiles[0].clone();
    changed.cpus += 1;
    assert!(store.enqueue(&changed, "request").is_err());
}

#[tokio::test]
async fn process_restart_recovers_each_durable_intent_without_reprovisioning() {
    for phase in ["creating", "registering", "starting", "running"] {
        let cfg = config();
        let remote = Fake::default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        {
            let mut store = Store::init(&path).unwrap();
            store.enqueue(&cfg.profiles[0], "request").unwrap();
            store.admit(&cfg, NOW).unwrap();
            let mut l = store.all().unwrap()[0].clone();
            l.deadline = Some(NOW + 1800);
            let vm = remote.create_vm(&l).await.unwrap();
            l.vm_id = Some(vm.id);
            let jit = remote.jit(&l).await.unwrap();
            l.runner_id = Some(jit.runner.id);
            let session = remote.launch(&l, &jit.encoded_jit_config).await.unwrap();
            l.session_id = Some(session.id);
            l.phase = phase.into();
            store.save(&l).unwrap();
        }
        remote.0.lock().unwrap().calls.clear();
        let mut c = Controller {
            store: Store::open(&path).unwrap(),
            backend: remote.clone(),
        };
        c.tick(&cfg, NOW + 1).await.unwrap();
        c.tick(&cfg, NOW + 2).await.unwrap();
        let r = remote.0.lock().unwrap();
        assert!(
            !r.calls
                .iter()
                .any(|v| matches!(v.as_str(), "create" | "jit" | "launch")),
            "{phase}"
        );
        assert_eq!(
            c.store.all().unwrap()[0].phase,
            if phase == "running" {
                "running"
            } else {
                "finished"
            }
        );
    }
}

#[test]
fn cancellation_posted_during_remote_io_is_not_overwritten() {
    let cfg = config();
    let mut store = Store::memory().unwrap();
    let stale = store.enqueue(&cfg.profiles[0], "request").unwrap();
    store.cancel(&stale.id).unwrap();
    store.save(&stale).unwrap();
    assert!(store.all().unwrap()[0].cancelled);
}

#[test]
fn lock_allows_only_one_controller_per_state_directory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let _store = Store::init(&path).unwrap();
    let first = Store::controller_lock(&path).unwrap();
    assert!(Store::controller_lock(&path).is_err());
    drop(first);
    assert!(Store::controller_lock(&path).is_ok());
}

#[test]
fn configuration_refuses_unsafe_or_ambiguous_targets() {
    let cases: Vec<fn(&mut Config)> = vec![
        |c| c.hosts[0].url = "http://192.0.2.1:7777".into(),
        |c| c.hosts[0].url = "https://user:pass@example.com".into(),
        |c| c.hosts[0].url = "https://example.com?token=oops".into(),
        |c| c.profiles[0].runner_user = "root".into(),
        |c| c.profiles[0].initrd = Some("relative/initramfs.gz".into()),
        |c| c.profiles[0].repository = "../repo".into(),
        |c| c.profiles[0].labels = vec!["self-hosted".into()],
        |c| c.profiles[0].hosts = vec!["unknown".into()],
    ];
    for change in cases {
        let mut c = config();
        change(&mut c);
        assert!(c.validate().is_err());
    }
}

#[tokio::test]
async fn definitive_create_rejection_releases_capacity_without_remote_cleanup() {
    let (cfg, mut c, remote) = setup();
    remote.0.lock().unwrap().create_rejected = true;
    c.store.enqueue(&cfg.profiles[0], "second").unwrap();
    c.tick(&cfg, NOW).await.unwrap();
    c.tick(&cfg, NOW + 1).await.unwrap();
    let rows = c.store.all().unwrap();
    assert!(rows[0].terminal());
    assert!(!rows[0].create_uncertain);
    assert_eq!(rows[1].phase, "reserved");
    assert!(!remote.0.lock().unwrap().calls.contains(&"destroy".into()));
}

#[tokio::test]
async fn unobserved_ambiguous_jit_is_quarantined_after_vm_destruction() {
    let (cfg, mut c, remote) = setup();
    {
        let mut r = remote.0.lock().unwrap();
        r.jit_lost = true;
        r.jit_invisible = true;
    }
    for n in 0..4 {
        c.tick(&cfg, NOW + n).await.unwrap();
    }
    let row = &c.store.all().unwrap()[0];
    assert_eq!(row.phase, "cleaning");
    assert_eq!(
        row.issue.as_deref(),
        Some("ambiguous_registration_requires_inspection")
    );
    assert!(remote.0.lock().unwrap().vm.is_none());
}

#[tokio::test]
async fn authoritative_vm_disappearance_enters_cleanup_without_waiting_for_expiry() {
    let (cfg, mut c, remote) = setup();
    running(&mut c, &cfg).await;
    remote.0.lock().unwrap().vm = None;
    c.tick(&cfg, NOW + 3).await.unwrap();
    c.tick(&cfg, NOW + 4).await.unwrap();
    let row = &c.store.all().unwrap()[0];
    assert!(row.terminal());
    assert_eq!(row.outcome.as_deref(), Some("vm_disappeared"));
}

#[tokio::test]
async fn untracked_vm_from_another_ledger_blocks_admission_without_deletion() {
    let (cfg, mut c, remote) = setup();
    remote.0.lock().unwrap().vm = Some(Vm {
        id: "foreign".into(),
        name: "old-runner".into(),
        owner: Some("runner-fleet/another-instance/another-lease".into()),
        state: None,
        public_egress_deny: None,
        expires_at: None,
    });
    c.tick(&cfg, NOW).await.unwrap();
    let row = &c.store.all().unwrap()[0];
    assert_eq!(row.phase, "queued");
    assert_eq!(row.issue.as_deref(), Some("untracked_fleet_vm"));
    assert!(!remote.0.lock().unwrap().calls.contains(&"destroy".into()));
}

#[test]
fn host_aliases_and_renames_cannot_bypass_reserved_budgets() {
    let cfg = config();
    let mut store = Store::memory().unwrap();
    store.enqueue(&cfg.profiles[0], "one").unwrap();
    store.admit(&cfg, NOW).unwrap();
    let mut duplicate = cfg.clone();
    let mut alias = cfg.hosts[0].clone();
    alias.id = "alias".into();
    duplicate.hosts.push(alias);
    assert!(duplicate.validate().is_err());
    let mut renamed = cfg.clone();
    renamed.hosts[0].id = "renamed".into();
    renamed.profiles[0].hosts = vec!["renamed".into()];
    renamed.validate().unwrap();
    assert!(store.check_host_origins(&renamed).is_err());
}

#[test]
fn opening_missing_state_does_not_silently_initialize_a_second_controller() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    assert!(Store::open(&path).is_err());
    assert!(!path.exists());
    let _store = Store::init(&path).unwrap();
    assert!(Store::init(&path).is_err());
}

#[tokio::test]
async fn waiting_reservation_gets_its_full_lifetime_when_creation_begins() {
    let (cfg, mut c, _) = setup();
    c.tick(&cfg, NOW).await.unwrap();
    assert!(c.store.all().unwrap()[0].deadline.is_none());
    let delayed = NOW + 10000;
    c.tick(&cfg, delayed).await.unwrap();
    let row = &c.store.all().unwrap()[0];
    assert_eq!(row.phase, "booted");
    assert_eq!(
        row.deadline,
        Some(delayed + i64::from(cfg.profiles[0].lifetime_secs))
    );
    c.tick(&cfg, delayed + 1).await.unwrap();
    assert_eq!(c.store.all().unwrap()[0].phase, "running");
}

#[tokio::test]
async fn renamed_runner_identity_is_never_deleted() {
    let (cfg, mut c, remote) = setup();
    running(&mut c, &cfg).await;
    remote.0.lock().unwrap().runner.as_mut().unwrap().name = "someone-elses-runner".into();
    c.store.cancel(&c.store.all().unwrap()[0].id).unwrap();
    c.tick(&cfg, NOW + 5).await.unwrap();
    assert_eq!(c.store.all().unwrap()[0].phase, "cleaning");
    assert!(remote.0.lock().unwrap().vm.is_none());
    assert!(
        !remote
            .0
            .lock()
            .unwrap()
            .calls
            .contains(&"delete_runner".into())
    );
}

#[tokio::test]
async fn freed_slot_revalidates_stale_automatic_demand_before_creating_any_vm() {
    use husker_fleet::demand::{self, Job, Observation, Snapshot};
    let mut cfg = config();
    cfg.profiles[0].automatic = true;
    let remote = Fake::default();
    let mut c = Controller {
        store: Store::memory().unwrap(),
        backend: remote.clone(),
    };
    let observe = |at, queued| Observation {
        profile: cfg.profiles[0].clone(),
        observed_at: at,
        failure: None,
        snapshot: Some(Snapshot {
            jobs: if queued {
                vec![Job {
                    id: 1,
                    labels: cfg.profiles[0].labels.clone(),
                }]
            } else {
                vec![]
            },
            ..Snapshot::default()
        }),
    };
    // A still-valid request has waited until a worker slot became free.
    demand::apply(
        &mut c.store,
        &cfg,
        vec![observe(NOW - 100, true)],
        NOW - 100,
    )
    .unwrap();
    c.tick(&cfg, NOW).await.unwrap();
    c.tick(&cfg, NOW + 1).await.unwrap();
    assert_eq!(
        c.store.all().unwrap()[0].issue.as_deref(),
        Some("demand_revalidation_pending")
    );
    assert!(remote.0.lock().unwrap().calls.is_empty());
    // A scan that started before reservation cannot unlock creation on arrival.
    demand::apply(&mut c.store, &cfg, vec![observe(NOW - 1, true)], NOW + 2).unwrap();
    c.tick(&cfg, NOW + 3).await.unwrap();
    assert!(remote.0.lock().unwrap().calls.is_empty());
    // Missing observations also fail closed, while a fresh empty queue cancels.
    let mut missing = observe(NOW + 4, true);
    missing.snapshot = None;
    demand::apply(&mut c.store, &cfg, vec![missing], NOW + 4).unwrap();
    c.tick(&cfg, NOW + 5).await.unwrap();
    assert!(remote.0.lock().unwrap().calls.is_empty());
    demand::apply(&mut c.store, &cfg, vec![observe(NOW + 6, false)], NOW + 6).unwrap();
    c.tick(&cfg, NOW + 7).await.unwrap();
    let lease = &c.store.all().unwrap()[0];
    assert_eq!(lease.phase, "finished");
    assert_eq!(lease.outcome.as_deref(), Some("cancelled"));
    assert!(lease.vm_id.is_none() && lease.runner_id.is_none());
    assert_eq!(remote.0.lock().unwrap().calls, vec!["observe_vm"]);
    remote.0.lock().unwrap().calls.clear();

    // Real queued work is admitted after its own post-reservation read.
    demand::apply(&mut c.store, &cfg, vec![observe(NOW + 10, true)], NOW + 10).unwrap();
    c.tick(&cfg, NOW + 10).await.unwrap();
    demand::apply(&mut c.store, &cfg, vec![observe(NOW + 11, true)], NOW + 11).unwrap();
    c.tick(&cfg, NOW + 12).await.unwrap();
    assert_eq!(remote.0.lock().unwrap().calls, vec!["create"]);
}

#[tokio::test]
async fn expired_admission_check_and_legacy_reservation_need_a_new_read() {
    let cfg = config();
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    let mut store = Store::init(&state).unwrap();
    let mut l = store.enqueue(&cfg.profiles[0], "auto:legacy").unwrap();
    l.host = Some(cfg.hosts[0].clone());
    l.phase = "reserved".into();
    l.demand_valid_until = Some(NOW + 360);
    store.save(&l).unwrap();
    let remote = Fake::default();
    let mut c = Controller {
        store,
        backend: remote.clone(),
    };
    c.tick(&cfg, NOW).await.unwrap();
    let mut l = c.store.all().unwrap()[0].clone();
    assert_eq!(l.reserved_at, Some(NOW));
    l.demand_observed_at = Some(NOW + 1);
    c.store.save(&l).unwrap();
    drop(c.store);
    c.store = Store::open(&state).unwrap();
    assert_eq!(c.store.all().unwrap()[0].reserved_at, Some(NOW));
    c.tick(&cfg, NOW + 32).await.unwrap();
    assert!(remote.0.lock().unwrap().calls.is_empty());
    l.demand_observed_at = Some(NOW + 33);
    c.store.save(&l).unwrap();
    c.tick(&cfg, NOW + 34).await.unwrap();
    assert_eq!(remote.0.lock().unwrap().calls, vec!["create"]);
}
