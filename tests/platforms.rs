#![allow(clippy::unwrap_used)]
use husker_fleet::{
    config::{Architecture, Config, GuestOs, HostBackend, LinuxVmm},
    store::Store,
};

fn mac() -> Config {
    toml::from_str(include_str!("../deploy/fleet.macos.example.toml")).unwrap()
}

#[test]
fn mac_inventory_validates_and_legacy_linux_defaults_are_preserved() {
    mac().validate().unwrap();
    let linux: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    linux.validate().unwrap();
    assert_eq!(linux.hosts[0].backend, HostBackend::Firecracker);
    assert_eq!(linux.hosts[0].linux_vmm, LinuxVmm::Firecracker);
    assert_eq!(linux.profiles[0].architecture, Architecture::X64);
    assert_eq!(linux.profiles[0].os, GuestOs::Linux);
}

#[test]
fn pi_workers_share_arm_capacity_without_changing_existing_platform_defaults() {
    let c: Config = toml::from_str(include_str!("../deploy/fleet.pi.example.toml")).unwrap();
    c.validate().unwrap();
    assert_eq!(c.hosts.len(), 2);
    assert!(c.hosts.iter().all(|h| h.architecture == Architecture::Arm64
        && h.linux_vmm == LinuxVmm::Qemu
        && h.slots == 1));
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    let mut s = Store::init(&state).unwrap();
    for n in 0..3 {
        s.enqueue(&c.profiles[0], &format!("arm-{n}")).unwrap();
    }
    s.admit(&c, 0).unwrap();
    let leases = s.all().unwrap();
    assert_eq!(leases.iter().filter(|l| l.phase == "reserved").count(), 2);
    assert_eq!(leases[2].phase, "queued");
    assert_ne!(
        leases[0].host.as_ref().unwrap().id,
        leases[1].host.as_ref().unwrap().id
    );
    drop(s);
    let s = Store::open(&state).unwrap();
    assert!(
        s.all()
            .unwrap()
            .iter()
            .filter_map(|l| l.host.as_ref())
            .all(|h| h.linux_vmm == LinuxVmm::Qemu)
    );
    let mut changed = c.clone();
    changed.hosts[0].linux_vmm = LinuxVmm::Firecracker;
    assert!(s.check_host_origins(&changed).is_err());
}

#[test]
fn linux_vmm_selector_cannot_be_applied_to_native_workers() {
    let mut c = mac();
    c.hosts[0].linux_vmm = LinuxVmm::Qemu;
    assert!(c.validate().is_err());
    let mut c: Config =
        toml::from_str(include_str!("../deploy/fleet.windows.example.toml")).unwrap();
    c.hosts[0].linux_vmm = LinuxVmm::Qemu;
    assert!(c.validate().is_err());
}

#[test]
fn rejects_mismatched_platforms_boot_paths_and_unsafe_architecture_labels() {
    let mutations: Vec<fn(&mut Config)> = vec![
        |c| c.hosts[0].backend = HostBackend::Firecracker,
        |c| c.hosts[0].architecture = Architecture::X64,
        |c| c.profiles[0].architecture = Architecture::X64,
        |c| c.profiles[0].kernel = "/linux/kernel".into(),
        |c| c.profiles[0].rootfs = "/linux/image".into(),
        |c| c.profiles[0].initrd = Some("/linux/initrd".into()),
        |c| c.profiles[0].macos_image = Some("../outside".into()),
        |c| c.profiles[0].memory_mib = 2048,
        |c| c.profiles[0].cpus = 1,
        |c| c.profiles[0].labels = vec!["fleet-linux".into()],
        |c| c.profiles[0].labels.push("FLEET-LINUX".into()),
        |c| c.profiles[0].labels.push("fleet-linux-arm64".into()),
    ];
    for mutate in mutations {
        let mut c = mac();
        mutate(&mut c);
        assert!(c.validate().is_err());
    }
}

#[test]
fn admission_cannot_place_on_a_different_platform_even_without_validation() {
    let mut c = mac();
    c.hosts[0].architecture = Architecture::X64;
    c.hosts[1].backend = HostBackend::Firecracker;
    let mut s = Store::memory().unwrap();
    s.enqueue(&c.profiles[0], "incompatible").unwrap();
    s.admit(&c, 0).unwrap();
    assert_eq!(s.all().unwrap()[0].phase, "queued");
}

#[test]
fn outstanding_reservations_prevent_reinterpreting_a_host_platform() {
    let c = mac();
    let mut s = Store::memory().unwrap();
    s.enqueue(&c.profiles[0], "active").unwrap();
    s.admit(&c, 0).unwrap();
    let mut changed = c.clone();
    changed.hosts[0].backend = HostBackend::Firecracker;
    assert!(s.check_host_origins(&changed).is_err());
}

#[test]
fn macos_admission_respects_two_guest_backend_limit_even_with_larger_budgets() {
    let mut c = mac();
    c.hosts.truncate(1);
    c.hosts[0].slots = 8;
    c.hosts[0].cpus = 32;
    c.hosts[0].memory_mib = 65536;
    c.profiles[0].hosts.truncate(1);
    c.validate().unwrap();
    let mut s = Store::memory().unwrap();
    for n in 0..3 {
        s.enqueue(&c.profiles[0], &format!("mac-{n}")).unwrap();
    }
    s.admit(&c, 0).unwrap();
    let leases = s.all().unwrap();
    assert_eq!(leases.iter().filter(|l| l.phase == "reserved").count(), 2);
    assert_eq!(leases[2].phase, "queued");
}

#[test]
fn custom_labels_cannot_accidentally_route_jobs_across_guest_platforms() {
    let mut c = mac();
    let linux: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    c.hosts.extend(linux.hosts);
    c.profiles.extend(linux.profiles);
    c.profiles[0].labels.push("fleet-shared".into());
    c.profiles[1].labels.push("FLEET-SHARED".into());
    assert!(c.validate().is_err());
}

#[test]
fn windows_inventory_requires_hyperv_and_exclusive_platform_routing() {
    let c: Config = toml::from_str(include_str!("../deploy/fleet.windows.example.toml")).unwrap();
    c.validate().unwrap();
    let mutations: Vec<fn(&mut Config)> = vec![
        |c| c.hosts[0].backend = HostBackend::Firecracker,
        |c| c.hosts[0].architecture = Architecture::Arm64,
        |c| c.profiles[0].memory_mib = 2048,
        |c| {
            c.hosts[0].disk_mib = Some(8192);
            c.profiles[0].disk_mib = Some(4096);
        },
        |c| c.profiles[0].windows_image = Some("../image".into()),
        |c| c.profiles[0].macos_image = Some("other".into()),
        |c| c.profiles[0].rootfs = "/linux".into(),
        |c| c.profiles[0].runner_user = "Administrator".into(),
        |c| c.profiles[0].labels = vec!["fleet-linux".into()],
        |c| c.profiles[0].labels.push("fleet-macos-arm64".into()),
    ];
    for mutate in mutations {
        let mut bad = c.clone();
        mutate(&mut bad);
        assert!(bad.validate().is_err());
    }
    let linux: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    assert!(!linux.profiles[0].compatible_with(&c.hosts[0]));
}

#[test]
fn linux_arm64_dedicated_label_requires_the_correct_platform() {
    let mut arm: Config = toml::from_str(include_str!("../deploy/fleet.pi.example.toml")).unwrap();
    let label = "fleet-linux-arm64-release-build";
    arm.profiles[0].labels = vec![label.into()];
    arm.validate().unwrap();

    for invalid in ["fleet-linux-arm64-", "fleet-linux-arm64x"] {
        arm.profiles[0].labels = vec![invalid.into()];
        assert!(arm.validate().is_err());
    }

    let mut x64: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    for foreign in [label, "fleet-Linux-ARM64-release-build"] {
        x64.profiles[0].labels.push(foreign.into());
        assert!(
            x64.validate()
                .unwrap_err()
                .to_string()
                .contains("does not match")
        );
        x64.profiles[0].labels.pop();
    }

    let mut macos = mac();
    macos.profiles[0].labels.push(label.into());
    assert!(macos.validate().is_err());

    let mut windows: Config =
        toml::from_str(include_str!("../deploy/fleet.windows.example.toml")).unwrap();
    windows.profiles[0].labels.push(label.into());
    assert!(windows.validate().is_err());
}
