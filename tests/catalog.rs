#![allow(clippy::unwrap_used)]
use axum::{Json, Router, extract::State};
use husker_fleet::{
    config::{Config, GitHubApp, RepositoryDiscovery},
    ports::HttpBackend,
};
use serde_json::{Value, json};

fn repo(id: u64, name: &str, private: bool, archived: bool, owner: &str) -> Value {
    json!({"id":id,"full_name":format!("{owner}/{name}"),"private":private,"archived":archived,"disabled":false,"owner":{"login":owner}})
}

#[tokio::test]
async fn catalog_filters_non_private_inactive_and_foreign_repositories_and_preserves_explicit_profiles()
 {
    let repositories = vec![
        repo(1, "private", true, false, "example"),
        repo(2, "public", false, false, "example"),
        repo(3, "archive", true, true, "example"),
        repo(4, "foreign", true, false, "other"),
        repo(5, "explicit", true, false, "example"),
    ];
    let response = json!({"total_count":repositories.len(),"repositories":repositories});
    let router = Router::new()
        .fallback(|State(value): State<Value>| async move { Json(value) })
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let backend = HttpBackend::with_secret_source(&origin, |_| Ok("dummy".into())).unwrap();
    let mut config: Config = toml::from_str(include_str!("../fleet.example.toml")).unwrap();
    // The longest permitted template ID must still produce bounded stable IDs.
    config.profiles[0].id = "a".repeat(80);
    config.profiles[0].automatic = true;
    config.repository_discovery = Some(RepositoryDiscovery {
        owner: "example".into(),
        template: config.profiles[0].id.clone(),
        additional_templates: vec![],
    });
    config.github_app = Some(GitHubApp {
        app_id: "1".into(),
        installation_id: 1,
        private_key_file: "/not-loaded-by-mock".into(),
    });
    let mut explicit = config.profiles[0].clone();
    explicit.id = "explicit".into();
    explicit.repository = "example/explicit".into();
    explicit.memory_mib = 1024;
    config.profiles.push(explicit);
    config.validate().unwrap();
    let expanded = backend.expand_config(&config).await.unwrap();
    assert!(expanded.repository_discovery.is_none());
    assert_eq!(expanded.profiles.len(), 2);
    assert_eq!(expanded.profiles[0].id, "explicit");
    assert_eq!(expanded.profiles[0].memory_mib, 1024);
    assert_eq!(expanded.profiles[1].id, "discovered-1");
    assert_eq!(expanded.profiles[1].repository, "example/private");
    task.abort();
}

#[tokio::test]
async fn malformed_or_incomplete_catalogs_fail_closed() {
    for response in [
        json!({"total_count":2,"repositories":[repo(1,"one",true,false,"example"),repo(1,"one",true,false,"example")]}),
        json!({"total_count":1,"repositories":[]}),
        json!({"total_count":2001,"repositories":[]}),
        json!({"repositories":[]}),
    ] {
        let router = Router::new()
            .fallback(|State(value): State<Value>| async move { Json(value) })
            .with_state(response);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let backend = HttpBackend::with_secret_source(&origin, |_| Ok("dummy".into())).unwrap();
        let mut config: Config =
            toml::from_str(include_str!("../deploy/fleet.app.example.toml")).unwrap();
        config.repository_discovery.as_mut().unwrap().owner = "example".into();
        assert!(backend.expand_config(&config).await.is_err());
        task.abort();
    }
}

#[tokio::test]
async fn discovers_all_platforms_for_52_private_repositories_with_platform_specific_overrides() {
    let repositories: Vec<_> = (1..=52)
        .map(|id| repo(id, &format!("repo-{id}"), true, false, "example"))
        .collect();
    let router = Router::new()
        .fallback(|State(value): State<Value>| async move { Json(value) })
        .with_state(json!({"total_count":52,"repositories":repositories}));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let backend = HttpBackend::with_secret_source(&origin, |_| Ok("dummy".into())).unwrap();
    let mut c: Config = toml::from_str(include_str!("../deploy/fleet.app.example.toml")).unwrap();
    let mac: Config = toml::from_str(include_str!("../deploy/fleet.macos.example.toml")).unwrap();
    c.hosts.extend(mac.hosts);
    let mut mac_profile = mac.profiles[0].clone();
    mac_profile.github_token_env = c.profiles[0].github_token_env.clone();
    let mut arm = mac_profile.clone();
    arm.id = "linux-arm64".into();
    arm.os = husker_fleet::config::GuestOs::Linux;
    arm.macos_image = None;
    arm.kernel = "/images/arm64-kernel".into();
    arm.rootfs = "/images/arm64-rootfs.ext4".into();
    arm.labels = vec!["fleet-linux-arm64".into()];
    c.repository_discovery.as_mut().unwrap().owner = "example".into();
    c.repository_discovery
        .as_mut()
        .unwrap()
        .additional_templates = vec![mac_profile.id.clone(), arm.id.clone()];
    c.profiles.extend([mac_profile.clone(), arm]);
    let mut explicit_mac = mac_profile;
    explicit_mac.id = "explicit-mac".into();
    explicit_mac.repository = "example/repo-1".into();
    explicit_mac.cpus = 2;
    c.profiles.push(explicit_mac);
    c.validate().unwrap();
    let expanded = backend.expand_config(&c).await.unwrap();
    assert_eq!(expanded.profiles.len(), 156);
    let first: Vec<_> = expanded
        .profiles
        .iter()
        .filter(|p| p.repository == "example/repo-1")
        .collect();
    assert_eq!(first.len(), 3);
    assert!(first.iter().any(|p| p.id == "explicit-mac" && p.cpus == 2));
    assert!(first.iter().any(|p| p.id == "discovered-1"));
    assert!(first.iter().any(|p| p.id == "discovered-1-linux-arm64"));
    task.abort();
}
