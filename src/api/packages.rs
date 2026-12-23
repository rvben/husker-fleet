//! Broker a single pinned, operator-defined GET. No guest headers or URL input.
use super::*;
use crate::config::Package;

const NOT_ALLOWED: Failure = Failure(StatusCode::FORBIDDEN, "package_not_allowed");
const FETCH_FAILED: Failure = Failure(StatusCode::BAD_GATEWAY, "package_unavailable");
const LIMIT: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Install {
    package: String,
    path: String,
    #[serde(default)]
    clone: bool,
}

fn allowed(
    config: &Config,
    client: &ApiClient,
    lease: &Lease,
    name: &str,
) -> Result<Package, Failure> {
    let profile = config
        .profiles
        .iter()
        .find(|p| p.sandbox && p.id == lease.profile.id && client.profiles.contains(&p.id))
        .ok_or(NOT_ALLOWED)?;
    let spec = profile.packages.get(name).ok_or(NOT_ALLOWED)?;
    if lease.profile.packages.get(name) != Some(spec) {
        return Err(NOT_ALLOWED);
    }
    Ok(spec.clone())
}

fn request(backend: &HttpBackend, package: &Package) -> Result<reqwest::Request, Failure> {
    let mut get = backend
        .client
        .get(&package.url)
        .timeout(Duration::from_secs(30));
    if let Some(key) = &package.token_env {
        if !reqwest::Url::parse(&package.url).is_ok_and(|url| url.scheme() == "https") {
            return Err(NOT_ALLOWED);
        }
        let token = (backend.secret_source)(key).map_err(|_| FETCH_FAILED)?;
        if token.trim().is_empty() {
            return Err(FETCH_FAILED);
        }
        get = get.bearer_auth(token);
    }
    get.build().map_err(|_| FETCH_FAILED)
}

async fn download(backend: &HttpBackend, package: &Package) -> Result<Vec<u8>, Failure> {
    // HttpBackend disables redirects and ambient proxies. Never forward a
    // response body (including an upstream error) without checking its digest.
    let mut response = backend
        .client
        .execute(request(backend, package)?)
        .await
        .map_err(|_| FETCH_FAILED)?;
    if response.status() != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|len| len > LIMIT as u64)
    {
        return Err(FETCH_FAILED);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| FETCH_FAILED)? {
        if chunk.len() > LIMIT - bytes.len() {
            return Err(FETCH_FAILED);
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() || crate::publish::sha256_hex(&bytes) != package.sha256 {
        return Err(Failure(StatusCode::BAD_GATEWAY, "package_digest_mismatch"));
    }
    Ok(bytes)
}

async fn deliver(
    service: Arc<Service>,
    headers: HeaderMap,
    lease: &Lease,
    install: &Install,
    package: &Package,
) -> Result<usize, Failure> {
    let _permit = service.downloads.try_acquire().map_err(|_| UNAVAILABLE)?;
    let bytes = download(&service.backend, package).await?;
    let (parent, _) = install.path.rsplit_once('/').ok_or(INVALID)?;
    let temp = format!("{parent}/.fleet-{}.part", uuid::Uuid::new_v4());
    // Each chunk and the final rename need a current grant. A renewal
    // during the transfer is visible here too.
    let authorize = || {
        let id = lease.id.clone();
        let name = install.package.clone();
        let service = service.clone();
        let headers = headers.clone();
        async move {
            let (current, spec) = ledger(service, headers, move |config, client, store| {
                let current = ready(store, client, &id)?;
                let spec = allowed(config, client, &current, &name)?;
                Ok((current, spec))
            })
            .await?;
            if current.vm_id.is_none() || current.vm_id != lease.vm_id || spec != *package {
                return Err(NOT_ALLOWED);
            }
            Ok(current)
        }
    };
    for (index, chunk) in bytes.chunks(MAX_READ as usize).enumerate() {
        let current = authorize().await?;
        let write = FileWrite {
            path: temp.clone(),
            data: STANDARD.encode(chunk),
            mode: Some(0o600),
            append: index > 0,
        };
        let result = service
            .backend
            .sandbox_write(&current, &write)
            .await
            .map_err(Failure::from)?;
        if result.bytes_written != chunk.len() as u64 {
            return Err(UNAVAILABLE);
        }
    }
    let current = authorize().await?;
    service
        .backend
        .publish_package(
            &current,
            &temp,
            &install.path,
            &package.sha256,
            install.clone,
        )
        .await
        .map_err(Failure::from)?;
    Ok(bytes.len())
}

pub(super) async fn install(
    State(service): State<Arc<Service>>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Failure> {
    let (lease, install, spec) = ledger(
        service.clone(),
        headers.clone(),
        move |config, client, store| {
            let lease = ready(store, client, &id)?;
            let install: Install = parse(&body)?;
            if !identifier(&install.package)
                || !guest_path(&install.path)
                || install.path.ends_with('/')
            {
                return Err(INVALID);
            }
            let spec = allowed(config, client, &lease, &install.package);
            Ok((lease, install, spec))
        },
    )
    .await?;
    let result = match &spec {
        Ok(package) => {
            record(
                &service.audit,
                &lease,
                if install.clone {
                    "repository_clone_started"
                } else {
                    "package_fetch_started"
                },
                json!({"package":install.package,"path":install.path}),
                None,
            );
            tokio::time::timeout(
                Duration::from_secs(80),
                deliver(service.clone(), headers, &lease, &install, package),
            )
            .await
            .unwrap_or(Err(UNAVAILABLE))
        }
        Err(_) => Err(NOT_ALLOWED),
    };
    record(
        &service.audit,
        &lease,
        if install.clone {
            "repository_clone"
        } else {
            "package_fetch"
        },
        json!({"package":install.package,"path":install.path}),
        result.as_ref().err(),
    );
    let size = result?;
    let mut result = json!({
        "package": install.package, "path": install.path, "sha256": spec?.sha256,
    });
    if !install.clone {
        result["bytes_written"] = size.into();
    }
    Ok(Json(result).into_response())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn bearer_is_scoped_to_the_configured_https_get() {
        let backend = HttpBackend::with_secret_source("https://example.test", |key| {
            assert_eq!(key, "PACKAGE_READ");
            Ok("test-only".into())
        })
        .unwrap();
        let mut package = Package {
            url: "https://mirror.example.test/release.whl".into(),
            sha256: "a".repeat(64),
            token_env: Some("PACKAGE_READ".into()),
        };
        let req = request(&backend, &package).ok().unwrap();
        assert_eq!(req.url().as_str(), package.url);
        assert_eq!(req.method(), reqwest::Method::GET);
        assert_eq!(req.headers()["authorization"], "Bearer test-only");
        package.token_env = None;
        assert!(
            !request(&backend, &package)
                .ok()
                .unwrap()
                .headers()
                .contains_key("authorization")
        );
    }
}
