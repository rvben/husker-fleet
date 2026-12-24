use crate::config::GitHubApp;
use anyhow::{Context, Result, ensure};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    sync::Arc,
};
use tokio::sync::Mutex;

#[derive(Clone)]
pub(crate) struct AppAuth {
    id: String,
    installation: u64,
    key: Arc<EncodingKey>,
    cached: Arc<Mutex<Option<Token>>>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
    use jsonwebtoken::{DecodingKey, Validation, decode};
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn root_group_read_is_allowed_only_for_a_protected_systemd_credential() {
        assert!(key_permissions_allowed(0, 0o440, 988, true));
        assert!(!key_permissions_allowed(0, 0o440, 988, false));
        assert!(!key_permissions_allowed(0, 0o444, 988, true));
        assert!(!key_permissions_allowed(0, 0o640, 988, true));
        assert!(!key_permissions_allowed(1000, 0o440, 988, true));
        assert!(key_permissions_allowed(988, 0o600, 988, false));
    }

    fn fixture() -> (tempfile::NamedTempFile, GitHubApp) {
        let file = tempfile::NamedTempFile::new().unwrap();
        let generated = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
            ])
            .arg(file.path())
            .output()
            .expect("openssl is required for the GitHub App authentication tests");
        assert!(generated.status.success(), "RSA key generation failed");
        let config = GitHubApp {
            app_id: "12345".into(),
            installation_id: 67,
            private_key_file: file.path().to_owned(),
        };
        (file, config)
    }

    #[test]
    fn refuses_shared_files_symlinks_and_invalid_keys() {
        let (file, config) = fixture();
        assert!(AppAuth::load(&config).is_ok());
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(AppAuth::load(&config).is_err());
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let link = directory.path().join("key");
        std::os::unix::fs::symlink(file.path(), &link).unwrap();
        assert!(
            AppAuth::load(&GitHubApp {
                private_key_file: link,
                ..config.clone()
            })
            .is_err()
        );
        std::fs::write(file.path(), "secret-invalid-key").unwrap();
        let error = AppAuth::load(&config).err().unwrap().to_string();
        assert!(!error.contains("secret-invalid-key"));
    }

    async fn issue_token(
        State((count, public_key)): State<(Arc<AtomicUsize>, DecodingKey)>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        let bearer = headers["authorization"]
            .to_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let claims = decode::<Value>(bearer, &public_key, &Validation::new(Algorithm::RS256))
            .unwrap()
            .claims;
        let now = chrono::Utc::now().timestamp();
        assert_eq!(claims["iss"], "12345");
        assert!((now - 65..=now - 55).contains(&claims["iat"].as_i64().unwrap()));
        assert!((now + 535..=now + 545).contains(&claims["exp"].as_i64().unwrap()));
        assert_eq!(
            body,
            json!({"permissions":{"administration":"write","actions":"read","metadata":"read"}})
        );
        let generation = count.fetch_add(1, Ordering::SeqCst) + 1;
        Json(
            json!({"token":format!("test-installation-{generation}"),"expires_at":chrono::Utc::now() + chrono::Duration::hours(1)}),
        )
    }

    #[tokio::test]
    async fn signs_tokens_caches_across_clones_and_renews_before_expiry() {
        let (file, config) = fixture();
        let exported = std::process::Command::new("openssl")
            .args(["pkey", "-pubout", "-in"])
            .arg(file.path())
            .output()
            .expect("openssl is required for the GitHub App authentication tests");
        assert!(exported.status.success(), "RSA public key export failed");
        let public_key = DecodingKey::from_rsa_pem(&exported.stdout).unwrap();
        let auth = AppAuth::load(&config).unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route("/app/installations/67/access_tokens", post(issue_token))
            .with_state((count.clone(), public_key));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let client = Client::builder().no_proxy().build().unwrap();
        let cloned = auth.clone();
        let (a, b) = tokio::join!(auth.token(&client, &origin), cloned.token(&client, &origin));
        assert_eq!(a.unwrap(), "test-installation-1");
        assert_eq!(b.unwrap(), "test-installation-1");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        auth.cached.lock().await.as_mut().unwrap().expires_at =
            chrono::Utc::now() + chrono::Duration::seconds(299);
        assert_eq!(
            auth.token(&client, &origin).await.unwrap(),
            "test-installation-2"
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);
        task.abort();
    }
}

#[derive(Deserialize)]
struct Token {
    token: String,
    expires_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize)]
struct Claims<'a> {
    iat: i64,
    exp: i64,
    iss: &'a str,
}

impl AppAuth {
    pub fn load(config: &GitHubApp) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&config.private_key_file)
            .context("open GitHub App key")?;
        let metadata = file.metadata().context("read GitHub App key metadata")?;
        // systemd 255 exposes credentials as root-owned 0440 files with a
        // per-service ACL inside its protected credential mount. Ordinary files
        // still require owner-only access and ownership by this process.
        let systemd_credential = std::env::var_os("CREDENTIALS_DIRECTORY")
            .map(std::path::PathBuf::from)
            .filter(|dir| {
                dir.starts_with("/run/credentials")
                    && dir.parent() == Some(std::path::Path::new("/run/credentials"))
            })
            .filter(|dir| config.private_key_file.parent() == Some(dir.as_path()))
            .and_then(|dir| std::fs::symlink_metadata(dir).ok())
            .is_some_and(|dir| {
                dir.is_dir() && dir.uid() == 0 && dir.permissions().mode() & 0o777 == 0o550
            });
        ensure!(
            metadata.is_file()
                && key_permissions_allowed(
                    metadata.uid(),
                    metadata.permissions().mode(),
                    unsafe { libc::geteuid() },
                    systemd_credential
                ),
            "GitHub App key must be a private owner file or protected systemd credential"
        );
        let mut pem = Vec::new();
        file.take(16_385)
            .read_to_end(&mut pem)
            .context("read GitHub App key")?;
        ensure!(pem.len() <= 16_384, "GitHub App key is too large");
        let key = EncodingKey::from_rsa_pem(&pem)
            .map_err(|_| anyhow::anyhow!("invalid GitHub App RSA key"))?;
        Ok(Self {
            id: config.app_id.clone(),
            installation: config.installation_id,
            key: Arc::new(key),
            cached: Arc::new(Mutex::new(None)),
        })
    }

    pub async fn token(&self, client: &Client, origin: &str) -> Result<String> {
        let mut cached = self.cached.lock().await;
        let now = chrono::Utc::now().timestamp();
        if let Some(token) = cached
            .as_ref()
            .filter(|t| t.expires_at.timestamp() > now + 300)
        {
            return Ok(token.token.clone());
        }
        let jwt = encode(
            &Header::new(Algorithm::RS256),
            &Claims {
                iat: now - 60,
                exp: now + 540,
                iss: &self.id,
            },
            &self.key,
        )
        .map_err(|_| anyhow::anyhow!("could not sign GitHub App token"))?;
        let response = client.post(format!("{origin}/app/installations/{}/access_tokens", self.installation))
            .timeout(std::time::Duration::from_secs(15))
            .bearer_auth(jwt).header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .json(&serde_json::json!({"permissions": {"administration":"write", "actions":"read", "metadata":"read"}}))
            .send().await.map_err(|error| anyhow::anyhow!(crate::ports::transport_cause(&error)).context("GitHub App token endpoint unavailable"))?;
        ensure!(
            response.status().is_success(),
            "GitHub App token request refused: {}",
            crate::ports::status_cause(&response)
        );
        let token: Token = response.json().await.map_err(|error| {
            anyhow::anyhow!(crate::ports::transport_cause(&error))
                .context("invalid GitHub App token response")
        })?;
        ensure!(
            !token.token.is_empty() && token.expires_at.timestamp() > now + 300,
            "GitHub App token has insufficient lifetime"
        );
        let value = token.token.clone();
        *cached = Some(token);
        Ok(value)
    }
}

fn key_permissions_allowed(owner: u32, mode: u32, current: u32, systemd_credential: bool) -> bool {
    (owner == current && mode & 0o077 == 0)
        || (systemd_credential && owner == 0 && mode & 0o777 == 0o440)
}
