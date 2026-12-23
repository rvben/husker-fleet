//! Publish and sign boot bundles produced by `image bundle`.
//!
//! Pushes the deterministic layer and empty config as OCI blobs, uploads the
//! artifact manifest by digest, signs the manifest digest with a local
//! Ed25519 or ECDSA P-256 key using the cosign simple-signing JSON payload,
//! and pushes the signature artifact at the conventional `sha256-<hex>.sig`
//! tag. Registry credentials are resolved by the CLI from environment
//! variables and never enter the ledger or output.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{
    Client, Method, StatusCode,
    header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE},
};
use ring::digest::{Context as DigestContext, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::AsyncReadExt;

const EMPTY_CONFIG_DIGEST: &str =
    "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const EMPTY_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";
const BOOT_BUNDLE_ARTIFACT_TYPE: &str = "application/vnd.husker.boot-bundle.v1+json";
const BOOT_BUNDLE_LAYER_MEDIA_TYPE: &str = "application/vnd.husker.boot-bundle.v1.tar";
const COSIGN_SIMPLE_SIGNING_MEDIA_TYPE: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
const COSIGN_SIGNATURE_ANNOTATION: &str = "dev.cosignproject.cosign/signature";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignAlgorithm {
    #[default]
    Ed25519,
    EcdsaP256Sha256,
}

impl SignAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::EcdsaP256Sha256 => "ecdsa-p256-sha256",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ImagePublishArgs {
    pub oci_manifest: PathBuf,
    pub layer: PathBuf,
    pub reference: String,
    pub sign_key: PathBuf,
    pub sign_algorithm: SignAlgorithm,
    pub registry_token: Option<String>,
    pub registry_username: Option<String>,
    pub registry_password: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImagePublishSummary {
    pub reference: String,
    pub registry: String,
    pub image: String,
    pub manifest_digest: String,
    pub layer_digest: String,
    pub layer_size: u64,
    pub signature_algorithm: String,
    pub signature_tag: String,
}

pub fn render_publish_summary(summary: &ImagePublishSummary) -> String {
    let heading = if crate::display::use_color() {
        "\x1b[1mHUSKER FLEET · IMAGE PUBLISH\x1b[0m"
    } else {
        "HUSKER FLEET · IMAGE PUBLISH"
    };
    format!(
        "{heading}\nPublished: {}\nManifest digest: {}\nSignature tag: {} ({})\nLayer: {} bytes\n\nReady-to-paste profile field:\n\nimage = \"{}\"\n",
        summary.reference,
        summary.manifest_digest,
        summary.signature_tag,
        summary.signature_algorithm,
        summary.layer_size,
        summary.image
    )
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut context = DigestContext::new(&SHA256);
    context.update(bytes);
    context
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        fs::File::open(path).with_context(|| format!("open input {}", path.display()))?;
    let mut context = DigestContext::new(&SHA256);
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("read input {}", path.display()))?;
        if read == 0 {
            break;
        }
        context.update(&buffer[..read]);
    }
    Ok(context
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

fn regular_file(path: &Path, label: &str) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("missing {label} {}", path.display()))?;
    ensure!(
        meta.file_type().is_file(),
        "{label} must be a regular file: {}",
        path.display()
    );
    Ok(meta)
}

fn is_loopback_registry_host(host: &str) -> bool {
    let trimmed = host.trim_matches(['[', ']']);
    let name = trimmed
        .rsplit_once(':')
        .filter(|(name, port)| !name.contains(':') && !port.is_empty())
        .map_or(trimmed, |(name, _)| name);
    matches!(name, "127.0.0.1" | "localhost" | "::1")
}

fn registry_base(registry: &str) -> Result<String> {
    ensure!(
        !registry.is_empty()
            && !registry.starts_with('/')
            && !registry.ends_with('/')
            && !registry.contains('/'),
        "invalid registry host in reference"
    );
    let host = if let Some(bracketed) = registry.strip_prefix('[') {
        bracketed
            .split_once(']')
            .map(|(host, _)| host)
            .unwrap_or(registry)
    } else {
        registry
    };
    let scheme = if is_loopback_registry_host(host) {
        "http"
    } else {
        "https"
    };
    Ok(format!("{scheme}://{registry}"))
}

fn load_pkcs8(path: &Path) -> Result<Vec<u8>> {
    let raw = fs::read(path).with_context(|| format!("read signing key {}", path.display()))?;
    let text = std::str::from_utf8(&raw).ok();
    let Some(text) = text.filter(|text| text.contains("-----BEGIN PRIVATE KEY-----")) else {
        return Ok(raw);
    };
    let begin = "-----BEGIN PRIVATE KEY-----";
    let end = "-----END PRIVATE KEY-----";
    let body = text
        .split_once(begin)
        .and_then(|(_, rest)| rest.split_once(end))
        .map(|(body, _)| body)
        .context("PEM signing key is missing PRIVATE KEY markers")?;
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(compact.as_bytes())
        .context("PEM signing key contains invalid base64")
}

fn sign_payload(algorithm: SignAlgorithm, key_path: &Path, payload: &[u8]) -> Result<String> {
    let der = load_pkcs8(key_path)?;
    let signature = match algorithm {
        SignAlgorithm::Ed25519 => Ed25519KeyPair::from_pkcs8(&der)
            .map_err(|_| anyhow::anyhow!("signing key is not an Ed25519 PKCS#8 private key"))?
            .sign(payload)
            .as_ref()
            .to_vec(),
        SignAlgorithm::EcdsaP256Sha256 => {
            let rng = SystemRandom::new();
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &rng)
                .map_err(|_| {
                    anyhow::anyhow!("signing key is not an ECDSA P-256 PKCS#8 private key")
                })?;
            let signed = pair
                .sign(&rng, payload)
                .map_err(|_| anyhow::anyhow!("ECDSA signing failed"))?;
            signed.as_ref().to_vec()
        }
    };
    Ok(STANDARD.encode(signature))
}

fn valid_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn validate_bundle(manifest_bytes: &[u8], layer_path: &Path) -> Result<(String, u64)> {
    let layer_meta = regular_file(layer_path, "bundle layer")?;
    let layer_size = layer_meta.len();
    ensure!(layer_size > 0, "bundle layer must not be empty");
    let document: Value =
        serde_json::from_slice(manifest_bytes).context("OCI manifest is not valid JSON")?;
    ensure!(
        document["schemaVersion"].as_u64() == Some(2),
        "OCI manifest must have schemaVersion 2"
    );
    ensure!(
        document["mediaType"].as_str() == Some(OCI_MANIFEST_MEDIA_TYPE),
        "OCI manifest has unexpected mediaType"
    );
    ensure!(
        document["artifactType"].as_str() == Some(BOOT_BUNDLE_ARTIFACT_TYPE),
        "OCI manifest is not a Husker boot-bundle artifact"
    );
    let config = &document["config"];
    ensure!(
        config["mediaType"].as_str() == Some(EMPTY_CONFIG_MEDIA_TYPE)
            && config["digest"].as_str() == Some(EMPTY_CONFIG_DIGEST)
            && config["size"].as_u64() == Some(2),
        "OCI manifest config descriptor is not an empty OCI config"
    );
    let layers = document["layers"]
        .as_array()
        .context("OCI manifest layers must be an array")?;
    ensure!(
        layers.len() == 1,
        "boot-bundle OCI manifest must have exactly one layer"
    );
    let layer = &layers[0];
    ensure!(
        layer["mediaType"].as_str() == Some(BOOT_BUNDLE_LAYER_MEDIA_TYPE),
        "OCI manifest layer has unexpected mediaType"
    );
    let declared_size = layer["size"]
        .as_u64()
        .context("OCI manifest layer size is missing")?;
    ensure!(
        declared_size == layer_size,
        "OCI manifest layer size ({declared_size}) does not match the layer file ({layer_size})"
    );
    let declared_digest = layer["digest"]
        .as_str()
        .context("OCI manifest layer digest is missing")?;
    ensure!(
        valid_sha256_digest(declared_digest),
        "OCI manifest layer digest is not sha256:<64 lowercase hex>"
    );
    let actual_digest = format!("sha256:{}", sha256_file(layer_path)?);
    ensure!(
        declared_digest == actual_digest,
        "bundle layer digest does not match the OCI manifest"
    );
    Ok((declared_digest.to_owned(), layer_size))
}

#[derive(Debug, Default)]
struct Challenge {
    scheme: String,
    params: BTreeMap<String, String>,
}

fn parse_www_authenticate(header: &str) -> Option<Challenge> {
    let header = header.trim();
    if header.is_empty() {
        return None;
    }
    let split = header.find(char::is_whitespace).unwrap_or(header.len());
    let scheme = header[..split].to_ascii_lowercase();
    if scheme.is_empty() {
        return None;
    }
    let mut params = BTreeMap::new();
    let mut rest = header[split..].trim();
    while !rest.is_empty() {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        if rest.is_empty() {
            break;
        }
        let Some(eq) = rest.find('=') else {
            break;
        };
        let key = rest[..eq].trim().to_ascii_lowercase();
        let after = rest[eq + 1..].trim_start();
        let (value, consumed) = if let Some(quoted) = after.strip_prefix('"') {
            let mut value = String::new();
            let mut escaped = false;
            let mut end = quoted.len();
            for (index, ch) in quoted.char_indices() {
                if escaped {
                    value.push(ch);
                    escaped = false;
                    continue;
                }
                match ch {
                    '\\' => escaped = true,
                    '"' => {
                        end = index + 1;
                        break;
                    }
                    _ => value.push(ch),
                }
            }
            (value, 1 + end)
        } else {
            let end = after.find(',').unwrap_or(after.len());
            (after[..end].trim().to_owned(), end)
        };
        params.insert(key, value);
        rest = after[consumed..].trim_start_matches(',');
    }
    Some(Challenge { scheme, params })
}

struct RegistryAuth {
    client: Client,
    base: String,
    repository: String,
    static_token: Option<String>,
    username: Option<String>,
    password: Option<String>,
    bearer: Option<String>,
    use_basic: bool,
    tried_basic_fallback: bool,
}

impl RegistryAuth {
    fn new(
        base: String,
        repository: String,
        token: Option<String>,
        username: Option<String>,
        password: Option<String>,
    ) -> Result<Self> {
        ensure!(
            token.is_some() || username.is_some() == password.is_some(),
            "registry username and password must be set together"
        );
        let client = Client::builder()
            .user_agent(concat!("husker-fleet/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .build()
            .context("build registry HTTP client")?;
        let bearer = token.clone();
        Ok(Self {
            client,
            base,
            repository,
            static_token: token,
            username,
            password,
            bearer,
            use_basic: false,
            tried_basic_fallback: false,
        })
    }

    fn authorization_header(&self) -> Option<String> {
        if let Some(token) = &self.bearer {
            return Some(format!("Bearer {token}"));
        }
        if self.use_basic
            && let (Some(username), Some(password)) = (&self.username, &self.password)
        {
            return Some(format!(
                "Basic {}",
                STANDARD.encode(format!("{username}:{password}"))
            ));
        }
        None
    }

    async fn refresh_after_unauthorized(&mut self, challenge: Option<&str>) -> Result<()> {
        if self.static_token.is_some() {
            bail!("registry rejected the configured bearer token");
        }
        let Some(challenge) = challenge.and_then(parse_www_authenticate) else {
            bail!("registry requires authentication without a supported challenge");
        };
        match challenge.scheme.as_str() {
            "bearer" => {
                let realm = challenge
                    .params
                    .get("realm")
                    .context("registry Bearer challenge is missing a realm")?;
                let mut url =
                    reqwest::Url::parse(realm).context("registry token realm is not a URL")?;
                let loopback = url.host_str().is_some_and(is_loopback_registry_host);
                ensure!(
                    url.scheme() == "https" || (url.scheme() == "http" && loopback),
                    "registry token realm must use HTTPS (or HTTP on loopback)"
                );
                let has_service = url.query_pairs().any(|(key, _)| key == "service");
                let has_scope = url.query_pairs().any(|(key, _)| key == "scope");
                {
                    let mut query = url.query_pairs_mut();
                    if !has_service
                        && let Some(service) = challenge.params.get("service")
                        && !service.is_empty()
                    {
                        query.append_pair("service", service);
                    }
                    if !has_scope {
                        let scope = challenge
                            .params
                            .get("scope")
                            .filter(|scope| !scope.is_empty())
                            .cloned()
                            .unwrap_or_else(|| format!("repository:{}:pull,push", self.repository));
                        query.append_pair("scope", &scope);
                    }
                }
                let mut request = self.client.get(url);
                if let (Some(username), Some(password)) = (&self.username, &self.password) {
                    request = request.basic_auth(username, Some(password));
                }
                let response = request
                    .send()
                    .await
                    .context("request registry bearer token")?;
                if !response.status().is_success() {
                    if self.username.is_some() && !self.use_basic && !self.tried_basic_fallback {
                        self.tried_basic_fallback = true;
                        self.use_basic = true;
                        self.bearer = None;
                        return Ok(());
                    }
                    bail!(
                        "registry token endpoint returned HTTP {}",
                        response.status().as_u16()
                    );
                }
                let value: Value = response
                    .json()
                    .await
                    .context("invalid registry token response")?;
                let token = value
                    .get("token")
                    .or_else(|| value.get("access_token"))
                    .and_then(Value::as_str)
                    .filter(|token| !token.is_empty())
                    .context("registry token response has no token")?;
                self.bearer = Some(token.to_owned());
                self.use_basic = false;
                Ok(())
            }
            "basic" => {
                ensure!(
                    self.username.is_some() && self.password.is_some(),
                    "registry requires basic authentication; set the username and password environment variables"
                );
                self.use_basic = true;
                self.bearer = None;
                Ok(())
            }
            _ => bail!("registry requested an unsupported authentication scheme"),
        }
    }

    async fn request(
        &mut self,
        method: Method,
        url: &str,
        headers: &[(&str, String)],
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response> {
        let mut attempts = 0;
        loop {
            let mut request = self.client.request(method.clone(), url);
            for (name, value) in headers {
                request = request.header(*name, value);
            }
            if let Some(auth) = self.authorization_header() {
                request = request.header(AUTHORIZATION, auth);
            }
            if let Some(bytes) = &body {
                request = request.body(bytes.clone());
            }
            let response = request
                .send()
                .await
                .with_context(|| format!("registry request {method} failed"))?;
            if response.status() == StatusCode::UNAUTHORIZED && attempts < 2 {
                let challenge = response
                    .headers()
                    .get(WWW_AUTHENTICATE)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                attempts += 1;
                self.refresh_after_unauthorized(challenge.as_deref())
                    .await?;
                continue;
            }
            return Ok(response);
        }
    }

    async fn probe(&mut self) -> Result<()> {
        let url = format!("{}/v2/", self.base);
        let response = self.request(Method::GET, &url, &[], None).await?;
        if !response.status().is_success() {
            bail!(
                "registry v2 probe failed with HTTP {}",
                response.status().as_u16()
            );
        }
        Ok(())
    }

    fn resolve_location(&self, location: &str) -> Result<reqwest::Url> {
        let base = reqwest::Url::parse(&self.base).context("invalid registry base URL")?;
        let url = base
            .join(location)
            .context("registry returned an invalid upload Location")?;
        ensure!(
            url.scheme() == base.scheme()
                && url.host_str() == base.host_str()
                && url.port_or_known_default() == base.port_or_known_default(),
            "registry upload Location changed origin"
        );
        Ok(url)
    }

    async fn begin_upload(&mut self, digest: &str) -> Result<reqwest::Url> {
        let start_url = format!("{}/v2/{}/blobs/uploads/", self.base, self.repository);
        let response = self.request(Method::POST, &start_url, &[], None).await?;
        if response.status() != StatusCode::ACCEPTED {
            bail!(
                "registry blob upload start failed with HTTP {}",
                response.status().as_u16()
            );
        }
        let location = response
            .headers()
            .get(LOCATION)
            .context("registry blob upload start returned no Location")?
            .to_str()
            .context("registry upload Location is not text")?;
        let mut url = self.resolve_location(location)?;
        url.query_pairs_mut().append_pair("digest", digest);
        Ok(url)
    }

    async fn upload_blob_bytes(&mut self, digest: &str, bytes: Vec<u8>) -> Result<()> {
        let url = self.begin_upload(digest).await?;
        let headers = [
            (CONTENT_TYPE.as_str(), "application/octet-stream".to_owned()),
            (
                reqwest::header::CONTENT_LENGTH.as_str(),
                bytes.len().to_string(),
            ),
        ];
        let response = self
            .request(Method::PUT, url.as_str(), &headers, Some(bytes))
            .await?;
        if !response.status().is_success() {
            bail!(
                "registry blob upload failed with HTTP {}",
                response.status().as_u16()
            );
        }
        Ok(())
    }

    async fn upload_blob_file(&mut self, digest: &str, path: &Path, size: u64) -> Result<()> {
        let url = self.begin_upload(digest).await?;
        let mut attempts = 0;
        loop {
            let file = tokio::fs::File::open(path)
                .await
                .with_context(|| format!("open bundle layer {}", path.display()))?;
            let stream = futures_util::stream::try_unfold(file, |mut file| async move {
                let mut buffer = vec![0u8; 64 * 1024];
                let read = file.read(&mut buffer).await?;
                if read == 0 {
                    Ok::<_, std::io::Error>(None)
                } else {
                    buffer.truncate(read);
                    Ok(Some((buffer, file)))
                }
            });
            let mut request = self
                .client
                .put(url.clone())
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(reqwest::header::CONTENT_LENGTH, size.to_string())
                .body(reqwest::Body::wrap_stream(stream));
            if let Some(auth) = self.authorization_header() {
                request = request.header(AUTHORIZATION, auth);
            }
            let response = request
                .send()
                .await
                .context("registry layer upload failed")?;
            if response.status() == StatusCode::UNAUTHORIZED && attempts < 1 {
                let challenge = response
                    .headers()
                    .get(WWW_AUTHENTICATE)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                attempts += 1;
                self.refresh_after_unauthorized(challenge.as_deref())
                    .await?;
                continue;
            }
            if !response.status().is_success() {
                bail!(
                    "registry layer upload failed with HTTP {}",
                    response.status().as_u16()
                );
            }
            return Ok(());
        }
    }

    async fn upload_manifest(&mut self, reference: &str, bytes: &[u8]) -> Result<()> {
        let url = format!("{}/v2/{}/manifests/{reference}", self.base, self.repository);
        let headers = [(CONTENT_TYPE.as_str(), OCI_MANIFEST_MEDIA_TYPE.to_owned())];
        let response = self
            .request(Method::PUT, &url, &headers, Some(bytes.to_vec()))
            .await?;
        if !response.status().is_success() {
            bail!(
                "registry manifest upload failed with HTTP {}",
                response.status().as_u16()
            );
        }
        Ok(())
    }
}

pub async fn image_publish(args: &ImagePublishArgs) -> Result<ImagePublishSummary> {
    ensure!(
        crate::config::valid_image_repository(&args.reference) && args.reference.contains('/'),
        "reference must be a lowercase registry/repository without a digest or scheme"
    );
    let (registry, repository) = args
        .reference
        .split_once('/')
        .context("reference must include a registry and repository")?;
    ensure!(!repository.is_empty(), "reference repository is empty");
    let manifest_meta = regular_file(&args.oci_manifest, "OCI manifest")?;
    ensure!(
        manifest_meta.len() <= 4 * 1024 * 1024,
        "OCI manifest is unexpectedly large"
    );
    let manifest_bytes = fs::read(&args.oci_manifest)
        .with_context(|| format!("read OCI manifest {}", args.oci_manifest.display()))?;
    let (layer_digest, layer_size) = validate_bundle(&manifest_bytes, &args.layer)?;
    let manifest_digest = digest_of(&manifest_bytes);
    let manifest_hex = manifest_digest
        .strip_prefix("sha256:")
        .context("manifest digest is not sha256")?;
    let signature_tag = format!("sha256-{manifest_hex}.sig");

    let payload = serde_json::to_vec(&json!({
        "critical": {
            "type": "cosign container image signature",
            "image": { "docker-manifest-digest": manifest_digest }
        },
        "optional": null
    }))?;
    let signature = sign_payload(args.sign_algorithm, &args.sign_key, &payload)?;
    let payload_digest = digest_of(&payload);
    let signature_manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": EMPTY_CONFIG_MEDIA_TYPE,
            "digest": EMPTY_CONFIG_DIGEST,
            "size": 2
        },
        "layers": [{
            "mediaType": COSIGN_SIMPLE_SIGNING_MEDIA_TYPE,
            "digest": payload_digest,
            "size": payload.len(),
            "annotations": {
                COSIGN_SIGNATURE_ANNOTATION: signature
            }
        }]
    }))?;

    let base = registry_base(registry)?;
    let mut auth = RegistryAuth::new(
        base,
        repository.to_owned(),
        args.registry_token.clone(),
        args.registry_username.clone(),
        args.registry_password.clone(),
    )?;
    auth.probe().await?;
    auth.upload_blob_bytes(EMPTY_CONFIG_DIGEST, b"{}".to_vec())
        .await?;
    auth.upload_blob_file(&layer_digest, &args.layer, layer_size)
        .await?;
    auth.upload_manifest(&manifest_digest, &manifest_bytes)
        .await?;
    auth.upload_blob_bytes(&payload_digest, payload).await?;
    auth.upload_manifest(&signature_tag, &signature_manifest)
        .await?;

    let image = format!("oci://{}@{}", args.reference, manifest_digest);
    Ok(ImagePublishSummary {
        reference: args.reference.clone(),
        registry: registry.to_owned(),
        image,
        manifest_digest,
        layer_digest,
        layer_size,
        signature_algorithm: args.sign_algorithm.as_str().to_owned(),
        signature_tag,
    })
}
