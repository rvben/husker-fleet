//! Operational ergonomics: `doctor` diagnostics and `image build` helper.

use crate::{
    config::{Architecture, Config},
    display,
    ports::HttpBackend,
    store::Store,
};
use anyhow::{Context, Result, ensure};
use ring::digest::{Context as DigestContext, SHA256};
use serde::Serialize;
use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const EMBEDDED_PREPARE_SCRIPT: &str = include_str!("../deploy/prepare-sandbox-image.sh");

#[derive(Debug, Serialize)]
pub struct CheckItem {
    pub area: &'static str,
    pub name: String,
    pub status: &'static str, // "pass" | "warn" | "fail"
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub passed: bool,
    pub checks: Vec<CheckItem>,
}

pub async fn doctor(config_path: &Path, state_dir: Option<&Path>) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Inventory syntax and validation.
    let config: Option<Config> = match std::fs::read_to_string(config_path) {
        Ok(text) => match toml::from_str::<Config>(&text) {
            Ok(mut cfg) => match cfg.resolve_priority_classes().and_then(|()| cfg.validate()) {
                Ok(()) => {
                    checks.push(CheckItem {
                        area: "config",
                        name: config_path.display().to_string(),
                        status: "pass",
                        detail: format!(
                            "{} host(s), {} profile(s), {} API client(s)",
                            cfg.hosts.len(),
                            cfg.profiles.len(),
                            cfg.api_clients.len()
                        ),
                        fix: None,
                    });
                    Some(cfg)
                }
                Err(err) => {
                    checks.push(CheckItem {
                        area: "config",
                        name: config_path.display().to_string(),
                        status: "fail",
                        detail: err.to_string(),
                        fix: Some(format!(
                            "Fix inventory errors in {} and verify with `husker-fleet --config {} check`.",
                            config_path.display(),
                            config_path.display()
                        )),
                    });
                    None
                }
            },
            Err(err) => {
                checks.push(CheckItem {
                    area: "config",
                    name: config_path.display().to_string(),
                    status: "fail",
                    detail: format!("TOML parse error: {err}"),
                    fix: Some(
                        "Check TOML syntax or start from `cp examples/direct.toml fleet.toml`."
                            .into(),
                    ),
                });
                None
            }
        },
        Err(err) => {
            checks.push(CheckItem {
                area: "config",
                name: config_path.display().to_string(),
                status: "fail",
                detail: format!("Cannot read inventory: {err}"),
                fix: Some(
                    "Copy an example inventory: `cp examples/direct.toml fleet.toml`.".into(),
                ),
            });
            None
        }
    };

    // 2. State directory and ledger checks.
    if let Some(state) = state_dir {
        if !state.is_absolute() {
            checks.push(CheckItem {
                area: "state",
                name: state.display().to_string(),
                status: "fail",
                detail: "State path must be absolute".into(),
                fix: Some("Pass an absolute path, e.g. `--state /var/lib/husker-fleet`.".into()),
            });
        } else if !state.join("fleet.sqlite3").exists() {
            checks.push(CheckItem {
                area: "state",
                name: state.display().to_string(),
                status: "warn",
                detail: "Ledger not initialized yet".into(),
                fix: Some(format!(
                    "Run `husker-fleet --state {} init`.",
                    state.display()
                )),
            });
        } else {
            match Store::open_read_only(state) {
                Ok(store) => match store.all() {
                    Ok(leases) => checks.push(CheckItem {
                        area: "state",
                        name: state.display().to_string(),
                        status: "pass",
                        detail: format!(
                            "Private SQLite ledger readable ({} recorded leases)",
                            leases.len()
                        ),
                        fix: None,
                    }),
                    Err(err) => checks.push(CheckItem {
                        area: "state",
                        name: state.display().to_string(),
                        status: "fail",
                        detail: format!("Ledger decode/read error: {err}"),
                        fix: Some(
                            "Inspect ledger integrity before starting live reconciliation.".into(),
                        ),
                    }),
                },
                Err(err) => {
                    checks.push(CheckItem {
                        area: "state",
                        name: state.display().to_string(),
                        status: "fail",
                        detail: err.to_string(),
                        fix: Some(format!(
                            "Ensure private permissions: `chmod 700 {} && chmod 600 {}/fleet.sqlite3`.",
                            state.display(),
                            state.display()
                        )),
                    });
                }
            }
        }
    } else {
        checks.push(CheckItem {
            area: "state",
            name: "ledger".into(),
            status: "warn",
            detail: "No --state directory passed; skipping ledger checks".into(),
            fix: Some("Re-run with `--state /absolute/path` to verify ledger permissions.".into()),
        });
    }

    // 3. Credentials and optional host reachability probe.
    if let Some(cfg) = &config {
        let mut all_host_tokens = true;
        for host in &cfg.hosts {
            match std::env::var(&host.token_env) {
                Ok(val) if !val.is_empty() => checks.push(CheckItem {
                    area: "credentials",
                    name: format!("host:{}", host.id),
                    status: "pass",
                    detail: format!("{} is set ({} bytes)", host.token_env, val.len()),
                    fix: None,
                }),
                _ => {
                    all_host_tokens = false;
                    checks.push(CheckItem {
                        area: "credentials",
                        name: format!("host:{}", host.id),
                        status: "fail",
                        detail: format!(
                            "Environment variable {} is missing or empty",
                            host.token_env
                        ),
                        fix: Some(format!(
                            "Export the worker token: `export {}=<daemon-token>`.",
                            host.token_env
                        )),
                    });
                }
            }
        }

        let mut seen_tokens = HashSet::new();
        for client in &cfg.api_clients {
            match std::env::var(&client.token_env) {
                Ok(val) if val.len() >= 32 => {
                    if seen_tokens.insert(val) {
                        checks.push(CheckItem {
                            area: "credentials",
                            name: format!("api_client:{}", client.id),
                            status: "pass",
                            detail: format!("{} set and unique (>= 32 bytes)", client.token_env),
                            fix: None,
                        });
                    } else {
                        checks.push(CheckItem {
                            area: "credentials",
                            name: format!("api_client:{}", client.id),
                            status: "fail",
                            detail: format!(
                                "{} duplicates another API client's token",
                                client.token_env
                            ),
                            fix: Some(format!(
                                "Generate a unique 32+ byte token: `export {}=$(openssl rand -hex 24)`.",
                                client.token_env
                            )),
                        });
                    }
                }
                Ok(val) => checks.push(CheckItem {
                    area: "credentials",
                    name: format!("api_client:{}", client.id),
                    status: "fail",
                    detail: format!(
                        "{} is only {} bytes (minimum 32)",
                        client.token_env,
                        val.len()
                    ),
                    fix: Some(format!(
                        "Generate a 32+ byte token: `export {}=$(openssl rand -hex 24)`.",
                        client.token_env
                    )),
                }),
                Err(_) => checks.push(CheckItem {
                    area: "credentials",
                    name: format!("api_client:{}", client.id),
                    status: "warn",
                    detail: format!(
                        "{} is not set in this shell (required by `api` / `up`)",
                        client.token_env
                    ),
                    fix: Some(format!(
                        "Generate a token before running API: `export {}=$(openssl rand -hex 24)`.",
                        client.token_env
                    )),
                }),
            }
        }

        if all_host_tokens && let Ok(backend) = HttpBackend::configured(cfg) {
            for host in &cfg.hosts {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    backend.host_health(host),
                )
                .await
                {
                    Ok(Ok(())) => checks.push(CheckItem {
                        area: "worker",
                        name: host.id.clone(),
                        status: "pass",
                        detail: format!("Reachable at {} ({})", host.url, host.backend.api_name()),
                        fix: None,
                    }),
                    Ok(Err(err)) => checks.push(CheckItem {
                        area: "worker",
                        name: host.id.clone(),
                        status: "fail",
                        detail: format!("Unreachable at {}: {err}", host.url),
                        fix: Some(format!(
                            "Verify the Husker daemon or SSH tunnel forwarding {}.",
                            host.url
                        )),
                    }),
                    Err(_) => checks.push(CheckItem {
                        area: "worker",
                        name: host.id.clone(),
                        status: "fail",
                        detail: format!("Timed out connecting to {}", host.url),
                        fix: Some(format!("Check network/tunnel to {}.", host.url)),
                    }),
                }
            }
        }
    }

    let passed = checks.iter().all(|c| c.status != "fail");
    DoctorReport { passed, checks }
}

pub fn render_doctor(report: &DoctorReport, color: bool) -> String {
    let mut out = String::new();
    let paint = |code: &str, text: &str| {
        if color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    };
    let headline = if report.passed {
        paint("32", "READY")
    } else {
        paint("31", "ACTION REQUIRED")
    };
    out.push_str(&format!(
        "{}  {headline}\n\n",
        paint("1", "HUSKER FLEET · DOCTOR")
    ));
    for item in &report.checks {
        let mark = match item.status {
            "pass" => paint("32", "PASS"),
            "warn" => paint("33", "WARN"),
            _ => paint("31", "FAIL"),
        };
        out.push_str(&format!(
            "  {mark}  {:<12} {:<24} {}\n",
            paint("2", item.area),
            item.name,
            item.detail
        ));
        if let Some(fix) = &item.fix {
            out.push_str(&format!("        {} {fix}\n", paint("36", "fix:")));
        }
    }
    out
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut ctx = DigestContext::new(&SHA256);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let digest = ctx.finish();
    Ok(digest.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@+".contains(&b))
    {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

#[derive(Serialize)]
struct ProfileSnippetFile {
    profiles: Vec<ProfileSnippet>,
}

#[derive(Serialize)]
struct ProfileSnippet {
    id: String,
    sandbox: bool,
    hosts: Vec<String>,
    rootfs: String,
    kernel: String,
    cpus: u32,
    memory_mib: u32,
    lifetime_secs: u32,
    renew_secs: u32,
    warm_pool: u32,
    priority: u8,
    runner_user: String,
    image_marker: String,
}

pub struct ImageBuildArgs {
    pub source: PathBuf,
    pub output: PathBuf,
    pub marker: String,
    pub user: String,
    pub expected_sha256: Option<String>,
    pub profile_id: String,
    pub host: String,
    pub kernel: String,
    pub dry_run: bool,
}

pub fn image_build(args: &ImageBuildArgs) -> Result<String> {
    ensure!(args.source.exists(), "source ext4 image does not exist");
    let source_sha = sha256_file(&args.source)?;
    if let Some(expected) = &args.expected_sha256 {
        ensure!(
            source_sha.eq_ignore_ascii_case(expected),
            "source SHA-256 mismatch: expected {expected}, computed {source_sha}"
        );
    }

    let command_preview = format!(
        "sudo husker-fleet image build {} {} --sha256 {} --marker {} --user {}",
        shell_quote(&args.source.display().to_string()),
        shell_quote(&args.output.display().to_string()),
        shell_quote(&source_sha),
        shell_quote(&args.marker),
        shell_quote(&args.user),
    );

    if !args.dry_run {
        // Never execute an untrusted script relative to CWD: always execute
        // the verified copy compiled into this binary from a private 0700 file.
        let mut temp_script = tempfile::Builder::new()
            .prefix("husker-prepare-")
            .suffix(".sh")
            .tempfile()
            .context("create private helper script")?;
        temp_script.write_all(EMBEDDED_PREPARE_SCRIPT.as_bytes())?;
        temp_script.as_file().sync_all()?;
        std::fs::set_permissions(temp_script.path(), std::fs::Permissions::from_mode(0o700))?;
        let script_path = temp_script.into_temp_path();

        let status = std::process::Command::new("/bin/sh")
            .arg(&script_path)
            .arg(&args.source)
            .arg(&source_sha)
            .arg(&args.output)
            .arg(&args.marker)
            .arg(&args.user)
            .status()
            .context("run embedded prepare-sandbox-image.sh")?;
        ensure!(
            status.success(),
            "image preparation failed (on Linux, run with sudo to loop-mount ext4)"
        );
    }

    // Serialize through `toml::to_string_pretty` so every path, user, and marker
    // is properly escaped and guaranteed valid TOML.
    let snippet = toml::to_string_pretty(&ProfileSnippetFile {
        profiles: vec![ProfileSnippet {
            id: args.profile_id.clone(),
            sandbox: true,
            hosts: vec![args.host.clone()],
            rootfs: args.output.display().to_string(),
            kernel: args.kernel.clone(),
            cpus: 1,
            memory_mib: 1024,
            lifetime_secs: 3600,
            renew_secs: 300,
            warm_pool: 1,
            priority: 80,
            runner_user: args.user.clone(),
            image_marker: args.marker.clone(),
        }],
    })?;

    let mode_line = if args.dry_run {
        format!("Dry run: command to execute on Linux worker:\n  {command_preview}\n")
    } else {
        let out_sha = sha256_file(&args.output).unwrap_or_else(|_| "unknown".into());
        format!(
            "Prepared image at {}\n  SHA-256: {out_sha}\n",
            args.output.display()
        )
    };

    Ok(format!(
        "{}\nSource SHA-256: {source_sha}\n\nReady-to-paste profile snippet:\n\n{snippet}",
        if display::use_color() {
            format!("\x1b[1mHUSKER FLEET · IMAGE BUILD\x1b[0m\n{mode_line}")
        } else {
            format!("HUSKER FLEET · IMAGE BUILD\n{mode_line}")
        }
    ))
}

const EMPTY_CONFIG_DIGEST: &str =
    "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
const BUNDLE_LAYER_MEDIA_TYPE: &str = "application/vnd.husker.boot-bundle.v1.tar";
const BUNDLE_ARTIFACT_TYPE: &str = "application/vnd.husker.boot-bundle.v1+json";

#[derive(Serialize)]
struct BundleFile {
    path: String,
    digest: String,
    size_bytes: u64,
}

#[derive(Serialize)]
struct BootManifest {
    schema: u32,
    os: &'static str,
    architecture: &'static str,
    rootfs: BundleFile,
    kernel: BundleFile,
    #[serde(skip_serializing_if = "Option::is_none")]
    initrd: Option<BundleFile>,
    marker: String,
}

#[derive(Serialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
}

#[derive(Serialize)]
struct OciManifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: &'static str,
    #[serde(rename = "artifactType")]
    artifact_type: &'static str,
    config: OciDescriptor,
    layers: Vec<OciDescriptor>,
}

pub struct ImageBundleArgs {
    pub rootfs: PathBuf,
    pub kernel: PathBuf,
    pub initrd: Option<PathBuf>,
    pub marker: String,
    pub arch: Architecture,
    pub output: PathBuf,
    pub oci_manifest: PathBuf,
    pub reference: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn bundle_file(name: &str, path: &Path) -> Result<BundleFile> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("missing bundle input {}", path.display()))?;
    ensure!(
        meta.file_type().is_file(),
        "bundle input must be a regular file: {}",
        path.display()
    );
    ensure!(
        meta.len() > 0 && meta.len() < 8 * 1024 * 1024 * 1024,
        "bundle input must be smaller than 8 GiB (ustar limit): {}",
        path.display()
    );
    Ok(BundleFile {
        path: name.to_owned(),
        digest: format!("sha256:{}", sha256_file(path)?),
        size_bytes: meta.len(),
    })
}

fn tar_octal(field: &mut [u8], value: u64, digits: usize) -> Result<()> {
    let text = format!("{value:0digits$o}");
    ensure!(text.len() <= digits, "tar field overflow");
    field[..digits].copy_from_slice(text.as_bytes());
    field[digits] = 0;
    Ok(())
}

fn tar_header(name: &str, size: u64) -> Result<[u8; 512]> {
    ensure!(
        !name.is_empty() && name.len() <= 100 && !name.contains('\0'),
        "invalid tar entry name"
    );
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    tar_octal(&mut header[124..136], size, 11)?;
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let text = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(text.as_bytes());
    Ok(header)
}

fn write_tar_entry(
    out: &mut File,
    name: &str,
    size: u64,
    mut write_body: impl FnMut(&mut File) -> Result<()>,
) -> Result<()> {
    out.write_all(&tar_header(name, size)?)?;
    write_body(out)?;
    let pad = (512 - (size % 512)) % 512;
    if pad > 0 {
        out.write_all(&vec![0u8; pad as usize])?;
    }
    Ok(())
}

fn write_atomic_new(path: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    ensure!(
        !path.exists() && !path.is_symlink(),
        "output must not exist: {}",
        path.display()
    );
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure!(
        parent.is_dir(),
        "output parent directory does not exist: {}",
        parent.display()
    );
    let mut temp = tempfile::Builder::new()
        .prefix(".husker-bundle.")
        .tempfile_in(parent)?;
    write(temp.as_file_mut())?;
    temp.as_file().sync_all()?;
    std::fs::hard_link(temp.path(), path).context("output already exists")?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn image_bundle(args: &ImageBundleArgs) -> Result<String> {
    ensure!(
        crate::config::valid_image_repository(&args.reference) && args.reference.contains('/'),
        "reference must be a lowercase registry/repository without a digest or scheme"
    );
    ensure!(
        crate::config::identifier(&args.marker),
        "invalid image marker"
    );
    ensure!(
        args.output != args.oci_manifest,
        "layer output and OCI manifest output must differ"
    );
    let rootfs = bundle_file("disk/rootfs.ext4", &args.rootfs)?;
    let kernel = bundle_file("boot/vmlinux", &args.kernel)?;
    let initrd = args
        .initrd
        .as_ref()
        .map(|path| bundle_file("boot/initramfs", path))
        .transpose()?;
    let architecture = match args.arch {
        Architecture::X64 => "x64",
        Architecture::Arm64 => "arm64",
    };
    let manifest = BootManifest {
        schema: 1,
        os: "linux",
        architecture,
        rootfs,
        kernel,
        initrd,
        marker: args.marker.clone(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    write_atomic_new(&args.output, |out| {
        write_tar_entry(out, "manifest.json", manifest_bytes.len() as u64, |out| {
            out.write_all(&manifest_bytes)?;
            Ok(())
        })?;
        enter_file(
            out,
            "disk/rootfs.ext4",
            &args.rootfs,
            manifest.rootfs.size_bytes,
        )?;
        enter_file(
            out,
            "boot/vmlinux",
            &args.kernel,
            manifest.kernel.size_bytes,
        )?;
        if let (Some(initrd), Some(input)) = (&manifest.initrd, &args.initrd) {
            enter_file(out, "boot/initramfs", input, initrd.size_bytes)?;
        }
        out.write_all(&[0u8; 1024])?;
        Ok(())
    })?;
    let layer_digest = format!("sha256:{}", sha256_file(&args.output)?);
    let layer_size = std::fs::metadata(&args.output)?.len();
    let oci = OciManifest {
        schema_version: 2,
        media_type: "application/vnd.oci.image.manifest.v1+json",
        artifact_type: BUNDLE_ARTIFACT_TYPE,
        config: OciDescriptor {
            media_type: "application/vnd.oci.empty.v1+json".into(),
            digest: EMPTY_CONFIG_DIGEST.into(),
            size: 2,
        },
        layers: vec![OciDescriptor {
            media_type: BUNDLE_LAYER_MEDIA_TYPE.into(),
            digest: layer_digest.clone(),
            size: layer_size,
        }],
    };
    let oci_bytes = serde_json::to_vec(&oci)?;
    let manifest_digest = sha256_hex(&oci_bytes);
    if let Err(error) = write_atomic_new(&args.oci_manifest, |out| {
        out.write_all(&oci_bytes)?;
        Ok(())
    }) {
        let _ = std::fs::remove_file(&args.output);
        return Err(error);
    }
    let image = format!("oci://{}@sha256:{}", args.reference, manifest_digest);
    #[derive(Serialize)]
    struct Snippet {
        image: String,
    }
    let snippet = toml::to_string_pretty(&Snippet { image })?;
    let heading = if display::use_color() {
        "\x1b[1mHUSKER FLEET · IMAGE BUNDLE\x1b[0m"
    } else {
        "HUSKER FLEET · IMAGE BUNDLE"
    };
    Ok(format!(
        "{heading}\nLayer: {}\n  digest: {layer_digest}\n  size: {layer_size}\nOCI manifest: {}\n  manifest digest: sha256:{manifest_digest}\n\nReady-to-paste profile field:\n\n{snippet}",
        args.output.display(),
        args.oci_manifest.display()
    ))
}

fn enter_file(out: &mut File, name: &str, path: &Path, expected_size: u64) -> Result<()> {
    write_tar_entry(out, name, expected_size, |out| {
        let mut input = File::open(path)?;
        let copied = std::io::copy(&mut input, out)?;
        ensure!(
            copied == expected_size,
            "bundle input changed while reading: {}",
            path.display()
        );
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_build_dry_run_emits_valid_parseable_config_snippet() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let src = dir.path().join("base image.ext4");
        std::fs::write(&src, b"synthetic-ext4-image")?;
        let out = image_build(&ImageBuildArgs {
            source: src,
            output: PathBuf::from("/var/lib/husker/images/agent-box.ext4"),
            marker: "agent-box-v1".into(),
            user: "agent".into(),
            expected_sha256: None,
            profile_id: "agent-box".into(),
            host: "linux-pilot".into(),
            kernel: "/var/lib/husker/kernels/vmlinux".into(),
            dry_run: true,
        })?;
        assert!(out.contains("Source SHA-256:"));
        // Preview must shell-quote paths containing spaces.
        assert!(out.contains("'"));
        let snippet = out
            .split("Ready-to-paste profile snippet:\n\n")
            .nth(1)
            .expect("snippet section");
        let full = format!(
            r#"
[[hosts]]
id = "linux-pilot"
url = "http://127.0.0.1:17777"
token_env = "H_TOK"
slots = 2
cpus = 4
memory_mib = 4096

{snippet}
"#
        );
        let _cfg = Config::parse(&full)?;
        Ok(())
    }

    #[test]
    fn tar_header_accepts_largest_ustar_size_and_rejects_eight_gib() {
        assert!(tar_header("disk/rootfs.ext4", (8 << 30) - 1).is_ok());
        assert!(tar_header("disk/rootfs.ext4", 8 << 30).is_err());
    }

    #[tokio::test]
    async fn doctor_distinguishes_inventory_errors_from_toml_syntax() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("fleet.toml");
        let text = include_str!("../fleet.example.toml").replace(
            "image_marker = \"fleet-linux-v1\"",
            "image_marker = \"fleet-linux-v1\"\npriority_class = \"interactive\"",
        );
        std::fs::write(&config, text).expect("write inventory");
        let report = doctor(&config, None).await;
        let item = report
            .checks
            .iter()
            .find(|check| check.area == "config")
            .expect("config check");
        assert_eq!(item.status, "fail");
        assert!(
            item.detail.contains("unknown priority class"),
            "{}",
            item.detail
        );
        assert!(!item.detail.contains("TOML parse error"));
        assert!(
            item.fix
                .as_deref()
                .is_some_and(|fix| fix.contains("inventory errors"))
        );
    }

    #[tokio::test]
    async fn doctor_reports_missing_inventory_with_fix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let report = doctor(&dir.path().join("missing.toml"), None).await;
        assert!(!report.passed);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.status == "fail" && c.fix.is_some())
        );
    }
}
