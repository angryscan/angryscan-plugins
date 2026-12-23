//! TUF (The Update Framework) static repository generator for `.adsbundle` releases.
//!
//! Provides `tuf_init` (key generation + `1.root.json`) and `tuf_build`
//! (verifying `.adsbundle` archives, signing `targets.json`, `snapshot.json`,
//! `timestamp.json`, and emitting a static TUF repository layout).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ads_plugin::registry::{
    BundleStreamLimits, RegistryTrustStore, verify_adsbundle_file_streaming,
};
use ads_plugin::tuf::builder::{
    RoleKeys, build_root_metadata, build_snapshot_metadata, build_targets_metadata,
    build_timestamp_metadata, sign_metadata, target_file_meta_from_bytes, write_static_repo,
};
use ads_plugin::tuf::{
    FileTufTransport, RootMetadata, TargetBundleCustom, TufClient, TufModuleDescriptor,
    verify_bootstrap_root,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use tempfile::TempDir;

use crate::{generate_keypair, read_signing_key_file, write_secret_file};

const SECONDS_PER_DAY: u64 = 86_400;
const TUF_ROLES: [&str; 4] = ["root", "timestamp", "snapshot", "targets"];

/// Options for initializing a new TUF repository (`xtask tuf-init`).
#[derive(Debug, Clone)]
pub struct TufInitOptions {
    /// Directory where Ed25519 role keypairs (`root`, `timestamp`, `snapshot`, `targets`) are stored.
    pub keys_dir: PathBuf,
    /// Output TUF repository directory (`<out_dir>/metadata/1.root.json`).
    pub out_dir: PathBuf,
    /// Expiration duration in days for `1.root.json` (default: 365).
    pub expires_days: u64,
    /// Whether `consistent_snapshot` is enabled in `1.root.json` (default: `true`).
    pub consistent_snapshot: bool,
    /// Overwrite existing role keys in `keys_dir` if present.
    pub force: bool,
    /// Optional explicit Unix timestamp in seconds (defaults to current wall-clock time).
    pub now_unix_secs: Option<u64>,
}

/// Result summary returned by [`tuf_init`].
#[derive(Debug, Clone)]
pub struct TufInitReport {
    /// Path to the generated `1.root.json`.
    pub root_metadata_path: PathBuf,
    /// Directory where role keypairs were written.
    pub keys_dir: PathBuf,
    /// Lowercase 64-char hex Ed25519 verifying key for the `root` role.
    pub root_verifying_key_hex: String,
    /// Whether `consistent_snapshot` was enabled.
    pub consistent_snapshot: bool,
    /// Expiration timestamp (Unix seconds) written into `1.root.json`.
    pub expires_unix_secs: u64,
}

/// Options for building a static TUF repository (`xtask tuf-build`).
#[derive(Debug, Clone)]
pub struct TufBuildOptions {
    /// Directory containing role signing keys (`timestamp.key.hex`, `snapshot.key.hex`, `targets.key.hex`).
    pub keys_dir: PathBuf,
    /// Directory containing signed `*.adsbundle` files to include in `targets.json`.
    pub bundles_dir: PathBuf,
    /// Output TUF repository directory.
    pub out_dir: PathBuf,
    /// Optional explicit path to a root metadata JSON file (defaults to `<out_dir>/metadata/<N>.root.json`).
    pub root_path: Option<PathBuf>,
    /// Trusted Ed25519 bundle verifying keys (each entry is a file path or 64-char hex string).
    pub bundle_pubkeys: Vec<String>,
    /// Metadata version for `targets`, `snapshot`, and `timestamp` (default: 1).
    pub version: u64,
    /// Expiration duration in days for `targets.json` (default: 90).
    pub targets_expires_days: u64,
    /// Expiration duration in days for `snapshot.json` (default: 30).
    pub snapshot_expires_days: u64,
    /// Expiration duration in days for `timestamp.json` (default: 7).
    pub timestamp_expires_days: u64,
    /// Optional explicit Unix timestamp in seconds (defaults to current wall-clock time).
    pub now_unix_secs: Option<u64>,
    /// Run end-to-end `FileTufTransport` + `TufClient` verification after writing the repository.
    pub verify: bool,
}

/// Result summary returned by [`tuf_build`].
#[derive(Debug, Clone)]
pub struct TufBuildReport {
    /// Output TUF repository directory.
    pub out_dir: PathBuf,
    /// Metadata version written for `targets`, `snapshot`, and `timestamp`.
    pub version: u64,
    /// Whether `consistent_snapshot` is enabled (read from `root.json`).
    pub consistent_snapshot: bool,
    /// Sorted list of target `.adsbundle` filenames included in `targets.json`.
    pub targets: Vec<String>,
    /// Whether end-to-end `TufClient` verification was executed and passed.
    pub verified: bool,
}

/// Parses a bundle verifying public key from either a file path (32 raw bytes or 64-char hex)
/// or a direct 64-char hex string.
pub fn parse_or_read_verifying_key(spec: &str) -> Result<[u8; 32], String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(String::from(
            "verifying key specification must not be empty",
        ));
    }
    let path = Path::new(trimmed);
    let key_bytes = if path.is_file() {
        let raw = fs::read(path).map_err(|err| {
            format!(
                "failed to read verifying key file '{}': {err}",
                path.display()
            )
        })?;
        if raw.len() == 32 {
            raw.try_into()
                .map_err(|_| String::from("unexpected verifying key length"))?
        } else {
            let text = std::str::from_utf8(&raw).map_err(|_| {
                format!(
                    "verifying key file '{}' must be 32 raw bytes or 64-char UTF-8 hex",
                    path.display()
                )
            })?;
            parse_verifying_key_hex(text)?
        }
    } else {
        parse_verifying_key_hex(trimmed)?
    };
    VerifyingKey::from_bytes(&key_bytes)
        .map_err(|err| format!("invalid Ed25519 verifying key '{trimmed}': {err}"))?;
    Ok(key_bytes)
}

fn parse_verifying_key_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.trim();
    let bytes = hex::decode(trimmed).map_err(|err| format!("invalid verifying key hex: {err}"))?;
    bytes
        .try_into()
        .map_err(|_| String::from("verifying key must be exactly 32 bytes (64 hex chars)"))
}

fn resolve_now_unix_secs(explicit: Option<u64>) -> Result<u64, String> {
    match explicit {
        Some(secs) => Ok(secs),
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|err| format!("system clock before UNIX_EPOCH: {err}")),
    }
}

fn compute_expires_unix_secs(
    now_unix_secs: u64,
    expires_days: u64,
    label: &str,
) -> Result<u64, String> {
    if expires_days == 0 {
        return Err(format!("{label} must be at least 1 day"));
    }
    let delta = expires_days
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| format!("{label} overflows u64 seconds"))?;
    now_unix_secs
        .checked_add(delta)
        .ok_or_else(|| format!("{label} expiration timestamp overflows u64"))
}

fn validate_target_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name.ends_with(".adsbundle")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("unsafe or invalid TUF target name '{name}'"));
    }
    Ok(())
}

/// Generates 4 role Ed25519 keypairs and writes `<out_dir>/metadata/1.root.json`.
pub fn tuf_init(opts: &TufInitOptions) -> Result<TufInitReport, String> {
    let now_unix_secs = resolve_now_unix_secs(opts.now_unix_secs)?;
    let expires_unix_secs =
        compute_expires_unix_secs(now_unix_secs, opts.expires_days, "--expires-days")?;

    if !opts.force {
        for role in TUF_ROLES {
            for ext in ["key.hex", "pub.hex"] {
                let candidate = opts.keys_dir.join(format!("{role}.{ext}"));
                if candidate.exists() {
                    return Err(format!(
                        "TUF role key file '{}' already exists; pass --force to overwrite",
                        candidate.display()
                    ));
                }
            }
        }
    }

    let root_kp = generate_keypair()?;
    let timestamp_kp = generate_keypair()?;
    let snapshot_kp = generate_keypair()?;
    let targets_kp = generate_keypair()?;

    let root_sk = SigningKey::from_bytes(&root_kp.signing_key_bytes);
    let timestamp_sk = SigningKey::from_bytes(&timestamp_kp.signing_key_bytes);
    let snapshot_sk = SigningKey::from_bytes(&snapshot_kp.signing_key_bytes);
    let targets_sk = SigningKey::from_bytes(&targets_kp.signing_key_bytes);

    let root_meta = build_root_metadata(
        1,
        expires_unix_secs,
        opts.consistent_snapshot,
        RoleKeys {
            keys: &[&root_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&timestamp_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&snapshot_sk],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&targets_sk],
            threshold: 1,
        },
    )
    .map_err(|err| format!("failed to build root metadata: {err}"))?;

    let root_bytes = sign_metadata(root_meta, &[&root_sk])
        .map_err(|err| format!("failed to sign root metadata: {err}"))?;

    fs::create_dir_all(&opts.keys_dir).map_err(|err| {
        format!(
            "failed to create TUF keys dir '{}': {err}",
            opts.keys_dir.display()
        )
    })?;
    for (role, kp) in [
        ("root", &root_kp),
        ("timestamp", &timestamp_kp),
        ("snapshot", &snapshot_kp),
        ("targets", &targets_kp),
    ] {
        let secret_path = opts.keys_dir.join(format!("{role}.key.hex"));
        let pub_path = opts.keys_dir.join(format!("{role}.pub.hex"));
        write_secret_file(
            &secret_path,
            format!("{}\n", kp.signing_key_hex()).as_bytes(),
        )?;
        fs::write(&pub_path, format!("{}\n", kp.verifying_key_hex()))
            .map_err(|err| format!("failed to write '{}': {err}", pub_path.display()))?;
    }

    let metadata_dir = opts.out_dir.join("metadata");
    fs::create_dir_all(&metadata_dir).map_err(|err| {
        format!(
            "failed to create TUF metadata dir '{}': {err}",
            metadata_dir.display()
        )
    })?;
    let root_metadata_path = metadata_dir.join("1.root.json");
    fs::write(&root_metadata_path, &root_bytes)
        .map_err(|err| format!("failed to write '{}': {err}", root_metadata_path.display()))?;

    Ok(TufInitReport {
        root_metadata_path,
        keys_dir: opts.keys_dir.clone(),
        root_verifying_key_hex: root_kp.verifying_key_hex(),
        consistent_snapshot: opts.consistent_snapshot,
        expires_unix_secs,
    })
}

struct LoadedRoots {
    versions: Vec<(u64, Vec<u8>)>,
    latest: RootMetadata,
}

fn load_root_versions(out_dir: &Path, explicit_root: Option<&Path>) -> Result<LoadedRoots, String> {
    if let Some(root_path) = explicit_root {
        let bytes = fs::read(root_path).map_err(|err| {
            format!(
                "failed to read root metadata '{}': {err}",
                root_path.display()
            )
        })?;
        let root_meta = verify_bootstrap_root(&bytes, &RegistryTrustStore::empty(), None, true)
            .map_err(|err| format!("invalid root metadata '{}': {err}", root_path.display()))?;
        return Ok(LoadedRoots {
            versions: vec![(root_meta.version, bytes)],
            latest: root_meta,
        });
    }

    let metadata_dir = out_dir.join("metadata");
    if !metadata_dir.is_dir() {
        return Err(format!(
            "TUF metadata directory '{}' does not exist; run `xtask tuf-init` first or pass `--root <FILE>`",
            metadata_dir.display()
        ));
    }

    let mut versions: Vec<(u64, Vec<u8>)> = Vec::new();
    for entry in fs::read_dir(&metadata_dir)
        .map_err(|err| format!("failed to read '{}': {err}", metadata_dir.display()))?
    {
        let entry = entry.map_err(|err| format!("failed to read metadata entry: {err}"))?;
        let file_type = entry
            .file_type()
            .map_err(|err| format!("failed to inspect metadata entry: {err}"))?;
        if !file_type.is_file() {
            continue;
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let Some(prefix) = name.strip_suffix(".root.json") else {
            continue;
        };
        if let Ok(ver) = prefix.parse::<u64>()
            && ver >= 1
        {
            let bytes = fs::read(entry.path())
                .map_err(|err| format!("failed to read '{}': {err}", entry.path().display()))?;
            versions.push((ver, bytes));
        }
    }

    versions.sort_by_key(|(ver, _)| *ver);
    let Some((_, latest_bytes)) = versions.last() else {
        return Err(format!(
            "no `<N>.root.json` found in '{}'; run `xtask tuf-init` first or pass `--root <FILE>`",
            metadata_dir.display()
        ));
    };

    let latest_meta = verify_bootstrap_root(latest_bytes, &RegistryTrustStore::empty(), None, true)
        .map_err(|err| {
            format!(
                "invalid latest root metadata in '{}': {err}",
                metadata_dir.display()
            )
        })?;

    Ok(LoadedRoots {
        versions,
        latest: latest_meta,
    })
}

fn discover_bundles(bundles_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    if !bundles_dir.is_dir() {
        return Err(format!(
            "bundles directory '{}' does not exist or is not a directory",
            bundles_dir.display()
        ));
    }
    let mut bundles = Vec::new();
    for entry in fs::read_dir(bundles_dir)
        .map_err(|err| format!("failed to read '{}': {err}", bundles_dir.display()))?
    {
        let entry = entry.map_err(|err| format!("failed to read bundles dir entry: {err}"))?;
        let file_type = entry
            .file_type()
            .map_err(|err| format!("failed to inspect bundles dir entry: {err}"))?;
        if !file_type.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".adsbundle") {
            continue;
        }
        validate_target_name(name)?;
        bundles.push((name.to_owned(), path));
    }
    bundles.sort_by(|a, b| a.0.cmp(&b.0));
    if bundles.is_empty() {
        return Err(format!(
            "no `.adsbundle` files found in '{}'",
            bundles_dir.display()
        ));
    }
    Ok(bundles)
}

struct VerifiedTargets {
    meta_map: BTreeMap<String, ads_plugin::tuf::TargetFileMeta>,
    blobs: Vec<(String, Vec<u8>)>,
}

fn collect_verified_targets(
    bundles_dir: &Path,
    trust_store: &RegistryTrustStore,
) -> Result<VerifiedTargets, String> {
    let bundle_files = discover_bundles(bundles_dir)?;
    let verify_staging = TempDir::new()
        .map_err(|err| format!("failed to create bundle verification temp dir: {err}"))?;
    let limits = BundleStreamLimits::default();

    let mut meta_map = BTreeMap::new();
    let mut blobs: Vec<(String, Vec<u8>)> = Vec::with_capacity(bundle_files.len());

    for (idx, (target_name, bundle_path)) in bundle_files.iter().enumerate() {
        let staging_dir = verify_staging.path().join(format!("bundle-{idx}"));
        let verified =
            verify_adsbundle_file_streaming(bundle_path, &staging_dir, trust_store, &limits)
                .map_err(|err| format!("failed to verify `.adsbundle` '{target_name}': {err}"))?;

        let modules = verified
            .index
            .modules
            .into_iter()
            .map(|m| TufModuleDescriptor {
                id: m.id,
                version: m.version,
                kind: m.kind,
                abi: m.abi,
                target_triple: m.target_triple,
                requires_core: m.requires_core,
            })
            .collect();

        let bundle_bytes = fs::read(bundle_path)
            .map_err(|err| format!("failed to read '{}': {err}", bundle_path.display()))?;
        let target_meta =
            target_file_meta_from_bytes(&bundle_bytes, Some(TargetBundleCustom { modules }));
        meta_map.insert(target_name.clone(), target_meta);
        blobs.push((target_name.clone(), bundle_bytes));
    }

    Ok(VerifiedTargets { meta_map, blobs })
}

fn build_bundle_trust_store(pubkeys: &[String]) -> Result<RegistryTrustStore, String> {
    if pubkeys.is_empty() {
        return Err(String::from(
            "at least one `--bundle-pubkey` must be provided to verify `.adsbundle` signatures",
        ));
    }
    let mut trust_store = RegistryTrustStore::empty();
    for spec in pubkeys {
        let key_bytes = parse_or_read_verifying_key(spec)?;
        trust_store
            .add_official_pubkey(&key_bytes)
            .map_err(|err| format!("failed to register bundle pubkey '{spec}': {err}"))?;
    }
    Ok(trust_store)
}

fn load_role_signing_key(keys_dir: &Path, role: &str) -> Result<SigningKey, String> {
    let bytes = read_signing_key_file(&keys_dir.join(format!("{role}.key.hex")))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Verifies `.adsbundle` files, signs TUF metadata (`targets`, `snapshot`, `timestamp`),
/// writes the static TUF repository layout, and optionally verifies it with `TufClient`.
pub fn tuf_build(opts: &TufBuildOptions) -> Result<TufBuildReport, String> {
    if opts.version == 0 {
        return Err(String::from("`--version` must be >= 1"));
    }

    let now_unix_secs = resolve_now_unix_secs(opts.now_unix_secs)?;
    let targets_expires = compute_expires_unix_secs(
        now_unix_secs,
        opts.targets_expires_days,
        "--targets-expires-days",
    )?;
    let snapshot_expires = compute_expires_unix_secs(
        now_unix_secs,
        opts.snapshot_expires_days,
        "--snapshot-expires-days",
    )?;
    let timestamp_expires = compute_expires_unix_secs(
        now_unix_secs,
        opts.timestamp_expires_days,
        "--timestamp-expires-days",
    )?;

    let trust_store = build_bundle_trust_store(&opts.bundle_pubkeys)?;
    let roots = load_root_versions(&opts.out_dir, opts.root_path.as_deref())?;
    let consistent_snapshot = roots.latest.consistent_snapshot;

    let targets_sk = load_role_signing_key(&opts.keys_dir, "targets")?;
    let snapshot_sk = load_role_signing_key(&opts.keys_dir, "snapshot")?;
    let timestamp_sk = load_role_signing_key(&opts.keys_dir, "timestamp")?;

    let verified_targets = collect_verified_targets(&opts.bundles_dir, &trust_store)?;

    let targets_meta =
        build_targets_metadata(opts.version, targets_expires, verified_targets.meta_map);
    let targets_bytes = sign_metadata(targets_meta, &[&targets_sk])
        .map_err(|err| format!("failed to sign targets metadata: {err}"))?;

    let snapshot_meta =
        build_snapshot_metadata(opts.version, snapshot_expires, opts.version, &targets_bytes);
    let snapshot_bytes = sign_metadata(snapshot_meta, &[&snapshot_sk])
        .map_err(|err| format!("failed to sign snapshot metadata: {err}"))?;

    let timestamp_meta = build_timestamp_metadata(
        opts.version,
        timestamp_expires,
        opts.version,
        &snapshot_bytes,
    );
    let timestamp_bytes = sign_metadata(timestamp_meta, &[&timestamp_sk])
        .map_err(|err| format!("failed to sign timestamp metadata: {err}"))?;

    let root_version_slices: Vec<(u64, &[u8])> = roots
        .versions
        .iter()
        .map(|(ver, bytes)| (*ver, bytes.as_slice()))
        .collect();
    let target_slices: Vec<(&str, &[u8])> = verified_targets
        .blobs
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();

    write_static_repo(
        &opts.out_dir,
        consistent_snapshot,
        &root_version_slices,
        &timestamp_bytes,
        opts.version,
        &snapshot_bytes,
        opts.version,
        &targets_bytes,
        &target_slices,
    )
    .map_err(|err| {
        format!(
            "failed to write static TUF repo '{}': {err}",
            opts.out_dir.display()
        )
    })?;

    let target_names: Vec<String> = verified_targets
        .blobs
        .into_iter()
        .map(|(name, _)| name)
        .collect();

    if opts.verify {
        let (_, latest_root_bytes) = roots
            .versions
            .last()
            .ok_or_else(|| String::from("missing root metadata for verification"))?;
        verify_static_repo(
            &opts.out_dir,
            latest_root_bytes.clone(),
            &target_names,
            &trust_store,
            now_unix_secs,
        )?;
    }

    Ok(TufBuildReport {
        out_dir: opts.out_dir.clone(),
        version: opts.version,
        consistent_snapshot,
        targets: target_names,
        verified: opts.verify,
    })
}

fn verify_static_repo(
    repo_dir: &Path,
    trusted_root_bytes: Vec<u8>,
    target_names: &[String],
    trust_store: &RegistryTrustStore,
    now_unix_secs: u64,
) -> Result<(), String> {
    let transport = FileTufTransport::new(repo_dir);
    let mut client = TufClient::from_trusted_root(trusted_root_bytes)
        .map_err(|err| format!("TUF verification failed to load trusted root: {err}"))?;
    let _meta = client
        .refresh(&transport, now_unix_secs)
        .map_err(|err| format!("TUF verification refresh failed: {err}"))?;

    let verify_tmp =
        TempDir::new().map_err(|err| format!("failed to create TUF verify temp dir: {err}"))?;
    let limits = BundleStreamLimits::default();
    for (idx, target_name) in target_names.iter().enumerate() {
        let staging_dir = verify_tmp.path().join(format!("staging-{idx}"));
        let modules_dir = verify_tmp.path().join(format!("modules-{idx}"));
        client
            .fetch_and_install_target(
                target_name,
                &transport,
                &modules_dir,
                &staging_dir,
                trust_store,
                &limits,
                now_unix_secs,
            )
            .map_err(|err| {
                format!(
                    "TUF verification fetch_and_install_target failed for '{target_name}': {err}"
                )
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BundleBuildOptions, ModulePackageInput, build_and_sign_bundle, generate_keypair,
        sha256_and_size,
    };
    use ads_plugin::registry::{BundleStreamLimits, RegistryTrustStore};
    use ads_plugin::tuf::{FileTufTransport, TufClient};
    use std::fs;
    use tempfile::TempDir;

    const TEST_NOW_UNIX: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z

    fn create_signed_test_bundle(
        tmp: &Path,
        bundle_filename: &str,
        signing_key_bytes: [u8; 32],
    ) -> (PathBuf, [u8; 32]) {
        let mod_dir = tmp.join("synthetic-plugin");
        fs::create_dir_all(mod_dir.join("locales")).expect("mkdir locales");
        fs::write(
            mod_dir.join("manifest.toml"),
            r#"id = "ads-extractor-tuf-smoke"
version = "0.2.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0, <2.0.0"
capabilities = ["extract.stream"]
isolation = "out-of-process"

[extractor]
format_name = "smoke"
requires_random_access = false
"#,
        )
        .expect("write manifest");
        fs::write(mod_dir.join("locales/en.ftl"), "title = TUF Smoke\n").expect("write ftl");

        let artifact = tmp.join("libads_extractor_tuf_smoke.so");
        fs::write(&artifact, b"ELF-FAKE-TUF-SMOKE-ARTIFACT").expect("write artifact");

        let bundles_dir = tmp.join("bundles");
        fs::create_dir_all(&bundles_dir).expect("mkdir bundles");
        let bundle_path = bundles_dir.join(bundle_filename);

        let report = build_and_sign_bundle(&BundleBuildOptions {
            workspace_root: tmp.to_path_buf(),
            output_path: bundle_path.clone(),
            release: false,
            modules: vec![ModulePackageInput {
                plugin_dir: mod_dir,
                artifact_path: Some(artifact),
                target_triple: Some(String::from("x86_64-unknown-linux-gnu")),
                registry_target_triple: None,
                extra_companions: Vec::new(),
            }],
            signing_key_bytes,
            generated_at: Some(String::from("2026-01-01T00:00:00Z")),
            validate_wasm: false,
        })
        .expect("build and sign test bundle");

        (bundle_path, report.verifying_key_bytes)
    }

    fn assert_client_installs_smoke_bundle(
        repo_dir: &Path,
        bundle_pubkey: &[u8; 32],
        work_dir: &Path,
    ) {
        let root_bytes = fs::read(repo_dir.join("metadata/1.root.json")).expect("read root");
        let transport = FileTufTransport::new(repo_dir);
        let mut client = TufClient::from_trusted_root(root_bytes).expect("tuf client");
        let _bundle = client
            .refresh(&transport, TEST_NOW_UNIX)
            .expect("tuf refresh");

        let mut trust_store = RegistryTrustStore::empty();
        trust_store
            .add_official_pubkey(bundle_pubkey)
            .expect("add pubkey");
        let staging_dir = work_dir.join("client-staging");
        let modules_dir = work_dir.join("client-modules");
        let installed = client
            .fetch_and_install_target(
                "ads-extractor-tuf-smoke.adsbundle",
                &transport,
                &modules_dir,
                &staging_dir,
                &trust_store,
                &BundleStreamLimits::default(),
                TEST_NOW_UNIX,
            )
            .expect("fetch_and_install_target");

        assert_eq!(installed.index.modules.len(), 1);
        assert_eq!(installed.index.modules[0].id, "ads-extractor-tuf-smoke");
        assert!(
            modules_dir
                .join("ads-extractor-tuf-smoke/libads_extractor_tuf_smoke.so")
                .is_file()
        );
    }

    #[test]
    fn tuf_init_and_build_consistent_snapshot_smoke_cycle() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_keypair = generate_keypair().expect("bundle keygen");
        let (bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_keypair.signing_key_bytes,
        );
        let (bundle_sha256, _) = sha256_and_size(&bundle_path).expect("hash bundle");
        let pubkey_file = tmp.path().join("bundle.pub.hex");
        fs::write(&pubkey_file, format!("{}\n", hex::encode(bundle_pubkey)))
            .expect("write bundle pubkey");

        let keys_dir = tmp.path().join("tuf-keys");
        let repo_dir = tmp.path().join("tuf-repo");

        let init_report = tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init must succeed");

        assert!(init_report.consistent_snapshot);
        assert_eq!(
            init_report.root_metadata_path,
            repo_dir.join("metadata/1.root.json")
        );
        assert!(init_report.root_metadata_path.is_file());
        for role in ["root", "timestamp", "snapshot", "targets"] {
            let key_path = keys_dir.join(format!("{role}.key.hex"));
            assert!(key_path.is_file());
            assert!(keys_dir.join(format!("{role}.pub.hex")).is_file());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&key_path)
                    .expect("stat key")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(
                    mode,
                    0o600,
                    "secret key {} must be 0600",
                    key_path.display()
                );
            }
        }

        let build_report = tuf_build(&TufBuildOptions {
            keys_dir: keys_dir.clone(),
            bundles_dir: tmp.path().join("bundles"),
            out_dir: repo_dir.clone(),
            root_path: None,
            bundle_pubkeys: vec![pubkey_file.display().to_string()],
            version: 1,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: true,
        })
        .expect("tuf_build must succeed");

        assert!(build_report.consistent_snapshot);
        assert!(build_report.verified);
        assert_eq!(
            build_report.targets,
            vec![String::from("ads-extractor-tuf-smoke.adsbundle")]
        );

        // Verify expected on-disk layout for consistent_snapshot = true.
        assert!(repo_dir.join("metadata/1.root.json").is_file());
        assert!(repo_dir.join("metadata/timestamp.json").is_file());
        assert!(repo_dir.join("metadata/1.snapshot.json").is_file());
        assert!(repo_dir.join("metadata/1.targets.json").is_file());
        let hashed_target = repo_dir
            .join("targets")
            .join(format!("{bundle_sha256}.ads-extractor-tuf-smoke.adsbundle"));
        assert!(
            hashed_target.is_file(),
            "expected consistent-snapshot target at {}",
            hashed_target.display()
        );

        assert_client_installs_smoke_bundle(&repo_dir, &bundle_pubkey, tmp.path());
    }

    #[test]
    fn tuf_init_and_build_non_consistent_snapshot_mode() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_keypair = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_keypair.signing_key_bytes,
        );

        let keys_dir = tmp.path().join("tuf-keys");
        let repo_dir = tmp.path().join("tuf-repo");

        let init_report = tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: false,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init non-consistent");
        assert!(!init_report.consistent_snapshot);

        let build_report = tuf_build(&TufBuildOptions {
            keys_dir,
            bundles_dir: tmp.path().join("bundles"),
            out_dir: repo_dir.clone(),
            root_path: None,
            bundle_pubkeys: vec![hex::encode(bundle_pubkey)],
            version: 1,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: true,
        })
        .expect("tuf_build non-consistent");
        assert!(!build_report.consistent_snapshot);
        assert!(build_report.verified);

        // Unversioned layout for consistent_snapshot = false.
        assert!(repo_dir.join("metadata/1.root.json").is_file());
        assert!(repo_dir.join("metadata/timestamp.json").is_file());
        assert!(repo_dir.join("metadata/snapshot.json").is_file());
        assert!(repo_dir.join("metadata/targets.json").is_file());
        assert!(
            repo_dir
                .join("targets/ads-extractor-tuf-smoke.adsbundle")
                .is_file()
        );
    }

    #[test]
    fn tuf_build_rejects_untrusted_bundle_signature() {
        let tmp = TempDir::new().expect("tempdir");
        let signing_kp = generate_keypair().expect("signing keygen");
        let wrong_kp = generate_keypair().expect("wrong keygen");
        let (_bundle_path, _) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            signing_kp.signing_key_bytes,
        );

        let keys_dir = tmp.path().join("tuf-keys");
        let repo_dir = tmp.path().join("tuf-repo");
        tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init");

        let err = tuf_build(&TufBuildOptions {
            keys_dir,
            bundles_dir: tmp.path().join("bundles"),
            out_dir: repo_dir,
            root_path: None,
            bundle_pubkeys: vec![wrong_kp.verifying_key_hex()],
            version: 1,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: false,
        })
        .expect_err("must reject bundle signed with untrusted key");
        assert!(
            err.contains("ads-extractor-tuf-smoke.adsbundle"),
            "error should mention failing bundle name, got: {err}"
        );
    }

    #[test]
    fn tuf_build_rejects_empty_bundles_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let keys_dir = tmp.path().join("tuf-keys");
        let repo_dir = tmp.path().join("tuf-repo");
        let empty_bundles = tmp.path().join("empty-bundles");
        fs::create_dir_all(&empty_bundles).expect("mkdir");

        tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init");

        let kp = generate_keypair().expect("keygen");
        let err = tuf_build(&TufBuildOptions {
            keys_dir,
            bundles_dir: empty_bundles,
            out_dir: repo_dir,
            root_path: None,
            bundle_pubkeys: vec![kp.verifying_key_hex()],
            version: 1,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: false,
        })
        .expect_err("must reject empty bundles dir");
        assert!(
            err.contains(".adsbundle"),
            "error should mention missing .adsbundle files, got: {err}"
        );
    }

    #[test]
    fn tuf_init_refuses_overwrite_without_force_and_allows_with_force() {
        let tmp = TempDir::new().expect("tempdir");
        let keys_dir = tmp.path().join("tuf-keys");
        let repo_dir = tmp.path().join("tuf-repo");

        let first = tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("first tuf_init");

        let err = tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect_err("second tuf_init without --force must fail");
        assert!(
            err.contains("--force") || err.contains("already exists"),
            "expected overwrite refusal error, got: {err}"
        );

        let second = tuf_init(&TufInitOptions {
            keys_dir,
            out_dir: repo_dir,
            expires_days: 365,
            consistent_snapshot: true,
            force: true,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init with force must succeed");
        assert_ne!(
            first.root_verifying_key_hex, second.root_verifying_key_hex,
            "forced re-init must generate fresh root key"
        );
    }
}
