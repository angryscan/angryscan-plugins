//! TUF (The Update Framework) static repository generator for `.adsbundle` releases.
//!
//! Provides `tuf_init` (key generation + `1.root.json`) and `tuf_build`
//! (verifying `.adsbundle` archives, signing `targets.json`, `snapshot.json`,
//! `timestamp.json`, and emitting a static TUF repository layout).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ads_plugin::registry::{
    BundleStreamLimits, MAX_REGISTRY_INDEX_BYTES, RegistryTrustStore,
    verify_adsbundle_file_streaming,
};
use ads_plugin::tuf::builder::{
    RoleKeys, build_root_metadata, build_snapshot_metadata, build_targets_metadata,
    build_timestamp_metadata, key_spec_from_signing_key, sign_metadata, write_static_repo,
};
use ads_plugin::tuf::{
    FileTufTransport, MAX_ROOT_BYTES, RoleSpec, RootMetadata, TargetBundleCustom, TargetFileMeta,
    TufClient, TufHashes, TufModuleDescriptor, compute_keyid, parse_rfc3339_utc,
    verify_bootstrap_root,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::{generate_keypair, read_signing_key_file, write_secret_file};

const SECONDS_PER_DAY: u64 = 86_400;
const MAX_RFC3339_UNIX_SECS: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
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
    /// Overwrite existing role keys in `keys_dir` and root metadata in `out_dir/metadata`
    /// (removing stale `<N>.root.json` files).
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
    /// Run end-to-end `FileTufTransport` + `TufClient` verification in a staged directory before publishing to `out_dir`.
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
    } else if trimmed.contains('/') || trimmed.contains('\\') {
        return Err(format!(
            "verifying key file '{}' does not exist or is not a regular file",
            path.display()
        ));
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
    let expires = now_unix_secs
        .checked_add(delta)
        .ok_or_else(|| format!("{label} expiration timestamp overflows u64"))?;
    if expires > MAX_RFC3339_UNIX_SECS {
        return Err(format!(
            "{label} expiration timestamp {expires} exceeds RFC 3339 maximum (9999-12-31T23:59:59Z)"
        ));
    }
    Ok(expires)
}

fn validate_target_name(name: &str) -> Result<(), String> {
    ads_plugin::tuf::validate_target_name(name)
        .map_err(|err| format!("unsafe or invalid TUF target name '{name}': {err}"))?;
    if name == ".adsbundle"
        || !name.ends_with(".adsbundle")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("unsafe or invalid TUF target name '{name}'"));
    }
    Ok(())
}

fn ensure_tuf_init_paths_absent(keys_dir: &Path, metadata_dir: &Path) -> Result<(), String> {
    for role in TUF_ROLES {
        for ext in ["key.hex", "pub.hex"] {
            let candidate = keys_dir.join(format!("{role}.{ext}"));
            if fs::symlink_metadata(&candidate).is_ok() {
                return Err(format!(
                    "TUF role key file '{}' already exists; pass --force to overwrite",
                    candidate.display()
                ));
            }
        }
    }
    let root_one = metadata_dir.join("1.root.json");
    if fs::symlink_metadata(&root_one).is_ok() {
        return Err(format!(
            "TUF root metadata '{}' already exists; pass --force to overwrite",
            root_one.display()
        ));
    }
    if metadata_dir.is_dir() {
        for entry in fs::read_dir(metadata_dir)
            .map_err(|err| format!("failed to read '{}': {err}", metadata_dir.display()))?
        {
            let entry = entry.map_err(|err| format!("failed to read metadata dir entry: {err}"))?;
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.ends_with(".root.json")
                && fs::symlink_metadata(&path).is_ok()
            {
                return Err(format!(
                    "TUF root metadata '{}' already exists; pass --force to overwrite",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

fn remove_if_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => fs::remove_file(path)
            .map_err(|err| format!("failed to remove symlink '{}': {err}", path.display())),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to inspect '{}': {err}", path.display())),
    }
}

fn remove_stale_root_metadata(metadata_dir: &Path) -> Result<(), String> {
    for entry in fs::read_dir(metadata_dir)
        .map_err(|err| format!("failed to read '{}': {err}", metadata_dir.display()))?
    {
        let entry = entry.map_err(|err| format!("failed to read metadata dir entry: {err}"))?;
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(".root.json")
        {
            let is_symlink = fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink());
            if name != "1.root.json" || is_symlink {
                fs::remove_file(&path).map_err(|err| {
                    format!(
                        "failed to remove stale root metadata '{}': {err}",
                        path.display()
                    )
                })?;
            }
        }
    }
    Ok(())
}

/// Generates 4 role Ed25519 keypairs and writes `<out_dir>/metadata/1.root.json`.
pub fn tuf_init(opts: &TufInitOptions) -> Result<TufInitReport, String> {
    let now_unix_secs = resolve_now_unix_secs(opts.now_unix_secs)?;
    let expires_unix_secs =
        compute_expires_unix_secs(now_unix_secs, opts.expires_days, "--expires-days")?;

    let metadata_dir = opts.out_dir.join("metadata");

    if !opts.force {
        ensure_tuf_init_paths_absent(&opts.keys_dir, &metadata_dir)?;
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
        if opts.force {
            remove_if_symlink(&secret_path)?;
            remove_if_symlink(&pub_path)?;
        }
        write_secret_file(
            &secret_path,
            format!("{}\n", kp.signing_key_hex()).as_bytes(),
        )?;
        fs::write(&pub_path, format!("{}\n", kp.verifying_key_hex()))
            .map_err(|err| format!("failed to write '{}': {err}", pub_path.display()))?;
    }

    fs::create_dir_all(&metadata_dir).map_err(|err| {
        format!(
            "failed to create TUF metadata dir '{}': {err}",
            metadata_dir.display()
        )
    })?;
    if opts.force {
        remove_stale_root_metadata(&metadata_dir)?;
    }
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
    roots_to_write: Vec<(u64, Vec<u8>)>,
    latest: RootMetadata,
}

fn read_root_file_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path)
        .map_err(|err| format!("failed to open root metadata '{}': {err}", path.display()))?;
    let limit = u64::try_from(MAX_ROOT_BYTES).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read root metadata '{}': {err}", path.display()))?;
    if buf.len() > MAX_ROOT_BYTES {
        return Err(format!(
            "root metadata '{}' exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_ROOT_BYTES
        ));
    }
    Ok(buf)
}

fn parse_canonical_root_version(name: &str, metadata_dir: &Path) -> Result<Option<u64>, String> {
    let Some(prefix) = name.strip_suffix(".root.json") else {
        return Ok(None);
    };
    let ver = prefix.parse::<u64>().map_err(|_| {
        format!(
            "invalid root metadata filename '{}' in '{}': expected `<N>.root.json`",
            name,
            metadata_dir.display()
        )
    })?;
    if ver == 0 || prefix != ver.to_string() {
        return Err(format!(
            "non-canonical root metadata filename '{}' in '{}': expected `<N>.root.json`",
            name,
            metadata_dir.display()
        ));
    }
    Ok(Some(ver))
}

fn validate_root_version_sequence(
    versions: &[(u64, Vec<u8>, RootMetadata)],
    metadata_dir: &Path,
) -> Result<(), String> {
    if versions.is_empty() {
        return Err(format!(
            "no `<N>.root.json` found in '{}'; run `xtask tuf-init` first or pass `--root <FILE>`",
            metadata_dir.display()
        ));
    }
    for pair in versions.windows(2) {
        let prev_ver = pair[0].0;
        let curr_ver = pair[1].0;
        if curr_ver == prev_ver {
            return Err(format!(
                "duplicate root metadata version {} in '{}'",
                curr_ver,
                metadata_dir.display()
            ));
        }
        if curr_ver != prev_ver.saturating_add(1) {
            return Err(format!(
                "gap in root metadata version sequence in '{}': expected {}, found {}",
                metadata_dir.display(),
                prev_ver.saturating_add(1),
                curr_ver
            ));
        }
    }
    Ok(())
}

fn load_existing_root_versions(
    metadata_dir: &Path,
) -> Result<Vec<(u64, Vec<u8>, RootMetadata)>, String> {
    let mut versions: Vec<(u64, Vec<u8>, RootMetadata)> = Vec::new();
    for entry in fs::read_dir(metadata_dir)
        .map_err(|err| format!("failed to read '{}': {err}", metadata_dir.display()))?
    {
        let entry = entry.map_err(|err| format!("failed to read metadata entry: {err}"))?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let Some(ver) = parse_canonical_root_version(name, metadata_dir)? else {
            continue;
        };
        let file_type = entry
            .file_type()
            .map_err(|err| format!("failed to inspect metadata entry '{name}': {err}"))?;
        if !file_type.is_file() {
            return Err(format!(
                "root metadata entry '{}' in '{}' must be a regular file",
                name,
                metadata_dir.display()
            ));
        }

        let path = entry.path();
        let bytes = read_root_file_bounded(&path)?;
        let meta = verify_bootstrap_root(&bytes, &RegistryTrustStore::empty(), None, true)
            .map_err(|err| format!("invalid root metadata '{}': {err}", path.display()))?;
        if meta.version != ver {
            return Err(format!(
                "root metadata '{}' declares signed.version = {}, expected {}",
                path.display(),
                meta.version,
                ver
            ));
        }
        versions.push((ver, bytes, meta));
    }
    versions.sort_by_key(|(ver, _, _)| *ver);
    Ok(versions)
}

fn load_root_versions(out_dir: &Path, explicit_root: Option<&Path>) -> Result<LoadedRoots, String> {
    let metadata_dir = out_dir.join("metadata");

    if let Some(root_path) = explicit_root {
        let bytes = read_root_file_bounded(root_path)?;
        let root_meta = verify_bootstrap_root(&bytes, &RegistryTrustStore::empty(), None, true)
            .map_err(|err| format!("invalid root metadata '{}': {err}", root_path.display()))?;

        if metadata_dir.exists() && !metadata_dir.is_dir() {
            return Err(format!(
                "TUF metadata path '{}' exists and is not a directory",
                metadata_dir.display()
            ));
        }

        let mut merged: Vec<(u64, Vec<u8>, RootMetadata)> = Vec::new();
        let mut already_present = false;
        if metadata_dir.is_dir() {
            for (ver, existing_bytes, existing_meta) in load_existing_root_versions(&metadata_dir)?
            {
                if ver > root_meta.version {
                    return Err(format!(
                        "explicit --root '{}' (version {}) is older than existing root metadata version {} in '{}'",
                        root_path.display(),
                        root_meta.version,
                        ver,
                        metadata_dir.display()
                    ));
                }
                if ver == root_meta.version {
                    if existing_bytes != bytes {
                        return Err(format!(
                            "explicit --root '{}' (version {}) conflicts with existing '{}'",
                            root_path.display(),
                            ver,
                            metadata_dir.join(format!("{ver}.root.json")).display()
                        ));
                    }
                    already_present = true;
                } else {
                    merged.push((ver, existing_bytes, existing_meta));
                }
            }
        }

        merged.push((root_meta.version, bytes.clone(), root_meta.clone()));
        merged.sort_by_key(|(ver, _, _)| *ver);
        validate_root_version_sequence(&merged, &metadata_dir)?;

        let versions = merged.into_iter().map(|(ver, raw, _)| (ver, raw)).collect();
        let roots_to_write = if already_present {
            Vec::new()
        } else {
            vec![(root_meta.version, bytes)]
        };

        return Ok(LoadedRoots {
            versions,
            roots_to_write,
            latest: root_meta,
        });
    }

    if !metadata_dir.is_dir() {
        return Err(format!(
            "TUF metadata directory '{}' does not exist; run `xtask tuf-init` first or pass `--root <FILE>`",
            metadata_dir.display()
        ));
    }

    let versions = load_existing_root_versions(&metadata_dir)?;
    validate_root_version_sequence(&versions, &metadata_dir)?;

    let latest = versions
        .last()
        .map(|(_, _, meta)| meta.clone())
        .ok_or_else(|| String::from("missing latest root metadata"))?;
    let raw_versions = versions
        .into_iter()
        .map(|(ver, bytes, _)| (ver, bytes))
        .collect();

    Ok(LoadedRoots {
        versions: raw_versions,
        roots_to_write: Vec::new(),
        latest,
    })
}

fn validate_role_signing_key(
    root: &RootMetadata,
    role_name: &str,
    role_spec: &RoleSpec,
    sk: &SigningKey,
) -> Result<(), String> {
    if role_spec.threshold != 1 {
        return Err(format!(
            "root metadata role '{role_name}' has threshold {}, but `xtask tuf-build` currently supports only threshold = 1",
            role_spec.threshold
        ));
    }
    let key_spec = key_spec_from_signing_key(sk);
    let keyid = compute_keyid(&key_spec)
        .map_err(|err| format!("failed to compute keyid for role '{role_name}': {err}"))?;
    if !role_spec.keyids.iter().any(|id| id == &keyid) {
        return Err(format!(
            "signing key for role '{role_name}' (keyid '{keyid}') is not authorized in root.json"
        ));
    }
    if root.keys.get(&keyid) != Some(&key_spec) {
        return Err(format!(
            "signing key for role '{role_name}' (keyid '{keyid}') does not match root.json key entry"
        ));
    }
    Ok(())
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
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".adsbundle") {
            continue;
        }
        let file_type = entry.file_type().map_err(|err| {
            format!(
                "failed to inspect bundles dir entry '{}': {err}",
                path.display()
            )
        })?;
        if file_type.is_symlink() {
            return Err(format!(
                "refusing to package symlink bundle '{}': regular file required",
                path.display()
            ));
        }
        if !file_type.is_file() {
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

fn max_bundle_archive_bytes(limits: &BundleStreamLimits) -> u64 {
    const TAR_ENTRY_OVERHEAD_BYTES: u64 = 2048;
    const TAR_EOF_BYTES: u64 = 1024;
    const INDEX_SIG_BYTES: u64 = 64;
    let max_index =
        u64::try_from(limits.max_index_bytes.min(MAX_REGISTRY_INDEX_BYTES)).unwrap_or(u64::MAX);
    let max_entries = u64::try_from(limits.max_entries).unwrap_or(u64::MAX);
    limits
        .max_total_bytes
        .saturating_add(max_index)
        .saturating_add(INDEX_SIG_BYTES)
        .saturating_add(max_entries.saturating_mul(TAR_ENTRY_OVERHEAD_BYTES))
        .saturating_add(TAR_EOF_BYTES)
}

fn copy_and_hash_streaming(
    src: &Path,
    dst: &Path,
    max_bytes: u64,
) -> Result<(String, u64), String> {
    let mut reader = File::open(src)
        .map_err(|err| format!("failed to open '{}' for staging: {err}", src.display()))?;
    let mut writer = File::create(dst)
        .map_err(|err| format!("failed to create staged file '{}': {err}", dst.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(format!(
                    "failed reading '{}' for staging: {err}",
                    src.display()
                ));
            }
        };
        let chunk_len = u64::try_from(n).unwrap_or(u64::MAX);
        let next_total = total.saturating_add(chunk_len);
        if next_total > max_bytes {
            return Err(format!(
                "bundle '{}' exceeds maximum allowed archive size of {} bytes",
                src.display(),
                max_bytes
            ));
        }
        writer
            .write_all(&buf[..n])
            .map_err(|err| format!("failed writing staged file '{}': {err}", dst.display()))?;
        hasher.update(&buf[..n]);
        total = next_total;
    }
    writer
        .flush()
        .map_err(|err| format!("failed flushing staged file '{}': {err}", dst.display()))?;
    Ok((hex::encode(hasher.finalize()), total))
}

struct StagedTarget {
    name: String,
    sha256: String,
    staged_path: PathBuf,
}

struct VerifiedTargets {
    _staged_dir: TempDir,
    meta_map: BTreeMap<String, TargetFileMeta>,
    staged: Vec<StagedTarget>,
}

fn collect_verified_targets(
    bundles_dir: &Path,
    trust_store: &RegistryTrustStore,
) -> Result<VerifiedTargets, String> {
    let bundle_files = discover_bundles(bundles_dir)?;
    let staged_dir =
        TempDir::new().map_err(|err| format!("failed to create bundle staging temp dir: {err}"))?;
    let limits = BundleStreamLimits::default();
    let max_bundle_bytes = max_bundle_archive_bytes(&limits);

    let mut meta_map = BTreeMap::new();
    let mut staged: Vec<StagedTarget> = Vec::with_capacity(bundle_files.len());

    for (idx, (target_name, bundle_path)) in bundle_files.iter().enumerate() {
        let staged_path = staged_dir.path().join(format!("bundle-{idx}.adsbundle"));
        let (sha256_hex, size_bytes) =
            copy_and_hash_streaming(bundle_path, &staged_path, max_bundle_bytes)?;

        // Per-iteration TempDir ensures unpacked bundle contents are reclaimed immediately.
        let extract_tmp = TempDir::new()
            .map_err(|err| format!("failed to create bundle verification temp dir: {err}"))?;
        let verified =
            verify_adsbundle_file_streaming(&staged_path, extract_tmp.path(), trust_store, &limits)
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

        let target_meta = TargetFileMeta {
            length: size_bytes,
            hashes: TufHashes {
                sha256: sha256_hex.clone(),
            },
            custom: Some(TargetBundleCustom { modules }),
        };
        meta_map.insert(target_name.clone(), target_meta);
        staged.push(StagedTarget {
            name: target_name.clone(),
            sha256: sha256_hex,
            staged_path,
        });
    }

    Ok(VerifiedTargets {
        _staged_dir: staged_dir,
        meta_map,
        staged,
    })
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

#[allow(clippy::too_many_arguments)]
fn write_repo_with_staged_targets(
    repo_dir: &Path,
    consistent_snapshot: bool,
    root_version_slices: &[(u64, &[u8])],
    timestamp_bytes: &[u8],
    version: u64,
    snapshot_bytes: &[u8],
    targets_bytes: &[u8],
    staged_targets: &[StagedTarget],
) -> Result<(), String> {
    write_static_repo(
        repo_dir,
        consistent_snapshot,
        root_version_slices,
        timestamp_bytes,
        version,
        snapshot_bytes,
        version,
        targets_bytes,
        &[],
    )
    .map_err(|err| {
        format!(
            "failed to write static TUF repo '{}': {err}",
            repo_dir.display()
        )
    })?;

    let targets_dir = repo_dir.join("targets");
    fs::create_dir_all(&targets_dir).map_err(|err| {
        format!(
            "failed to create TUF targets dir '{}': {err}",
            targets_dir.display()
        )
    })?;
    for target in staged_targets {
        let dest_name = if consistent_snapshot {
            format!("{}.{}", target.sha256, target.name)
        } else {
            target.name.clone()
        };
        let dest_path = targets_dir.join(&dest_name);
        fs::copy(&target.staged_path, &dest_path).map_err(|err| {
            format!(
                "failed to copy staged target '{}' to '{}': {err}",
                target.name,
                dest_path.display()
            )
        })?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_before_publish(
    verify_targets: bool,
    consistent_snapshot: bool,
    root_version_slices: &[(u64, &[u8])],
    earliest_root_bytes: &[u8],
    timestamp_bytes: &[u8],
    version: u64,
    snapshot_bytes: &[u8],
    targets_bytes: &[u8],
    staged_targets: &[StagedTarget],
    target_names: &[String],
    trust_store: &RegistryTrustStore,
    now_unix_secs: u64,
) -> Result<(), String> {
    if verify_targets {
        // Stage and verify the full repository in a temporary directory before touching `opts.out_dir`.
        let verify_repo_tmp = TempDir::new()
            .map_err(|err| format!("failed to create pre-publish verify temp dir: {err}"))?;
        write_repo_with_staged_targets(
            verify_repo_tmp.path(),
            consistent_snapshot,
            root_version_slices,
            timestamp_bytes,
            version,
            snapshot_bytes,
            targets_bytes,
            staged_targets,
        )?;
        verify_static_repo(
            verify_repo_tmp.path(),
            earliest_root_bytes.to_vec(),
            target_names,
            trust_store,
            now_unix_secs,
        )?;
    } else {
        // Always verify root rotation chain and metadata signatures before touching `opts.out_dir`.
        let verify_meta_tmp = TempDir::new()
            .map_err(|err| format!("failed to create metadata verify temp dir: {err}"))?;
        write_static_repo(
            verify_meta_tmp.path(),
            consistent_snapshot,
            root_version_slices,
            timestamp_bytes,
            version,
            snapshot_bytes,
            version,
            targets_bytes,
            &[],
        )
        .map_err(|err| format!("failed to stage metadata for chain verification: {err}"))?;
        let transport = FileTufTransport::new(verify_meta_tmp.path());
        let mut client =
            TufClient::from_trusted_root(earliest_root_bytes.to_vec()).map_err(|err| {
                format!("root metadata chain verification failed to load root: {err}")
            })?;
        client.refresh(&transport, now_unix_secs).map_err(|err| {
            format!("TUF metadata / root rotation chain verification failed: {err}")
        })?;
    }
    Ok(())
}

fn load_and_validate_role_keys(
    keys_dir: &Path,
    root: &RootMetadata,
) -> Result<(SigningKey, SigningKey, SigningKey), String> {
    let targets_sk = load_role_signing_key(keys_dir, "targets")?;
    let snapshot_sk = load_role_signing_key(keys_dir, "snapshot")?;
    let timestamp_sk = load_role_signing_key(keys_dir, "timestamp")?;

    for (role_name, role_spec, sk) in [
        ("timestamp", &root.roles.timestamp, &timestamp_sk),
        ("snapshot", &root.roles.snapshot, &snapshot_sk),
        ("targets", &root.roles.targets, &targets_sk),
    ] {
        validate_role_signing_key(root, role_name, role_spec, sk)?;
    }

    Ok((targets_sk, snapshot_sk, timestamp_sk))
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
    let root_expires = parse_rfc3339_utc(&roots.latest.expires)
        .map_err(|err| format!("invalid root metadata expires timestamp: {err}"))?;
    if root_expires <= now_unix_secs {
        return Err(format!(
            "latest root metadata (version {}) is expired at '{}' (now = {now_unix_secs})",
            roots.latest.version, roots.latest.expires
        ));
    }
    let consistent_snapshot = roots.latest.consistent_snapshot;
    let (targets_sk, snapshot_sk, timestamp_sk) =
        load_and_validate_role_keys(&opts.keys_dir, &roots.latest)?;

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
    let roots_to_write_slices: Vec<(u64, &[u8])> = roots
        .roots_to_write
        .iter()
        .map(|(ver, bytes)| (*ver, bytes.as_slice()))
        .collect();
    let target_names: Vec<String> = verified_targets
        .staged
        .iter()
        .map(|t| t.name.clone())
        .collect();
    let (_, earliest_root_bytes) = roots
        .versions
        .first()
        .ok_or_else(|| String::from("missing root metadata for verification"))?;

    verify_before_publish(
        opts.verify,
        consistent_snapshot,
        &root_version_slices,
        earliest_root_bytes,
        &timestamp_bytes,
        opts.version,
        &snapshot_bytes,
        &targets_bytes,
        &verified_targets.staged,
        &target_names,
        &trust_store,
        now_unix_secs,
    )?;

    write_repo_with_staged_targets(
        &opts.out_dir,
        consistent_snapshot,
        &roots_to_write_slices,
        &timestamp_bytes,
        opts.version,
        &snapshot_bytes,
        &targets_bytes,
        &verified_targets.staged,
    )?;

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

    let limits = BundleStreamLimits::default();
    for target_name in target_names {
        // Per-iteration TempDir ensures unpacked target staging/modules are dropped immediately.
        let iter_tmp =
            TempDir::new().map_err(|err| format!("failed to create TUF verify temp dir: {err}"))?;
        let staging_dir = iter_tmp.path().join("staging");
        let modules_dir = iter_tmp.path().join("modules");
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
    use crate::{BundleBuildOptions, ModulePackageInput, build_and_sign_bundle, sha256_and_size};
    use ads_plugin::tuf::MAX_ROOT_BYTES;

    const TEST_NOW_UNIX: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z

    fn create_signed_test_bundle_with_id(
        tmp: &Path,
        plugin_id: &str,
        bundle_filename: &str,
        signing_key_bytes: [u8; 32],
    ) -> (PathBuf, [u8; 32]) {
        let mod_dir = tmp.join(format!("synthetic-{plugin_id}"));
        fs::create_dir_all(mod_dir.join("locales")).expect("mkdir locales");
        fs::write(
            mod_dir.join("manifest.toml"),
            format!(
                r#"id = "{plugin_id}"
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
"#
            ),
        )
        .expect("write manifest");
        fs::write(mod_dir.join("locales/en.ftl"), "title = TUF Smoke\n").expect("write ftl");

        let lib_stem = plugin_id.replace('-', "_");
        let artifact = tmp.join(format!("lib{lib_stem}.so"));
        fs::write(&artifact, format!("ELF-FAKE-{plugin_id}").as_bytes()).expect("write artifact");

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

    fn create_signed_test_bundle(
        tmp: &Path,
        bundle_filename: &str,
        signing_key_bytes: [u8; 32],
    ) -> (PathBuf, [u8; 32]) {
        create_signed_test_bundle_with_id(
            tmp,
            "ads-extractor-tuf-smoke",
            bundle_filename,
            signing_key_bytes,
        )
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

    #[test]
    fn tuf_build_rejects_mismatched_role_keys_for_both_verify_modes() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_kp.signing_key_bytes,
        );

        let keys_a = tmp.path().join("keys-a");
        let repo_a = tmp.path().join("repo-a");
        tuf_init(&TufInitOptions {
            keys_dir: keys_a,
            out_dir: repo_a.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init a");

        let keys_b = tmp.path().join("keys-b");
        let repo_b = tmp.path().join("repo-b");
        tuf_init(&TufInitOptions {
            keys_dir: keys_b.clone(),
            out_dir: repo_b,
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init b");

        for verify in [false, true] {
            let err = tuf_build(&TufBuildOptions {
                keys_dir: keys_b.clone(),
                bundles_dir: tmp.path().join("bundles"),
                out_dir: repo_a.clone(),
                root_path: None,
                bundle_pubkeys: vec![hex::encode(bundle_pubkey)],
                version: 1,
                targets_expires_days: 90,
                snapshot_expires_days: 30,
                timestamp_expires_days: 7,
                now_unix_secs: Some(TEST_NOW_UNIX),
                verify,
            })
            .expect_err("must reject mismatched role keys");
            assert!(
                err.contains("keyid") || err.contains("key"),
                "verify={verify}: expected key mismatch error, got: {err}"
            );
            assert!(
                !repo_a.join("metadata/timestamp.json").exists(),
                "verify={verify}: out_dir must remain untouched on preflight failure"
            );
        }
    }

    #[test]
    fn tuf_build_rejects_role_threshold_greater_than_one() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_kp.signing_key_bytes,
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

        let root_sk = load_role_signing_key(&keys_dir, "root").expect("root sk");
        let timestamp_sk = load_role_signing_key(&keys_dir, "timestamp").expect("timestamp sk");
        let snapshot_sk = load_role_signing_key(&keys_dir, "snapshot").expect("snapshot sk");
        let targets_sk = load_role_signing_key(&keys_dir, "targets").expect("targets sk");
        let extra_targets_kp = generate_keypair().expect("extra targets keygen");
        let extra_targets_sk = SigningKey::from_bytes(&extra_targets_kp.signing_key_bytes);

        let root_meta = build_root_metadata(
            1,
            TEST_NOW_UNIX + 365 * SECONDS_PER_DAY,
            true,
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
                keys: &[&targets_sk, &extra_targets_sk],
                threshold: 2,
            },
        )
        .expect("build threshold=2 root");
        let root_bytes = sign_metadata(root_meta, &[&root_sk]).expect("sign root");
        fs::write(repo_dir.join("metadata/1.root.json"), root_bytes).expect("write root");

        let err = tuf_build(&TufBuildOptions {
            keys_dir,
            bundles_dir: tmp.path().join("bundles"),
            out_dir: repo_dir,
            root_path: None,
            bundle_pubkeys: vec![hex::encode(bundle_pubkey)],
            version: 1,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: false,
        })
        .expect_err("must reject role threshold > 1");
        assert!(
            err.contains("threshold"),
            "expected threshold error, got: {err}"
        );
    }

    #[test]
    fn tuf_build_rejects_expired_root_without_verify() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_kp.signing_key_bytes,
        );

        let keys_dir = tmp.path().join("tuf-keys");
        let repo_dir = tmp.path().join("tuf-repo");
        tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 1,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init");

        let err = tuf_build(&TufBuildOptions {
            keys_dir,
            bundles_dir: tmp.path().join("bundles"),
            out_dir: repo_dir.clone(),
            root_path: None,
            bundle_pubkeys: vec![hex::encode(bundle_pubkey)],
            version: 1,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX + 2 * SECONDS_PER_DAY),
            verify: false,
        })
        .expect_err("must reject expired root even when verify=false");
        assert!(
            err.contains("expired"),
            "expected expired root error, got: {err}"
        );
        assert!(!repo_dir.join("metadata/timestamp.json").exists());
    }

    #[test]
    fn tuf_build_version_2_and_valid_root_rotation_chain() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_kp.signing_key_bytes,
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

        let root_sk_v1 = load_role_signing_key(&keys_dir, "root").expect("root v1");
        let timestamp_sk = load_role_signing_key(&keys_dir, "timestamp").expect("timestamp");
        let snapshot_sk = load_role_signing_key(&keys_dir, "snapshot").expect("snapshot");
        let targets_sk = load_role_signing_key(&keys_dir, "targets").expect("targets");

        let root_kp_v2 = generate_keypair().expect("root v2 keygen");
        let root_sk_v2 = SigningKey::from_bytes(&root_kp_v2.signing_key_bytes);

        let root_v2_meta = build_root_metadata(
            2,
            TEST_NOW_UNIX + 730 * SECONDS_PER_DAY,
            true,
            RoleKeys {
                keys: &[&root_sk_v2],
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
        .expect("build root v2");
        let root_v2_bytes =
            sign_metadata(root_v2_meta, &[&root_sk_v1, &root_sk_v2]).expect("sign root v2");
        fs::write(repo_dir.join("metadata/2.root.json"), root_v2_bytes).expect("write 2.root.json");

        let report = tuf_build(&TufBuildOptions {
            keys_dir,
            bundles_dir: tmp.path().join("bundles"),
            out_dir: repo_dir.clone(),
            root_path: None,
            bundle_pubkeys: vec![hex::encode(bundle_pubkey)],
            version: 2,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: true,
        })
        .expect("tuf_build v2 with valid root rotation must succeed");

        assert_eq!(report.version, 2);
        assert!(report.verified);
        assert!(repo_dir.join("metadata/1.root.json").is_file());
        assert!(repo_dir.join("metadata/2.root.json").is_file());
        assert!(repo_dir.join("metadata/2.snapshot.json").is_file());
        assert!(repo_dir.join("metadata/2.targets.json").is_file());

        // Client bootstrapped with 1.root.json must rotate through 2.root.json and install.
        assert_client_installs_smoke_bundle(&repo_dir, &bundle_pubkey, tmp.path());
    }

    #[test]
    fn tuf_build_rejects_broken_root_rotation_chain() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_kp.signing_key_bytes,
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

        let timestamp_sk = load_role_signing_key(&keys_dir, "timestamp").expect("timestamp");
        let snapshot_sk = load_role_signing_key(&keys_dir, "snapshot").expect("snapshot");
        let targets_sk = load_role_signing_key(&keys_dir, "targets").expect("targets");
        let root_kp_v2 = generate_keypair().expect("root v2 keygen");
        let root_sk_v2 = SigningKey::from_bytes(&root_kp_v2.signing_key_bytes);

        // Broken chain: 2.root.json is NOT signed by 1.root.json's root key.
        let broken_v2 = build_root_metadata(
            2,
            TEST_NOW_UNIX + 730 * SECONDS_PER_DAY,
            true,
            RoleKeys {
                keys: &[&root_sk_v2],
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
        .expect("build broken root v2");
        let broken_v2_bytes = sign_metadata(broken_v2, &[&root_sk_v2]).expect("sign broken v2");
        fs::write(repo_dir.join("metadata/2.root.json"), broken_v2_bytes)
            .expect("write broken 2.root.json");

        for verify in [false, true] {
            let err = tuf_build(&TufBuildOptions {
                keys_dir: keys_dir.clone(),
                bundles_dir: tmp.path().join("bundles"),
                out_dir: repo_dir.clone(),
                root_path: None,
                bundle_pubkeys: vec![hex::encode(bundle_pubkey)],
                version: 2,
                targets_expires_days: 90,
                snapshot_expires_days: 30,
                timestamp_expires_days: 7,
                now_unix_secs: Some(TEST_NOW_UNIX),
                verify,
            })
            .expect_err("must reject broken root rotation chain");
            assert!(
                !err.is_empty(),
                "verify={verify}: expected non-empty error for broken rotation chain"
            );
            assert!(
                !repo_dir.join("metadata/timestamp.json").exists(),
                "verify={verify}: out_dir must not be written when rotation chain is invalid"
            );
        }
    }

    #[test]
    fn tuf_build_rejects_root_filename_version_mismatch() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_kp.signing_key_bytes,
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

        let root_sk_v1 = load_role_signing_key(&keys_dir, "root").expect("root v1");
        let timestamp_sk = load_role_signing_key(&keys_dir, "timestamp").expect("timestamp");
        let snapshot_sk = load_role_signing_key(&keys_dir, "snapshot").expect("snapshot");
        let targets_sk = load_role_signing_key(&keys_dir, "targets").expect("targets");

        // Filename/version mismatch: 2.root.json containing signed.version = 5.
        let mismatch_meta = build_root_metadata(
            5,
            TEST_NOW_UNIX + 730 * SECONDS_PER_DAY,
            true,
            RoleKeys {
                keys: &[&root_sk_v1],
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
        .expect("build version=5 root");
        let mismatch_bytes = sign_metadata(mismatch_meta, &[&root_sk_v1]).expect("sign v5");
        fs::write(repo_dir.join("metadata/2.root.json"), mismatch_bytes)
            .expect("write mismatched 2.root.json");

        let err = tuf_build(&TufBuildOptions {
            keys_dir,
            bundles_dir: tmp.path().join("bundles"),
            out_dir: repo_dir,
            root_path: None,
            bundle_pubkeys: vec![hex::encode(bundle_pubkey)],
            version: 2,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: false,
        })
        .expect_err("must reject 2.root.json with signed.version=5");
        assert!(
            err.contains("version") || err.contains("2.root.json"),
            "expected version mismatch error, got: {err}"
        );
    }

    #[test]
    fn load_root_versions_rejects_non_canonical_gaps_and_oversized_root() {
        let tmp = TempDir::new().expect("tempdir");
        let keys_dir = tmp.path().join("keys");
        let repo_dir = tmp.path().join("repo");
        tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init");

        let root_1_bytes = fs::read(repo_dir.join("metadata/1.root.json")).expect("read 1.root");

        // Non-canonical filename: 01.root.json
        fs::write(repo_dir.join("metadata/01.root.json"), &root_1_bytes).expect("write 01.root");
        let err = load_root_versions(&repo_dir, None)
            .err()
            .expect("must reject non-canonical 01.root.json");
        assert!(
            err.contains("01.root.json") || err.contains("non-canonical"),
            "got: {err}"
        );
        fs::remove_file(repo_dir.join("metadata/01.root.json")).expect("rm 01.root");

        // Version gap: 1.root.json + genuine version=3 3.root.json
        let root_sk = load_role_signing_key(&keys_dir, "root").expect("root sk");
        let timestamp_sk = load_role_signing_key(&keys_dir, "timestamp").expect("timestamp sk");
        let snapshot_sk = load_role_signing_key(&keys_dir, "snapshot").expect("snapshot sk");
        let targets_sk = load_role_signing_key(&keys_dir, "targets").expect("targets sk");
        let root_3_meta = build_root_metadata(
            3,
            TEST_NOW_UNIX + 730 * SECONDS_PER_DAY,
            true,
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
        .expect("build version=3 root");
        let root_3_bytes = sign_metadata(root_3_meta, &[&root_sk]).expect("sign v3");
        fs::write(repo_dir.join("metadata/3.root.json"), &root_3_bytes).expect("write 3.root");
        let err = load_root_versions(&repo_dir, None)
            .err()
            .expect("must reject gap 1 -> 3");
        assert!(err.contains("gap"), "expected gap error, got: {err}");
        fs::remove_file(repo_dir.join("metadata/3.root.json")).expect("rm 3.root");

        // Oversized root (> MAX_ROOT_BYTES)
        let oversized = vec![b' '; MAX_ROOT_BYTES + 1];
        let oversized_path = tmp.path().join("oversized.root.json");
        fs::write(&oversized_path, oversized).expect("write oversized");
        let err = load_root_versions(&repo_dir, Some(&oversized_path))
            .err()
            .expect("must reject oversized root");
        assert!(
            err.contains("exceeds maximum") || err.contains("MAX_ROOT_BYTES"),
            "got: {err}"
        );
    }

    #[test]
    fn tuf_rejects_dot_adsbundle_zero_version_zero_expires_and_rfc3339_overflow() {
        assert!(
            validate_target_name(".adsbundle").is_err(),
            "`.adsbundle` must be rejected"
        );
        assert!(
            compute_expires_unix_secs(TEST_NOW_UNIX, 0, "--expires-days").is_err(),
            "expires_days = 0 must be rejected"
        );
        assert!(
            compute_expires_unix_secs(253_402_300_799, 1, "--expires-days").is_err(),
            "expiration past year 9999 must be rejected"
        );

        let tmp = TempDir::new().expect("tempdir");
        let keys_dir = tmp.path().join("keys");
        let repo_dir = tmp.path().join("repo");
        let err = tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 0,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect_err("tuf_init expires_days=0 must fail");
        assert!(err.contains("at least 1 day"), "got: {err}");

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
            bundles_dir: tmp.path().join("bundles"),
            out_dir: repo_dir,
            root_path: None,
            bundle_pubkeys: vec![kp.verifying_key_hex()],
            version: 0,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: false,
        })
        .expect_err("version=0 must fail");
        assert!(err.contains("--version"), "got: {err}");
    }

    #[test]
    fn tuf_init_protects_existing_root_without_force_and_cleans_stale_roots_with_force() {
        let tmp = TempDir::new().expect("tempdir");
        let keys_dir = tmp.path().join("keys");
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(repo_dir.join("metadata")).expect("mkdir metadata");
        fs::write(repo_dir.join("metadata/1.root.json"), b"{}").expect("write existing 1.root");

        // Even with empty keys_dir, existing 1.root.json must block init without --force.
        let err = tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect_err("existing 1.root.json without --force must fail");
        assert!(
            err.contains("--force") || err.contains("already exists"),
            "got: {err}"
        );

        // Add stale 2.root.json and re-init with force=true: stale 2.root.json must be removed.
        let stale_v2 = repo_dir.join("metadata/2.root.json");
        fs::write(&stale_v2, b"{}").expect("write stale 2.root");
        tuf_init(&TufInitOptions {
            keys_dir,
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: true,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init with force must succeed");
        assert!(repo_dir.join("metadata/1.root.json").is_file());
        assert!(
            !stale_v2.exists(),
            "stale 2.root.json must be deleted on forced re-init"
        );
    }

    #[test]
    fn tuf_build_packages_multiple_bundles_in_bundles_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_p1, bundle_pubkey) = create_signed_test_bundle_with_id(
            tmp.path(),
            "ads-extractor-alpha",
            "alpha.adsbundle",
            bundle_kp.signing_key_bytes,
        );
        let (_p2, _) = create_signed_test_bundle_with_id(
            tmp.path(),
            "ads-extractor-beta",
            "beta.adsbundle",
            bundle_kp.signing_key_bytes,
        );

        let keys_dir = tmp.path().join("keys");
        let repo_dir = tmp.path().join("repo");
        tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init");

        let report = tuf_build(&TufBuildOptions {
            keys_dir,
            bundles_dir: tmp.path().join("bundles"),
            out_dir: repo_dir,
            root_path: None,
            bundle_pubkeys: vec![hex::encode(bundle_pubkey)],
            version: 1,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: true,
        })
        .expect("tuf_build with multiple bundles must succeed");

        assert!(report.verified);
        assert_eq!(
            report.targets,
            vec![
                String::from("alpha.adsbundle"),
                String::from("beta.adsbundle"),
            ]
        );
    }

    #[test]
    fn parse_or_read_verifying_key_reports_missing_file_for_path_like_input() {
        let err = parse_or_read_verifying_key("/nonexistent/path/to/bundle.pub.hex")
            .expect_err("missing path must fail");
        assert!(
            err.contains("does not exist") || err.contains("file"),
            "expected missing file error, got: {err}"
        );
        assert!(
            !err.contains("invalid verifying key hex"),
            "must not misreport missing path as invalid hex, got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn discover_bundles_rejects_symlink_adsbundle() {
        let tmp = TempDir::new().expect("tempdir");
        let bundles_dir = tmp.path().join("bundles");
        fs::create_dir_all(&bundles_dir).expect("mkdir");
        let real_file = tmp.path().join("real.adsbundle");
        fs::write(&real_file, b"fake").expect("write");
        std::os::unix::fs::symlink(&real_file, bundles_dir.join("linked.adsbundle"))
            .expect("symlink");

        let err = discover_bundles(&bundles_dir).expect_err("must reject symlink bundle");
        assert!(
            err.contains("symlink"),
            "expected symlink error, got: {err}"
        );
    }

    fn build_signed_root(
        version: u64,
        root_keys: &[&SigningKey],
        signers: &[&SigningKey],
        timestamp_sk: &SigningKey,
        snapshot_sk: &SigningKey,
        targets_sk: &SigningKey,
    ) -> Vec<u8> {
        let meta = build_root_metadata(
            version,
            TEST_NOW_UNIX + 730 * SECONDS_PER_DAY,
            true,
            RoleKeys {
                keys: root_keys,
                threshold: 1,
            },
            RoleKeys {
                keys: &[timestamp_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[snapshot_sk],
                threshold: 1,
            },
            RoleKeys {
                keys: &[targets_sk],
                threshold: 1,
            },
        )
        .expect("build root metadata");
        sign_metadata(meta, signers).expect("sign root metadata")
    }

    #[test]
    fn tuf_build_explicit_root_into_empty_out_dir_succeeds() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_kp.signing_key_bytes,
        );

        let keys_dir = tmp.path().join("keys");
        let init_repo = tmp.path().join("init-repo");
        tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: init_repo.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init");

        let explicit_root = tmp.path().join("external-1.root.json");
        fs::copy(init_repo.join("metadata/1.root.json"), &explicit_root).expect("copy root");

        let fresh_out_dir = tmp.path().join("fresh-out");
        let report = tuf_build(&TufBuildOptions {
            keys_dir,
            bundles_dir: tmp.path().join("bundles"),
            out_dir: fresh_out_dir.clone(),
            root_path: Some(explicit_root),
            bundle_pubkeys: vec![hex::encode(bundle_pubkey)],
            version: 1,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: true,
        })
        .expect("tuf_build with explicit root into empty out_dir must succeed");

        assert!(report.verified);
        assert!(fresh_out_dir.join("metadata/1.root.json").is_file());
        assert_client_installs_smoke_bundle(&fresh_out_dir, &bundle_pubkey, tmp.path());
    }

    fn explicit_root_build_opts(
        keys_dir: &Path,
        bundles_dir: &Path,
        out_dir: &Path,
        root_path: PathBuf,
        bundle_pubkey: &[u8; 32],
        version: u64,
    ) -> TufBuildOptions {
        TufBuildOptions {
            keys_dir: keys_dir.to_path_buf(),
            bundles_dir: bundles_dir.to_path_buf(),
            out_dir: out_dir.to_path_buf(),
            root_path: Some(root_path),
            bundle_pubkeys: vec![hex::encode(bundle_pubkey)],
            version,
            targets_expires_days: 90,
            snapshot_expires_days: 30,
            timestamp_expires_days: 7,
            now_unix_secs: Some(TEST_NOW_UNIX),
            verify: true,
        }
    }

    #[test]
    fn tuf_build_explicit_root_validates_rotation_chain() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_kp.signing_key_bytes,
        );

        let keys_dir = tmp.path().join("keys");
        let repo_dir = tmp.path().join("repo");
        let bundles_dir = tmp.path().join("bundles");
        tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init");

        let root_sk_v1 = load_role_signing_key(&keys_dir, "root").expect("root v1");
        let timestamp_sk = load_role_signing_key(&keys_dir, "timestamp").expect("timestamp");
        let snapshot_sk = load_role_signing_key(&keys_dir, "snapshot").expect("snapshot");
        let targets_sk = load_role_signing_key(&keys_dir, "targets").expect("targets");
        let root_kp_v2 = generate_keypair().expect("root v2 keygen");
        let root_sk_v2 = SigningKey::from_bytes(&root_kp_v2.signing_key_bytes);

        // Broken/unsigned rotation 1 -> 2 (signed only by new key, not v1's root key).
        let broken_v2_path = tmp.path().join("broken-2.root.json");
        let broken_v2 = build_signed_root(
            2,
            &[&root_sk_v2],
            &[&root_sk_v2],
            &timestamp_sk,
            &snapshot_sk,
            &targets_sk,
        );
        fs::write(&broken_v2_path, broken_v2).expect("write broken v2");
        let err = tuf_build(&explicit_root_build_opts(
            &keys_dir,
            &bundles_dir,
            &repo_dir,
            broken_v2_path,
            &bundle_pubkey,
            1,
        ))
        .expect_err("must reject broken rotation via --root");
        assert_ne!(err, "");
        assert!(
            !repo_dir.join("metadata/2.root.json").exists(),
            "2.root.json must not be written when rotation fails"
        );
        assert!(!repo_dir.join("metadata/timestamp.json").exists());

        // Valid signed rotation 1 -> 2 succeeds with verify=true, writes 2.root.json, keeps 1.root.json.
        let valid_v2_path = tmp.path().join("valid-2.root.json");
        let valid_v2 = build_signed_root(
            2,
            &[&root_sk_v2],
            &[&root_sk_v1, &root_sk_v2],
            &timestamp_sk,
            &snapshot_sk,
            &targets_sk,
        );
        fs::write(&valid_v2_path, &valid_v2).expect("write valid v2");
        let report = tuf_build(&explicit_root_build_opts(
            &keys_dir,
            &bundles_dir,
            &repo_dir,
            valid_v2_path,
            &bundle_pubkey,
            1,
        ))
        .expect("valid signed rotation 1 -> 2 via --root must succeed");
        assert!(report.verified);
        assert!(repo_dir.join("metadata/1.root.json").is_file());
        assert_eq!(
            fs::read(repo_dir.join("metadata/2.root.json")).expect("read written 2.root.json"),
            valid_v2
        );
        assert_client_installs_smoke_bundle(&repo_dir, &bundle_pubkey, tmp.path());
    }

    #[test]
    fn tuf_build_explicit_root_rejects_gap_downgrade_and_conflict() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_kp.signing_key_bytes,
        );

        let keys_dir = tmp.path().join("keys");
        let repo_dir = tmp.path().join("repo");
        let bundles_dir = tmp.path().join("bundles");
        tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init");

        let root_sk_v1 = load_role_signing_key(&keys_dir, "root").expect("root v1");
        let timestamp_sk = load_role_signing_key(&keys_dir, "timestamp").expect("timestamp");
        let snapshot_sk = load_role_signing_key(&keys_dir, "snapshot").expect("snapshot");
        let targets_sk = load_role_signing_key(&keys_dir, "targets").expect("targets");

        let build = |root_path: PathBuf, ver: u64| {
            tuf_build(&explicit_root_build_opts(
                &keys_dir,
                &bundles_dir,
                &repo_dir,
                root_path,
                &bundle_pubkey,
                ver,
            ))
        };

        // 1. Version gap: --root 3.root.json when only 1.root.json exists.
        let gap_v3_path = tmp.path().join("gap-3.root.json");
        let gap_v3 = build_signed_root(
            3,
            &[&root_sk_v1],
            &[&root_sk_v1],
            &timestamp_sk,
            &snapshot_sk,
            &targets_sk,
        );
        fs::write(&gap_v3_path, gap_v3).expect("write gap v3");
        let err = build(gap_v3_path, 1).expect_err("must reject version gap via --root");
        assert!(err.contains("gap"), "expected gap error, got: {err}");
        assert!(!repo_dir.join("metadata/3.root.json").exists());
        assert!(!repo_dir.join("metadata/timestamp.json").exists());

        // 2. Conflicting same-version: --root with different bytes for 1.root.json.
        let conflict_v1_path = tmp.path().join("conflict-1.root.json");
        let conflict_v1 = build_signed_root(
            1,
            &[&root_sk_v1],
            &[&root_sk_v1],
            &timestamp_sk,
            &snapshot_sk,
            &targets_sk,
        );
        let orig_v1_bytes = fs::read(repo_dir.join("metadata/1.root.json")).expect("read orig v1");
        assert_ne!(orig_v1_bytes, conflict_v1, "test requires different bytes");
        fs::write(&conflict_v1_path, conflict_v1).expect("write conflict v1");
        let err =
            build(conflict_v1_path, 1).expect_err("must reject conflicting same-version --root");
        assert!(
            err.contains("conflict"),
            "expected conflict error, got: {err}"
        );
        assert_eq!(
            fs::read(repo_dir.join("metadata/1.root.json")).expect("read v1 after conflict"),
            orig_v1_bytes
        );
        assert!(!repo_dir.join("metadata/timestamp.json").exists());

        // 3. Downgrade: --root 1.root.json when 1.root.json + 2.root.json exist.
        let valid_v2 = build_signed_root(
            2,
            &[&root_sk_v1],
            &[&root_sk_v1],
            &timestamp_sk,
            &snapshot_sk,
            &targets_sk,
        );
        fs::write(repo_dir.join("metadata/2.root.json"), valid_v2).expect("write 2.root.json");
        let downgrade_v1_path = tmp.path().join("downgrade-1.root.json");
        fs::write(&downgrade_v1_path, &orig_v1_bytes).expect("write downgrade v1");
        let err = build(downgrade_v1_path, 2)
            .expect_err("must reject downgrade --root 1.root.json when 2.root.json exists");
        assert!(
            err.contains("older") || err.contains("downgrade"),
            "expected downgrade error, got: {err}"
        );
        assert!(
            !repo_dir.join("metadata/timestamp.json").exists(),
            "out_dir must not be modified on downgrade rejection"
        );
    }

    #[cfg(unix)]
    #[test]
    fn tuf_build_preserves_read_only_existing_root_files() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tempdir");
        let bundle_kp = generate_keypair().expect("bundle keygen");
        let (_bundle_path, bundle_pubkey) = create_signed_test_bundle(
            tmp.path(),
            "ads-extractor-tuf-smoke.adsbundle",
            bundle_kp.signing_key_bytes,
        );

        let keys_dir = tmp.path().join("keys");
        let repo_dir = tmp.path().join("repo");
        tuf_init(&TufInitOptions {
            keys_dir: keys_dir.clone(),
            out_dir: repo_dir.clone(),
            expires_days: 365,
            consistent_snapshot: true,
            force: false,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init");

        let root_path = repo_dir.join("metadata/1.root.json");
        fs::set_permissions(&root_path, fs::Permissions::from_mode(0o444))
            .expect("chmod 0444 1.root.json");

        let report = tuf_build(&TufBuildOptions {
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
        .expect("tuf_build with 0444 1.root.json must succeed");
        assert!(report.verified);

        let mode = fs::metadata(&root_path)
            .expect("stat 1.root.json")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o444, "1.root.json permissions must be preserved");
    }

    #[cfg(unix)]
    #[test]
    fn tuf_init_force_replaces_role_key_symlinks_without_modifying_targets() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tempdir");
        let keys_dir = tmp.path().join("keys");
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&keys_dir).expect("mkdir keys");

        let secret_target = tmp.path().join("outside-secret.txt");
        let pub_target = tmp.path().join("outside-pub.txt");
        fs::write(&secret_target, b"DO-NOT-TOUCH-SECRET").expect("write secret target");
        fs::write(&pub_target, b"DO-NOT-TOUCH-PUB").expect("write pub target");
        fs::set_permissions(&secret_target, fs::Permissions::from_mode(0o644))
            .expect("chmod 0644 secret target");
        fs::set_permissions(&pub_target, fs::Permissions::from_mode(0o644))
            .expect("chmod 0644 pub target");

        let secret_link = keys_dir.join("root.key.hex");
        let pub_link = keys_dir.join("root.pub.hex");
        std::os::unix::fs::symlink(&secret_target, &secret_link).expect("symlink secret");
        std::os::unix::fs::symlink(&pub_target, &pub_link).expect("symlink pub");

        tuf_init(&TufInitOptions {
            keys_dir,
            out_dir: repo_dir,
            expires_days: 365,
            consistent_snapshot: true,
            force: true,
            now_unix_secs: Some(TEST_NOW_UNIX),
        })
        .expect("tuf_init --force must succeed");

        assert!(
            !fs::symlink_metadata(&secret_link)
                .expect("lstat secret")
                .file_type()
                .is_symlink(),
            "root.key.hex must be replaced with a regular file"
        );
        assert!(
            !fs::symlink_metadata(&pub_link)
                .expect("lstat pub")
                .file_type()
                .is_symlink(),
            "root.pub.hex must be replaced with a regular file"
        );
        assert_eq!(
            fs::read(&secret_target).expect("read secret target"),
            b"DO-NOT-TOUCH-SECRET",
            "symlink target for root.key.hex must remain unmodified"
        );
        assert_eq!(
            fs::read(&pub_target).expect("read pub target"),
            b"DO-NOT-TOUCH-PUB",
            "symlink target for root.pub.hex must remain unmodified"
        );
        let secret_target_mode = fs::metadata(&secret_target)
            .expect("stat secret target")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            secret_target_mode, 0o644,
            "symlink target permissions must remain unmodified"
        );
    }

    #[test]
    fn copy_and_hash_streaming_rejects_oversized_input_without_writing_past_limit() {
        let tmp = TempDir::new().expect("tempdir");
        let src = tmp.path().join("big.adsbundle");
        let dst = tmp.path().join("staged.adsbundle");
        let limit: u64 = 1024;
        let payload = vec![0xABu8; 2048];
        fs::write(&src, &payload).expect("write src");

        let err = copy_and_hash_streaming(&src, &dst, limit)
            .expect_err("must reject input exceeding max_bytes");
        assert!(
            err.contains("exceeds maximum allowed archive size"),
            "expected size cap error, got: {err}"
        );
        let written_len = fs::metadata(&dst).expect("stat dst").len();
        assert!(
            written_len <= limit,
            "must not write bytes past max_bytes ({limit}), wrote {written_len}"
        );

        // Exact limit succeeds.
        let exact_src = tmp.path().join("exact.adsbundle");
        let exact_dst = tmp.path().join("exact-staged.adsbundle");
        fs::write(&exact_src, &payload[..1024]).expect("write exact src");
        let (_hash, total) = copy_and_hash_streaming(&exact_src, &exact_dst, limit)
            .expect("input at exact limit must succeed");
        assert_eq!(total, limit);
    }
}
