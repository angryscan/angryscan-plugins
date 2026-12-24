//! Workspace automation (`xtask`) for building, Ed25519-signing, and verifying `.adsbundle`
//! plugin archives compatible with `ads_plugin::registry`.

pub mod ner_model;
pub mod ocr_models;
pub mod onnxruntime;
pub mod pdfium;
pub mod tuf;

pub use ner_model::{
    COMMERCIAL_ALLOWED_LICENSES, FetchNerModelOptions, FetchNerModelReport, MAX_MODEL_DISK_BYTES,
    ModelProvenance, ProvenanceArtifact, ProvenanceDataset, default_ner_model_cache_dir,
    fetch_ner_model, parse_and_validate_provenance, read_and_validate_provenance,
    verify_train_ids_against_holdout_jsonl,
};
pub use ocr_models::{
    FetchOcrModelsOptions, FetchOcrModelsReport, OcrModelProvenance, OcrProvenanceArtifact,
    default_ocr_models_cache_dir, fetch_ocr_models, parse_and_validate_ocr_provenance,
    read_and_validate_ocr_provenance, resolve_ocr_artifact_url,
};
pub use onnxruntime::{
    ONNXRUNTIME_TARGETS, ONNXRUNTIME_VERSION, OnnxRuntimeTargetSpec,
    default_onnxruntime_cache_root, default_onnxruntime_target_dir,
    extract_onnxruntime_lib_from_archive, fetch_onnxruntime, onnxruntime_target_spec,
};
pub use pdfium::{
    PDFIUM_TAG, PDFIUM_TARGETS, PdfiumTargetSpec, default_pdfium_cache_root,
    default_pdfium_target_dir, extract_pdfium_lib_from_archive, fetch_pdfium, pdfium_target_spec,
};
pub use tuf::{
    TufBuildOptions, TufBuildReport, TufInitOptions, TufInitReport, parse_or_read_verifying_key,
    tuf_build, tuf_init,
};

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use ads_plugin::manifest::{ConfigSchema, PluginAbi, PluginLocales, PluginManifest};
use ads_plugin::registry::{
    BundleStreamLimits, RegistryTrustStore, install_adsbundle_to_modules_dir,
    verify_adsbundle_file_streaming,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use flate2::read::GzDecoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Default target triple recorded in `index.json` for `wasm-wit` plugins
/// (matches `WASM_TARGET_TRIPLE` in `ads-app`).
pub const WASM_WIT_TARGET_TRIPLE: &str = "wasm32-wasip2";

/// Rust compilation target used to build capability-restricted `wasm-wit` core modules
/// without implicit `wasi:*` imports before `wasm-tools component new`.
pub const WASM_CORE_BUILD_TARGET: &str = "wasm32-unknown-unknown";

/// Generated Ed25519 keypair in hex and raw byte form.
#[derive(Clone)]
pub struct GeneratedKeypair {
    /// 32-byte Ed25519 secret seed.
    pub signing_key_bytes: [u8; 32],
    /// 32-byte Ed25519 public verifying key.
    pub verifying_key_bytes: [u8; 32],
}

impl std::fmt::Debug for GeneratedKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedKeypair")
            .field("signing_key_bytes", &"<redacted>")
            .field("verifying_key_bytes", &self.verifying_key_bytes)
            .finish()
    }
}

impl GeneratedKeypair {
    /// Lowercase 64-char hex representation of the 32-byte secret signing seed.
    #[must_use]
    pub fn signing_key_hex(&self) -> String {
        hex::encode(self.signing_key_bytes)
    }

    /// Lowercase 64-char hex representation of the 32-byte public verifying key.
    #[must_use]
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key_bytes)
    }
}

/// Companion file to include in an `.adsbundle` for a specific module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionSpec {
    /// Source file path on disk.
    pub source_path: PathBuf,
    /// Relative destination path under `<modules_dir>/<module_id>/`.
    pub install_relpath: String,
}

/// Input describing one plugin module to package into an `.adsbundle`.
#[derive(Debug, Clone)]
pub struct ModulePackageInput {
    /// Plugin crate directory containing `Cargo.toml` and `manifest.toml`.
    pub plugin_dir: PathBuf,
    /// Prebuilt primary artifact path; if `None`, `xtask` builds it with `cargo`.
    pub artifact_path: Option<PathBuf>,
    /// Optional target triple override for `cargo build --target`.
    pub target_triple: Option<String>,
    /// Optional registry target triple override recorded in `index.json`.
    pub registry_target_triple: Option<String>,
    /// Additional explicit companion files beyond auto-discovered `manifest.toml`,
    /// `config.schema.json`, and `locales/*.ftl`.
    pub extra_companions: Vec<CompanionSpec>,
}

/// Options for building and signing an `.adsbundle` archive.
#[derive(Clone)]
pub struct BundleBuildOptions {
    /// Workspace root directory (`angryscan-plugins`).
    pub workspace_root: PathBuf,
    /// Output `.adsbundle` file path.
    pub output_path: PathBuf,
    /// Whether to pass `--release` to `cargo build`.
    pub release: bool,
    /// Modules to include in the bundle.
    pub modules: Vec<ModulePackageInput>,
    /// Ed25519 signing key bytes (32-byte seed).
    pub signing_key_bytes: [u8; 32],
    /// Optional explicit RFC 3339 `generated_at` timestamp (defaults to current UTC time).
    pub generated_at: Option<String>,
    /// Whether to run `wasm-tools validate --features component-model` on built `.wasm` artifacts.
    pub validate_wasm: bool,
}

impl std::fmt::Debug for BundleBuildOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundleBuildOptions")
            .field("workspace_root", &self.workspace_root)
            .field("output_path", &self.output_path)
            .field("release", &self.release)
            .field("modules", &self.modules)
            .field("signing_key_bytes", &"<redacted>")
            .field("generated_at", &self.generated_at)
            .field("validate_wasm", &self.validate_wasm)
            .finish()
    }
}

/// Result summary returned after building and signing an `.adsbundle`.
#[derive(Debug, Clone)]
pub struct BundleBuildReport {
    /// Written `.adsbundle` path.
    pub output_path: PathBuf,
    /// Public Ed25519 verifying key (32 bytes) corresponding to the signing key.
    pub verifying_key_bytes: [u8; 32],
    /// Number of packaged modules.
    pub module_count: usize,
    /// Number of total artifact files (primary + companions) written under `artifacts/`.
    pub artifact_count: usize,
}

#[derive(Debug, Serialize)]
struct IndexJson {
    schema_version: u32,
    generated_at: String,
    modules: Vec<IndexModuleJson>,
}

#[derive(Debug, Serialize)]
struct IndexModuleJson {
    id: String,
    version: String,
    kind: String,
    abi: String,
    target_triple: String,
    filename: String,
    sha256_hex: String,
    size_bytes: u64,
    requires_core: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    companions: Vec<IndexCompanionJson>,
}

#[derive(Debug, Serialize)]
struct IndexCompanionJson {
    filename: String,
    sha256_hex: String,
    size_bytes: u64,
    install_relpath: String,
}

/// Generates a fresh cryptographically random Ed25519 keypair.
pub fn generate_keypair() -> Result<GeneratedKeypair, String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|err| format!("failed to generate random key: {err}"))?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    Ok(GeneratedKeypair {
        signing_key_bytes: seed,
        verifying_key_bytes: verifying_key.to_bytes(),
    })
}

/// Parses a 64-character hex Ed25519 signing seed.
pub fn parse_signing_key_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.trim();
    let bytes = hex::decode(trimmed).map_err(|err| format!("invalid signing key hex: {err}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| String::from("signing key must be exactly 32 bytes (64 hex chars)"))?;
    Ok(arr)
}

/// Loads a 32-byte Ed25519 signing key from a file (either 64-char hex text or 32 raw bytes).
pub fn read_signing_key_file(path: &Path) -> Result<[u8; 32], String> {
    let raw = fs::read(path).map_err(|err| {
        format!(
            "failed to read signing key file '{}': {err}",
            path.display()
        )
    })?;
    if raw.len() == 32 {
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| String::from("unexpected signing key length"))?;
        return Ok(arr);
    }
    let text = std::str::from_utf8(&raw).map_err(|_| {
        format!(
            "signing key file '{}' must be 32 raw bytes or 64-char UTF-8 hex",
            path.display()
        )
    })?;
    parse_signing_key_hex(text)
}

/// Writes a generated keypair to `<dir>/signing.key.hex` (mode `0600` on Unix)
/// and `<dir>/verifying.pub.hex`.
pub fn write_keypair_to_dir(
    dir: &Path,
    pair: &GeneratedKeypair,
) -> Result<(PathBuf, PathBuf), String> {
    fs::create_dir_all(dir)
        .map_err(|err| format!("failed to create key output dir '{}': {err}", dir.display()))?;
    let secret_path = dir.join("signing.key.hex");
    let pub_path = dir.join("verifying.pub.hex");
    write_secret_file(
        &secret_path,
        format!("{}\n", pair.signing_key_hex()).as_bytes(),
    )?;
    fs::write(&pub_path, format!("{}\n", pair.verifying_key_hex()))
        .map_err(|err| format!("failed to write '{}': {err}", pub_path.display()))?;
    Ok((secret_path, pub_path))
}

pub(crate) fn write_secret_file(path: &Path, content: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| format!("failed to create '{}': {err}", path.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("failed to set permissions on '{}': {err}", path.display()))?;
        file.write_all(content)
            .map_err(|err| format!("failed to write '{}': {err}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)
            .map_err(|err| format!("failed to write '{}': {err}", path.display()))
    }
}

/// Reads and validates `manifest.toml` from `plugin_dir`.
pub fn read_plugin_manifest(plugin_dir: &Path) -> Result<PluginManifest, String> {
    let manifest_path = plugin_dir.join("manifest.toml");
    let manifest_toml = fs::read_to_string(&manifest_path)
        .map_err(|err| format!("failed to read '{}': {err}", manifest_path.display()))?;
    PluginManifest::from_toml_unchecked_core(&manifest_toml)
        .map_err(|err| format!("invalid manifest '{}': {err}", manifest_path.display()))
}

/// Parses a CLI `--companion <path>[:<install_relpath>]` specification.
pub fn parse_companion_arg(raw: &str) -> Result<CompanionSpec, String> {
    let (path_str, relpath) = if let Some((left, right)) = split_companion_spec(raw) {
        (left, right.to_owned())
    } else {
        let p = Path::new(raw);
        let basename = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("companion path '{raw}' has no valid UTF-8 filename"))?;
        (raw, basename.to_owned())
    };
    validate_install_relpath(&relpath)?;
    Ok(CompanionSpec {
        source_path: PathBuf::from(path_str),
        install_relpath: relpath,
    })
}

fn split_companion_spec(raw: &str) -> Option<(&str, &str)> {
    // Handle Windows drive letters (`C:\...`) by skipping index 1 if it looks like a drive colon.
    let bytes = raw.as_bytes();
    let search_start = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        2
    } else {
        0
    };
    let rel_idx = raw[search_start..].rfind(':')?;
    let split_idx = search_start + rel_idx;
    let left = &raw[..split_idx];
    let right = &raw[split_idx + 1..];
    if left.is_empty() || right.is_empty() {
        return None;
    }
    Some((left, right))
}

fn validate_primary_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || !filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid primary artifact filename '{filename}'"));
    }
    if filename.eq_ignore_ascii_case("bundle-index.json")
        || filename.eq_ignore_ascii_case("bundle-index.sig")
    {
        return Err(format!(
            "primary artifact filename '{filename}' uses reserved bundle-index name"
        ));
    }
    Ok(())
}

fn validate_install_relpath(relpath: &str) -> Result<(), String> {
    if relpath.is_empty()
        || relpath.starts_with('/')
        || relpath.starts_with('\\')
        || relpath.ends_with('/')
        || relpath.contains(['\\', '\0', ':'])
    {
        return Err(format!("unsafe companion install_relpath '{relpath}'"));
    }
    for seg in relpath.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("unsafe companion install_relpath '{relpath}'"));
        }
    }
    let first = relpath.split('/').next().unwrap_or(relpath);
    if first.eq_ignore_ascii_case("bundle-index.json")
        || first.eq_ignore_ascii_case("bundle-index.sig")
    {
        return Err(format!(
            "companion install_relpath '{relpath}' uses reserved bundle-index name"
        ));
    }
    Ok(())
}

fn register_module_target_path(
    module_id: &str,
    primary_filename: &str,
    install_relpath: &str,
    seen_relpaths: &mut BTreeSet<String>,
    dir_prefixes: &mut BTreeSet<String>,
) -> Result<(), String> {
    validate_install_relpath(install_relpath)?;
    if install_relpath == primary_filename {
        return Err(format!(
            "companion install_relpath '{install_relpath}' collides with primary artifact filename '{primary_filename}' for module '{module_id}'"
        ));
    }
    if !seen_relpaths.insert(install_relpath.to_owned()) {
        return Err(format!(
            "duplicate companion install_relpath '{install_relpath}' for module '{module_id}'"
        ));
    }
    if dir_prefixes.contains(install_relpath) {
        return Err(format!(
            "companion install_relpath '{install_relpath}' conflicts with directory prefix in module '{module_id}'"
        ));
    }
    let mut prefix_end = 0;
    while let Some(slash_offset) = install_relpath[prefix_end..].find('/') {
        let slash_idx = prefix_end + slash_offset;
        let prefix = &install_relpath[..slash_idx];
        if seen_relpaths.contains(prefix) {
            return Err(format!(
                "companion install_relpath '{install_relpath}' conflicts with file '{prefix}' in module '{module_id}'"
            ));
        }
        dir_prefixes.insert(prefix.to_owned());
        prefix_end = slash_idx + 1;
    }
    Ok(())
}

/// Discovers all plugin directories under `<workspace_root>/plugins/*/*` that contain `manifest.toml`.
pub fn discover_workspace_plugins(workspace_root: &Path) -> Result<Vec<PathBuf>, String> {
    let plugins_root = workspace_root.join("plugins");
    let mut found = Vec::new();
    if !plugins_root.is_dir() {
        return Ok(found);
    }
    for category_entry in fs::read_dir(&plugins_root)
        .map_err(|err| format!("failed to read '{}': {err}", plugins_root.display()))?
    {
        let category_path = category_entry
            .map_err(|err| format!("failed to read dir entry: {err}"))?
            .path();
        if !category_path.is_dir() {
            continue;
        }
        for plugin_entry in fs::read_dir(&category_path)
            .map_err(|err| format!("failed to read '{}': {err}", category_path.display()))?
        {
            let plugin_path = plugin_entry
                .map_err(|err| format!("failed to read dir entry: {err}"))?
                .path();
            if plugin_path.is_dir() && plugin_path.join("manifest.toml").is_file() {
                found.push(plugin_path);
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Resolves a plugin identifier or directory path to its crate directory.
pub fn resolve_plugin_dir(workspace_root: &Path, spec: &str) -> Result<PathBuf, String> {
    let direct = PathBuf::from(spec);
    if direct.join("manifest.toml").is_file() {
        return Ok(direct);
    }
    let rel = workspace_root.join(spec);
    if rel.join("manifest.toml").is_file() {
        return Ok(rel);
    }
    for candidate in discover_workspace_plugins(workspace_root)? {
        if candidate
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name == spec)
        {
            return Ok(candidate);
        }
        let manifest_text = fs::read_to_string(candidate.join("manifest.toml")).map_err(|err| {
            format!(
                "failed to read manifest in '{}': {err}",
                candidate.display()
            )
        })?;
        if let Ok(manifest) = PluginManifest::from_toml_unchecked_core(&manifest_text)
            && manifest.id == spec
        {
            return Ok(candidate);
        }
    }
    Err(format!(
        "plugin '{spec}' not found under '{}'",
        workspace_root.join("plugins").display()
    ))
}

/// Detects the current host Rust target triple via `rustc -vV`.
pub fn host_target_triple() -> Result<String, String> {
    let output = Command::new("rustc")
        .arg("-vV")
        .output()
        .map_err(|err| format!("failed to run `rustc -vV`: {err}"))?;
    if !output.status.success() {
        return Err(format!("`rustc -vV` exited with status {}", output.status));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if let Some(host) = line.strip_prefix("host: ") {
            let triple = host.trim();
            if !triple.is_empty() {
                return Ok(triple.to_owned());
            }
        }
    }
    Err(String::from(
        "could not parse `host:` triple from `rustc -vV`",
    ))
}

/// Discovers standard companions (`manifest.toml`, `config.schema.json`, `locales/*.ftl`) in
/// `plugin_dir` and validates them using `ads-plugin`.
pub fn discover_standard_companions(plugin_dir: &Path) -> Result<Vec<CompanionSpec>, String> {
    let mut companions = Vec::new();
    let manifest_path = plugin_dir.join("manifest.toml");
    if !manifest_path.is_file() {
        return Err(format!(
            "missing required manifest.toml in '{}'",
            plugin_dir.display()
        ));
    }
    companions.push(CompanionSpec {
        source_path: manifest_path,
        install_relpath: String::from("manifest.toml"),
    });

    let schema_path = plugin_dir.join("config.schema.json");
    if schema_path.is_file() {
        let schema_str = fs::read_to_string(&schema_path)
            .map_err(|err| format!("failed to read '{}': {err}", schema_path.display()))?;
        let _ = ConfigSchema::from_json_str(&schema_str).map_err(|err| {
            format!(
                "invalid config.schema.json in '{}': {err}",
                schema_path.display()
            )
        })?;
        companions.push(CompanionSpec {
            source_path: schema_path,
            install_relpath: String::from("config.schema.json"),
        });
    }

    let locales_dir = plugin_dir.join("locales");
    if locales_dir.is_dir() {
        let _ = PluginLocales::from_dir(&locales_dir).map_err(|err| {
            format!(
                "invalid Fluent locales in '{}': {err}",
                locales_dir.display()
            )
        })?;
        let mut ftl_files = Vec::new();
        for entry in fs::read_dir(&locales_dir)
            .map_err(|err| format!("failed to read '{}': {err}", locales_dir.display()))?
        {
            let path = entry
                .map_err(|err| format!("failed to read locale entry: {err}"))?
                .path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("ftl"))
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
            {
                ftl_files.push((name.to_owned(), path));
            }
        }
        ftl_files.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in ftl_files {
            companions.push(CompanionSpec {
                source_path: path,
                install_relpath: format!("locales/{name}"),
            });
        }
    }

    Ok(companions)
}

/// Builds a single plugin crate and returns the path to its primary artifact and target triple.
pub fn build_plugin_artifact(
    workspace_root: &Path,
    plugin_dir: &Path,
    manifest: &PluginManifest,
    target_triple_override: Option<&str>,
    release: bool,
    validate_wasm: bool,
) -> Result<(PathBuf, String), String> {
    let crate_name = read_cargo_package_name(plugin_dir)?;
    let crate_stem = crate_name.replace('-', "_");
    let profile_dir = if release { "release" } else { "debug" };
    let target_dir = resolve_cargo_target_dir(workspace_root);

    match manifest.abi {
        PluginAbi::WasmWit => {
            let registry_target = target_triple_override.unwrap_or(WASM_WIT_TARGET_TRIPLE);
            let mut cmd = Command::new("cargo");
            cmd.current_dir(workspace_root)
                .arg("build")
                .arg("-p")
                .arg(&crate_name)
                .arg("--target")
                .arg(WASM_CORE_BUILD_TARGET);
            if release {
                cmd.arg("--release");
            }
            let status = cmd.status().map_err(|err| {
                format!("failed to invoke `cargo build` for '{crate_name}': {err}")
            })?;
            if !status.success() {
                return Err(format!(
                    "`cargo build -p {crate_name} --target {WASM_CORE_BUILD_TARGET}` failed with {status}"
                ));
            }
            let core_wasm = target_dir
                .join(WASM_CORE_BUILD_TARGET)
                .join(profile_dir)
                .join(format!("{crate_stem}.wasm"));
            if !core_wasm.is_file() {
                return Err(format!(
                    "expected built core WASM artifact at '{}', but file does not exist",
                    core_wasm.display()
                ));
            }

            let component_dir = target_dir.join("wasm-components").join(profile_dir);
            fs::create_dir_all(&component_dir).map_err(|err| {
                format!(
                    "failed to create component output dir '{}': {err}",
                    component_dir.display()
                )
            })?;
            let component_wasm = component_dir.join(format!("{crate_stem}.wasm"));
            let wrap_out = Command::new("wasm-tools")
                .arg("component")
                .arg("new")
                .arg(&core_wasm)
                .arg("-o")
                .arg(&component_wasm)
                .output()
                .map_err(|err| format!("failed to run `wasm-tools component new`: {err}"))?;
            if !wrap_out.status.success() {
                let stderr = String::from_utf8_lossy(&wrap_out.stderr);
                return Err(format!(
                    "`wasm-tools component new` failed for '{}': {stderr}",
                    core_wasm.display()
                ));
            }
            if validate_wasm {
                validate_wasm_component(&component_wasm)?;
            }
            Ok((component_wasm, registry_target.to_owned()))
        }
        PluginAbi::NativeCAbi => {
            let host_triple = host_target_triple()?;
            let explicit_target = target_triple_override.filter(|t| *t != host_triple);
            let effective_triple = target_triple_override.unwrap_or(&host_triple);

            let mut cmd = Command::new("cargo");
            cmd.current_dir(workspace_root)
                .arg("build")
                .arg("-p")
                .arg(&crate_name);
            if let Some(target) = explicit_target {
                cmd.arg("--target").arg(target);
            }
            if release {
                cmd.arg("--release");
            }
            let status = cmd.status().map_err(|err| {
                format!("failed to invoke `cargo build` for '{crate_name}': {err}")
            })?;
            if !status.success() {
                return Err(format!(
                    "`cargo build -p {crate_name}` failed with {status}"
                ));
            }

            let filename = cdylib_filename_for_target(&crate_stem, effective_triple);
            let artifact = match explicit_target {
                Some(target) => target_dir.join(target).join(profile_dir).join(filename),
                None => target_dir.join(profile_dir).join(filename),
            };
            if !artifact.is_file() {
                return Err(format!(
                    "expected built native cdylib at '{}', but file does not exist",
                    artifact.display()
                ));
            }
            Ok((artifact, effective_triple.to_owned()))
        }
    }
}

/// Validates a WASM Component binary using `wasm-tools validate --features component-model`.
pub fn validate_wasm_component(wasm_path: &Path) -> Result<(), String> {
    let output = Command::new("wasm-tools")
        .arg("validate")
        .arg("--features")
        .arg("component-model")
        .arg(wasm_path)
        .output()
        .map_err(|err| format!("failed to run `wasm-tools validate`: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`wasm-tools validate` failed for '{}': {stderr}",
            wasm_path.display()
        ));
    }
    Ok(())
}

/// Builds (when needed), packages, and Ed25519-signs an uncompressed POSIX `tar` `.adsbundle`.
pub fn build_and_sign_bundle(opts: &BundleBuildOptions) -> Result<BundleBuildReport, String> {
    if opts.modules.is_empty() {
        return Err(String::from("at least one module must be specified"));
    }

    let generated_at = match &opts.generated_at {
        Some(ts) => ts.clone(),
        None => OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|err| format!("failed to format RFC 3339 timestamp: {err}"))?,
    };

    let mut index_modules = Vec::with_capacity(opts.modules.len());
    let mut tar_artifacts: Vec<(String, PathBuf)> = Vec::new();
    let mut used_artifact_names: BTreeSet<String> = BTreeSet::new();

    for module_input in &opts.modules {
        let entry = prepare_module_entry(
            opts,
            module_input,
            &mut tar_artifacts,
            &mut used_artifact_names,
        )?;
        index_modules.push(entry);
    }

    let index = IndexJson {
        schema_version: 1,
        generated_at,
        modules: index_modules,
    };
    let index_json_bytes = serde_json::to_vec_pretty(&index)
        .map_err(|err| format!("failed to serialize index.json: {err}"))?;

    let signing_key = SigningKey::from_bytes(&opts.signing_key_bytes);
    let verifying_key: VerifyingKey = signing_key.verifying_key();
    let signature = signing_key.sign(&index_json_bytes);
    let sig_bytes = signature.to_bytes();

    if let Some(parent) = opts.output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create '{}': {err}", parent.display()))?;
    }

    write_adsbundle_tar(
        &opts.output_path,
        &index_json_bytes,
        &sig_bytes,
        &tar_artifacts,
    )?;

    Ok(BundleBuildReport {
        output_path: opts.output_path.clone(),
        verifying_key_bytes: verifying_key.to_bytes(),
        module_count: index.modules.len(),
        artifact_count: tar_artifacts.len(),
    })
}

fn resolve_registry_target_triple(
    override_triple: Option<&str>,
    fallback: String,
) -> Result<String, String> {
    match override_triple {
        Some(triple) => {
            let trimmed = triple.trim();
            if trimmed.is_empty() {
                return Err(String::from("registry_target_triple must not be empty"));
            }
            Ok(trimmed.to_owned())
        }
        None => Ok(fallback),
    }
}

fn prepare_module_entry(
    opts: &BundleBuildOptions,
    module_input: &ModulePackageInput,
    tar_artifacts: &mut Vec<(String, PathBuf)>,
    used_artifact_names: &mut BTreeSet<String>,
) -> Result<IndexModuleJson, String> {
    let manifest_path = module_input.plugin_dir.join("manifest.toml");
    let manifest_toml = fs::read_to_string(&manifest_path)
        .map_err(|err| format!("failed to read '{}': {err}", manifest_path.display()))?;
    let manifest = PluginManifest::from_toml_unchecked_core(&manifest_toml)
        .map_err(|err| format!("invalid manifest '{}': {err}", manifest_path.display()))?;

    let (primary_path, built_target_triple) = match &module_input.artifact_path {
        Some(path) => {
            if !path.is_file() {
                return Err(format!(
                    "specified artifact '{}' does not exist",
                    path.display()
                ));
            }
            let triple = match &module_input.target_triple {
                Some(t) => t.clone(),
                None => match manifest.abi {
                    PluginAbi::WasmWit => String::from(WASM_WIT_TARGET_TRIPLE),
                    PluginAbi::NativeCAbi => host_target_triple()?,
                },
            };
            (path.clone(), triple)
        }
        None => build_plugin_artifact(
            &opts.workspace_root,
            &module_input.plugin_dir,
            &manifest,
            module_input.target_triple.as_deref(),
            opts.release,
            opts.validate_wasm,
        )?,
    };
    let target_triple = resolve_registry_target_triple(
        module_input.registry_target_triple.as_deref(),
        built_target_triple,
    )?;

    let primary_filename = primary_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid artifact filename '{}'", primary_path.display()))?
        .to_owned();
    validate_primary_filename(&primary_filename)?;
    if !used_artifact_names.insert(primary_filename.clone()) {
        return Err(format!(
            "duplicate artifact filename '{primary_filename}' across modules"
        ));
    }

    let (primary_sha, primary_size) = sha256_and_size(&primary_path)?;
    tar_artifacts.push((primary_filename.clone(), primary_path));

    let mut all_companions = discover_standard_companions(&module_input.plugin_dir)?;
    all_companions.extend(module_input.extra_companions.iter().cloned());

    let mut index_companions = Vec::with_capacity(all_companions.len());
    let mut seen_relpaths = BTreeSet::new();
    let mut dir_prefixes = BTreeSet::new();
    seen_relpaths.insert(primary_filename.clone());
    for comp in all_companions {
        register_module_target_path(
            &manifest.id,
            &primary_filename,
            &comp.install_relpath,
            &mut seen_relpaths,
            &mut dir_prefixes,
        )?;
        if !comp.source_path.is_file() {
            return Err(format!(
                "companion file '{}' does not exist",
                comp.source_path.display()
            ));
        }

        let tar_basename = companion_tar_basename(&manifest.id, &comp.install_relpath);
        if !used_artifact_names.insert(tar_basename.clone()) {
            return Err(format!(
                "duplicate companion tar artifact filename '{tar_basename}'"
            ));
        }

        let (comp_sha, comp_size) = sha256_and_size(&comp.source_path)?;
        tar_artifacts.push((tar_basename.clone(), comp.source_path));
        index_companions.push(IndexCompanionJson {
            filename: tar_basename,
            sha256_hex: comp_sha,
            size_bytes: comp_size,
            install_relpath: comp.install_relpath,
        });
    }

    Ok(IndexModuleJson {
        id: manifest.id,
        version: manifest.version.to_string(),
        kind: manifest.kind.as_str().to_owned(),
        abi: manifest.abi.as_str().to_owned(),
        target_triple,
        filename: primary_filename,
        sha256_hex: primary_sha,
        size_bytes: primary_size,
        requires_core: manifest.requires_core.to_string(),
        companions: index_companions,
    })
}

/// Verifies an `.adsbundle` against `verifying_key_bytes` using both
/// `verify_adsbundle_file_streaming` and `install_adsbundle_to_modules_dir`.
pub fn self_verify_bundle(
    bundle_path: &Path,
    verifying_key_bytes: &[u8; 32],
    staging_root: &Path,
) -> Result<(), String> {
    let mut trust_store = RegistryTrustStore::empty();
    trust_store
        .add_official_pubkey(verifying_key_bytes)
        .map_err(|err| format!("invalid verifying key: {err}"))?;
    let limits = BundleStreamLimits::default();

    let flat_dir = staging_root.join("flat");
    let _ = verify_adsbundle_file_streaming(bundle_path, &flat_dir, &trust_store, &limits)
        .map_err(|err| format!("verify_adsbundle_file_streaming failed: {err}"))?;

    let modules_dir = staging_root.join("modules");
    let _ = install_adsbundle_to_modules_dir(bundle_path, &modules_dir, &trust_store, &limits)
        .map_err(|err| format!("install_adsbundle_to_modules_dir failed: {err}"))?;

    Ok(())
}

fn companion_tar_basename(module_id: &str, install_relpath: &str) -> String {
    let sanitized: String = install_relpath
        .replace('/', "__")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{module_id}--{sanitized}")
}

fn write_adsbundle_tar(
    output_path: &Path,
    index_json_bytes: &[u8],
    sig_bytes: &[u8; 64],
    artifacts: &[(String, PathBuf)],
) -> Result<(), String> {
    let file = File::create(output_path)
        .map_err(|err| format!("failed to create '{}': {err}", output_path.display()))?;
    let mut builder = tar::Builder::new(file);

    append_tar_bytes(&mut builder, "index.json", index_json_bytes)?;
    append_tar_bytes(&mut builder, "index.sig", sig_bytes)?;

    for (basename, src_path) in artifacts {
        let entry_path = format!("artifacts/{basename}");
        let mut src_file = File::open(src_path)
            .map_err(|err| format!("failed to open artifact '{}': {err}", src_path.display()))?;
        let meta = src_file
            .metadata()
            .map_err(|err| format!("failed to stat '{}': {err}", src_path.display()))?;
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(meta.len());
        header
            .set_path(&entry_path)
            .map_err(|err| format!("failed to set tar path '{entry_path}': {err}"))?;
        header.set_cksum();
        builder
            .append(&header, &mut src_file)
            .map_err(|err| format!("failed to append '{entry_path}' to tar: {err}"))?;
    }

    let mut file = builder
        .into_inner()
        .map_err(|err| format!("failed to finalize tar archive: {err}"))?;
    file.flush()
        .map_err(|err| format!("failed to flush '{}': {err}", output_path.display()))?;
    Ok(())
}

fn append_tar_bytes<W: Write>(
    builder: &mut tar::Builder<W>,
    entry_path: &str,
    bytes: &[u8],
) -> Result<(), String> {
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    header
        .set_path(entry_path)
        .map_err(|err| format!("failed to set tar path '{entry_path}': {err}"))?;
    header.set_cksum();
    builder
        .append(&header, bytes)
        .map_err(|err| format!("failed to append '{entry_path}' to tar: {err}"))?;
    Ok(())
}

pub(crate) fn sha256_and_size(path: &Path) -> Result<(String, u64), String> {
    let mut file = File::open(path)
        .map_err(|err| format!("failed to open '{}' for hashing: {err}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(format!(
                    "failed reading '{}' for hashing: {err}",
                    path.display()
                ));
            }
        };
        hasher.update(&buf[..n]);
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn resolve_cargo_target_dir(workspace_root: &Path) -> PathBuf {
    let env_dir = std::env::var("CARGO_TARGET_DIR").ok();
    resolve_cargo_target_dir_from(workspace_root, env_dir.as_deref())
}

fn resolve_cargo_target_dir_from(workspace_root: &Path, env_dir: Option<&str>) -> PathBuf {
    if let Some(dir) = env_dir
        && !dir.is_empty()
    {
        let p = PathBuf::from(dir);
        return if p.is_absolute() {
            p
        } else {
            workspace_root.join(p)
        };
    }
    workspace_root.join("target")
}

fn read_cargo_package_name(plugin_dir: &Path) -> Result<String, String> {
    let cargo_toml_path = plugin_dir.join("Cargo.toml");
    let content = fs::read_to_string(&cargo_toml_path)
        .map_err(|err| format!("failed to read '{}': {err}", cargo_toml_path.display()))?;
    let parsed: toml::Value = toml::from_str(&content)
        .map_err(|err| format!("failed to parse '{}': {err}", cargo_toml_path.display()))?;
    let name = parsed
        .get("package")
        .and_then(|pkg| pkg.get("name"))
        .and_then(toml::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "could not find `[package] name` in '{}'",
                cargo_toml_path.display()
            )
        })?;
    Ok(name.to_owned())
}

fn cdylib_filename_for_target(crate_stem: &str, target_triple: &str) -> String {
    if target_triple.contains("windows") {
        format!("{crate_stem}.dll")
    } else if target_triple.contains("apple-darwin") {
        format!("lib{crate_stem}.dylib")
    } else {
        format!("lib{crate_stem}.so")
    }
}

/// Pinned upstream BSD-2 `libarchive` release version.
pub const LIBARCHIVE_VERSION: &str = "3.8.1";

/// Official pinned `libarchive` source tarball URL.
pub const LIBARCHIVE_TARBALL_URL: &str =
    "https://github.com/libarchive/libarchive/releases/download/v3.8.1/libarchive-3.8.1.tar.gz";

/// Expected SHA-256 hex digest for `libarchive-3.8.1.tar.gz`.
pub const LIBARCHIVE_TARBALL_SHA256: &str =
    "bde832a5e3344dc723cfe9cc37f8e54bde04565bfe6f136bc1bd31ab352e9fab";

/// Pinned upstream BSD-3 `VectorCamp/vectorscan` release version.
pub const VECTORSCAN_VERSION: &str = "5.4.14";

/// Official pinned `VectorCamp/vectorscan` source tarball URL.
pub const VECTORSCAN_URL: &str =
    "https://github.com/VectorCamp/vectorscan/archive/refs/tags/vectorscan/5.4.14.tar.gz";

/// Expected SHA-256 hex digest for `vectorscan-5.4.14.tar.gz`.
pub const VECTORSCAN_SHA256: &str =
    "8a035e5a7e769f3793d50645a17042bcd601a2f9835b32c535eae7b1a9b9f0e0";

/// Expected exact byte size for `vectorscan-5.4.14.tar.gz`.
pub const VECTORSCAN_SIZE_BYTES: u64 = 20_873_438;

pub(crate) fn user_cache_base_dir() -> Result<PathBuf, String> {
    let xdg = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    let local_app_data = std::env::var("LOCALAPPDATA").ok();
    user_cache_base_dir_from(
        xdg.as_deref(),
        home.as_deref(),
        local_app_data.as_deref(),
        cfg!(windows),
    )
    .ok_or_else(|| {
        String::from(
            "could not determine cache directory (none of XDG_CACHE_HOME, HOME, or LOCALAPPDATA is set)",
        )
    })
}

pub(crate) fn user_cache_base_dir_from(
    xdg_cache_home: Option<&str>,
    home: Option<&str>,
    local_app_data: Option<&str>,
    is_windows: bool,
) -> Option<PathBuf> {
    if is_windows && let Some(dir) = local_app_data.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    if let Some(xdg) = xdg_cache_home.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(xdg));
    }
    if let Some(h) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(h).join(".cache"));
    }
    None
}

/// Resolves the default user cache directory for pinned `libarchive` sources.
pub fn default_libarchive_cache_dir() -> Result<PathBuf, String> {
    Ok(user_cache_base_dir()?
        .join("angryscan-libarchive")
        .join(format!("libarchive-{LIBARCHIVE_VERSION}")))
}

#[cfg(test)]
fn default_libarchive_cache_dir_from(
    xdg_cache_home: Option<&str>,
    home: Option<&str>,
    local_app_data: Option<&str>,
    is_windows: bool,
) -> Option<PathBuf> {
    user_cache_base_dir_from(xdg_cache_home, home, local_app_data, is_windows).map(|base| {
        base.join("angryscan-libarchive")
            .join(format!("libarchive-{LIBARCHIVE_VERSION}"))
    })
}

/// Resolves the default user cache directory for pinned `vectorscan` sources.
pub fn default_vectorscan_cache_dir() -> Result<PathBuf, String> {
    Ok(user_cache_base_dir()?
        .join("angryscan-vectorscan")
        .join(format!("vectorscan-{VECTORSCAN_VERSION}")))
}

#[cfg(test)]
fn default_vectorscan_cache_dir_from(
    xdg_cache_home: Option<&str>,
    home: Option<&str>,
    local_app_data: Option<&str>,
    is_windows: bool,
) -> Option<PathBuf> {
    user_cache_base_dir_from(xdg_cache_home, home, local_app_data, is_windows).map(|base| {
        base.join("angryscan-vectorscan")
            .join(format!("vectorscan-{VECTORSCAN_VERSION}"))
    })
}

/// Verifies that `path` has the expected lowercase SHA-256 hex digest.
pub fn verify_file_sha256(path: &Path, expected_sha256_hex: &str) -> Result<(), String> {
    let (actual, _) = sha256_and_size(path)?;
    if !actual.eq_ignore_ascii_case(expected_sha256_hex) {
        return Err(format!(
            "SHA-256 mismatch for '{}': expected {expected_sha256_hex}, got {actual}",
            path.display()
        ));
    }
    Ok(())
}

/// Verifies that `path` has both the expected exact byte size and lowercase SHA-256 hex digest.
pub fn verify_file_size_and_sha256(
    path: &Path,
    expected_size_bytes: u64,
    expected_sha256_hex: &str,
) -> Result<(), String> {
    let (actual_sha, actual_size) = sha256_and_size(path)?;
    if actual_size != expected_size_bytes {
        return Err(format!(
            "byte size mismatch for '{}': expected {expected_size_bytes} bytes, got {actual_size} bytes",
            path.display()
        ));
    }
    if !actual_sha.eq_ignore_ascii_case(expected_sha256_hex) {
        return Err(format!(
            "SHA-256 mismatch for '{}': expected {expected_sha256_hex}, got {actual_sha}",
            path.display()
        ));
    }
    Ok(())
}

struct TarGzSourceSpec<'a> {
    name: &'a str,
    url: &'a str,
    tarball_filename: &'a str,
    extracted_dir_name: &'a str,
    expected_sha256: &'a str,
    expected_size_bytes: Option<u64>,
    reuse_sibling_tarball: bool,
    staging_prefix: &'a str,
    is_valid_tree: fn(&Path) -> bool,
}

fn fetch_tar_gz_source_tree(
    target_dir: PathBuf,
    spec: &TarGzSourceSpec<'_>,
) -> Result<PathBuf, String> {
    if (spec.is_valid_tree)(&target_dir) {
        return Ok(target_dir);
    }

    if target_dir.exists() {
        if !target_dir.is_dir() {
            return Err(format!(
                "target path '{}' already exists and is not a directory",
                target_dir.display()
            ));
        }
        let mut entries = fs::read_dir(&target_dir)
            .map_err(|err| format!("failed to read '{}': {err}", target_dir.display()))?;
        if entries.next().is_some() {
            return Err(format!(
                "target directory '{}' already exists, is not a valid {} source tree, and is not empty; refusing to overwrite",
                target_dir.display(),
                spec.name
            ));
        }
    }

    let parent_dir = target_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("invalid target directory '{}'", target_dir.display()))?;
    fs::create_dir_all(parent_dir)
        .map_err(|err| format!("failed to create '{}': {err}", parent_dir.display()))?;

    let staging = tempfile::Builder::new()
        .prefix(spec.staging_prefix)
        .tempdir_in(parent_dir)
        .map_err(|err| {
            format!(
                "failed to create staging dir in '{}': {err}",
                parent_dir.display()
            )
        })?;

    let verify_tarball = |path: &Path| match spec.expected_size_bytes {
        Some(size) => verify_file_size_and_sha256(path, size, spec.expected_sha256),
        None => verify_file_sha256(path, spec.expected_sha256),
    };

    let sibling_tarball = parent_dir.join(spec.tarball_filename);
    let tarball_path = if spec.reuse_sibling_tarball && sibling_tarball.is_file() {
        verify_tarball(&sibling_tarball)?;
        sibling_tarball
    } else {
        let downloaded = staging.path().join(spec.tarball_filename);
        download_url_to_file(spec.url, &downloaded)?;
        verify_tarball(&downloaded)?;
        downloaded
    };

    let extract_root = staging.path().join("extract");
    fs::create_dir_all(&extract_root)
        .map_err(|err| format!("failed to create '{}': {err}", extract_root.display()))?;
    extract_tar_gz_safely(&tarball_path, &extract_root)?;

    let extracted_src = extract_root.join(spec.extracted_dir_name);
    if !(spec.is_valid_tree)(&extracted_src) {
        return Err(format!(
            "extracted archive is missing expected {} tree at '{}'",
            spec.name,
            extracted_src.display()
        ));
    }

    if target_dir.exists() {
        fs::remove_dir(&target_dir).map_err(|err| {
            format!(
                "failed to remove empty target directory '{}': {err}",
                target_dir.display()
            )
        })?;
    }
    fs::rename(&extracted_src, &target_dir).map_err(|err| {
        format!(
            "failed to move extracted {} from '{}' to '{}': {err}",
            spec.name,
            extracted_src.display(),
            target_dir.display()
        )
    })?;

    Ok(target_dir)
}

fn extract_tar_gz_safely(tarball_path: &Path, extract_root: &Path) -> Result<(), String> {
    let file = File::open(tarball_path)
        .map_err(|err| format!("failed to open '{}': {err}", tarball_path.display()))?;
    let gz = GzDecoder::new(file);
    let mut archive = tar::Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|err| format!("failed to read tar '{}': {err}", tarball_path.display()))?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| {
            format!(
                "failed reading tar entry in '{}': {err}",
                tarball_path.display()
            )
        })?;
        let entry_type = entry.header().entry_type();
        if matches!(
            entry_type,
            tar::EntryType::XGlobalHeader | tar::EntryType::XHeader
        ) {
            continue;
        }
        let raw_path = {
            let raw_bytes = entry.path_bytes();
            std::str::from_utf8(raw_bytes.as_ref())
                .map_err(|_| format!("non-UTF-8 tar entry path in '{}'", tarball_path.display()))?
                .to_owned()
        };
        onnxruntime::validate_archive_entry_path(&raw_path)?;

        let unpacked = entry.unpack_in(extract_root).map_err(|err| {
            format!(
                "failed to unpack tar entry '{raw_path}' from '{}': {err}",
                tarball_path.display()
            )
        })?;
        if !unpacked {
            return Err(format!(
                "rejected unsafe tar entry or link '{raw_path}' in '{}'",
                tarball_path.display()
            ));
        }
    }

    Ok(())
}

/// Downloads (if absent), SHA-256 verifies, and extracts pinned BSD-2 `libarchive` 3.8.1 sources
/// into `dest_dir` (or the default cache directory when `None`). Idempotent.
pub fn fetch_libarchive(dest_dir: Option<&Path>) -> Result<PathBuf, String> {
    let target_dir = match dest_dir {
        Some(dir) => dir.to_path_buf(),
        None => default_libarchive_cache_dir()?,
    };
    let tarball_name = format!("libarchive-{LIBARCHIVE_VERSION}.tar.gz");
    let extracted_name = format!("libarchive-{LIBARCHIVE_VERSION}");
    fetch_tar_gz_source_tree(
        target_dir,
        &TarGzSourceSpec {
            name: "libarchive",
            url: LIBARCHIVE_TARBALL_URL,
            tarball_filename: &tarball_name,
            extracted_dir_name: &extracted_name,
            expected_sha256: LIBARCHIVE_TARBALL_SHA256,
            expected_size_bytes: None,
            reuse_sibling_tarball: false,
            staging_prefix: ".libarchive-fetch-",
            is_valid_tree: |dir| {
                dir.join("CMakeLists.txt").is_file() && dir.join("libarchive").is_dir()
            },
        },
    )
}

/// Downloads (if absent), SHA-256 + byte-size verifies, and extracts pinned BSD-3
/// `VectorCamp/vectorscan` 5.4.14 sources into `dest_dir` (or the default cache directory when
/// `None`). Reuses a sibling `vectorscan-5.4.14.tar.gz` cache tarball without network if present.
/// Idempotent.
pub fn fetch_vectorscan(dest_dir: Option<&Path>) -> Result<PathBuf, String> {
    let target_dir = match dest_dir {
        Some(dir) => dir.to_path_buf(),
        None => default_vectorscan_cache_dir()?,
    };
    let tarball_name = format!("vectorscan-{VECTORSCAN_VERSION}.tar.gz");
    let extracted_name = format!("vectorscan-vectorscan-{VECTORSCAN_VERSION}");
    fetch_tar_gz_source_tree(
        target_dir,
        &TarGzSourceSpec {
            name: "vectorscan",
            url: VECTORSCAN_URL,
            tarball_filename: &tarball_name,
            extracted_dir_name: &extracted_name,
            expected_sha256: VECTORSCAN_SHA256,
            expected_size_bytes: Some(VECTORSCAN_SIZE_BYTES),
            reuse_sibling_tarball: true,
            staging_prefix: ".vectorscan-fetch-",
            is_valid_tree: |dir| {
                dir.join("CMakeLists.txt").is_file() && dir.join("src").join("hs.h").is_file()
            },
        },
    )
}

pub(crate) fn download_url_to_file(url: &str, dest: &Path) -> Result<(), String> {
    let curl_cmd = if cfg!(windows) { "curl.exe" } else { "curl" };
    let curl_res = Command::new(curl_cmd)
        .arg("-fsSL")
        .arg(url)
        .arg("-o")
        .arg(dest)
        .status();

    match curl_res {
        Ok(status) if status.success() => return Ok(()),
        Ok(status) if !cfg!(windows) => {
            return Err(format!("`curl -fsSL {url}` failed with status {status}"));
        }
        Err(err) if !cfg!(windows) => {
            return Err(format!("failed to invoke `curl`: {err}"));
        }
        _ => {}
    }

    #[cfg(windows)]
    {
        let ps_script = format!(
            "Invoke-WebRequest -Uri '{}' -OutFile '{}'",
            url.replace('\'', "''"),
            dest.display().to_string().replace('\'', "''")
        );
        let status = Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps_script])
            .status()
            .map_err(|err| format!("failed to invoke `powershell`: {err}"))?;
        if !status.success() {
            return Err(format!(
                "`powershell Invoke-WebRequest` failed with status {status}"
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(format!("failed to download '{url}'"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives under workspace root")
            .to_path_buf()
    }

    #[test]
    fn keygen_and_hex_roundtrip() {
        let pair = generate_keypair().expect("keygen");
        let parsed = parse_signing_key_hex(&pair.signing_key_hex()).expect("parse hex");
        assert_eq!(parsed, pair.signing_key_bytes);

        let dir = TempDir::new().expect("tempdir");
        let (sec, pubp) = write_keypair_to_dir(dir.path(), &pair).expect("write keypair");
        assert_eq!(
            read_signing_key_file(&sec).expect("read sec"),
            pair.signing_key_bytes
        );
        assert_eq!(
            fs::read_to_string(&pubp).expect("read pub").trim(),
            pair.verifying_key_hex()
        );
    }

    #[test]
    fn companion_arg_parsing_rejects_traversal_and_reserved_names() {
        let spec = parse_companion_arg("/tmp/libpdfium.so:libpdfium.so").expect("valid");
        assert_eq!(spec.source_path, PathBuf::from("/tmp/libpdfium.so"));
        assert_eq!(spec.install_relpath, "libpdfium.so");

        let nested = parse_companion_arg("/tmp/en.ftl:locales/en.ftl").expect("valid nested");
        assert_eq!(nested.install_relpath, "locales/en.ftl");

        assert!(parse_companion_arg("/tmp/a:../evil").is_err());
        assert!(parse_companion_arg("/tmp/a:bundle-index.json").is_err());
        assert!(parse_companion_arg("/tmp/a:bundle-index.sig").is_err());
    }

    #[test]
    fn packages_multimodule_bundle_with_companions_and_installs_per_module() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = workspace_root();

        // Prepare a second synthetic native module directory with a fake binary companion.
        let mod_b_dir = tmp.path().join("fake-pdfium");
        fs::create_dir_all(mod_b_dir.join("locales")).expect("mkdir");
        fs::write(
            mod_b_dir.join("manifest.toml"),
            r#"id = "ads-extractor-fake-pdfium"
version = "0.1.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0, <2.0.0"
capabilities = ["extract.stream"]
isolation = "out-of-process"

[extractor]
format_name = "pdf"
requires_random_access = true
"#,
        )
        .expect("write manifest");
        fs::write(
            mod_b_dir.join("config.schema.json"),
            r#"{"type":"object","properties":{"max_pages":{"type":"integer","minimum":1}}}"#,
        )
        .expect("write schema");
        fs::write(mod_b_dir.join("locales/en.ftl"), "max-pages = Max pages\n").expect("write ftl");

        let fake_so = tmp.path().join("libads_extractor_fake_pdfium.so");
        fs::write(&fake_so, b"ELF-FAKE-PLUGIN").expect("write fake so");
        let fake_pdfium = tmp.path().join("libpdfium.so");
        fs::write(&fake_pdfium, b"ELF-FAKE-PDFIUM").expect("write fake pdfium");

        let fake_wasm = tmp.path().join("ads_extractor_wasm_example.wasm");
        fs::write(&fake_wasm, b"\0asm\x0d\0\x01\0").expect("write fake wasm");

        let keypair = generate_keypair().expect("keygen");
        let bundle_path = tmp.path().join("multi.adsbundle");

        let report = build_and_sign_bundle(&BundleBuildOptions {
            workspace_root: ws.clone(),
            output_path: bundle_path.clone(),
            release: false,
            modules: vec![
                ModulePackageInput {
                    plugin_dir: ws.join("plugins/extractors/ads-extractor-wasm-example"),
                    artifact_path: Some(fake_wasm),
                    target_triple: Some(String::from(WASM_WIT_TARGET_TRIPLE)),
                    registry_target_triple: None,
                    extra_companions: Vec::new(),
                },
                ModulePackageInput {
                    plugin_dir: mod_b_dir,
                    artifact_path: Some(fake_so),
                    target_triple: Some(String::from("x86_64-unknown-linux-gnu")),
                    registry_target_triple: None,
                    extra_companions: vec![CompanionSpec {
                        source_path: fake_pdfium,
                        install_relpath: String::from("libpdfium.so"),
                    }],
                },
            ],
            signing_key_bytes: keypair.signing_key_bytes,
            generated_at: Some(String::from("2026-01-01T00:00:00Z")),
            validate_wasm: false,
        })
        .expect("build multi-module bundle");

        assert_eq!(report.module_count, 2);

        let mut trust_store = RegistryTrustStore::empty();
        trust_store
            .add_official_pubkey(&report.verifying_key_bytes)
            .expect("trust key");
        let limits = BundleStreamLimits::default();

        let modules_dir = tmp.path().join("installed_modules");
        let installed =
            install_adsbundle_to_modules_dir(&bundle_path, &modules_dir, &trust_store, &limits)
                .expect("install_adsbundle_to_modules_dir");
        assert_eq!(installed.index.modules.len(), 2);

        // Verify per-module layout for both modules including companions and bundle-index.{json,sig}.
        let wasm_mod_dir = modules_dir.join("ads-extractor-wasm-example");
        assert!(
            wasm_mod_dir
                .join("ads_extractor_wasm_example.wasm")
                .is_file()
        );
        assert!(wasm_mod_dir.join("manifest.toml").is_file());
        assert!(wasm_mod_dir.join("config.schema.json").is_file());
        assert!(wasm_mod_dir.join("locales/en.ftl").is_file());
        assert!(wasm_mod_dir.join("locales/ru.ftl").is_file());
        assert!(wasm_mod_dir.join("bundle-index.json").is_file());
        assert!(wasm_mod_dir.join("bundle-index.sig").is_file());

        let pdfium_mod_dir = modules_dir.join("ads-extractor-fake-pdfium");
        assert!(
            pdfium_mod_dir
                .join("libads_extractor_fake_pdfium.so")
                .is_file()
        );
        assert!(pdfium_mod_dir.join("libpdfium.so").is_file());
        assert!(pdfium_mod_dir.join("manifest.toml").is_file());
        assert!(pdfium_mod_dir.join("config.schema.json").is_file());
        assert!(pdfium_mod_dir.join("locales/en.ftl").is_file());
        assert!(pdfium_mod_dir.join("bundle-index.json").is_file());
        assert!(pdfium_mod_dir.join("bundle-index.sig").is_file());
    }

    #[test]
    fn builds_valid_wasm_v1_2_component_and_verifies_signed_adsbundle() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = workspace_root();
        let keypair = generate_keypair().expect("keygen");
        let bundle_path = tmp.path().join("ads-extractor-wasm-example.adsbundle");

        let report = build_and_sign_bundle(&BundleBuildOptions {
            workspace_root: ws.clone(),
            output_path: bundle_path.clone(),
            release: false,
            modules: vec![ModulePackageInput {
                plugin_dir: ws.join("plugins/extractors/ads-extractor-wasm-example"),
                artifact_path: None,
                target_triple: None,
                registry_target_triple: None,
                extra_companions: Vec::new(),
            }],
            signing_key_bytes: keypair.signing_key_bytes,
            generated_at: None,
            validate_wasm: true,
        })
        .expect("build, validate wasm, and sign .adsbundle");

        assert_eq!(report.module_count, 1);
        assert_eq!(report.artifact_count, 5); // .wasm + manifest.toml + config.schema.json + en.ftl + ru.ftl

        self_verify_bundle(&bundle_path, &report.verifying_key_bytes, tmp.path())
            .expect("verify_adsbundle_file_streaming + install_adsbundle_to_modules_dir");

        let installed_wasm = tmp
            .path()
            .join("modules/ads-extractor-wasm-example/ads_extractor_wasm_example.wasm");
        assert!(installed_wasm.is_file());
        validate_wasm_component(&installed_wasm).expect("installed wasm component must validate");

        // Confirm WIT world exports ads:plugin@1.2.0 interfaces via `wasm-tools component wit`.
        let wit_out = Command::new("wasm-tools")
            .arg("component")
            .arg("wit")
            .arg(&installed_wasm)
            .output()
            .expect("run wasm-tools component wit");
        assert!(
            wit_out.status.success(),
            "wasm-tools component wit failed: {}",
            String::from_utf8_lossy(&wit_out.stderr)
        );
        let wit_text = String::from_utf8_lossy(&wit_out.stdout);
        assert!(
            wit_text.contains("ads:plugin/extractor@1.2.0"),
            "expected ads:plugin/extractor@1.2.0 export in WIT:\n{wit_text}"
        );
        assert!(
            wit_text.contains("ads:plugin/lifecycle@1.2.0"),
            "expected ads:plugin/lifecycle@1.2.0 export in WIT:\n{wit_text}"
        );
        assert!(
            wit_text.contains("ads:plugin/host-source@1.2.0"),
            "expected ads:plugin/host-source@1.2.0 import in WIT:\n{wit_text}"
        );
        assert!(
            !wit_text.contains("import wasi:"),
            "WASM component must not import WASI interfaces for WasmSandbox compatibility:\n{wit_text}"
        );
    }

    #[test]
    fn debug_redacts_signing_key_bytes() {
        let secret = [0xA5_u8; 32];
        let verifying = [0x11_u8; 32];
        let pair = GeneratedKeypair {
            signing_key_bytes: secret,
            verifying_key_bytes: verifying,
        };
        let pair_dbg = format!("{pair:?}");
        assert!(
            pair_dbg.contains("<redacted>"),
            "GeneratedKeypair Debug must contain <redacted>: {pair_dbg}"
        );
        assert!(
            !pair_dbg.contains("165"),
            "GeneratedKeypair Debug must not leak secret byte values: {pair_dbg}"
        );

        let opts = BundleBuildOptions {
            workspace_root: PathBuf::from("/tmp/ws"),
            output_path: PathBuf::from("/tmp/out.adsbundle"),
            release: false,
            modules: Vec::new(),
            signing_key_bytes: secret,
            generated_at: Some(String::from("2026-01-01T00:00:00Z")),
            validate_wasm: false,
        };
        let opts_dbg = format!("{opts:?}");
        assert!(
            opts_dbg.contains("<redacted>"),
            "BundleBuildOptions Debug must contain <redacted>: {opts_dbg}"
        );
        assert!(
            !opts_dbg.contains("165"),
            "BundleBuildOptions Debug must not leak secret byte values: {opts_dbg}"
        );
    }

    fn write_synthetic_plugin_dir(dir: &Path) {
        fs::create_dir_all(dir.join("locales")).expect("mkdir locales");
        fs::write(
            dir.join("manifest.toml"),
            r#"id = "ads-extractor-test-mod"
version = "0.1.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0, <2.0.0"
capabilities = ["extract.stream"]
isolation = "out-of-process"

[extractor]
format_name = "test"
requires_random_access = false
"#,
        )
        .expect("write manifest");
        fs::write(dir.join("locales/en.ftl"), "title = Test\n").expect("write ftl");
    }

    #[test]
    fn rejects_invalid_primary_filename() {
        let tmp = TempDir::new().expect("tempdir");
        let mod_dir = tmp.path().join("mod");
        write_synthetic_plugin_dir(&mod_dir);
        let keypair = generate_keypair().expect("keygen");

        for bad_name in [
            "bad name.so",
            "bundle-index.json",
            "bundle-index.sig",
            "BUNDLE-INDEX.JSON",
        ] {
            let bad_artifact = tmp.path().join(bad_name);
            fs::write(&bad_artifact, b"FAKE").expect("write artifact");
            let res = build_and_sign_bundle(&BundleBuildOptions {
                workspace_root: tmp.path().to_path_buf(),
                output_path: tmp.path().join("out.adsbundle"),
                release: false,
                modules: vec![ModulePackageInput {
                    plugin_dir: mod_dir.clone(),
                    artifact_path: Some(bad_artifact),
                    target_triple: Some(String::from("x86_64-unknown-linux-gnu")),
                    registry_target_triple: None,
                    extra_companions: Vec::new(),
                }],
                signing_key_bytes: keypair.signing_key_bytes,
                generated_at: Some(String::from("2026-01-01T00:00:00Z")),
                validate_wasm: false,
            });
            assert!(
                res.is_err(),
                "expected invalid primary_filename '{bad_name}' to be rejected"
            );
        }
    }

    #[test]
    fn rejects_companion_colliding_with_primary_filename() {
        let tmp = TempDir::new().expect("tempdir");
        let mod_dir = tmp.path().join("mod");
        write_synthetic_plugin_dir(&mod_dir);
        let keypair = generate_keypair().expect("keygen");

        let primary = tmp.path().join("libads_test.so");
        fs::write(&primary, b"PRIMARY").expect("write primary");
        let extra = tmp.path().join("extra.bin");
        fs::write(&extra, b"EXTRA").expect("write extra");

        let res = build_and_sign_bundle(&BundleBuildOptions {
            workspace_root: tmp.path().to_path_buf(),
            output_path: tmp.path().join("out.adsbundle"),
            release: false,
            modules: vec![ModulePackageInput {
                plugin_dir: mod_dir,
                artifact_path: Some(primary),
                target_triple: Some(String::from("x86_64-unknown-linux-gnu")),
                registry_target_triple: None,
                extra_companions: vec![CompanionSpec {
                    source_path: extra,
                    install_relpath: String::from("libads_test.so"),
                }],
            }],
            signing_key_bytes: keypair.signing_key_bytes,
            generated_at: Some(String::from("2026-01-01T00:00:00Z")),
            validate_wasm: false,
        });
        assert!(
            res.is_err(),
            "expected companion colliding with primary_filename to be rejected"
        );
    }

    #[test]
    fn rejects_file_directory_prefix_conflicts_in_module() {
        let tmp = TempDir::new().expect("tempdir");
        let mod_dir = tmp.path().join("mod");
        write_synthetic_plugin_dir(&mod_dir);
        let keypair = generate_keypair().expect("keygen");

        let primary = tmp.path().join("libads_test.so");
        fs::write(&primary, b"PRIMARY").expect("write primary");
        let extra_a = tmp.path().join("a.bin");
        fs::write(&extra_a, b"A").expect("write a");
        let extra_b = tmp.path().join("b.bin");
        fs::write(&extra_b, b"B").expect("write b");

        // Conflict with existing standard companion `locales/en.ftl` via file `locales`.
        let res_existing_dir = build_and_sign_bundle(&BundleBuildOptions {
            workspace_root: tmp.path().to_path_buf(),
            output_path: tmp.path().join("out1.adsbundle"),
            release: false,
            modules: vec![ModulePackageInput {
                plugin_dir: mod_dir.clone(),
                artifact_path: Some(primary.clone()),
                target_triple: Some(String::from("x86_64-unknown-linux-gnu")),
                registry_target_triple: None,
                extra_companions: vec![CompanionSpec {
                    source_path: extra_a.clone(),
                    install_relpath: String::from("locales"),
                }],
            }],
            signing_key_bytes: keypair.signing_key_bytes,
            generated_at: Some(String::from("2026-01-01T00:00:00Z")),
            validate_wasm: false,
        });
        assert!(
            res_existing_dir.is_err(),
            "expected file 'locales' conflicting with 'locales/en.ftl' to be rejected"
        );

        // Conflict in reverse order: file `data` followed by `data/sub.txt`.
        let res_file_then_dir = build_and_sign_bundle(&BundleBuildOptions {
            workspace_root: tmp.path().to_path_buf(),
            output_path: tmp.path().join("out2.adsbundle"),
            release: false,
            modules: vec![ModulePackageInput {
                plugin_dir: mod_dir,
                artifact_path: Some(primary),
                target_triple: Some(String::from("x86_64-unknown-linux-gnu")),
                registry_target_triple: None,
                extra_companions: vec![
                    CompanionSpec {
                        source_path: extra_a,
                        install_relpath: String::from("data"),
                    },
                    CompanionSpec {
                        source_path: extra_b,
                        install_relpath: String::from("data/sub.txt"),
                    },
                ],
            }],
            signing_key_bytes: keypair.signing_key_bytes,
            generated_at: Some(String::from("2026-01-01T00:00:00Z")),
            validate_wasm: false,
        });
        assert!(
            res_file_then_dir.is_err(),
            "expected 'data/sub.txt' conflicting with file 'data' to be rejected"
        );
    }

    #[test]
    fn validate_primary_filename_rejects_dots_and_invalid_chars() {
        assert!(validate_primary_filename("libads_test-1.0.so").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "bad name.so",
            "foo/bar.so",
            "bundle-index.json",
            "bundle-index.sig",
        ] {
            assert!(
                validate_primary_filename(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn resolves_relative_cargo_target_dir_against_workspace_root() {
        let ws = Path::new("/tmp/workspace");
        assert_eq!(
            resolve_cargo_target_dir_from(ws, None),
            PathBuf::from("/tmp/workspace/target")
        );
        assert_eq!(
            resolve_cargo_target_dir_from(ws, Some("")),
            PathBuf::from("/tmp/workspace/target")
        );
        assert_eq!(
            resolve_cargo_target_dir_from(ws, Some("custom-target")),
            PathBuf::from("/tmp/workspace/custom-target")
        );
        assert_eq!(
            resolve_cargo_target_dir_from(ws, Some("/abs/target")),
            PathBuf::from("/abs/target")
        );
    }

    #[test]
    fn libarchive_cache_dir_and_sha256_verification_work() {
        assert_eq!(
            default_libarchive_cache_dir_from(Some("/xdg/cache"), Some("/home/u"), None, false),
            Some(PathBuf::from(
                "/xdg/cache/angryscan-libarchive/libarchive-3.8.1"
            ))
        );
        assert_eq!(
            default_libarchive_cache_dir_from(None, Some("/home/u"), None, false),
            Some(PathBuf::from(
                "/home/u/.cache/angryscan-libarchive/libarchive-3.8.1"
            ))
        );
        assert_eq!(
            default_libarchive_cache_dir_from(None, None, Some("C:\\Local"), true),
            Some(PathBuf::from(
                "C:\\Local/angryscan-libarchive/libarchive-3.8.1"
            ))
        );

        let tmp = TempDir::new().expect("tempdir");
        let file = tmp.path().join("sample.bin");
        fs::write(&file, b"hello").expect("write");
        let expected = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(verify_file_sha256(&file, expected).is_ok());
        assert!(verify_file_sha256(&file, "0000").is_err());

        // Idempotent fetch returns immediately when CMakeLists.txt + libarchive/ already exist
        let cached = tmp.path().join("libarchive-3.8.1");
        fs::create_dir_all(cached.join("libarchive")).expect("mkdir");
        fs::write(cached.join("CMakeLists.txt"), b"# cached\n").expect("write");
        assert_eq!(fetch_libarchive(Some(&cached)).expect("idempotent"), cached);
    }

    #[test]
    fn fetch_libarchive_refuses_non_empty_unrelated_directory() {
        let tmp = TempDir::new().expect("tempdir");
        let unrelated = tmp.path().join("user-data");
        fs::create_dir_all(&unrelated).expect("mkdir");
        let sentinel = unrelated.join("important.txt");
        fs::write(&sentinel, b"do not delete").expect("write sentinel");

        let err = fetch_libarchive(Some(&unrelated))
            .expect_err("fetch_libarchive must refuse non-empty unrelated directory");
        assert!(
            err.contains("not empty"),
            "expected error mentioning non-empty directory, got: {err}"
        );
        assert_eq!(
            fs::read(&sentinel).expect("sentinel preserved"),
            b"do not delete"
        );
    }

    #[test]
    fn discover_workspace_plugins_finds_onnx_ner_analyzer_and_packages_companions() {
        let ws = workspace_root();
        let discovered = discover_workspace_plugins(&ws).expect("discover plugins");
        let expected_dir = ws.join("plugins/analyzers/ads-analyzer-onnx-ner");
        assert!(
            discovered.contains(&expected_dir),
            "expected discover_workspace_plugins to find '{}', got: {discovered:?}",
            expected_dir.display()
        );
        assert_eq!(
            resolve_plugin_dir(&ws, "ads-analyzer-onnx-ner").expect("resolve analyzer by id"),
            expected_dir
        );

        let tmp = TempDir::new().expect("tempdir");
        let fake_so = tmp.path().join("libads_analyzer_onnx_ner.so");
        let fake_ort = tmp.path().join("libonnxruntime.so");
        let fake_model = tmp.path().join("model.int8.onnx");
        let fake_tok = tmp.path().join("tokenizer.json");
        let fake_cfg = tmp.path().join("config.json");
        fs::write(&fake_so, b"ELF-ANALYZER").expect("write fake analyzer");
        fs::write(&fake_ort, b"ELF-ORT").expect("write fake ort");
        fs::write(&fake_model, b"ONNX-INT8").expect("write fake onnx");
        fs::write(&fake_tok, b"{}").expect("write fake tokenizer");
        fs::write(&fake_cfg, b"{}").expect("write fake config");

        let keypair = generate_keypair().expect("keygen");
        let bundle_path = tmp.path().join("ads-analyzer-onnx-ner.adsbundle");
        let report = build_and_sign_bundle(&BundleBuildOptions {
            workspace_root: ws,
            output_path: bundle_path.clone(),
            release: false,
            modules: vec![ModulePackageInput {
                plugin_dir: expected_dir,
                artifact_path: Some(fake_so),
                target_triple: Some(String::from("x86_64-unknown-linux-gnu")),
                registry_target_triple: None,
                extra_companions: vec![
                    CompanionSpec {
                        source_path: fake_ort,
                        install_relpath: String::from("libonnxruntime.so"),
                    },
                    CompanionSpec {
                        source_path: fake_model,
                        install_relpath: String::from("model.int8.onnx"),
                    },
                    CompanionSpec {
                        source_path: fake_tok,
                        install_relpath: String::from("tokenizer.json"),
                    },
                    CompanionSpec {
                        source_path: fake_cfg,
                        install_relpath: String::from("config.json"),
                    },
                ],
            }],
            signing_key_bytes: keypair.signing_key_bytes,
            generated_at: Some(String::from("2026-01-01T00:00:00Z")),
            validate_wasm: false,
        })
        .expect("build and sign analyzer bundle");

        assert_eq!(report.module_count, 1);
        assert_eq!(report.artifact_count, 9); // .so + manifest + schema + 2 locales + 4 companions

        let staging = tmp.path().join("verify");
        self_verify_bundle(&bundle_path, &report.verifying_key_bytes, &staging)
            .expect("verify analyzer bundle");

        let installed_dir = staging.join("modules/ads-analyzer-onnx-ner");
        for rel in [
            "libads_analyzer_onnx_ner.so",
            "manifest.toml",
            "config.schema.json",
            "locales/en.ftl",
            "locales/ru.ftl",
            "libonnxruntime.so",
            "model.int8.onnx",
            "tokenizer.json",
            "config.json",
            "bundle-index.json",
            "bundle-index.sig",
        ] {
            assert!(
                installed_dir.join(rel).is_file(),
                "missing installed file '{rel}'"
            );
        }
    }

    #[test]
    fn discover_workspace_plugins_finds_ocr_extractor_and_packages_companions() {
        let ws = workspace_root();
        let discovered = discover_workspace_plugins(&ws).expect("discover plugins");
        let expected_dir = ws.join("plugins/extractors/ads-extractor-ocr");
        assert!(
            discovered.contains(&expected_dir),
            "expected discover_workspace_plugins to find '{}', got: {discovered:?}",
            expected_dir.display()
        );
        assert_eq!(
            resolve_plugin_dir(&ws, "ads-extractor-ocr").expect("resolve ocr extractor by id"),
            expected_dir
        );

        let tmp = TempDir::new().expect("tempdir");
        let fake_so = tmp.path().join("libads_extractor_ocr.so");
        let fake_ort = tmp.path().join("libonnxruntime.so");
        let fake_pdfium = tmp.path().join("libpdfium.so");
        let fake_det = tmp.path().join("det.onnx");
        let fake_rec = tmp.path().join("rec.onnx");
        let fake_dict = tmp.path().join("rec_dict.txt");
        let fake_cls = tmp.path().join("cls.onnx");
        fs::write(&fake_so, b"ELF-OCR-EXTRACTOR").expect("write fake ocr extractor");
        fs::write(&fake_ort, b"ELF-ORT").expect("write fake ort");
        fs::write(&fake_pdfium, b"ELF-PDFIUM").expect("write fake pdfium");
        fs::write(&fake_det, b"ONNX-DET").expect("write fake det");
        fs::write(&fake_rec, b"ONNX-REC").expect("write fake rec");
        fs::write(&fake_dict, b"a\nb\n").expect("write fake dict");
        fs::write(&fake_cls, b"ONNX-CLS").expect("write fake cls");

        let keypair = generate_keypair().expect("keygen");
        let bundle_path = tmp.path().join("ads-extractor-ocr.adsbundle");
        let report = build_and_sign_bundle(&BundleBuildOptions {
            workspace_root: ws,
            output_path: bundle_path.clone(),
            release: false,
            modules: vec![ModulePackageInput {
                plugin_dir: expected_dir,
                artifact_path: Some(fake_so),
                target_triple: Some(String::from("x86_64-unknown-linux-gnu")),
                registry_target_triple: None,
                extra_companions: vec![
                    CompanionSpec {
                        source_path: fake_ort,
                        install_relpath: String::from("libonnxruntime.so"),
                    },
                    CompanionSpec {
                        source_path: fake_pdfium,
                        install_relpath: String::from("libpdfium.so"),
                    },
                    CompanionSpec {
                        source_path: fake_det,
                        install_relpath: String::from("det.onnx"),
                    },
                    CompanionSpec {
                        source_path: fake_rec,
                        install_relpath: String::from("rec.onnx"),
                    },
                    CompanionSpec {
                        source_path: fake_dict,
                        install_relpath: String::from("rec_dict.txt"),
                    },
                    CompanionSpec {
                        source_path: fake_cls,
                        install_relpath: String::from("cls.onnx"),
                    },
                ],
            }],
            signing_key_bytes: keypair.signing_key_bytes,
            generated_at: Some(String::from("2026-01-01T00:00:00Z")),
            validate_wasm: false,
        })
        .expect("build and sign ocr extractor bundle");

        assert_eq!(report.module_count, 1);
        assert_eq!(report.artifact_count, 11); // .so + manifest + schema + 2 locales + 6 companions

        let staging = tmp.path().join("verify");
        self_verify_bundle(&bundle_path, &report.verifying_key_bytes, &staging)
            .expect("verify ocr extractor bundle");

        let installed_dir = staging.join("modules/ads-extractor-ocr");
        for rel in [
            "libads_extractor_ocr.so",
            "manifest.toml",
            "config.schema.json",
            "locales/en.ftl",
            "locales/ru.ftl",
            "libonnxruntime.so",
            "libpdfium.so",
            "det.onnx",
            "rec.onnx",
            "rec_dict.txt",
            "cls.onnx",
            "bundle-index.json",
            "bundle-index.sig",
        ] {
            assert!(
                installed_dir.join(rel).is_file(),
                "missing installed file '{rel}'"
            );
        }
    }

    #[test]
    fn registry_target_triple_overrides_index_target_triple() {
        let tmp = TempDir::new().expect("tempdir");
        let mod_dir = tmp.path().join("mod");
        write_synthetic_plugin_dir(&mod_dir);

        let primary = tmp.path().join("ads_extractor_test_mod.dll");
        fs::write(&primary, b"PE-FAKE-DLL").expect("write primary");

        let keypair = generate_keypair().expect("keygen");
        let bundle_path = tmp.path().join("override-target.adsbundle");
        let report = build_and_sign_bundle(&BundleBuildOptions {
            workspace_root: tmp.path().to_path_buf(),
            output_path: bundle_path.clone(),
            release: false,
            modules: vec![ModulePackageInput {
                plugin_dir: mod_dir,
                artifact_path: Some(primary),
                target_triple: Some(String::from("x86_64-pc-windows-gnullvm")),
                registry_target_triple: Some(String::from("x86_64-pc-windows-msvc")),
                extra_companions: Vec::new(),
            }],
            signing_key_bytes: keypair.signing_key_bytes,
            generated_at: Some(String::from("2026-01-01T00:00:00Z")),
            validate_wasm: false,
        })
        .expect("build bundle with registry_target_triple");

        let mut trust_store = RegistryTrustStore::empty();
        trust_store
            .add_official_pubkey(&report.verifying_key_bytes)
            .expect("trust key");
        let verified = verify_adsbundle_file_streaming(
            &bundle_path,
            tmp.path().join("flat"),
            &trust_store,
            &BundleStreamLimits::default(),
        )
        .expect("verify bundle");
        assert_eq!(verified.index.modules.len(), 1);
        assert_eq!(
            verified.index.modules[0].target_triple,
            "x86_64-pc-windows-msvc"
        );

        let err = build_and_sign_bundle(&BundleBuildOptions {
            workspace_root: tmp.path().to_path_buf(),
            output_path: tmp.path().join("empty-target.adsbundle"),
            release: false,
            modules: vec![ModulePackageInput {
                plugin_dir: tmp.path().join("mod"),
                artifact_path: Some(tmp.path().join("ads_extractor_test_mod.dll")),
                target_triple: Some(String::from("x86_64-pc-windows-gnullvm")),
                registry_target_triple: Some(String::from("   ")),
                extra_companions: Vec::new(),
            }],
            signing_key_bytes: keypair.signing_key_bytes,
            generated_at: Some(String::from("2026-01-01T00:00:00Z")),
            validate_wasm: false,
        })
        .expect_err("empty registry_target_triple must be rejected");
        assert!(
            err.contains("registry_target_triple"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn vectorscan_cache_dir_sha256_size_and_idempotency_work() {
        assert_eq!(
            default_vectorscan_cache_dir_from(Some("/xdg/cache"), Some("/home/u"), None, false),
            Some(PathBuf::from(
                "/xdg/cache/angryscan-vectorscan/vectorscan-5.4.14"
            ))
        );
        assert_eq!(
            default_vectorscan_cache_dir_from(None, Some("/home/u"), None, false),
            Some(PathBuf::from(
                "/home/u/.cache/angryscan-vectorscan/vectorscan-5.4.14"
            ))
        );
        assert_eq!(
            default_vectorscan_cache_dir_from(None, None, Some("C:\\Local"), true),
            Some(PathBuf::from(
                "C:\\Local/angryscan-vectorscan/vectorscan-5.4.14"
            ))
        );

        let tmp = TempDir::new().expect("tempdir");
        let file = tmp.path().join("sample.tar.gz");
        fs::write(&file, b"hello").expect("write");
        let expected_sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(verify_file_size_and_sha256(&file, 5, expected_sha).is_ok());
        assert!(
            verify_file_size_and_sha256(&file, 6, expected_sha)
                .expect_err("wrong size must fail")
                .contains("byte size mismatch")
        );
        assert!(
            verify_file_size_and_sha256(&file, 5, "0000")
                .expect_err("wrong sha must fail")
                .contains("SHA-256 mismatch")
        );

        // Idempotent fetch returns immediately when CMakeLists.txt + src/hs.h already exist.
        let cached = tmp.path().join("vectorscan-5.4.14");
        fs::create_dir_all(cached.join("src")).expect("mkdir");
        fs::write(cached.join("CMakeLists.txt"), b"# cached\n").expect("write");
        fs::write(cached.join("src/hs.h"), b"/* hs.h */\n").expect("write");
        assert_eq!(fetch_vectorscan(Some(&cached)).expect("idempotent"), cached);

        // Tampered cached tarball next to target_dir must fail verification without network.
        let fresh_parent = tmp.path().join("fresh");
        fs::create_dir_all(&fresh_parent).expect("mkdir");
        fs::write(
            fresh_parent.join(format!("vectorscan-{VECTORSCAN_VERSION}.tar.gz")),
            b"corrupt",
        )
        .expect("write corrupt tarball");
        let err = fetch_vectorscan(Some(&fresh_parent.join("vectorscan-5.4.14")))
            .expect_err("corrupt cached tarball must fail");
        assert!(err.contains("byte size mismatch"), "unexpected err: {err}");

        // Refuses non-empty unrelated directory.
        let unrelated = tmp.path().join("unrelated");
        fs::create_dir_all(&unrelated).expect("mkdir");
        fs::write(unrelated.join("keep.txt"), b"keep").expect("write");
        let err =
            fetch_vectorscan(Some(&unrelated)).expect_err("non-empty unrelated dir must fail");
        assert!(err.contains("not empty"), "unexpected err: {err}");
    }

    #[test]
    fn extract_tar_gz_safely_unpacks_nested_tree_and_skips_pax_global_header() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let tmp = TempDir::new().expect("tempdir");
        let tarball = tmp.path().join("tree.tar.gz");
        {
            let file = File::create(&tarball).expect("create tarball");
            let enc = GzEncoder::new(file, Compression::fast());
            let mut builder = tar::Builder::new(enc);

            // Simulate GitHub `git archive` pax_global_header entry.
            let pax_payload = b"52 comment=deadbeef0123456789abcdef0123456789abcdef01\n";
            let mut pax_header = tar::Header::new_gnu();
            pax_header.set_entry_type(tar::EntryType::XGlobalHeader);
            pax_header.set_mode(0o644);
            pax_header.set_size(pax_payload.len() as u64);
            pax_header.set_cksum();
            builder
                .append_data(&mut pax_header, "pax_global_header", &pax_payload[..])
                .expect("append pax global header");

            let mut dir_header = tar::Header::new_gnu();
            dir_header.set_entry_type(tar::EntryType::Directory);
            dir_header.set_mode(0o755);
            dir_header.set_size(0);
            dir_header.set_cksum();
            builder
                .append_data(&mut dir_header, "pkg-1.0/src/", std::io::empty())
                .expect("append dir");

            let payload = b"/* hs.h */\n";
            let mut file_header = tar::Header::new_gnu();
            file_header.set_entry_type(tar::EntryType::Regular);
            file_header.set_mode(0o644);
            file_header.set_size(payload.len() as u64);
            file_header.set_cksum();
            builder
                .append_data(&mut file_header, "pkg-1.0/src/hs.h", &payload[..])
                .expect("append file");

            let enc = builder.into_inner().expect("finish tar");
            enc.finish().expect("finish gzip");
        }

        let extract_root = tmp.path().join("extract");
        fs::create_dir_all(&extract_root).expect("mkdir extract");
        extract_tar_gz_safely(&tarball, &extract_root).expect("extract tar.gz");

        let extracted_file = extract_root.join("pkg-1.0/src/hs.h");
        assert!(extracted_file.is_file(), "expected extracted file");
        assert_eq!(fs::read(&extracted_file).expect("read"), b"/* hs.h */\n");
        assert!(
            !extract_root.join("pax_global_header").exists(),
            "PAX global header must not be materialized on disk"
        );
    }

    #[test]
    fn extract_tar_gz_safely_rejects_path_traversal_and_absolute_entries() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        for (label, raw_name) in [
            ("parent_dir", b"../escape.txt".as_slice()),
            ("absolute_path", b"/escape.txt".as_slice()),
            ("windows_drive", b"C:escape.txt".as_slice()),
        ] {
            let tmp = TempDir::new().expect("tempdir");
            let tarball = tmp.path().join(format!("{label}.tar.gz"));
            {
                let file = File::create(&tarball).expect("create tarball");
                let enc = GzEncoder::new(file, Compression::fast());
                let mut builder = tar::Builder::new(enc);

                let payload = b"evil";
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(0o644);
                header.set_size(payload.len() as u64);
                header.as_gnu_mut().expect("gnu").name[..raw_name.len()].copy_from_slice(raw_name);
                header.set_cksum();
                builder
                    .append(&header, &payload[..])
                    .expect("append malicious entry");

                let enc = builder.into_inner().expect("finish tar");
                enc.finish().expect("finish gzip");
            }

            let extract_root = tmp.path().join("extract");
            fs::create_dir_all(&extract_root).expect("mkdir extract");
            let err = extract_tar_gz_safely(&tarball, &extract_root)
                .expect_err(&format!("{label} must be rejected"));
            assert!(
                err.contains("traversal") || err.contains("unsafe"),
                "unexpected error for {label}: {err}"
            );
            assert!(
                !tmp.path().join("escape.txt").exists(),
                "file must not be created outside extract_root for {label}"
            );
        }
    }
}
