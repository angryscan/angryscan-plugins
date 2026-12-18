//! `MODEL_PROVENANCE.toml` validation, holdout anti-leakage check, and NER model artifact fetcher.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{download_url_to_file, sha256_and_size, user_cache_base_dir};

/// Hardcoded maximum ONNX model file size on disk (100 MiB).
pub const MAX_MODEL_DISK_BYTES: u64 = 104_857_600;

/// Strict commercial license allowlist permitted for model weights and training datasets.
pub const COMMERCIAL_ALLOWED_LICENSES: &[&str] = &[
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "CC-BY-4.0",
    "CC-BY-2.5",
    "CC0-1.0",
    "AFL-3.0",
];

const REQUIRED_ARTIFACTS: &[&str] = &[
    "model.int8.onnx",
    "tokenizer.json",
    "config.json",
    "train_doc_ids.json",
];

/// Dataset entry recorded in `MODEL_PROVENANCE.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProvenanceDataset {
    /// Dataset identifier.
    pub id: String,
    /// SPDX license identifier.
    pub license: String,
    /// Split name (e.g. `"train"`).
    pub split: String,
    /// Number of training documents.
    pub docs: u64,
    /// Whether holdout overlap was verified.
    pub holdout_overlap_checked: bool,
    /// Number of overlapping holdout documents (must be `0`).
    pub holdout_overlap_count: u64,
    /// Optional attribution notice.
    #[serde(default)]
    pub attribution: Option<String>,
}

/// Artifact entry recorded in `MODEL_PROVENANCE.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProvenanceArtifact {
    /// Relative filename (no directories or traversal).
    pub filename: String,
    /// Exact expected size in bytes.
    pub size_bytes: u64,
    /// Exact expected lowercase SHA-256 hex digest.
    pub sha256: String,
}

/// Parsed `MODEL_PROVENANCE.toml` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ModelProvenance {
    /// Schema version (must be `1`).
    pub schema_version: u32,
    /// Unique model identifier.
    pub model_id: String,
    /// Base pre-trained model identifier.
    pub base_model: String,
    /// SPDX license of the base model.
    pub base_model_license: String,
    /// SPDX license of the exported model.
    pub model_license: String,
    /// Architecture identifier.
    pub architecture: String,
    /// Maximum allowed ONNX model size on disk in bytes (`<= 100 MiB`).
    pub max_disk_bytes: u64,
    /// Declared license allowlist (must be a subset of [`COMMERCIAL_ALLOWED_LICENSES`]).
    pub allowed_licenses: Vec<String>,
    /// Optional download base URL for future release hosting.
    #[serde(default)]
    pub download_url: String,
    /// Training datasets with licenses and holdout overlap metadata.
    pub datasets: Vec<ProvenanceDataset>,
    /// Verified model artifact files.
    pub artifacts: Vec<ProvenanceArtifact>,
}

/// Options for [`fetch_ner_model`].
#[derive(Debug, Clone)]
pub struct FetchNerModelOptions {
    /// Path to `MODEL_PROVENANCE.toml`.
    pub provenance_path: PathBuf,
    /// Optional explicit local directory containing the model artifacts.
    pub local_dir: Option<PathBuf>,
    /// Optional destination directory to copy verified artifacts into.
    pub out_dir: Option<PathBuf>,
    /// Optional path to `angryscan-benchmarks` root for holdout overlap verification.
    pub benchmarks_dir: Option<PathBuf>,
    /// Workspace root (`angryscan-plugins`) used for auto-detecting `../angryscan-benchmarks`.
    pub workspace_root: PathBuf,
}

/// Result returned by [`fetch_ner_model`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchNerModelReport {
    /// Verified model identifier.
    pub model_id: String,
    /// Directory containing the verified model artifacts.
    pub model_dir: PathBuf,
    /// Number of verified artifact files.
    pub verified_artifacts: usize,
    /// Number of holdout JSONL documents checked for zero overlap (`0` if benchmarks unavailable).
    pub holdout_docs_checked: usize,
}

fn validate_safe_single_filename(label: &str, name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0', ':']) {
        return Err(format!("unsafe {label} '{name}'"));
    }
    Ok(())
}

fn validate_sha256_hex(filename: &str, sha256: &str) -> Result<(), String> {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid SHA-256 hex digest '{sha256}' for artifact '{filename}'"
        ));
    }
    Ok(())
}

fn check_license_allowed(
    subject: &str,
    license: &str,
    declared_allowlist: &BTreeSet<&str>,
) -> Result<(), String> {
    if !COMMERCIAL_ALLOWED_LICENSES.contains(&license) || !declared_allowlist.contains(license) {
        return Err(format!(
            "disallowed license '{license}' for {subject}; commercial allowlist: {}",
            COMMERCIAL_ALLOWED_LICENSES.join(", ")
        ));
    }
    Ok(())
}

/// Parses and validates `MODEL_PROVENANCE.toml` contents (licenses, size ceiling, holdout metadata).
pub fn parse_and_validate_provenance(toml_str: &str) -> Result<ModelProvenance, String> {
    let prov: ModelProvenance = toml::from_str(toml_str)
        .map_err(|err| format!("failed to parse MODEL_PROVENANCE.toml: {err}"))?;

    if prov.schema_version != 1 {
        return Err(format!(
            "unsupported MODEL_PROVENANCE.toml schema_version {} (expected 1)",
            prov.schema_version
        ));
    }
    validate_safe_single_filename("model_id", &prov.model_id)?;
    if prov.base_model.trim().is_empty() || prov.architecture.trim().is_empty() {
        return Err(String::from(
            "MODEL_PROVENANCE.toml base_model and architecture must not be empty",
        ));
    }
    if prov.max_disk_bytes == 0 || prov.max_disk_bytes > MAX_MODEL_DISK_BYTES {
        return Err(format!(
            "max_disk_bytes ({}) must be in 1..={MAX_MODEL_DISK_BYTES}",
            prov.max_disk_bytes
        ));
    }
    if prov.allowed_licenses.is_empty() {
        return Err(String::from(
            "MODEL_PROVENANCE.toml allowed_licenses must not be empty",
        ));
    }

    let mut declared_allowlist = BTreeSet::new();
    for lic in &prov.allowed_licenses {
        if !COMMERCIAL_ALLOWED_LICENSES.contains(&lic.as_str()) {
            return Err(format!(
                "disallowed license '{lic}' in allowed_licenses; commercial allowlist: {}",
                COMMERCIAL_ALLOWED_LICENSES.join(", ")
            ));
        }
        declared_allowlist.insert(lic.as_str());
    }

    check_license_allowed("base_model", &prov.base_model_license, &declared_allowlist)?;
    check_license_allowed("model", &prov.model_license, &declared_allowlist)?;

    if prov.datasets.is_empty() {
        return Err(String::from(
            "MODEL_PROVENANCE.toml must declare at least one training dataset",
        ));
    }
    for ds in &prov.datasets {
        if ds.id.trim().is_empty() {
            return Err(String::from("dataset id must not be empty"));
        }
        check_license_allowed(
            &format!("dataset '{}'", ds.id),
            &ds.license,
            &declared_allowlist,
        )?;
        if !ds.holdout_overlap_checked {
            return Err(format!(
                "dataset '{}' has holdout_overlap_checked = false",
                ds.id
            ));
        }
        if ds.holdout_overlap_count != 0 {
            return Err(format!(
                "dataset '{}' declares non-zero holdout_overlap_count ({})",
                ds.id, ds.holdout_overlap_count
            ));
        }
    }

    let mut seen_artifacts = BTreeSet::new();
    for art in &prov.artifacts {
        validate_safe_single_filename("artifact filename", &art.filename)?;
        validate_sha256_hex(&art.filename, &art.sha256)?;
        if art.size_bytes == 0 {
            return Err(format!(
                "artifact '{}' must have non-zero size_bytes",
                art.filename
            ));
        }
        if !seen_artifacts.insert(art.filename.as_str()) {
            return Err(format!("duplicate artifact '{}'", art.filename));
        }
        if art.filename == "model.int8.onnx" && art.size_bytes > prov.max_disk_bytes {
            return Err(format!(
                "artifact 'model.int8.onnx' size ({} bytes) exceeds max_disk_bytes ({} bytes)",
                art.size_bytes, prov.max_disk_bytes
            ));
        }
    }

    for required in REQUIRED_ARTIFACTS {
        if !seen_artifacts.contains(required) {
            return Err(format!(
                "MODEL_PROVENANCE.toml is missing required artifact '{required}'"
            ));
        }
    }

    Ok(prov)
}

/// Reads and validates a `MODEL_PROVENANCE.toml` file from disk.
pub fn read_and_validate_provenance(path: &Path) -> Result<ModelProvenance, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    parse_and_validate_provenance(&raw)
}

/// Resolves the default user cache directory for NER model `<model_id>`.
pub fn default_ner_model_cache_dir(model_id: &str) -> Result<PathBuf, String> {
    Ok(user_cache_base_dir()?
        .join("angryscan-ner-model")
        .join(model_id))
}

#[derive(Debug, Deserialize)]
struct EvalJsonlRecord {
    doc_id: String,
    split: String,
    #[serde(default)]
    source_id: Option<String>,
}

/// Checks `train_doc_ids.json` against all `split == "holdout"` entries in `eval_jsonl_path`.
/// Returns the number of holdout records checked, or an error on any overlap.
pub fn verify_train_ids_against_holdout_jsonl(
    train_doc_ids_path: &Path,
    eval_jsonl_path: &Path,
    default_source_prefix: &str,
) -> Result<usize, String> {
    let raw_ids = fs::read_to_string(train_doc_ids_path).map_err(|err| {
        format!(
            "failed to read train_doc_ids file '{}': {err}",
            train_doc_ids_path.display()
        )
    })?;
    let train_ids_vec: Vec<String> = serde_json::from_str(&raw_ids).map_err(|err| {
        format!(
            "failed to parse '{}' as JSON string array: {err}",
            train_doc_ids_path.display()
        )
    })?;
    let train_set: BTreeSet<String> = train_ids_vec.into_iter().collect();

    let eval_file = File::open(eval_jsonl_path).map_err(|err| {
        format!(
            "failed to open eval JSONL '{}': {err}",
            eval_jsonl_path.display()
        )
    })?;
    let reader = BufReader::new(eval_file);
    let mut holdout_checked = 0usize;

    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|err| {
            format!(
                "failed reading line {} of '{}': {err}",
                line_idx + 1,
                eval_jsonl_path.display()
            )
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: EvalJsonlRecord = serde_json::from_str(trimmed).map_err(|err| {
            format!(
                "failed parsing JSON on line {} of '{}': {err}",
                line_idx + 1,
                eval_jsonl_path.display()
            )
        })?;
        if rec.split != "holdout" {
            continue;
        }
        holdout_checked += 1;
        let prefix = rec
            .source_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(default_source_prefix);
        let prefixed_id = format!("{prefix}:{}", rec.doc_id);
        if train_set.contains(&rec.doc_id) || train_set.contains(&prefixed_id) {
            return Err(format!(
                "holdout leakage detected in '{}': holdout doc_id '{}' ({prefixed_id}) is present in '{}'",
                eval_jsonl_path.display(),
                rec.doc_id,
                train_doc_ids_path.display()
            ));
        }
    }

    Ok(holdout_checked)
}

fn verify_artifact_file(
    path: &Path,
    artifact: &ProvenanceArtifact,
    max_disk_bytes: u64,
) -> Result<(), String> {
    if !path.is_file() {
        return Err(format!("missing NER model artifact '{}'", path.display()));
    }
    let (actual_sha, actual_size) = sha256_and_size(path)?;
    if artifact.filename == "model.int8.onnx" && actual_size > max_disk_bytes {
        return Err(format!(
            "artifact '{}' size ({actual_size} bytes) exceeds max_disk_bytes ({max_disk_bytes} bytes)",
            path.display()
        ));
    }
    if actual_size != artifact.size_bytes {
        return Err(format!(
            "size mismatch for '{}': expected {} bytes, got {actual_size}",
            path.display(),
            artifact.size_bytes
        ));
    }
    if !actual_sha.eq_ignore_ascii_case(&artifact.sha256) {
        return Err(format!(
            "SHA-256 mismatch for '{}': expected {}, got {actual_sha}",
            path.display(),
            artifact.sha256
        ));
    }
    Ok(())
}

fn verify_artifact_on_disk(
    dir: &Path,
    artifact: &ProvenanceArtifact,
    max_disk_bytes: u64,
) -> Result<PathBuf, String> {
    let path = dir.join(&artifact.filename);
    verify_artifact_file(&path, artifact, max_disk_bytes)?;
    Ok(path)
}

fn all_artifacts_valid(dir: &Path, provenance: &ModelProvenance) -> bool {
    dir.is_dir()
        && provenance
            .artifacts
            .iter()
            .all(|art| verify_artifact_on_disk(dir, art, provenance.max_disk_bytes).is_ok())
}

fn copy_artifact_verified_atomic(
    src_path: &Path,
    dest_dir: &Path,
    artifact: &ProvenanceArtifact,
    max_disk_bytes: u64,
) -> Result<(), String> {
    let mut tmp = tempfile::Builder::new()
        .prefix(".ner-artifact-")
        .tempfile_in(dest_dir)
        .map_err(|err| {
            format!(
                "failed to create temp file in '{}': {err}",
                dest_dir.display()
            )
        })?;
    let mut src = File::open(src_path)
        .map_err(|err| format!("failed to open '{}': {err}", src_path.display()))?;
    std::io::copy(&mut src, tmp.as_file_mut()).map_err(|err| {
        format!(
            "failed to copy '{}' into temp file in '{}': {err}",
            src_path.display(),
            dest_dir.display()
        )
    })?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| format!("failed to flush temp artifact: {err}"))?;
    verify_artifact_file(tmp.path(), artifact, max_disk_bytes)?;

    let target_path = dest_dir.join(&artifact.filename);
    tmp.persist(&target_path).map_err(|err| {
        format!(
            "failed to persist '{}' to '{}': {}",
            err.file.path().display(),
            target_path.display(),
            err.error
        )
    })?;
    Ok(())
}

/// Validates `MODEL_PROVENANCE.toml`, verifies SHA-256 and sizes of all artifacts, checks
/// holdout overlap when benchmarks are available, and optionally copies artifacts to `out_dir`.
pub fn fetch_ner_model(opts: &FetchNerModelOptions) -> Result<FetchNerModelReport, String> {
    let provenance = read_and_validate_provenance(&opts.provenance_path)?;

    let env_dir = std::env::var("ADS_NER_MODEL_DIR")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let default_cache_dir = default_ner_model_cache_dir(&provenance.model_id).ok();

    let source_dir = if let Some(dir) = &opts.local_dir {
        dir.clone()
    } else if let Some(dir) = env_dir {
        dir
    } else if let Some(dir) = default_cache_dir {
        if all_artifacts_valid(&dir, &provenance) || provenance.download_url.trim().is_empty() {
            dir
        } else {
            let download_dest = opts.out_dir.clone().unwrap_or(dir);
            download_provenance_artifacts(&provenance, &download_dest)?;
            download_dest
        }
    } else if !provenance.download_url.trim().is_empty() {
        let download_dest = opts.out_dir.clone().ok_or_else(|| {
            String::from("specify `--out-dir` or `--local-dir` when no cache dir is available")
        })?;
        download_provenance_artifacts(&provenance, &download_dest)?;
        download_dest
    } else {
        return Err(String::from(
            "could not locate NER model artifacts; pass `--local-dir` or set ADS_NER_MODEL_DIR",
        ));
    };

    if !source_dir.is_dir() {
        return Err(format!(
            "NER model source directory '{}' does not exist",
            source_dir.display()
        ));
    }

    for artifact in &provenance.artifacts {
        verify_artifact_on_disk(&source_dir, artifact, provenance.max_disk_bytes)?;
    }

    // Validate holdout anti-leakage strictly BEFORE copying any artifacts to `out_dir`.
    let source_train_ids = source_dir.join("train_doc_ids.json");
    let holdout_docs_checked = check_benchmarks_holdout(
        &source_train_ids,
        opts.benchmarks_dir.as_deref(),
        &opts.workspace_root,
    )?;

    let final_dir = match &opts.out_dir {
        Some(dest) => {
            fs::create_dir_all(dest)
                .map_err(|err| format!("failed to create '{}': {err}", dest.display()))?;
            let canonical_source = fs::canonicalize(&source_dir).map_err(|err| {
                format!("failed to canonicalize '{}': {err}", source_dir.display())
            })?;
            let canonical_dest = fs::canonicalize(dest)
                .map_err(|err| format!("failed to canonicalize '{}': {err}", dest.display()))?;
            if canonical_dest != canonical_source {
                for artifact in &provenance.artifacts {
                    let src_path = source_dir.join(&artifact.filename);
                    copy_artifact_verified_atomic(
                        &src_path,
                        dest,
                        artifact,
                        provenance.max_disk_bytes,
                    )?;
                }
            }
            dest.clone()
        }
        None => source_dir,
    };

    Ok(FetchNerModelReport {
        model_id: provenance.model_id,
        model_dir: final_dir,
        verified_artifacts: provenance.artifacts.len(),
        holdout_docs_checked,
    })
}

fn download_provenance_artifacts(
    provenance: &ModelProvenance,
    dest_dir: &Path,
) -> Result<(), String> {
    let base = provenance.download_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(String::from(
            "MODEL_PROVENANCE.toml has empty download_url; provide `--local-dir` or populate local cache",
        ));
    }
    fs::create_dir_all(dest_dir)
        .map_err(|err| format!("failed to create '{}': {err}", dest_dir.display()))?;
    for artifact in &provenance.artifacts {
        let dest = dest_dir.join(&artifact.filename);
        if dest.is_file()
            && verify_artifact_on_disk(dest_dir, artifact, provenance.max_disk_bytes).is_ok()
        {
            continue;
        }
        let url = format!("{base}/{}", artifact.filename);
        let staging = tempfile::Builder::new()
            .prefix(".ner-download-")
            .tempfile_in(dest_dir)
            .map_err(|err| {
                format!(
                    "failed to create download temp file in '{}': {err}",
                    dest_dir.display()
                )
            })?;
        download_url_to_file(&url, staging.path())?;
        verify_artifact_file(staging.path(), artifact, provenance.max_disk_bytes)?;
        staging.persist(&dest).map_err(|err| {
            format!(
                "failed to persist '{}' to '{}': {}",
                err.file.path().display(),
                dest.display(),
                err.error
            )
        })?;
    }
    Ok(())
}

fn check_benchmarks_holdout(
    train_doc_ids_path: &Path,
    explicit_benchmarks_dir: Option<&Path>,
    workspace_root: &Path,
) -> Result<usize, String> {
    let eval_specs = [("nerel_eval.jsonl", "nerel"), ("tab_eval.jsonl", "tab")];

    if let Some(benchmarks_dir) = explicit_benchmarks_dir {
        let norm_dir = benchmarks_dir.join(".cache").join("tier_a_norm");
        let mut total_checked = 0usize;
        for (filename, prefix) in eval_specs {
            let path = norm_dir.join(filename);
            if !path.is_file() {
                return Err(format!(
                    "expected holdout eval file '{}' under --benchmarks-dir '{}'",
                    path.display(),
                    benchmarks_dir.display()
                ));
            }
            total_checked +=
                verify_train_ids_against_holdout_jsonl(train_doc_ids_path, &path, prefix)?;
        }
        return Ok(total_checked);
    }

    let Some(auto_norm_dir) = workspace_root.parent().map(|p| {
        p.join("angryscan-benchmarks")
            .join(".cache")
            .join("tier_a_norm")
    }) else {
        return Ok(0);
    };
    if !auto_norm_dir.is_dir() {
        return Ok(0);
    }

    let mut total_checked = 0usize;
    for (filename, prefix) in eval_specs {
        let path = auto_norm_dir.join(filename);
        if path.is_file() {
            total_checked +=
                verify_train_ids_against_holdout_jsonl(train_doc_ids_path, &path, prefix)?;
        }
    }
    Ok(total_checked)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives under workspace root")
            .to_path_buf()
    }

    fn real_provenance_path() -> PathBuf {
        workspace_root().join("plugins/analyzers/ads-analyzer-onnx-ner/MODEL_PROVENANCE.toml")
    }

    #[test]
    fn real_model_provenance_toml_passes_validation() {
        let provenance = read_and_validate_provenance(&real_provenance_path())
            .expect("real MODEL_PROVENANCE.toml must be valid");
        assert_eq!(provenance.model_id, "rubert-tiny2-ner-int8-v1");
        assert_eq!(provenance.datasets.len(), 3);
        assert_eq!(provenance.artifacts.len(), 4);
    }

    #[test]
    fn provenance_rejects_disallowed_licenses() {
        let real = fs::read_to_string(real_provenance_path()).expect("read real provenance");
        for bad_license in ["CC-BY-NC-SA-4.0", "CC-BY-SA-4.0", "GPL-3.0", "other"] {
            let mutated = real.replacen(
                "license = \"CC-BY-2.5\"",
                &format!("license = \"{bad_license}\""),
                1,
            );
            let err = parse_and_validate_provenance(&mutated)
                .expect_err(&format!("expected license '{bad_license}' to be rejected"));
            assert!(
                err.contains(bad_license) || err.contains("license"),
                "unexpected error for {bad_license}: {err}"
            );
        }
    }

    #[test]
    fn provenance_rejects_model_exceeding_100_mib() {
        let real = fs::read_to_string(real_provenance_path()).expect("read real provenance");
        let mutated = real.replacen("size_bytes = 29269168", "size_bytes = 104857601", 1);
        let err = parse_and_validate_provenance(&mutated)
            .expect_err("expected > 100 MiB model to be rejected");
        assert!(
            err.contains("104857600") || err.contains("size") || err.contains("max_disk_bytes"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn fetch_ner_model_rejects_corrupted_sha256() {
        let tmp = TempDir::new().expect("tempdir");
        let model_dir = tmp.path().join("model");
        fs::create_dir_all(&model_dir).expect("mkdir");

        let files = [
            ("model.int8.onnx", b"fake-onnx".as_slice()),
            ("tokenizer.json", b"{}".as_slice()),
            ("config.json", b"{}".as_slice()),
            ("train_doc_ids.json", b"[\"nerel:001\"]".as_slice()),
        ];
        for (name, bytes) in files {
            fs::write(model_dir.join(name), bytes).expect("write artifact");
        }

        let prov_path = tmp.path().join("MODEL_PROVENANCE.toml");
        let prov_toml = r#"schema_version = 1
model_id = "test-model"
base_model = "cointegrated/rubert-tiny2"
base_model_license = "MIT"
model_license = "MIT"
architecture = "bert-wordpiece-int8"
max_disk_bytes = 104857600
allowed_licenses = ["Apache-2.0", "MIT"]
download_url = ""

[[datasets]]
id = "tab-train"
license = "MIT"
split = "train"
docs = 1
holdout_overlap_checked = true
holdout_overlap_count = 0

[[artifacts]]
filename = "model.int8.onnx"
size_bytes = 9
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"

[[artifacts]]
filename = "tokenizer.json"
size_bytes = 2
sha256 = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

[[artifacts]]
filename = "config.json"
size_bytes = 2
sha256 = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

[[artifacts]]
filename = "train_doc_ids.json"
size_bytes = 13
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
"#;
        fs::write(&prov_path, prov_toml).expect("write provenance");

        let err = fetch_ner_model(&FetchNerModelOptions {
            provenance_path: prov_path,
            local_dir: Some(model_dir),
            out_dir: None,
            benchmarks_dir: None,
            workspace_root: tmp.path().to_path_buf(),
        })
        .expect_err("must reject bad SHA-256");
        assert!(err.contains("SHA-256"), "unexpected error: {err}");
    }

    #[test]
    fn holdout_overlap_check_passes_on_zero_and_fails_on_single_match() {
        let tmp = TempDir::new().expect("tempdir");
        let train_ids = tmp.path().join("train_doc_ids.json");
        fs::write(&train_ids, r#"["nerel:doc_1", "tab:001-100"]"#).expect("write train ids");

        let clean_jsonl = tmp.path().join("nerel_clean.jsonl");
        fs::write(
            &clean_jsonl,
            concat!(
                r#"{"doc_id":"doc_1","source_id":"nerel","split":"dev"}"#,
                "\n",
                r#"{"doc_id":"doc_2","source_id":"nerel","split":"holdout"}"#,
                "\n",
                r#"{"doc_id":"doc_3","source_id":"nerel","split":"holdout"}"#,
                "\n",
            ),
        )
        .expect("write clean jsonl");
        let checked = verify_train_ids_against_holdout_jsonl(&train_ids, &clean_jsonl, "nerel")
            .expect("zero holdout overlap must pass");
        assert_eq!(checked, 2);

        let leaked_jsonl = tmp.path().join("nerel_leaked.jsonl");
        fs::write(
            &leaked_jsonl,
            concat!(
                r#"{"doc_id":"doc_2","source_id":"nerel","split":"holdout"}"#,
                "\n",
                r#"{"doc_id":"doc_1","source_id":"nerel","split":"holdout"}"#,
                "\n",
            ),
        )
        .expect("write leaked jsonl");
        let err = verify_train_ids_against_holdout_jsonl(&train_ids, &leaked_jsonl, "nerel")
            .expect_err("single holdout overlap must fail");
        assert!(
            err.contains("doc_1"),
            "expected overlapping doc_id in error: {err}"
        );
    }

    fn write_valid_synthetic_model(tmp: &Path) -> (PathBuf, PathBuf) {
        let model_dir = tmp.join("model");
        fs::create_dir_all(&model_dir).expect("mkdir model");
        let files: [(&str, &[u8]); 4] = [
            ("model.int8.onnx", b"fake-onnx-model"),
            ("tokenizer.json", b"{}"),
            ("config.json", b"{\"id2label\":{}}"),
            ("train_doc_ids.json", b"[\"nerel:doc_1\"]"),
        ];
        let mut artifacts_toml = String::new();
        for (name, bytes) in files {
            let p = model_dir.join(name);
            fs::write(&p, bytes).expect("write artifact");
            let (sha, size) = sha256_and_size(&p).expect("hash artifact");
            let _ = write!(
                artifacts_toml,
                "\n[[artifacts]]\nfilename = \"{name}\"\nsize_bytes = {size}\nsha256 = \"{sha}\"\n"
            );
        }
        let prov_path = tmp.join("MODEL_PROVENANCE.toml");
        let prov_toml = format!(
            r#"schema_version = 1
model_id = "test-model"
base_model = "cointegrated/rubert-tiny2"
base_model_license = "MIT"
model_license = "MIT"
architecture = "bert-wordpiece-int8"
max_disk_bytes = 104857600
allowed_licenses = ["Apache-2.0", "MIT"]
download_url = ""

[[datasets]]
id = "nerel-train"
license = "MIT"
split = "train"
docs = 1
holdout_overlap_checked = true
holdout_overlap_count = 0
{artifacts_toml}"#
        );
        fs::write(&prov_path, prov_toml).expect("write provenance");
        (prov_path, model_dir)
    }

    #[test]
    fn fetch_ner_model_preserves_files_when_out_dir_aliases_source_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let (prov_path, model_dir) = write_valid_synthetic_model(tmp.path());
        let aliased_out = model_dir.join("..").join("model");
        assert_ne!(aliased_out, model_dir);

        let report = fetch_ner_model(&FetchNerModelOptions {
            provenance_path: prov_path,
            local_dir: Some(model_dir.clone()),
            out_dir: Some(aliased_out),
            benchmarks_dir: None,
            workspace_root: tmp.path().to_path_buf(),
        })
        .expect("aliased out_dir must not truncate source artifacts");

        assert_eq!(report.verified_artifacts, 4);
        assert_eq!(
            fs::read(model_dir.join("model.int8.onnx")).expect("read preserved model"),
            b"fake-onnx-model"
        );
    }

    #[test]
    fn fetch_ner_model_checks_holdout_before_copying_to_out_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let (prov_path, model_dir) = write_valid_synthetic_model(tmp.path());
        let out_dir = tmp.path().join("rejected-out");
        let bench_dir = tmp.path().join("benchmarks");
        let norm_dir = bench_dir.join(".cache/tier_a_norm");
        fs::create_dir_all(&norm_dir).expect("mkdir norm");
        fs::write(
            norm_dir.join("nerel_eval.jsonl"),
            r#"{"doc_id":"doc_1","source_id":"nerel","split":"holdout"}"#,
        )
        .expect("write leaked nerel");
        fs::write(norm_dir.join("tab_eval.jsonl"), "").expect("write tab");

        let err = fetch_ner_model(&FetchNerModelOptions {
            provenance_path: prov_path,
            local_dir: Some(model_dir),
            out_dir: Some(out_dir.clone()),
            benchmarks_dir: Some(bench_dir),
            workspace_root: tmp.path().to_path_buf(),
        })
        .expect_err("holdout leakage must fail");

        assert!(err.contains("doc_1"), "unexpected error: {err}");
        assert!(
            !out_dir.exists(),
            "rejected model must not be copied into out_dir"
        );
    }
}
