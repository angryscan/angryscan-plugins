//! `MODEL_PROVENANCE.toml` validation and `PaddleOCR` ONNX model artifact fetcher for `ads-extractor-ocr`.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::ner_model::{COMMERCIAL_ALLOWED_LICENSES, MAX_MODEL_DISK_BYTES};
use crate::{download_url_to_file, sha256_and_size, user_cache_base_dir};

const REQUIRED_OCR_ARTIFACTS: &[&str] = &["det.onnx", "rec.onnx", "rec_dict.txt", "cls.onnx"];

/// Artifact entry recorded in `plugins/extractors/ads-extractor-ocr/MODEL_PROVENANCE.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OcrProvenanceArtifact {
    /// Relative filename (no directories or traversal).
    pub filename: String,
    /// Exact expected size in bytes.
    pub size_bytes: u64,
    /// Exact expected lowercase SHA-256 hex digest.
    pub sha256: String,
    /// Optional per-artifact HTTPS download URL overriding `{download_url}/{filename}`.
    #[serde(default)]
    pub url: Option<String>,
}

/// Parsed OCR `MODEL_PROVENANCE.toml` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OcrModelProvenance {
    /// Schema version (must be `1`).
    pub schema_version: u32,
    /// Unique model bundle identifier.
    pub model_id: String,
    /// SPDX license of the model weights.
    pub model_license: String,
    /// Maximum allowed total OCR model bundle size on disk in bytes (`<= 100 MiB`).
    pub max_disk_bytes: u64,
    /// Declared license allowlist (must be a subset of [`COMMERCIAL_ALLOWED_LICENSES`]).
    pub allowed_licenses: Vec<String>,
    /// Default HTTPS base download URL used when an artifact omits `url`.
    #[serde(default)]
    pub download_url: String,
    /// Verified OCR model artifact files.
    pub artifacts: Vec<OcrProvenanceArtifact>,
}

/// Options for [`fetch_ocr_models`].
#[derive(Debug, Clone)]
pub struct FetchOcrModelsOptions {
    /// Path to `MODEL_PROVENANCE.toml`.
    pub provenance_path: PathBuf,
    /// Optional explicit local directory containing the OCR model artifacts.
    pub local_dir: Option<PathBuf>,
    /// Optional destination directory to copy/download verified artifacts into.
    pub out_dir: Option<PathBuf>,
}

/// Result returned by [`fetch_ocr_models`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchOcrModelsReport {
    /// Verified model bundle identifier.
    pub model_id: String,
    /// Directory containing the verified OCR model artifacts.
    pub model_dir: PathBuf,
    /// Number of verified artifact files.
    pub verified_artifacts: usize,
}

fn validate_safe_single_filename(label: &str, name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains("..")
        || name.contains(['/', '\\', '\0', ':'])
    {
        return Err(format!("unsafe {label} '{name}'"));
    }
    Ok(())
}

fn validate_lowercase_sha256_hex(filename: &str, sha256: &str) -> Result<(), String> {
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "invalid lowercase SHA-256 hex digest '{sha256}' for artifact '{filename}'"
        ));
    }
    Ok(())
}

fn validate_https_url(label: &str, url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(format!(
            "invalid {label} '{url}': URL must start with 'https://'"
        ));
    };
    if rest.is_empty() || rest.starts_with('/') || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(format!("invalid {label} '{url}': malformed HTTPS URL"));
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

/// Resolves and validates the HTTPS download URL for a single OCR artifact.
pub fn resolve_ocr_artifact_url(
    provenance: &OcrModelProvenance,
    artifact: &OcrProvenanceArtifact,
) -> Result<String, String> {
    if let Some(url) = &artifact.url {
        validate_https_url(&format!("artifact '{}' url", artifact.filename), url)?;
        return Ok(url.trim().to_owned());
    }
    let base = provenance.download_url.trim().trim_end_matches('/');
    validate_https_url("download_url", base)?;
    Ok(format!("{base}/{}", artifact.filename))
}

/// Parses and validates OCR `MODEL_PROVENANCE.toml` contents (licenses, size ceiling, URLs, required files).
pub fn parse_and_validate_ocr_provenance(toml_str: &str) -> Result<OcrModelProvenance, String> {
    let prov: OcrModelProvenance = toml::from_str(toml_str)
        .map_err(|err| format!("failed to parse OCR MODEL_PROVENANCE.toml: {err}"))?;

    if prov.schema_version != 1 {
        return Err(format!(
            "unsupported OCR MODEL_PROVENANCE.toml schema_version {} (expected 1)",
            prov.schema_version
        ));
    }
    validate_safe_single_filename("model_id", &prov.model_id)?;

    if prov.max_disk_bytes == 0 || prov.max_disk_bytes > MAX_MODEL_DISK_BYTES {
        return Err(format!(
            "max_disk_bytes ({}) must be in 1..={MAX_MODEL_DISK_BYTES}",
            prov.max_disk_bytes
        ));
    }
    if prov.allowed_licenses.is_empty() {
        return Err(String::from(
            "OCR MODEL_PROVENANCE.toml allowed_licenses must not be empty",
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
    check_license_allowed("model", &prov.model_license, &declared_allowlist)?;

    if !prov.download_url.trim().is_empty() {
        validate_https_url("download_url", &prov.download_url)?;
    }

    let mut seen_artifacts = BTreeSet::new();
    let mut total_size_bytes: u64 = 0;
    for art in &prov.artifacts {
        validate_safe_single_filename("artifact filename", &art.filename)?;
        validate_lowercase_sha256_hex(&art.filename, &art.sha256)?;
        if art.size_bytes == 0 {
            return Err(format!(
                "artifact '{}' must have non-zero size_bytes",
                art.filename
            ));
        }
        if !seen_artifacts.insert(art.filename.as_str()) {
            return Err(format!("duplicate artifact '{}'", art.filename));
        }
        if let Some(url) = &art.url {
            validate_https_url(&format!("artifact '{}' url", art.filename), url)?;
        }
        total_size_bytes = total_size_bytes
            .checked_add(art.size_bytes)
            .ok_or_else(|| String::from("sum of OCR artifact size_bytes overflows u64"))?;
    }

    if total_size_bytes > prov.max_disk_bytes || total_size_bytes > MAX_MODEL_DISK_BYTES {
        return Err(format!(
            "total OCR model size ({total_size_bytes} bytes) exceeds max_disk_bytes ({} bytes)",
            prov.max_disk_bytes
        ));
    }

    for required in REQUIRED_OCR_ARTIFACTS {
        if !seen_artifacts.contains(required) {
            return Err(format!(
                "OCR MODEL_PROVENANCE.toml is missing required artifact '{required}'"
            ));
        }
    }

    Ok(prov)
}

/// Reads and validates an OCR `MODEL_PROVENANCE.toml` file from disk.
pub fn read_and_validate_ocr_provenance(path: &Path) -> Result<OcrModelProvenance, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    parse_and_validate_ocr_provenance(&raw)
}

/// Resolves the default user cache directory `$XDG_CACHE_HOME/angryscan-ocr-models/<model_id>`.
pub fn default_ocr_models_cache_dir(model_id: &str) -> Result<PathBuf, String> {
    validate_safe_single_filename("model_id", model_id)?;
    Ok(user_cache_base_dir()?
        .join("angryscan-ocr-models")
        .join(model_id))
}

fn verify_ocr_artifact_file(path: &Path, artifact: &OcrProvenanceArtifact) -> Result<(), String> {
    if !path.is_file() {
        return Err(format!("missing OCR model artifact '{}'", path.display()));
    }
    let (actual_sha, actual_size) = sha256_and_size(path)?;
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

fn copy_ocr_artifact_verified_atomic(
    src_path: &Path,
    dest_dir: &Path,
    artifact: &OcrProvenanceArtifact,
) -> Result<(), String> {
    let mut tmp = tempfile::Builder::new()
        .prefix(".ocr-artifact-")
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
    verify_ocr_artifact_file(tmp.path(), artifact)?;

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

/// Validates OCR `MODEL_PROVENANCE.toml` and resolves/verifies all 4 OCR model artifacts
/// from `--local-dir`, local cache, or HTTPS download into `out_dir` (or user cache).
pub fn fetch_ocr_models(opts: &FetchOcrModelsOptions) -> Result<FetchOcrModelsReport, String> {
    let provenance = read_and_validate_ocr_provenance(&opts.provenance_path)?;

    if let Some(local_dir) = &opts.local_dir {
        if !local_dir.is_dir() {
            return Err(format!(
                "OCR model local directory '{}' does not exist",
                local_dir.display()
            ));
        }
        for artifact in &provenance.artifacts {
            let src = local_dir.join(&artifact.filename);
            verify_ocr_artifact_file(&src, artifact)?;
        }

        let final_dir = match &opts.out_dir {
            Some(dest) => {
                fs::create_dir_all(dest)
                    .map_err(|err| format!("failed to create '{}': {err}", dest.display()))?;
                let canonical_source = fs::canonicalize(local_dir).map_err(|err| {
                    format!("failed to canonicalize '{}': {err}", local_dir.display())
                })?;
                let canonical_dest = fs::canonicalize(dest)
                    .map_err(|err| format!("failed to canonicalize '{}': {err}", dest.display()))?;
                if canonical_dest != canonical_source {
                    for artifact in &provenance.artifacts {
                        let src_path = local_dir.join(&artifact.filename);
                        copy_ocr_artifact_verified_atomic(&src_path, dest, artifact)?;
                    }
                }
                dest.clone()
            }
            None => local_dir.clone(),
        };

        return Ok(FetchOcrModelsReport {
            model_id: provenance.model_id,
            model_dir: final_dir,
            verified_artifacts: provenance.artifacts.len(),
        });
    }

    let dest_dir = match &opts.out_dir {
        Some(dir) => dir.clone(),
        None => default_ocr_models_cache_dir(&provenance.model_id)?,
    };
    fs::create_dir_all(&dest_dir)
        .map_err(|err| format!("failed to create '{}': {err}", dest_dir.display()))?;

    for artifact in &provenance.artifacts {
        let dest = dest_dir.join(&artifact.filename);
        if dest.is_file() && verify_ocr_artifact_file(&dest, artifact).is_ok() {
            continue;
        }
        let url = resolve_ocr_artifact_url(&provenance, artifact)?;
        let staging = tempfile::Builder::new()
            .prefix(".ocr-download-")
            .tempfile_in(&dest_dir)
            .map_err(|err| {
                format!(
                    "failed to create download temp file in '{}': {err}",
                    dest_dir.display()
                )
            })?;
        download_url_to_file(&url, staging.path())?;
        verify_ocr_artifact_file(staging.path(), artifact)?;
        staging.persist(&dest).map_err(|err| {
            format!(
                "failed to persist '{}' to '{}': {}",
                err.file.path().display(),
                dest.display(),
                err.error
            )
        })?;
    }

    Ok(FetchOcrModelsReport {
        model_id: provenance.model_id,
        model_dir: dest_dir,
        verified_artifacts: provenance.artifacts.len(),
    })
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

    fn real_ocr_provenance_path() -> PathBuf {
        workspace_root().join("plugins/extractors/ads-extractor-ocr/MODEL_PROVENANCE.toml")
    }

    #[test]
    fn real_ocr_model_provenance_toml_passes_validation() {
        let prov = read_and_validate_ocr_provenance(&real_ocr_provenance_path())
            .expect("real OCR MODEL_PROVENANCE.toml must be valid");
        assert_eq!(prov.schema_version, 1);
        assert_eq!(prov.model_id, "ppocrv5-eslav-mobile-v1");
        assert_eq!(prov.model_license, "Apache-2.0");
        assert_eq!(prov.max_disk_bytes, MAX_MODEL_DISK_BYTES);
        assert_eq!(prov.artifacts.len(), 4);

        let total: u64 = prov.artifacts.iter().map(|a| a.size_bytes).sum();
        assert_eq!(total, 13_735_262);
        assert!(total <= MAX_MODEL_DISK_BYTES);

        for art in &prov.artifacts {
            let resolved = resolve_ocr_artifact_url(&prov, art).expect("valid https url");
            assert!(
                resolved.starts_with("https://"),
                "expected https url for {}, got {resolved}",
                art.filename
            );
        }
    }

    #[test]
    fn rejects_disallowed_license() {
        let real = fs::read_to_string(real_ocr_provenance_path()).expect("read real provenance");
        let mutated = real.replacen(
            "model_license = \"Apache-2.0\"",
            "model_license = \"GPL-3.0\"",
            1,
        );
        let err = parse_and_validate_ocr_provenance(&mutated)
            .expect_err("must reject disallowed GPL-3.0 license");
        assert!(
            err.contains("GPL-3.0") || err.contains("license"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_max_disk_bytes_exceeding_100_mib() {
        let real = fs::read_to_string(real_ocr_provenance_path()).expect("read real provenance");
        let mutated = real.replacen(
            "max_disk_bytes = 104857600",
            "max_disk_bytes = 104857601",
            1,
        );
        let err = parse_and_validate_ocr_provenance(&mutated)
            .expect_err("must reject max_disk_bytes > 100 MiB");
        assert!(
            err.contains("max_disk_bytes") || err.contains("104857600"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_missing_required_artifacts() {
        let real = fs::read_to_string(real_ocr_provenance_path()).expect("read real provenance");

        // Remove cls.onnx block
        let without_cls = real
            .split("[[artifacts]]\nfilename = \"cls.onnx\"")
            .next()
            .expect("cls block present");
        let err_cls = parse_and_validate_ocr_provenance(without_cls)
            .expect_err("must reject missing cls.onnx");
        assert!(
            err_cls.contains("cls.onnx"),
            "expected missing cls.onnx error, got: {err_cls}"
        );

        // Replace rec_dict.txt with another name so rec_dict.txt is missing
        let without_dict =
            real.replacen("filename = \"rec_dict.txt\"", "filename = \"other.txt\"", 1);
        let err_dict = parse_and_validate_ocr_provenance(&without_dict)
            .expect_err("must reject missing rec_dict.txt");
        assert!(
            err_dict.contains("rec_dict.txt"),
            "expected missing rec_dict.txt error, got: {err_dict}"
        );
    }

    #[test]
    fn rejects_path_traversal_in_filename() {
        let real = fs::read_to_string(real_ocr_provenance_path()).expect("read real provenance");
        let mutated = real.replacen("filename = \"det.onnx\"", "filename = \"../det.onnx\"", 1);
        let err = parse_and_validate_ocr_provenance(&mutated)
            .expect_err("must reject path traversal in filename");
        assert!(
            err.contains("unsafe") || err.contains("../det.onnx"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_non_https_artifact_url() {
        let real = fs::read_to_string(real_ocr_provenance_path()).expect("read real provenance");
        for bad_url in ["http://example.com/det.onnx", "file:///etc/passwd", ""] {
            let mutated = real.replacen(
                "url = \"https://huggingface.co/PaddlePaddle/PP-OCRv5_mobile_det_onnx/resolve/e6f4fa85f00e168c862bc462aebca69eef9b3d3d/inference.onnx\"",
                &format!("url = \"{bad_url}\""),
                1,
            );
            let err = parse_and_validate_ocr_provenance(&mutated)
                .expect_err(&format!("must reject non-HTTPS url '{bad_url}'"));
            assert!(
                err.contains("https://") || err.contains("url"),
                "unexpected error for '{bad_url}': {err}"
            );
        }
    }

    fn write_valid_synthetic_ocr_models(tmp: &Path) -> (PathBuf, PathBuf) {
        let model_dir = tmp.join("local-ocr");
        fs::create_dir_all(&model_dir).expect("mkdir local-ocr");
        let files: [(&str, &[u8]); 4] = [
            ("det.onnx", b"FAKE-DET-ONNX"),
            ("rec.onnx", b"FAKE-REC-ONNX"),
            ("rec_dict.txt", b"a\nb\nc\n"),
            ("cls.onnx", b"FAKE-CLS-ONNX"),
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
            concat!(
                "schema_version = 1\n",
                "model_id = \"test-ppocrv5-v1\"\n",
                "model_license = \"Apache-2.0\"\n",
                "max_disk_bytes = 104857600\n",
                "allowed_licenses = [\"Apache-2.0\", \"MIT\"]\n",
                "download_url = \"https://example.com/models/test-ppocrv5-v1\"\n",
                "{}"
            ),
            artifacts_toml
        );
        fs::write(&prov_path, prov_toml).expect("write provenance");
        (prov_path, model_dir)
    }

    #[test]
    fn fetch_ocr_models_local_dir_verifies_and_copies_to_out_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let (prov_path, local_dir) = write_valid_synthetic_ocr_models(tmp.path());
        let out_dir = tmp.path().join("copied-ocr");

        let report = fetch_ocr_models(&FetchOcrModelsOptions {
            provenance_path: prov_path,
            local_dir: Some(local_dir.clone()),
            out_dir: Some(out_dir.clone()),
        })
        .expect("fetch_ocr_models --local-dir must succeed");

        assert_eq!(report.model_id, "test-ppocrv5-v1");
        assert_eq!(report.model_dir, out_dir);
        assert_eq!(report.verified_artifacts, 4);

        for name in REQUIRED_OCR_ARTIFACTS {
            assert_eq!(
                fs::read(out_dir.join(name)).expect("read copied artifact"),
                fs::read(local_dir.join(name)).expect("read local artifact")
            );
        }
    }

    #[test]
    fn fetch_ocr_models_rejects_sha256_and_size_mismatch() {
        let tmp = TempDir::new().expect("tempdir");
        let (prov_path, local_dir) = write_valid_synthetic_ocr_models(tmp.path());

        // Same size, corrupted content -> SHA-256 mismatch
        fs::write(local_dir.join("det.onnx"), b"XXXX-DET-ONNX").expect("corrupt det.onnx");
        let err_sha = fetch_ocr_models(&FetchOcrModelsOptions {
            provenance_path: prov_path.clone(),
            local_dir: Some(local_dir.clone()),
            out_dir: None,
        })
        .expect_err("must reject SHA-256 mismatch");
        assert!(err_sha.contains("SHA-256"), "unexpected error: {err_sha}");

        // Different size -> size mismatch
        fs::write(local_dir.join("det.onnx"), b"SHORT").expect("truncate det.onnx");
        let err_size = fetch_ocr_models(&FetchOcrModelsOptions {
            provenance_path: prov_path,
            local_dir: Some(local_dir),
            out_dir: None,
        })
        .expect_err("must reject size mismatch");
        assert!(
            err_size.contains("size mismatch"),
            "unexpected error: {err_size}"
        );
    }
}
