//! Pinned ONNX Runtime v1.20.1 downloader and extractor for `ads-analyzer-onnx-ner`.

use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use tempfile::NamedTempFile;

use crate::{download_url_to_file, host_target_triple, sha256_and_size, user_cache_base_dir};

/// Pinned ONNX Runtime release version matching `ort` `api-20` (`ort_abi_version = "1.20"`).
pub const ONNXRUNTIME_VERSION: &str = "1.20.1";

/// Download and extraction specification for one supported ONNX Runtime target triple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnnxRuntimeTargetSpec {
    /// Rust target triple.
    pub target_triple: &'static str,
    /// Upstream GitHub release asset filename.
    pub asset_filename: &'static str,
    /// Official GitHub release download URL.
    pub url: &'static str,
    /// Expected exact archive size in bytes.
    pub size_bytes: u64,
    /// Expected lowercase SHA-256 hex digest of the archive.
    pub sha256: &'static str,
    /// Expected relative path of the shared library inside the archive.
    pub archive_lib_path: &'static str,
    /// Versioned library filename extracted from the archive.
    pub extracted_lib_filename: &'static str,
    /// Canonical unversioned library filename installed for plugin loading.
    pub canonical_lib_filename: &'static str,
    /// Expected exact size in bytes of the extracted shared library.
    pub extracted_lib_size_bytes: u64,
    /// Expected lowercase SHA-256 hex digest of the extracted shared library.
    pub extracted_lib_sha256: &'static str,
}

/// Official pinned ONNX Runtime v1.20.1 target table (4 supported platforms).
pub const ONNXRUNTIME_TARGETS: [OnnxRuntimeTargetSpec; 4] = [
    OnnxRuntimeTargetSpec {
        target_triple: "x86_64-unknown-linux-gnu",
        asset_filename: "onnxruntime-linux-x64-1.20.1.tgz",
        url: "https://github.com/microsoft/onnxruntime/releases/download/v1.20.1/onnxruntime-linux-x64-1.20.1.tgz",
        size_bytes: 6_191_581,
        sha256: "67db4dc1561f1e3fd42e619575c82c601ef89849afc7ea85a003abbac1a1a105",
        archive_lib_path: "onnxruntime-linux-x64-1.20.1/lib/libonnxruntime.so.1.20.1",
        extracted_lib_filename: "libonnxruntime.so.1.20.1",
        canonical_lib_filename: "libonnxruntime.so",
        extracted_lib_size_bytes: 16_559_416,
        extracted_lib_sha256: "a5faaf78a37590d3fe640f887620e74f6022d34550172b91ad2131bf0ad77d64",
    },
    OnnxRuntimeTargetSpec {
        target_triple: "aarch64-unknown-linux-gnu",
        asset_filename: "onnxruntime-linux-aarch64-1.20.1.tgz",
        url: "https://github.com/microsoft/onnxruntime/releases/download/v1.20.1/onnxruntime-linux-aarch64-1.20.1.tgz",
        size_bytes: 5_366_376,
        sha256: "ae4fedbdc8c18d688c01306b4b50c63de3445cdf2dbd720e01a2fa3810b8106a",
        archive_lib_path: "onnxruntime-linux-aarch64-1.20.1/lib/libonnxruntime.so.1.20.1",
        extracted_lib_filename: "libonnxruntime.so.1.20.1",
        canonical_lib_filename: "libonnxruntime.so",
        extracted_lib_size_bytes: 13_648_152,
        extracted_lib_sha256: "f8407a59e7e4c4dddf3b6e01198a24444aa66ac4ad93b4b4284b6e98d1f938b1",
    },
    OnnxRuntimeTargetSpec {
        target_triple: "x86_64-pc-windows-msvc",
        asset_filename: "onnxruntime-win-x64-1.20.1.zip",
        url: "https://github.com/microsoft/onnxruntime/releases/download/v1.20.1/onnxruntime-win-x64-1.20.1.zip",
        size_bytes: 65_585_496,
        sha256: "78d447051e48bd2e1e778bba378bec4ece11191c9e538cf7b2c4a4565e8f5581",
        archive_lib_path: "onnxruntime-win-x64-1.20.1/lib/onnxruntime.dll",
        extracted_lib_filename: "onnxruntime.dll",
        canonical_lib_filename: "onnxruntime.dll",
        extracted_lib_size_bytes: 11_569_696,
        extracted_lib_sha256: "4cb41e89b8bf30578e1dd95e9c40292d61974a4bfcd666409302c4f0c5aa8ce0",
    },
    OnnxRuntimeTargetSpec {
        target_triple: "aarch64-apple-darwin",
        asset_filename: "onnxruntime-osx-arm64-1.20.1.tgz",
        url: "https://github.com/microsoft/onnxruntime/releases/download/v1.20.1/onnxruntime-osx-arm64-1.20.1.tgz",
        size_bytes: 7_878_242,
        sha256: "b678fc3c2354c771fea4fba420edeccfba205140088334df801e7fc40e83a57a",
        archive_lib_path: "onnxruntime-osx-arm64-1.20.1/lib/libonnxruntime.1.20.1.dylib",
        extracted_lib_filename: "libonnxruntime.1.20.1.dylib",
        canonical_lib_filename: "libonnxruntime.dylib",
        extracted_lib_size_bytes: 25_477_864,
        extracted_lib_sha256: "530cdb5a0de774677d369a83ec8912b0242e9769acd12d34b61412ee6ae368ae",
    },
];

/// Looks up the pinned ONNX Runtime specification for `target_triple`.
pub fn onnxruntime_target_spec(target_triple: &str) -> Result<&'static OnnxRuntimeTargetSpec, String> {
    ONNXRUNTIME_TARGETS
        .iter()
        .find(|spec| spec.target_triple == target_triple)
        .ok_or_else(|| {
            let supported: Vec<&str> = ONNXRUNTIME_TARGETS
                .iter()
                .map(|s| s.target_triple)
                .collect();
            format!(
                "unsupported ONNX Runtime target '{target_triple}'; supported targets: {}",
                supported.join(", ")
            )
        })
}

/// Resolves the default cache root `$XDG_CACHE_HOME/angryscan-onnxruntime/1.20.1`.
pub fn default_onnxruntime_cache_root() -> Result<PathBuf, String> {
    Ok(user_cache_base_dir()?
        .join("angryscan-onnxruntime")
        .join(ONNXRUNTIME_VERSION))
}

/// Resolves the default extracted target directory `$CACHE/<target_triple>`.
pub fn default_onnxruntime_target_dir(target_triple: &str) -> Result<PathBuf, String> {
    Ok(default_onnxruntime_cache_root()?.join(target_triple))
}

fn validate_archive_entry_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(format!("unsafe archive entry path '{raw}'"));
    }
    let mut normalized = Vec::new();
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 archive entry path '{raw}'"))?;
                normalized.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path traversal detected in archive entry '{raw}'"));
            }
        }
    }
    Ok(normalized.join("/"))
}

fn stage_stream_to_tempfile(
    reader: &mut dyn io::Read,
    dest_dir: &Path,
) -> Result<NamedTempFile, String> {
    fs::create_dir_all(dest_dir)
        .map_err(|err| format!("failed to create '{}': {err}", dest_dir.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".ort-extract-")
        .tempfile_in(dest_dir)
        .map_err(|err| {
            format!(
                "failed to create temp file in '{}': {err}",
                dest_dir.display()
            )
        })?;
    io::copy(reader, tmp.as_file_mut())
        .map_err(|err| format!("failed writing temp extracted library: {err}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| format!("failed flushing temp extracted library: {err}"))?;
    Ok(tmp)
}

fn persist_staged_library(
    staged: NamedTempFile,
    dest_dir: &Path,
    spec: &OnnxRuntimeTargetSpec,
) -> Result<PathBuf, String> {
    let extracted_path = dest_dir.join(spec.extracted_lib_filename);
    staged.persist(&extracted_path).map_err(|err| {
        format!(
            "failed to persist '{}' to '{}': {}",
            err.file.path().display(),
            extracted_path.display(),
            err.error
        )
    })?;

    let canonical_path = dest_dir.join(spec.canonical_lib_filename);
    if canonical_path != extracted_path {
        let mut canonical_tmp = tempfile::Builder::new()
            .prefix(".ort-canonical-")
            .tempfile_in(dest_dir)
            .map_err(|err| {
                format!(
                    "failed to create temp file in '{}': {err}",
                    dest_dir.display()
                )
            })?;
        let mut src = File::open(&extracted_path)
            .map_err(|err| format!("failed to open '{}': {err}", extracted_path.display()))?;
        io::copy(&mut src, canonical_tmp.as_file_mut()).map_err(|err| {
            format!(
                "failed to copy '{}' into canonical temp file: {err}",
                extracted_path.display()
            )
        })?;
        canonical_tmp
            .as_file()
            .sync_all()
            .map_err(|err| format!("failed to flush canonical temp file: {err}"))?;
        canonical_tmp.persist(&canonical_path).map_err(|err| {
            format!(
                "failed to persist '{}' to '{}': {}",
                err.file.path().display(),
                canonical_path.display(),
                err.error
            )
        })?;
    }

    Ok(canonical_path)
}

/// Extracts the target ONNX Runtime dynamic library from a verified `.tgz` or `.zip` archive
/// into `dest_dir`, rejecting path traversal entries across the entire archive before persisting.
pub fn extract_onnxruntime_lib_from_archive(
    archive_path: &Path,
    spec: &OnnxRuntimeTargetSpec,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let is_zip = archive_path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"));

    if is_zip {
        extract_from_zip(archive_path, spec, dest_dir)
    } else {
        extract_from_tgz(archive_path, spec, dest_dir)
    }
}

fn extract_from_tgz(
    archive_path: &Path,
    spec: &OnnxRuntimeTargetSpec,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let file = File::open(archive_path)
        .map_err(|err| format!("failed to open '{}': {err}", archive_path.display()))?;
    let gz = GzDecoder::new(file);
    let mut archive = tar::Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|err| format!("failed to read tar '{}': {err}", archive_path.display()))?;

    let mut staged: Option<NamedTempFile> = None;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| {
            format!(
                "failed reading tar entry in '{}': {err}",
                archive_path.display()
            )
        })?;
        let raw_bytes = entry.path_bytes();
        let raw_path = std::str::from_utf8(raw_bytes.as_ref())
            .map_err(|_| format!("non-UTF-8 tar entry path in '{}'", archive_path.display()))?;
        let normalized = validate_archive_entry_path(raw_path)?;

        if entry.header().entry_type().is_file() && normalized == spec.archive_lib_path {
            staged = Some(stage_stream_to_tempfile(&mut entry, dest_dir)?);
        }
    }

    // Only persist after every entry in the archive has passed path-traversal validation.
    let staged_file = staged.ok_or_else(|| {
        format!(
            "archive '{}' does not contain expected regular file '{}'",
            archive_path.display(),
            spec.archive_lib_path
        )
    })?;
    persist_staged_library(staged_file, dest_dir, spec)
}

fn extract_from_zip(
    archive_path: &Path,
    spec: &OnnxRuntimeTargetSpec,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let file = File::open(archive_path)
        .map_err(|err| format!("failed to open '{}': {err}", archive_path.display()))?;
    let mut zip = zip::ZipArchive::new(file)
        .map_err(|err| format!("failed to open zip '{}': {err}", archive_path.display()))?;

    let mut target_index: Option<usize> = None;
    for idx in 0..zip.len() {
        let entry = zip.by_index(idx).map_err(|err| {
            format!(
                "failed reading zip entry {idx} in '{}': {err}",
                archive_path.display()
            )
        })?;
        let normalized = validate_archive_entry_path(entry.name())?;
        if entry.is_file() && !entry.is_symlink() && normalized == spec.archive_lib_path {
            target_index = Some(idx);
        }
    }

    let idx = target_index.ok_or_else(|| {
        format!(
            "archive '{}' does not contain expected regular file '{}'",
            archive_path.display(),
            spec.archive_lib_path
        )
    })?;
    let mut entry = zip
        .by_index(idx)
        .map_err(|err| format!("failed reading zip entry {idx}: {err}"))?;
    let staged = stage_stream_to_tempfile(&mut entry, dest_dir)?;
    persist_staged_library(staged, dest_dir, spec)
}

fn verify_file_size_and_sha256(
    path: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), String> {
    let (actual_sha, actual_size) = sha256_and_size(path)?;
    if actual_size != expected_size {
        return Err(format!(
            "size mismatch for '{}': expected {expected_size} bytes, got {actual_size}",
            path.display(),
        ));
    }
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err(format!(
            "SHA-256 mismatch for '{}': expected {expected_sha256}, got {actual_sha}",
            path.display(),
        ));
    }
    Ok(())
}

fn verify_archive_size_and_sha256(
    path: &Path,
    spec: &OnnxRuntimeTargetSpec,
) -> Result<(), String> {
    verify_file_size_and_sha256(path, spec.size_bytes, spec.sha256)
}

fn verify_extracted_lib_size_and_sha256(
    path: &Path,
    spec: &OnnxRuntimeTargetSpec,
) -> Result<(), String> {
    verify_file_size_and_sha256(
        path,
        spec.extracted_lib_size_bytes,
        spec.extracted_lib_sha256,
    )
}

/// Downloads (or reuses cached), SHA-256 verifies, and extracts the pinned ONNX Runtime dynamic
/// library for `target_triple` (defaults to host triple) into `out_dir` (defaults to user cache).
pub fn fetch_onnxruntime(
    target_triple: Option<&str>,
    out_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let effective_triple = match target_triple {
        Some(triple) => triple.to_owned(),
        None => host_target_triple()?,
    };
    let spec = onnxruntime_target_spec(&effective_triple)?;
    let dest_dir = match out_dir {
        Some(dir) => dir.to_path_buf(),
        None => default_onnxruntime_target_dir(&effective_triple)?,
    };

    let canonical_path = dest_dir.join(spec.canonical_lib_filename);
    if canonical_path.is_file() && verify_extracted_lib_size_and_sha256(&canonical_path, spec).is_ok()
    {
        return Ok(canonical_path);
    }

    let cache_root = default_onnxruntime_cache_root().ok();
    let mut archive_candidates = Vec::new();
    if let Some(root) = &cache_root {
        archive_candidates.push(root.join("archives").join(spec.asset_filename));
    }
    if let Some(parent) = dest_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        let sibling_archive = parent.join("archives").join(spec.asset_filename);
        if !archive_candidates.contains(&sibling_archive) {
            archive_candidates.push(sibling_archive);
        }
    }

    let verified_archive = archive_candidates
        .iter()
        .find(|candidate| {
            candidate.is_file() && verify_archive_size_and_sha256(candidate, spec).is_ok()
        })
        .cloned();

    let archive_path = if let Some(cached) = verified_archive {
        cached
    } else {
        let archives_dir = match cache_root {
            Some(root) => root.join("archives"),
            None => dest_dir.join("archives"),
        };
        fs::create_dir_all(&archives_dir)
            .map_err(|err| format!("failed to create '{}': {err}", archives_dir.display()))?;
        let final_archive = archives_dir.join(spec.asset_filename);
        let staging_archive = tempfile::Builder::new()
            .prefix(".ort-download-")
            .tempfile_in(&archives_dir)
            .map_err(|err| {
                format!(
                    "failed to create download temp file in '{}': {err}",
                    archives_dir.display()
                )
            })?;
        download_url_to_file(spec.url, staging_archive.path())?;
        verify_archive_size_and_sha256(staging_archive.path(), spec)?;
        staging_archive.persist(&final_archive).map_err(|err| {
            format!(
                "failed to persist downloaded archive '{}' to '{}': {}",
                err.file.path().display(),
                final_archive.display(),
                err.error
            )
        })?;
        final_archive
    };

    let extracted = extract_onnxruntime_lib_from_archive(&archive_path, spec, &dest_dir)?;
    verify_extracted_lib_size_and_sha256(&extracted, spec)?;
    Ok(extracted)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;

    use super::*;

    fn write_test_tgz(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).expect("create tgz");
        let enc = GzEncoder::new(file, Compression::fast());
        let mut builder = tar::Builder::new(enc);
        for (entry_path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o755);
            header.set_size(u64::try_from(data.len()).unwrap_or(u64::MAX));
            header.set_cksum();
            builder
                .append_data(&mut header, entry_path, *data)
                .expect("append tar entry");
        }
        let enc = builder.into_inner().expect("finish tar");
        let mut file = enc.finish().expect("finish gzip");
        file.flush().expect("flush tgz");
    }

    fn write_test_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).expect("create zip");
        let mut zip = zip::ZipWriter::new(file);
        for (entry_path, data) in entries {
            zip.start_file(*entry_path, SimpleFileOptions::default())
                .expect("start zip entry");
            zip.write_all(data).expect("write zip entry");
        }
        zip.finish().expect("finish zip");
    }

    #[test]
    fn target_table_covers_all_four_official_targets() {
        let expected_triples = [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-pc-windows-msvc",
            "aarch64-apple-darwin",
        ];
        assert_eq!(ONNXRUNTIME_TARGETS.len(), 4);
        for triple in expected_triples {
            let spec = onnxruntime_target_spec(triple)
                .unwrap_or_else(|e| panic!("expected target '{triple}' to be supported: {e}"));
            assert_eq!(spec.target_triple, triple);
            assert_eq!(spec.sha256.len(), 64);
            assert!(spec.size_bytes > 0);
            assert_eq!(spec.extracted_lib_sha256.len(), 64);
            assert!(spec.extracted_lib_size_bytes > 0);
            assert!(
                spec.url
                    .starts_with("https://github.com/microsoft/onnxruntime/releases/download/v1.20.1/")
            );
        }
        assert!(onnxruntime_target_spec("riscv64gc-unknown-linux-gnu").is_err());
    }

    #[test]
    fn extracts_linux_shared_library_from_tgz_and_creates_canonical_copy() {
        let tmp = TempDir::new().expect("tempdir");
        let archive = tmp.path().join("onnxruntime-linux-x64-1.20.1.tgz");
        let fake_so = b"\x7fELF-FAKE-ORT-1.20.1";
        write_test_tgz(
            &archive,
            &[(
                "onnxruntime-linux-x64-1.20.1/lib/libonnxruntime.so.1.20.1",
                fake_so,
            )],
        );

        let spec = onnxruntime_target_spec("x86_64-unknown-linux-gnu").expect("linux spec");
        let out_dir = tmp.path().join("out");
        let canonical = extract_onnxruntime_lib_from_archive(&archive, spec, &out_dir)
            .expect("extract linux tgz");

        assert_eq!(canonical, out_dir.join("libonnxruntime.so"));
        assert_eq!(fs::read(&canonical).expect("read canonical"), fake_so);
        assert_eq!(
            fs::read(out_dir.join("libonnxruntime.so.1.20.1")).expect("read versioned"),
            fake_so
        );
    }

    #[test]
    fn rejects_tgz_with_trailing_path_traversal_without_persisting_library() {
        let tmp = TempDir::new().expect("tempdir");
        let archive = tmp.path().join("evil-trailing.tgz");
        let file = File::create(&archive).expect("create evil tgz");
        let enc = GzEncoder::new(file, Compression::fast());
        let mut builder = tar::Builder::new(enc);

        // Put the valid library FIRST, followed by a path-traversal entry.
        let lib_payload = b"\x7fELF-FAKE-ORT-1.20.1";
        let mut lib_header = tar::Header::new_gnu();
        lib_header.set_entry_type(tar::EntryType::Regular);
        lib_header.set_mode(0o755);
        lib_header.set_size(lib_payload.len() as u64);
        lib_header.set_cksum();
        builder
            .append_data(
                &mut lib_header,
                "onnxruntime-linux-x64-1.20.1/lib/libonnxruntime.so.1.20.1",
                &lib_payload[..],
            )
            .expect("append valid lib");

        let evil_payload = b"evil";
        let mut evil_header = tar::Header::new_gnu();
        evil_header.set_entry_type(tar::EntryType::Regular);
        evil_header.set_mode(0o644);
        evil_header.set_size(evil_payload.len() as u64);
        let evil_path = b"../escape.so";
        evil_header.as_gnu_mut().expect("gnu").name[..evil_path.len()].copy_from_slice(evil_path);
        evil_header.set_cksum();
        builder
            .append(&evil_header, &evil_payload[..])
            .expect("append evil entry");

        let enc = builder.into_inner().expect("finish tar");
        enc.finish().expect("finish gz");

        let spec = onnxruntime_target_spec("x86_64-unknown-linux-gnu").expect("linux spec");
        let out_dir = tmp.path().join("out");
        let err = extract_onnxruntime_lib_from_archive(&archive, spec, &out_dir)
            .expect_err("must reject path traversal");
        assert!(
            err.contains("traversal") || err.contains("unsafe"),
            "unexpected error: {err}"
        );
        assert!(
            !out_dir.join("libonnxruntime.so").exists(),
            "canonical library must not be persisted when archive fails validation"
        );
        assert!(
            !out_dir.join("libonnxruntime.so.1.20.1").exists(),
            "versioned library must not be persisted when archive fails validation"
        );
    }

    #[test]
    fn extracts_windows_dll_from_zip_and_rejects_zip_traversal() {
        let tmp = TempDir::new().expect("tempdir");
        let valid_zip = tmp.path().join("onnxruntime-win-x64-1.20.1.zip");
        let fake_dll = b"MZ-FAKE-ORT-DLL";
        write_test_zip(
            &valid_zip,
            &[("onnxruntime-win-x64-1.20.1/lib/onnxruntime.dll", fake_dll)],
        );

        let spec = onnxruntime_target_spec("x86_64-pc-windows-msvc").expect("win spec");
        let out_dir = tmp.path().join("win-out");
        let dll_path = extract_onnxruntime_lib_from_archive(&valid_zip, spec, &out_dir)
            .expect("extract windows zip");
        assert_eq!(dll_path, out_dir.join("onnxruntime.dll"));
        assert_eq!(fs::read(&dll_path).expect("read dll"), fake_dll);

        let evil_zip = tmp.path().join("evil.zip");
        write_test_zip(
            &evil_zip,
            &[
                ("onnxruntime-win-x64-1.20.1/lib/onnxruntime.dll", fake_dll),
                ("../escape.dll", b"evil"),
            ],
        );
        let evil_out = tmp.path().join("win-evil-out");
        let err = extract_onnxruntime_lib_from_archive(&evil_zip, spec, &evil_out)
            .expect_err("must reject zip path traversal");
        assert!(
            err.contains("traversal") || err.contains("unsafe"),
            "unexpected error: {err}"
        );
        assert!(
            !evil_out.join("onnxruntime.dll").exists(),
            "dll must not be persisted from malicious zip"
        );
    }

    #[test]
    fn extracted_lib_verification_rejects_corrupted_or_wrong_arch_cache() {
        let tmp = TempDir::new().expect("tempdir");
        let bogus = tmp.path().join("libonnxruntime.so");
        fs::write(&bogus, b"corrupted").expect("write bogus");

        let spec = onnxruntime_target_spec("x86_64-unknown-linux-gnu").expect("linux spec");
        let err = verify_extracted_lib_size_and_sha256(&bogus, spec)
            .expect_err("must reject corrupted cached library");
        assert!(
            err.contains("size mismatch") || err.contains("SHA-256"),
            "unexpected error: {err}"
        );
    }
}
