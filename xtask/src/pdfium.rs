//! Pinned non-V8/non-XFA `PDFium` (`chromium/8206`) downloader and extractor for `ads-extractor-ocr`
//! and PDF plugins.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use tempfile::NamedTempFile;

use crate::onnxruntime::validate_archive_entry_path;
use crate::{download_url_to_file, host_target_triple, user_cache_base_dir};

/// Pinned `bblanchon/pdfium-binaries` release tag (non-V8/non-XFA build).
pub const PDFIUM_TAG: &str = "chromium/8206";

/// Download and extraction specification for one supported `PDFium` target triple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdfiumTargetSpec {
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
    /// Canonical shared library filename installed for plugin loading.
    pub canonical_lib_filename: &'static str,
    /// Expected exact size in bytes of the extracted shared library.
    pub extracted_lib_size_bytes: u64,
    /// Expected lowercase SHA-256 hex digest of the extracted shared library.
    pub extracted_lib_sha256: &'static str,
}

/// Official pinned `bblanchon/pdfium-binaries` `chromium/8206` target table (4 supported platforms).
pub const PDFIUM_TARGETS: [PdfiumTargetSpec; 4] = [
    PdfiumTargetSpec {
        target_triple: "x86_64-unknown-linux-gnu",
        asset_filename: "pdfium-linux-x64.tgz",
        url: "https://github.com/bblanchon/pdfium-binaries/releases/download/chromium/8206/pdfium-linux-x64.tgz",
        size_bytes: 4_047_501,
        sha256: "d9a0530e58ba813240eb699ad47c1c699e4dd6f967941b4a76ca1e9e61f38d89",
        archive_lib_path: "lib/libpdfium.so",
        canonical_lib_filename: "libpdfium.so",
        extracted_lib_size_bytes: 8_559_328,
        extracted_lib_sha256: "155894819b97509b65f52d3577e6bd765dd3126b40540243e8ae2c3c5555f08d",
    },
    PdfiumTargetSpec {
        target_triple: "aarch64-unknown-linux-gnu",
        asset_filename: "pdfium-linux-arm64.tgz",
        url: "https://github.com/bblanchon/pdfium-binaries/releases/download/chromium/8206/pdfium-linux-arm64.tgz",
        size_bytes: 3_902_007,
        sha256: "f45c3e58b3d1a478533ac19fd8a508e19c6bb847a98de6b320c0e51b14628971",
        archive_lib_path: "lib/libpdfium.so",
        canonical_lib_filename: "libpdfium.so",
        extracted_lib_size_bytes: 8_572_600,
        extracted_lib_sha256: "6399757af9b335e39d5b8ca366535b99313916af12ef86dc0a376ad5536916d8",
    },
    PdfiumTargetSpec {
        target_triple: "x86_64-pc-windows-msvc",
        asset_filename: "pdfium-win-x64.tgz",
        url: "https://github.com/bblanchon/pdfium-binaries/releases/download/chromium/8206/pdfium-win-x64.tgz",
        size_bytes: 4_136_978,
        sha256: "6b24b1d1247e2471ef90042546ec8500bffc3d6948b03c367bc148e87dd45489",
        archive_lib_path: "bin/pdfium.dll",
        canonical_lib_filename: "pdfium.dll",
        extracted_lib_size_bytes: 8_073_216,
        extracted_lib_sha256: "6cf559f7cfc9b780802a2416494b3b3043f67be8e09b08037a3b35e6a7002f8b",
    },
    PdfiumTargetSpec {
        target_triple: "aarch64-apple-darwin",
        asset_filename: "pdfium-mac-arm64.tgz",
        url: "https://github.com/bblanchon/pdfium-binaries/releases/download/chromium/8206/pdfium-mac-arm64.tgz",
        size_bytes: 3_795_861,
        sha256: "ff8b91a67548f723170700a4b6ca68d4facf40c12996b503f33b7a8b440fbc45",
        archive_lib_path: "lib/libpdfium.dylib",
        canonical_lib_filename: "libpdfium.dylib",
        extracted_lib_size_bytes: 8_094_448,
        extracted_lib_sha256: "ab4c61ce931c799d9c53e88ab950c5f324f731a89abb6f65aa38493c56e54447",
    },
];

/// Looks up the pinned `PDFium` specification for `target_triple`.
pub fn pdfium_target_spec(target_triple: &str) -> Result<&'static PdfiumTargetSpec, String> {
    PDFIUM_TARGETS
        .iter()
        .find(|spec| spec.target_triple == target_triple)
        .ok_or_else(|| {
            let supported: Vec<&str> = PDFIUM_TARGETS.iter().map(|s| s.target_triple).collect();
            format!(
                "unsupported PDFium target '{target_triple}'; supported targets: {}",
                supported.join(", ")
            )
        })
}

/// Resolves the default cache root `$XDG_CACHE_HOME/angryscan-pdfium/chromium-8206`.
pub fn default_pdfium_cache_root() -> Result<PathBuf, String> {
    let tag_dir = PDFIUM_TAG.replace('/', "-");
    Ok(user_cache_base_dir()?
        .join("angryscan-pdfium")
        .join(tag_dir))
}

/// Resolves the default extracted target directory `$CACHE/chromium-8206/<target_triple>`.
pub fn default_pdfium_target_dir(target_triple: &str) -> Result<PathBuf, String> {
    Ok(default_pdfium_cache_root()?.join(target_triple))
}

fn stage_stream_to_tempfile(
    reader: &mut dyn io::Read,
    dest_dir: &Path,
) -> Result<NamedTempFile, String> {
    fs::create_dir_all(dest_dir)
        .map_err(|err| format!("failed to create '{}': {err}", dest_dir.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".pdfium-extract-")
        .tempfile_in(dest_dir)
        .map_err(|err| {
            format!(
                "failed to create temp file in '{}': {err}",
                dest_dir.display()
            )
        })?;
    io::copy(reader, tmp.as_file_mut())
        .map_err(|err| format!("failed writing temp extracted PDFium library: {err}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| format!("failed flushing temp extracted PDFium library: {err}"))?;
    Ok(tmp)
}

/// Extracts the target `PDFium` shared library from a verified `.tgz` archive into `dest_dir`,
/// rejecting path traversal entries across the entire archive before persisting.
pub fn extract_pdfium_lib_from_archive(
    archive_path: &Path,
    spec: &PdfiumTargetSpec,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let expected_archive_path = validate_archive_entry_path(spec.archive_lib_path)?;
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

        if entry.header().entry_type().is_file() && normalized == expected_archive_path {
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

    let canonical_path = dest_dir.join(spec.canonical_lib_filename);
    staged_file.persist(&canonical_path).map_err(|err| {
        format!(
            "failed to persist '{}' to '{}': {}",
            err.file.path().display(),
            canonical_path.display(),
            err.error
        )
    })?;

    Ok(canonical_path)
}

fn verify_archive_size_and_sha256(path: &Path, spec: &PdfiumTargetSpec) -> Result<(), String> {
    crate::verify_file_size_and_sha256(path, spec.size_bytes, spec.sha256)
}

fn verify_extracted_lib_size_and_sha256(
    path: &Path,
    spec: &PdfiumTargetSpec,
) -> Result<(), String> {
    crate::verify_file_size_and_sha256(
        path,
        spec.extracted_lib_size_bytes,
        spec.extracted_lib_sha256,
    )
}

/// Downloads (or reuses cached), SHA-256 verifies, and extracts the pinned `PDFium` shared library
/// for `target_triple` (defaults to host triple) into `out_dir` (defaults to user cache).
pub fn fetch_pdfium(
    target_triple: Option<&str>,
    out_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let effective_triple = match target_triple {
        Some(triple) => triple.to_owned(),
        None => host_target_triple()?,
    };
    let spec = pdfium_target_spec(&effective_triple)?;
    let dest_dir = match out_dir {
        Some(dir) => dir.to_path_buf(),
        None => default_pdfium_target_dir(&effective_triple)?,
    };

    let canonical_path = dest_dir.join(spec.canonical_lib_filename);
    if canonical_path.is_file()
        && verify_extracted_lib_size_and_sha256(&canonical_path, spec).is_ok()
    {
        return Ok(canonical_path);
    }

    let cache_root = default_pdfium_cache_root().ok();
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
            .prefix(".pdfium-download-")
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

    let extracted = extract_pdfium_lib_from_archive(&archive_path, spec, &dest_dir)?;
    verify_extracted_lib_size_and_sha256(&extracted, spec)?;
    Ok(extracted)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs::{self, File};
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::TempDir;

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

    #[test]
    fn target_table_covers_all_four_official_targets() {
        let expected_triples = [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-pc-windows-msvc",
            "aarch64-apple-darwin",
        ];
        assert_eq!(PDFIUM_TARGETS.len(), 4);

        let mut seen_triples = BTreeSet::new();
        for triple in expected_triples {
            let spec = pdfium_target_spec(triple)
                .unwrap_or_else(|e| panic!("expected target '{triple}' to be supported: {e}"));
            assert!(
                seen_triples.insert(spec.target_triple),
                "duplicate target triple '{triple}'"
            );
            assert_eq!(spec.target_triple, triple);
            assert_eq!(spec.sha256.len(), 64);
            assert!(
                spec.sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
            assert!(spec.size_bytes > 0);
            assert_eq!(spec.extracted_lib_sha256.len(), 64);
            assert!(
                spec.extracted_lib_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
            assert!(spec.extracted_lib_size_bytes > 0);
            assert!(spec.url.starts_with(
                "https://github.com/bblanchon/pdfium-binaries/releases/download/chromium/8206/"
            ));
        }
        assert!(pdfium_target_spec("riscv64gc-unknown-linux-gnu").is_err());
    }

    #[test]
    fn extracts_linux_pdfium_with_leading_dot_slash_and_verifies_sha256() {
        let tmp = TempDir::new().expect("tempdir");
        let archive = tmp.path().join("pdfium-linux-x64.tgz");
        let fake_so = b"\x7fELF-FAKE-PDFIUM-8206";
        write_test_tgz(&archive, &[("./lib/libpdfium.so", fake_so)]);

        let (archive_sha, archive_size) = crate::sha256_and_size(&archive).expect("hash archive");
        let mut fake_lib_tmp = tmp.path().join("expected-libpdfium.so");
        fs::write(&fake_lib_tmp, fake_so).expect("write expected lib");
        let (lib_sha, lib_size) = crate::sha256_and_size(&fake_lib_tmp).expect("hash lib");
        fake_lib_tmp.pop();

        let synthetic_spec = PdfiumTargetSpec {
            target_triple: "x86_64-unknown-linux-gnu",
            asset_filename: "pdfium-linux-x64.tgz",
            url: "https://example.com/pdfium-linux-x64.tgz",
            size_bytes: archive_size,
            sha256: Box::leak(archive_sha.into_boxed_str()),
            archive_lib_path: "lib/libpdfium.so",
            canonical_lib_filename: "libpdfium.so",
            extracted_lib_size_bytes: lib_size,
            extracted_lib_sha256: Box::leak(lib_sha.into_boxed_str()),
        };

        verify_archive_size_and_sha256(&archive, &synthetic_spec)
            .expect("synthetic archive sha256 must verify");

        let out_dir = tmp.path().join("out");
        let canonical = extract_pdfium_lib_from_archive(&archive, &synthetic_spec, &out_dir)
            .expect("extract pdfium tgz with ./ prefix");
        assert_eq!(canonical, out_dir.join("libpdfium.so"));
        assert_eq!(fs::read(&canonical).expect("read extracted"), fake_so);
        verify_extracted_lib_size_and_sha256(&canonical, &synthetic_spec)
            .expect("extracted lib sha256 must verify");
    }

    #[test]
    fn rejects_tgz_with_trailing_path_traversal_without_persisting_library() {
        let tmp = TempDir::new().expect("tempdir");
        let archive = tmp.path().join("evil-pdfium.tgz");
        let file = File::create(&archive).expect("create evil tgz");
        let enc = GzEncoder::new(file, Compression::fast());
        let mut builder = tar::Builder::new(enc);

        let lib_payload = b"\x7fELF-FAKE-PDFIUM-8206";
        let mut lib_header = tar::Header::new_gnu();
        lib_header.set_entry_type(tar::EntryType::Regular);
        lib_header.set_mode(0o755);
        lib_header.set_size(lib_payload.len() as u64);
        lib_header.set_cksum();
        builder
            .append_data(&mut lib_header, "./lib/libpdfium.so", &lib_payload[..])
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

        let spec = pdfium_target_spec("x86_64-unknown-linux-gnu").expect("linux spec");
        let out_dir = tmp.path().join("out");
        let err = extract_pdfium_lib_from_archive(&archive, spec, &out_dir)
            .expect_err("must reject path traversal");
        assert!(
            err.contains("traversal") || err.contains("unsafe"),
            "unexpected error: {err}"
        );
        assert!(
            !out_dir.join("libpdfium.so").exists(),
            "libpdfium.so must not be persisted when archive fails validation"
        );
    }

    #[test]
    fn extracted_lib_verification_rejects_corrupted_cache() {
        let tmp = TempDir::new().expect("tempdir");
        let bogus = tmp.path().join("libpdfium.so");
        fs::write(&bogus, b"corrupted").expect("write bogus");

        let spec = pdfium_target_spec("x86_64-unknown-linux-gnu").expect("linux spec");
        let err = verify_extracted_lib_size_and_sha256(&bogus, spec)
            .expect_err("must reject corrupted cached library");
        assert!(
            err.contains("size mismatch") || err.contains("SHA-256"),
            "unexpected error: {err}"
        );
    }
}
