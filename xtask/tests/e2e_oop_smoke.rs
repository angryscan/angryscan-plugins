//! Live end-to-end out-of-process (`ads-plugin-host`) smoke test for
//! `ads-extractor-pdfium` (rotated `cm` PDF) and `ads-extractor-libarchive` (RAR5 + CPIO).
//!
//! Runs automatically whenever `ADS_PDFIUM_LIB_DIR` (or the default local cache) and sibling
//! `../angryscan/target/release/{angryscan,ads-plugin-host}` binaries are available.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;
use xtask::{
    BundleBuildOptions, CompanionSpec, ModulePackageInput, build_and_sign_bundle, generate_keypair,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask has workspace parent")
        .to_path_buf()
}

fn pdfium_platform_lib_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "pdfium.dll"
    } else if cfg!(target_os = "macos") {
        "libpdfium.dylib"
    } else {
        "libpdfium.so"
    }
}

fn find_pdfium_lib() -> Option<PathBuf> {
    let lib_name = pdfium_platform_lib_name();
    if let Ok(dir) = std::env::var("ADS_PDFIUM_LIB_DIR")
        && !dir.trim().is_empty()
    {
        let p = PathBuf::from(dir.trim()).join(lib_name);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        let p = PathBuf::from(xdg.trim())
            .join("angryscan-pdfium")
            .join("chromium-8206")
            .join("lib")
            .join(lib_name);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        let p = PathBuf::from(home.trim())
            .join(".cache")
            .join("angryscan-pdfium")
            .join("chromium-8206")
            .join("lib")
            .join(lib_name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn find_angryscan_binaries(ws_root: &Path) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let ads_root = ws_root.parent()?;
    let rel_dir = ads_root.join("angryscan").join("target").join("release");
    let cli = rel_dir.join("angryscan");
    let host = rel_dir.join("ads-plugin-host");
    let packs_dir = std::env::var("ADS_PACKS_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map_or_else(
            || ads_root.join("angryscan-detectors").join("dist"),
            PathBuf::from,
        );
    if cli.is_file() && host.is_file() && packs_dir.is_dir() {
        Some((cli, host, packs_dir))
    } else {
        None
    }
}

fn build_rotated_pdf(card_text: &str) -> Vec<u8> {
    let stream = format!("q 0 1 -1 0 100 100 cm BT /F1 12 Tf ({card_text}) Tj ET Q");
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets: Vec<usize> = vec![0];
    let mut push_obj = |body: &[u8]| {
        offsets.push(pdf.len());
        pdf.extend_from_slice(body);
    };
    push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    push_obj(b"2 0 obj\n<< /Type /Pages /Kids [4 0 R] /Count 1 >>\nendobj\n");
    push_obj(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
    push_obj(
        b"4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents 5 0 R >>\nendobj\n",
    );
    push_obj(
        format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{stream}\nendstream\nendobj\n",
            stream.len()
        )
        .as_bytes(),
    );
    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", offsets.len()).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for &off in &offsets[1..] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            offsets.len()
        )
        .as_bytes(),
    );
    pdf
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn push_rar5_vint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_rar5_block(out: &mut Vec<u8>, header_body: &[u8], data: &[u8]) {
    let mut block = Vec::new();
    push_rar5_vint(&mut block, header_body.len() as u64);
    block.extend_from_slice(header_body);
    let crc = crc32_ieee(&block);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&block);
    out.extend_from_slice(data);
}

fn build_rar5(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Rar!\x1A\x07\x01\x00");

    let mut main_hdr = Vec::new();
    push_rar5_vint(&mut main_hdr, 1);
    push_rar5_vint(&mut main_hdr, 0);
    push_rar5_vint(&mut main_hdr, 0);
    push_rar5_block(&mut out, &main_hdr, &[]);

    for (name, data) in entries {
        let mut fh = Vec::new();
        push_rar5_vint(&mut fh, 2);
        push_rar5_vint(&mut fh, 0x0002);
        push_rar5_vint(&mut fh, data.len() as u64);
        push_rar5_vint(&mut fh, 0x0004);
        push_rar5_vint(&mut fh, data.len() as u64);
        push_rar5_vint(&mut fh, 0o100_644);
        fh.extend_from_slice(&crc32_ieee(data).to_le_bytes());
        push_rar5_vint(&mut fh, 0);
        push_rar5_vint(&mut fh, 1);
        push_rar5_vint(&mut fh, name.len() as u64);
        fh.extend_from_slice(name.as_bytes());
        push_rar5_block(&mut out, &fh, data);
    }

    let mut end_hdr = Vec::new();
    push_rar5_vint(&mut end_hdr, 5);
    push_rar5_vint(&mut end_hdr, 0);
    push_rar5_vint(&mut end_hdr, 0);
    push_rar5_block(&mut out, &end_hdr, &[]);
    out
}

fn run_cli_json(cli: &Path, host: &Path, args: &[&str]) -> Value {
    let out = Command::new(cli)
        .args(args)
        .env("ADS_PLUGIN_HOST_PATH", host)
        .output()
        .expect("spawn angryscan CLI");
    assert!(
        out.status.success(),
        "angryscan {:?} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "failed to parse JSON from angryscan {:?}: {err}\nstdout:\n{}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn has_exact_verified_status(value: &Value) -> bool {
    match value {
        Value::String(s) => s.eq_ignore_ascii_case("verified"),
        Value::Array(items) => items.iter().any(has_exact_verified_status),
        Value::Object(map) => map.values().any(has_exact_verified_status),
        _ => false,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn e2e_oop_pdfium_and_libarchive_scan_and_reveal() {
    let ws_root = workspace_root();
    let lib_name = pdfium_platform_lib_name();
    let Some(pdfium_lib) = find_pdfium_lib() else {
        eprintln!("skipping e2e_oop_pdfium_and_libarchive_scan_and_reveal: {lib_name} not found");
        return;
    };
    let Some((cli, host, packs_dir)) = find_angryscan_binaries(&ws_root) else {
        eprintln!(
            "skipping e2e_oop_pdfium_and_libarchive_scan_and_reveal: sibling angryscan release binaries or .adspack dir not found"
        );
        return;
    };
    let packs_str = packs_dir.to_str().unwrap();

    let tmp = TempDir::new().expect("tempdir");
    let bundle_path = tmp.path().join("official-m3a.adsbundle");
    let keypair = generate_keypair().expect("generate keypair");

    let report = build_and_sign_bundle(&BundleBuildOptions {
        workspace_root: ws_root.clone(),
        output_path: bundle_path.clone(),
        release: false,
        modules: vec![
            ModulePackageInput {
                plugin_dir: ws_root.join("plugins/extractors/ads-extractor-pdfium"),
                artifact_path: None,
                target_triple: None,
                registry_target_triple: None,
                extra_companions: vec![CompanionSpec {
                    source_path: pdfium_lib,
                    install_relpath: String::from(lib_name),
                }],
            },
            ModulePackageInput {
                plugin_dir: ws_root.join("plugins/extractors/ads-extractor-libarchive"),
                artifact_path: None,
                target_triple: None,
                registry_target_triple: None,
                extra_companions: Vec::new(),
            },
        ],
        signing_key_bytes: keypair.signing_key_bytes,
        generated_at: None,
        validate_wasm: false,
    })
    .expect("build_and_sign_bundle");
    assert_eq!(report.module_count, 2);

    let workspace_dir = tmp.path().join("workspace");
    let fixtures_dir = tmp.path().join("fixtures");
    fs::create_dir_all(&fixtures_dir).expect("create fixtures dir");

    // Install & trust & enable both OOP plugins
    let ws_str = workspace_dir.to_str().unwrap();
    let bundle_str = bundle_path.to_str().unwrap();
    let pubkey_hex = keypair.verifying_key_hex();
    let _ = run_cli_json(
        &cli,
        &host,
        &[
            "plugin",
            "install",
            "--workspace",
            ws_str,
            "--pubkey",
            &pubkey_hex,
            "--trust",
            "--enable",
            "--json",
            bundle_str,
        ],
    );

    // Create rotated cm PDF + RAR5 archive containing a valid Luhn card + email
    let pdf_path = fixtures_dir.join("rotated.pdf");
    fs::write(
        &pdf_path,
        build_rotated_pdf("Customer card 4532 0151 1283 0366 email alice@example.com"),
    )
    .expect("write rotated.pdf");

    let rar_path = fixtures_dir.join("archive.rar");
    fs::write(
        &rar_path,
        build_rar5(&[(
            "docs/payment.txt",
            b"Customer card 4532-0151-1283-0366 email bob@example.com\n",
        )]),
    )
    .expect("write archive.rar");

    // Scan via OOP ads-plugin-host workers
    let scan_json = run_cli_json(
        &cli,
        &host,
        &[
            "scan",
            "--workspace",
            ws_str,
            "--packs",
            packs_str,
            "--allow-untrusted-packs",
            "--json",
            fixtures_dir.to_str().unwrap(),
        ],
    );
    let scan_id = scan_json["scan_ulid"]
        .as_str()
        .or_else(|| scan_json["scan_id"].as_str())
        .or_else(|| scan_json["id"].as_str())
        .unwrap_or_else(|| panic!("missing scan_ulid/scan_id in scan JSON: {scan_json}"))
        .to_owned();
    assert_eq!(scan_json["affected_objects"].as_u64(), Some(2));
    assert_eq!(scan_json["errored_objects"].as_u64(), Some(0));
    assert_eq!(scan_json["skipped_objects"].as_u64(), Some(0));
    assert!(
        scan_json["total_occurrences"].as_u64().unwrap_or(0) >= 4,
        "expected findings from both rotated PDF and RAR5 archive, got scan JSON: {scan_json}"
    );

    // Reveal rotated PDF finding (resolved via OOP PDFium `resolve_locator_text`)
    let pdf_reveal = run_cli_json(
        &cli,
        &host,
        &[
            "reveal",
            "--workspace",
            ws_str,
            "--packs",
            packs_str,
            "--allow-untrusted-packs",
            "--scan",
            &scan_id,
            "--uri",
            pdf_path.to_str().unwrap(),
            "--context",
            "--context-mode",
            "raw",
            "--json",
        ],
    );
    let pdf_reveal_str = pdf_reveal.to_string();
    assert!(
        has_exact_verified_status(&pdf_reveal),
        "expected exact Verified reveal status for rotated PDF, got: {pdf_reveal_str}"
    );
    assert!(
        pdf_reveal_str.contains("4532 0151 1283 0366")
            || pdf_reveal_str.contains("alice@example.com"),
        "expected revealed PII text from rotated PDF, got: {pdf_reveal_str}"
    );

    // Reveal RAR5 finding (resolved via OOP libarchive `resolve_archive_entry`)
    let rar_reveal = run_cli_json(
        &cli,
        &host,
        &[
            "reveal",
            "--workspace",
            ws_str,
            "--packs",
            packs_str,
            "--allow-untrusted-packs",
            "--scan",
            &scan_id,
            "--uri",
            rar_path.to_str().unwrap(),
            "--context",
            "--context-mode",
            "raw",
            "--json",
        ],
    );
    let rar_reveal_str = rar_reveal.to_string();
    assert!(
        has_exact_verified_status(&rar_reveal),
        "expected exact Verified reveal status for RAR5 archive, got: {rar_reveal_str}"
    );
    assert!(
        rar_reveal_str.contains("4532-0151-1283-0366")
            || rar_reveal_str.contains("bob@example.com"),
        "expected revealed PII text from RAR5 archive, got: {rar_reveal_str}"
    );
}
