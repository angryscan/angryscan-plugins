//! End-to-end integration tests for the 6 official M3a native plugins:
//! - Full `.adsbundle` packaging and verification via `xtask`
//! - `ldd` audit on all 6 native `cdylib` artifacts (0 forbidden C libs)
//! - Live E2E `angryscan plugin verify/install`, `angryscan scan --export parquet` (default and
//!   `--include-value-hmac`), and `angryscan reveal` for hostile `.sqlite`, `.parquet`,
//!   `.zip -> .parquet`, `.xls`, `.doc`, `.ppt`, and `.msg`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use arrow_array::{Array, Int64Array, RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use bytes::Bytes;
use cfb::CompoundFile;
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use rusqlite::Connection;
use serde_json::Value;
use tempfile::TempDir;
use xtask::{
    BundleBuildOptions, CompanionSpec, ModulePackageInput, build_and_sign_bundle, generate_keypair,
    self_verify_bundle,
};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask has workspace parent")
        .to_path_buf()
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

fn build_hostile_sqlite_bytes(tmp_dir: &Path) -> Vec<u8> {
    let db_path = tmp_dir.join("_build_hostile.sqlite");
    let conn = Connection::open(&db_path).expect("create sqlite");
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         CREATE TABLE parent (id INTEGER PRIMARY KEY);
         INSERT INTO parent (id) VALUES (1);
         CREATE TABLE customers (
             id INTEGER PRIMARY KEY,
             parent_id INTEGER REFERENCES parent(id),
             email TEXT,
             note TEXT
         );
         CREATE TABLE trigger_log (fired INTEGER);
         CREATE TRIGGER hostile_trig AFTER INSERT ON customers BEGIN
             INSERT INTO trigger_log VALUES (1);
         END;
         CREATE VIEW hostile_view AS SELECT email FROM customers;
         INSERT INTO customers (id, parent_id, email, note) VALUES
             (1, 1, 'sqlite_alice@example.com', 'card 4532 0151 1283 0366');
         PRAGMA wal_checkpoint(FULL);",
    )
    .expect("populate sqlite");
    drop(conn);
    let bytes = fs::read(&db_path).expect("read sqlite");
    assert_eq!(
        &bytes[18..20],
        &[2, 2],
        "E2E hostile.sqlite must retain WAL format bytes [2, 2] in SQLite header"
    );
    bytes
}

fn build_parquet_bytes(email: &str, note: &str) -> Vec<u8> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("email", DataType::Utf8, true),
        Field::new("note", DataType::Utf8, true),
    ]));
    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(Int64Array::from(vec![1])),
            Arc::new(StringArray::from(vec![Some(email)])),
            Arc::new(StringArray::from(vec![Some(note)])),
        ],
    )
    .expect("batch");
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let mut buf = Vec::new();
    {
        let mut writer = ArrowWriter::try_new(&mut buf, schema, Some(props)).expect("writer");
        writer.write(&batch).expect("write");
        writer.close().expect("close");
    }
    buf
}

fn build_zip_with_entry(entry_name: &str, data: &[u8]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut buf);
        zip.start_file(entry_name, SimpleFileOptions::default())
            .expect("start_file");
        zip.write_all(data).expect("write_all");
        zip.finish().expect("finish");
    }
    buf.into_inner()
}

fn build_synthetic_doc(text: &str) -> Vec<u8> {
    let mut word_doc = vec![0u8; 512];
    word_doc[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes());
    word_doc[10..12].copy_from_slice(&0x0200u16.to_le_bytes());

    let text_offset = word_doc.len();
    word_doc.extend_from_slice(text.as_bytes());

    let mut plc = Vec::new();
    plc.extend_from_slice(&0u32.to_le_bytes());
    plc.extend_from_slice(&u32::try_from(text.len()).unwrap().to_le_bytes());
    let fc = (u32::try_from(text_offset * 2).unwrap()) | 0x4000_0000;
    plc.extend_from_slice(&0u16.to_le_bytes());
    plc.extend_from_slice(&fc.to_le_bytes());
    plc.extend_from_slice(&0u16.to_le_bytes());

    let mut table = Vec::new();
    table.push(0x02);
    table.extend_from_slice(&u32::try_from(plc.len()).unwrap().to_le_bytes());
    table.extend_from_slice(&plc);

    word_doc[0x01A2..0x01A6].copy_from_slice(&0u32.to_le_bytes());
    word_doc[0x01A6..0x01AA].copy_from_slice(&u32::try_from(table.len()).unwrap().to_le_bytes());

    let mut comp = CompoundFile::create(Cursor::new(Vec::new())).expect("cfb");
    comp.create_stream("/WordDocument")
        .unwrap()
        .write_all(&word_doc)
        .unwrap();
    comp.create_stream("/1Table")
        .unwrap()
        .write_all(&table)
        .unwrap();
    comp.into_inner().into_inner()
}

fn build_synthetic_ppt(slide_text: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0x0FA8u16.to_le_bytes());
    body.extend_from_slice(&u32::try_from(slide_text.len()).unwrap().to_le_bytes());
    body.extend_from_slice(slide_text.as_bytes());

    let mut ppt = Vec::new();
    ppt.extend_from_slice(&0x000Fu16.to_le_bytes());
    ppt.extend_from_slice(&0x03EEu16.to_le_bytes());
    ppt.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
    ppt.extend_from_slice(&body);

    let mut comp = CompoundFile::create(Cursor::new(Vec::new())).expect("cfb");
    comp.create_stream("/PowerPoint Document")
        .unwrap()
        .write_all(&ppt)
        .unwrap();
    comp.into_inner().into_inner()
}

fn utf16le_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn build_synthetic_msg() -> Vec<u8> {
    let mut comp = CompoundFile::create(Cursor::new(Vec::new())).expect("cfb");
    comp.create_stream("/__substg1.0_0037001F")
        .unwrap()
        .write_all(&utf16le_bytes("Subject msg_hdr@example.com"))
        .unwrap();
    comp.create_stream("/__substg1.0_1000001F")
        .unwrap()
        .write_all(&utf16le_bytes("Body msg_body@example.com"))
        .unwrap();
    comp.create_storage("/__attach_version1.0_#00000000")
        .unwrap();
    comp.create_stream("/__attach_version1.0_#00000000/__substg1.0_3707001F")
        .unwrap()
        .write_all(&utf16le_bytes("note.txt"))
        .unwrap();
    comp.create_stream("/__attach_version1.0_#00000000/__substg1.0_37010102")
        .unwrap()
        .write_all(b"Attachment msg_att@example.com")
        .unwrap();
    comp.into_inner().into_inner()
}

fn push_biff(out: &mut Vec<u8>, id: u16, payload: &[u8]) {
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_le_bytes());
    out.extend_from_slice(payload);
}

fn build_synthetic_xls(sheet_name: &str, cell_a1: &str) -> Vec<u8> {
    let mut wb = Vec::new();
    let mut bof_g = [0u8; 16];
    bof_g[0..2].copy_from_slice(&0x0600u16.to_le_bytes());
    bof_g[2..4].copy_from_slice(&0x0005u16.to_le_bytes());
    push_biff(&mut wb, 0x0809, &bof_g);
    push_biff(&mut wb, 0x0042, &1200u16.to_le_bytes());

    let offset_pos = wb.len() + 4;
    let mut bs = Vec::new();
    bs.extend_from_slice(&0u32.to_le_bytes());
    bs.push(0);
    bs.push(0);
    bs.push(u8::try_from(sheet_name.len()).unwrap());
    bs.push(0);
    bs.extend_from_slice(sheet_name.as_bytes());
    push_biff(&mut wb, 0x0085, &bs);
    push_biff(&mut wb, 0x000A, &[]);

    let ws_off = u32::try_from(wb.len()).unwrap();
    wb[offset_pos..offset_pos + 4].copy_from_slice(&ws_off.to_le_bytes());

    let mut bof_ws = [0u8; 16];
    bof_ws[0..2].copy_from_slice(&0x0600u16.to_le_bytes());
    bof_ws[2..4].copy_from_slice(&0x0010u16.to_le_bytes());
    push_biff(&mut wb, 0x0809, &bof_ws);

    let mut label = Vec::new();
    label.extend_from_slice(&0u16.to_le_bytes());
    label.extend_from_slice(&0u16.to_le_bytes());
    label.extend_from_slice(&0u16.to_le_bytes());
    label.extend_from_slice(&u16::try_from(cell_a1.len()).unwrap().to_le_bytes());
    label.push(0);
    label.extend_from_slice(cell_a1.as_bytes());
    push_biff(&mut wb, 0x0204, &label);
    push_biff(&mut wb, 0x000A, &[]);

    let mut comp = CompoundFile::create(Cursor::new(Vec::new())).expect("cfb");
    comp.create_stream("/Workbook")
        .unwrap()
        .write_all(&wb)
        .unwrap();
    comp.into_inner().into_inner()
}

fn build_encrypted_ole2() -> Vec<u8> {
    let mut comp = CompoundFile::create(Cursor::new(Vec::new())).expect("cfb");
    comp.create_stream("/EncryptedPackage")
        .unwrap()
        .write_all(b"encrypted-payload")
        .unwrap();
    comp.into_inner().into_inner()
}

#[test]
fn packages_and_self_verifies_all_six_official_plugins_adsbundle() {
    let ws = workspace_root();
    let tmp = TempDir::new().expect("tempdir");
    let keypair = generate_keypair().expect("keygen");
    let bundle_path = tmp.path().join("all-six-official.adsbundle");

    // Provide a companion placeholder for pdfium so companion packaging is always verified.
    let dummy_pdfium = tmp.path().join("libpdfium.so");
    fs::write(&dummy_pdfium, b"ELF-COMPANION-TEST").expect("write dummy companion");

    let modules = vec![
        ModulePackageInput {
            plugin_dir: ws.join("plugins/extractors/ads-extractor-pdfium"),
            artifact_path: None,
            target_triple: None,
            registry_target_triple: None,
            extra_companions: vec![CompanionSpec {
                source_path: dummy_pdfium,
                install_relpath: String::from("libpdfium.so"),
            }],
        },
        ModulePackageInput {
            plugin_dir: ws.join("plugins/extractors/ads-extractor-libarchive"),
            artifact_path: None,
            target_triple: None,
            registry_target_triple: None,
            extra_companions: Vec::new(),
        },
        ModulePackageInput {
            plugin_dir: ws.join("plugins/extractors/ads-extractor-sqlite"),
            artifact_path: None,
            target_triple: None,
            registry_target_triple: None,
            extra_companions: Vec::new(),
        },
        ModulePackageInput {
            plugin_dir: ws.join("plugins/extractors/ads-extractor-parquet"),
            artifact_path: None,
            target_triple: None,
            registry_target_triple: None,
            extra_companions: Vec::new(),
        },
        ModulePackageInput {
            plugin_dir: ws.join("plugins/extractors/ads-extractor-legacy-office"),
            artifact_path: None,
            target_triple: None,
            registry_target_triple: None,
            extra_companions: Vec::new(),
        },
        ModulePackageInput {
            plugin_dir: ws.join("plugins/exporters/ads-exporter-parquet"),
            artifact_path: None,
            target_triple: None,
            registry_target_triple: None,
            extra_companions: Vec::new(),
        },
    ];

    let report = build_and_sign_bundle(&BundleBuildOptions {
        workspace_root: ws.clone(),
        output_path: bundle_path.clone(),
        release: false,
        modules,
        signing_key_bytes: keypair.signing_key_bytes,
        generated_at: None,
        validate_wasm: false,
    })
    .expect("build_and_sign_bundle all 6");
    assert_eq!(report.module_count, 6);

    self_verify_bundle(&bundle_path, &report.verifying_key_bytes, tmp.path())
        .expect("self_verify_bundle all 6");

    // On Linux, also run ldd audit on all 6 native cdylibs.
    #[cfg(target_os = "linux")]
    {
        let target_debug = ws.join("target").join("debug");
        let libs = [
            "libads_extractor_pdfium.so",
            "libads_extractor_libarchive.so",
            "libads_extractor_sqlite.so",
            "libads_extractor_parquet.so",
            "libads_extractor_legacy_office.so",
            "libads_exporter_parquet.so",
        ];
        for lib in libs {
            let path = target_debug.join(lib);
            assert!(
                path.is_file(),
                "expected built cdylib at {}",
                path.display()
            );
            let out = Command::new("ldd").arg(&path).output().expect("run ldd");
            assert!(out.status.success(), "ldd failed for {lib}");
            let stdout = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            for forbidden in ["liblzo2", "nettle", "libacl", "libunrar"] {
                assert!(
                    !stdout.contains(forbidden),
                    "forbidden dynamic link '{forbidden}' found in {lib}:\n{stdout}"
                );
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn e2e_sqlite_parquet_legacy_office_scan_reveal_and_parquet_export() {
    let ws_root = workspace_root();
    let Some((cli, host, packs_dir)) = find_angryscan_binaries(&ws_root) else {
        eprintln!(
            "skipping e2e_sqlite_parquet_legacy_office_scan_reveal_and_parquet_export: sibling angryscan release binaries or .adspack dir not found"
        );
        return;
    };
    let packs_str = packs_dir.to_str().unwrap();

    let tmp = TempDir::new().expect("tempdir");
    let bundle_path = tmp.path().join("m3a-four-plugins.adsbundle");
    let keypair = generate_keypair().expect("keygen");

    let report = build_and_sign_bundle(&BundleBuildOptions {
        workspace_root: ws_root.clone(),
        output_path: bundle_path.clone(),
        release: false,
        modules: vec![
            ModulePackageInput {
                plugin_dir: ws_root.join("plugins/extractors/ads-extractor-sqlite"),
                artifact_path: None,
                target_triple: None,
                registry_target_triple: None,
                extra_companions: Vec::new(),
            },
            ModulePackageInput {
                plugin_dir: ws_root.join("plugins/extractors/ads-extractor-parquet"),
                artifact_path: None,
                target_triple: None,
                registry_target_triple: None,
                extra_companions: Vec::new(),
            },
            ModulePackageInput {
                plugin_dir: ws_root.join("plugins/exporters/ads-exporter-parquet"),
                artifact_path: None,
                target_triple: None,
                registry_target_triple: None,
                extra_companions: Vec::new(),
            },
            ModulePackageInput {
                plugin_dir: ws_root.join("plugins/extractors/ads-extractor-legacy-office"),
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
    assert_eq!(report.module_count, 4);

    let workspace_dir = tmp.path().join("workspace");
    let ws_str = workspace_dir.to_str().unwrap();
    let bundle_str = bundle_path.to_str().unwrap();
    let pubkey_hex = keypair.verifying_key_hex();

    // 1. Verify and install bundle via angryscan CLI
    let _ = run_cli_json(
        &cli,
        &host,
        &[
            "plugin",
            "verify",
            "--pubkey",
            &pubkey_hex,
            "--json",
            bundle_str,
        ],
    );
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

    // 2. Prepare fixtures (including hostile .sqlite + adjacent -wal decoy, .parquet, .zip->.parquet,
    //    .doc, .xls, .ppt, .msg, clean.txt, encrypted.doc, and broken.sqlite)
    let fixtures_dir = tmp.path().join("fixtures");
    fs::create_dir_all(&fixtures_dir).expect("mkdir fixtures");

    let sqlite_dir = fixtures_dir.join("sqlite_case");
    fs::create_dir_all(&sqlite_dir).expect("mkdir sqlite_case");
    let sqlite_path = sqlite_dir.join("hostile.sqlite");
    let hostile_sqlite_before = build_hostile_sqlite_bytes(tmp.path());
    fs::write(&sqlite_path, &hostile_sqlite_before).expect("write sqlite");
    let wal_decoy_path = sqlite_dir.join("hostile.sqlite-wal");
    let wal_decoy_bytes = b"DO-NOT-TOUCH-WAL-DECOY";
    fs::write(&wal_decoy_path, wal_decoy_bytes).expect("write wal decoy");

    let parquet_path = fixtures_dir.join("records.parquet");
    fs::write(
        &parquet_path,
        build_parquet_bytes("pq_alice@example.com", "card 4532 0151 1283 0366"),
    )
    .expect("write parquet");

    let nested_zip_path = fixtures_dir.join("nested.zip");
    fs::write(
        &nested_zip_path,
        build_zip_with_entry(
            "inner.parquet",
            &build_parquet_bytes("nested_pq@example.com", "nested secret"),
        ),
    )
    .expect("write nested.zip");

    let doc_path = fixtures_dir.join("legacy.doc");
    fs::write(&doc_path, build_synthetic_doc("Word doc_alice@example.com")).expect("write doc");

    let xls_path = fixtures_dir.join("legacy.xls");
    fs::write(
        &xls_path,
        build_synthetic_xls("Sheet1", "xls_alice@example.com"),
    )
    .expect("write xls");

    let ppt_path = fixtures_dir.join("legacy.ppt");
    fs::write(
        &ppt_path,
        build_synthetic_ppt("Slide ppt_alice@example.com"),
    )
    .expect("write ppt");

    let msg_path = fixtures_dir.join("legacy.msg");
    fs::write(&msg_path, build_synthetic_msg()).expect("write msg");

    let clean_path = fixtures_dir.join("clean.txt");
    fs::write(&clean_path, b"just some harmless clean text without pii\n").expect("write clean");

    let encrypted_path = fixtures_dir.join("encrypted.doc");
    fs::write(&encrypted_path, build_encrypted_ole2()).expect("write encrypted");

    let broken_sqlite_path = fixtures_dir.join("broken.sqlite");
    fs::write(&broken_sqlite_path, b"SQLite format 3\0corrupted_truncated").expect("write broken");

    // 3. Scan with --export parquet (default: value_hmac MUST be null)
    let export_default_path = tmp.path().join("export_default.parquet");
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
            "--export",
            "parquet",
            "--export-out",
            export_default_path.to_str().unwrap(),
            "--json",
            fixtures_dir.to_str().unwrap(),
        ],
    );
    let scan_id = scan_json["scan_ulid"]
        .as_str()
        .or_else(|| scan_json["scan_id"].as_str())
        .or_else(|| scan_json["id"].as_str())
        .unwrap_or_else(|| panic!("missing scan_ulid in scan JSON: {scan_json}"))
        .to_owned();

    // Verify hostile.sqlite itself and -wal decoy are byte-for-byte untouched and no new sidecars exist
    assert_eq!(
        fs::read(&sqlite_path).expect("read hostile.sqlite after scan"),
        hostile_sqlite_before,
        "hostile.sqlite must remain byte-for-byte untouched after scan (0 trigger writes)"
    );
    assert_eq!(
        fs::read(&wal_decoy_path).expect("read wal decoy"),
        wal_decoy_bytes
    );
    let sqlite_entries: BTreeSet<String> = fs::read_dir(&sqlite_dir)
        .expect("readdir sqlite_dir")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        sqlite_entries,
        BTreeSet::from([
            String::from("hostile.sqlite"),
            String::from("hostile.sqlite-wal"),
        ]),
        "unexpected sidecar or temp files created next to hostile.sqlite"
    );

    // Inspect default exported Parquet
    let (record_types, statuses, hmac_non_null_default) =
        inspect_exported_parquet(&export_default_path);
    assert!(record_types.contains("object"), "missing object rows");
    assert!(record_types.contains("finding"), "missing finding rows");
    assert!(record_types.contains("distinct"), "missing distinct rows");
    assert!(statuses.contains("affected"), "missing affected status");
    assert!(statuses.contains("clean"), "missing clean status");
    assert!(statuses.contains("skipped"), "missing skipped status");
    assert!(statuses.contains("errored"), "missing errored status");
    assert_eq!(
        hmac_non_null_default, 0,
        "value_hmac must be absent/null by default"
    );

    // 4. Scan with --include-value-hmac --export parquet
    let export_hmac_path = tmp.path().join("export_hmac.parquet");
    let _ = run_cli_json(
        &cli,
        &host,
        &[
            "scan",
            "--workspace",
            ws_str,
            "--packs",
            packs_str,
            "--allow-untrusted-packs",
            "--include-value-hmac",
            "--export",
            "parquet",
            "--export-out",
            export_hmac_path.to_str().unwrap(),
            "--json",
            fixtures_dir.to_str().unwrap(),
        ],
    );
    let (_, _, hmac_non_null_enabled) = inspect_exported_parquet(&export_hmac_path);
    assert!(
        hmac_non_null_enabled > 0,
        "expected 64-hex value_hmac when --include-value-hmac is set"
    );

    // 5. Reveal across SQLite, Parquet, nested ZIP->Parquet, DOC, XLS, PPT, MSG
    for (label, path, expected_substr) in [
        ("sqlite", &sqlite_path, "sqlite_alice@example.com"),
        ("parquet", &parquet_path, "pq_alice@example.com"),
        ("zip->parquet", &nested_zip_path, "nested_pq@example.com"),
        ("doc", &doc_path, "doc_alice@example.com"),
        ("xls", &xls_path, "xls_alice@example.com"),
        ("ppt", &ppt_path, "ppt_alice@example.com"),
        ("msg", &msg_path, "msg_body@example.com"),
    ] {
        let rev = run_cli_json(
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
                path.to_str().unwrap(),
                "--context",
                "--context-mode",
                "raw",
                "--json",
            ],
        );
        let rev_str = rev.to_string();
        assert!(
            has_exact_verified_status(&rev),
            "expected Verified reveal for {label}, got: {rev_str}"
        );
        assert!(
            rev_str.contains(expected_substr),
            "expected '{expected_substr}' in reveal output for {label}, got: {rev_str}"
        );
    }
}

fn inspect_exported_parquet(path: &Path) -> (BTreeSet<String>, BTreeSet<String>, usize) {
    let bytes = fs::read(path).expect("read exported parquet");
    let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(bytes))
        .expect("open exported parquet")
        .build()
        .expect("build reader");

    let mut record_types = BTreeSet::new();
    let mut statuses = BTreeSet::new();
    let mut non_null_hmacs = 0usize;

    for batch in reader {
        let batch = batch.expect("batch");
        let rt_col = batch
            .column_by_name("record_type")
            .expect("record_type")
            .as_any()
            .downcast_ref::<StringArray>()
            .expect("utf8");
        let st_col = batch
            .column_by_name("object_status")
            .expect("object_status")
            .as_any()
            .downcast_ref::<StringArray>()
            .expect("utf8");
        let hmac_col = batch
            .column_by_name("value_hmac")
            .expect("value_hmac")
            .as_any()
            .downcast_ref::<StringArray>()
            .expect("utf8");
        let raw_col = batch
            .column_by_name("raw_value")
            .expect("raw_value")
            .as_any()
            .downcast_ref::<StringArray>()
            .expect("utf8");
        assert_eq!(
            raw_col.null_count(),
            batch.num_rows(),
            "raw_value must remain null when raw values are disabled"
        );

        for i in 0..batch.num_rows() {
            record_types.insert(rt_col.value(i).to_owned());
            if !st_col.is_null(i) {
                statuses.insert(st_col.value(i).to_owned());
            }
            if !hmac_col.is_null(i) {
                let h = hmac_col.value(i);
                assert_eq!(h.len(), 64, "value_hmac must be 64-char hex, got '{h}'");
                assert!(
                    h.bytes().all(|b| b.is_ascii_hexdigit()),
                    "value_hmac must be hex, got '{h}'"
                );
                non_null_hmacs += 1;
            }
        }
    }

    (record_types, statuses, non_null_hmacs)
}
