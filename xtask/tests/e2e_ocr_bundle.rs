//! Live end-to-end out-of-process (`ads-plugin-host`) test for the signed
//! `ads-extractor-ocr` `.adsbundle` against `angryscan` release binaries.
//!
//! Run with:
//! ```bash
//! cargo test -p xtask --test e2e_ocr_bundle --offline -- --ignored --nocapture
//! ```

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::Value;
use tempfile::TempDir;
use xtask::{
    BundleBuildOptions, CompanionSpec, ModulePackageInput, build_and_sign_bundle,
    default_ocr_models_cache_dir, default_onnxruntime_target_dir, default_pdfium_target_dir,
    generate_keypair, host_target_triple, onnxruntime_target_spec, pdfium_target_spec,
};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

const DEFAULT_OCR_MODEL_ID: &str = "ppocrv5-eslav-mobile-v1";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask has workspace parent")
        .to_path_buf()
}

fn ort_platform_lib_name(target_triple: &str) -> &'static str {
    onnxruntime_target_spec(target_triple)
        .unwrap_or_else(|err| panic!("unsupported ONNX Runtime target '{target_triple}': {err}"))
        .canonical_lib_filename
}

fn pdfium_platform_lib_name(target_triple: &str) -> &'static str {
    pdfium_target_spec(target_triple)
        .unwrap_or_else(|err| panic!("unsupported PDFium target '{target_triple}': {err}"))
        .canonical_lib_filename
}

fn resolve_ort_lib(target_triple: &str) -> PathBuf {
    let lib_name = ort_platform_lib_name(target_triple);
    if let Ok(dir) = std::env::var("ADS_ONNXRUNTIME_LIB_DIR")
        && !dir.trim().is_empty()
    {
        let p = PathBuf::from(dir.trim()).join(lib_name);
        assert!(
            p.is_file(),
            "ADS_ONNXRUNTIME_LIB_DIR is set to '{}', but '{}' was not found",
            dir.trim(),
            p.display()
        );
        return p;
    }
    let fallback = default_onnxruntime_target_dir(target_triple)
        .expect("resolve default onnxruntime cache dir")
        .join(lib_name);
    assert!(
        fallback.is_file(),
        "missing {lib_name}: set ADS_ONNXRUNTIME_LIB_DIR or run `cargo run -p xtask -- fetch-onnxruntime` (checked '{}')",
        fallback.display()
    );
    fallback
}

fn resolve_pdfium_lib(target_triple: &str) -> PathBuf {
    let lib_name = pdfium_platform_lib_name(target_triple);
    if let Ok(dir) = std::env::var("ADS_PDFIUM_LIB_DIR")
        && !dir.trim().is_empty()
    {
        let p = PathBuf::from(dir.trim()).join(lib_name);
        assert!(
            p.is_file(),
            "ADS_PDFIUM_LIB_DIR is set to '{}', but '{}' was not found",
            dir.trim(),
            p.display()
        );
        return p;
    }
    let fallback = default_pdfium_target_dir(target_triple)
        .expect("resolve default pdfium cache dir")
        .join(lib_name);
    assert!(
        fallback.is_file(),
        "missing {lib_name}: set ADS_PDFIUM_LIB_DIR or run `cargo run -p xtask -- fetch-pdfium` (checked '{}')",
        fallback.display()
    );
    fallback
}

fn resolve_ocr_models_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("ADS_OCR_MODELS_DIR")
        && !dir.trim().is_empty()
    {
        let p = PathBuf::from(dir.trim());
        assert!(
            p.is_dir(),
            "ADS_OCR_MODELS_DIR is set to '{}', which is not an existing directory",
            p.display()
        );
        return p;
    }
    let fallback = default_ocr_models_cache_dir(DEFAULT_OCR_MODEL_ID)
        .expect("resolve default OCR models cache dir");
    assert!(
        fallback.is_dir(),
        "missing OCR models dir: set ADS_OCR_MODELS_DIR or run `cargo run -p xtask -- fetch-ocr-models` (checked '{}')",
        fallback.display()
    );
    fallback
}

fn resolve_angryscan_binaries(ws_root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ads_root = ws_root.parent().expect("workspace parent dir");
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
    assert!(
        cli.is_file(),
        "missing angryscan release binary at '{}'",
        cli.display()
    );
    assert!(
        host.is_file(),
        "missing ads-plugin-host release binary at '{}'",
        host.display()
    );
    assert!(
        packs_dir.is_dir(),
        "missing detector packs dir at '{}'",
        packs_dir.display()
    );
    (cli, host, packs_dir)
}

/// 5x7 monochrome bitmap glyphs for crisp synthetic OCR fixtures.
#[allow(clippy::too_many_lines)]
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b01000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b00110, 0b01000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00010, 0b01100,
        ],
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b00010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        'a' => [
            0b00000, 0b00000, 0b01110, 0b00001, 0b01111, 0b10001, 0b01111,
        ],
        'b' => [
            0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b11110,
        ],
        'c' => [
            0b00000, 0b00000, 0b01110, 0b10001, 0b10000, 0b10001, 0b01110,
        ],
        'd' => [
            0b00001, 0b00001, 0b01111, 0b10001, 0b10001, 0b10001, 0b01111,
        ],
        'e' => [
            0b00000, 0b00000, 0b01110, 0b10001, 0b11111, 0b10000, 0b01110,
        ],
        'f' => [
            0b00110, 0b01001, 0b01000, 0b11100, 0b01000, 0b01000, 0b01000,
        ],
        'g' => [
            0b00000, 0b01111, 0b10001, 0b10001, 0b01111, 0b00001, 0b01110,
        ],
        'h' => [
            0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b10001,
        ],
        'i' => [
            0b00100, 0b00000, 0b01100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'j' => [
            0b00010, 0b00000, 0b00110, 0b00010, 0b00010, 0b10010, 0b01100,
        ],
        'k' => [
            0b10000, 0b10000, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010,
        ],
        'l' => [
            0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'm' => [
            0b00000, 0b00000, 0b11010, 0b10101, 0b10101, 0b10101, 0b10001,
        ],
        'n' => [
            0b00000, 0b00000, 0b11110, 0b10001, 0b10001, 0b10001, 0b10001,
        ],
        'o' => [
            0b00000, 0b00000, 0b01110, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'p' => [
            0b00000, 0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000,
        ],
        'q' => [
            0b00000, 0b01111, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001,
        ],
        'r' => [
            0b00000, 0b00000, 0b10110, 0b11001, 0b10000, 0b10000, 0b10000,
        ],
        's' => [
            0b00000, 0b00000, 0b01111, 0b10000, 0b01110, 0b00001, 0b11110,
        ],
        't' => [
            0b01000, 0b01000, 0b11100, 0b01000, 0b01000, 0b01001, 0b00110,
        ],
        'u' => [
            0b00000, 0b00000, 0b10001, 0b10001, 0b10001, 0b10011, 0b01101,
        ],
        'v' => [
            0b00000, 0b00000, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'w' => [
            0b00000, 0b00000, 0b10001, 0b10101, 0b10101, 0b10101, 0b01010,
        ],
        'x' => [
            0b00000, 0b00000, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001,
        ],
        'y' => [
            0b00000, 0b10001, 0b10001, 0b10001, 0b01111, 0b00001, 0b01110,
        ],
        'z' => [
            0b00000, 0b00000, 0b11111, 0b00010, 0b00100, 0b01000, 0b11111,
        ],
        '@' => [
            0b01110, 0b10001, 0b10111, 0b10101, 0b10110, 0b10000, 0b01110,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100,
        ],
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        '_' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111,
        ],
        ' ' => [0b00000; 7],
        other => panic!("unsupported glyph in E2E test font: '{other}'"),
    }
}

struct RawRgbImage {
    width: u32,
    height: u32,
    rgb: Vec<u8>,
}

fn render_text_rgb(lines: &[&str], scale: u32, margin: u32) -> RawRgbImage {
    let max_chars = lines
        .iter()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(1);
    let char_w = 5 * scale;
    let char_h = 7 * scale;
    let char_gap = 2 * scale;
    let line_gap = 4 * scale;

    #[allow(clippy::cast_possible_truncation)]
    let content_w = (max_chars as u32) * (char_w + char_gap);
    #[allow(clippy::cast_possible_truncation)]
    let content_h =
        (lines.len() as u32) * char_h + (lines.len().saturating_sub(1) as u32) * line_gap;

    let width = (content_w + margin * 2).max(128);
    let height = (content_h + margin * 2).max(128);
    let mut rgb = vec![255u8; (width as usize) * (height as usize) * 3];

    for (line_idx, line) in lines.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        let base_y = margin + (line_idx as u32) * (char_h + line_gap);
        for (ch_idx, ch) in line.chars().enumerate() {
            let rows = glyph_5x7(ch);
            #[allow(clippy::cast_possible_truncation)]
            let base_x = margin + (ch_idx as u32) * (char_w + char_gap);
            for (r, &bits) in rows.iter().enumerate() {
                for c in 0..5u32 {
                    if ((bits >> (4 - c)) & 1) != 0 {
                        #[allow(clippy::cast_possible_truncation)]
                        let py0 = base_y + (r as u32) * scale;
                        let px0 = base_x + c * scale;
                        for dy in 0..scale {
                            for dx in 0..scale {
                                let off = (((py0 + dy) as usize) * (width as usize)
                                    + ((px0 + dx) as usize))
                                    * 3;
                                rgb[off] = 0;
                                rgb[off + 1] = 0;
                                rgb[off + 2] = 0;
                            }
                        }
                    }
                }
            }
        }
    }

    RawRgbImage { width, height, rgb }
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

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn encode_png(img: &RawRgbImage) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&img.width.to_be_bytes());
    ihdr.extend_from_slice(&img.height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(2); // color type: RGB
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    push_png_chunk(&mut out, *b"IHDR", &ihdr);

    let row_bytes = (img.width as usize) * 3;
    let mut raw_scanlines = Vec::with_capacity((row_bytes + 1) * (img.height as usize));
    for y in 0..(img.height as usize) {
        raw_scanlines.push(0); // filter type: None
        raw_scanlines.extend_from_slice(&img.rgb[y * row_bytes..(y + 1) * row_bytes]);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(&raw_scanlines)
        .expect("zlib compress PNG scanlines");
    let compressed = encoder.finish().expect("finish PNG zlib");
    push_png_chunk(&mut out, *b"IDAT", &compressed);
    push_png_chunk(&mut out, *b"IEND", &[]);
    out
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data).expect("zlib write");
    encoder.finish().expect("zlib finish")
}

fn build_scanned_pdf(img: &RawRgbImage) -> Vec<u8> {
    let compressed_rgb = zlib_compress(&img.rgb);
    let draw_w = 540.0_f64;
    let draw_h = draw_w * f64::from(img.height) / f64::from(img.width);
    let content_stream = format!("q {draw_w:.2} 0 0 {draw_h:.2} 28 500 cm /Im0 Do Q");

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets: Vec<usize> = vec![0];
    let mut push_obj = |body: &[u8]| {
        offsets.push(pdf.len());
        pdf.extend_from_slice(body);
    };

    push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    push_obj(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    push_obj(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
    );

    let mut img_obj = format!(
        "4 0 obj\n<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
        img.width,
        img.height,
        compressed_rgb.len()
    )
    .into_bytes();
    img_obj.extend_from_slice(&compressed_rgb);
    img_obj.extend_from_slice(b"\nendstream\nendobj\n");
    push_obj(&img_obj);

    push_obj(
        format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{content_stream}\nendstream\nendobj\n",
            content_stream.len()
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

fn build_hybrid_pdf(digital_page1_text: &str, scan_page2_img: &RawRgbImage) -> Vec<u8> {
    let compressed_rgb = zlib_compress(&scan_page2_img.rgb);
    let page1_stream = format!("BT /F1 18 Tf 50 700 Td ({digital_page1_text}) Tj ET");
    let draw_w = 540.0_f64;
    let draw_h = draw_w * f64::from(scan_page2_img.height) / f64::from(scan_page2_img.width);
    let page2_stream = format!("q {draw_w:.2} 0 0 {draw_h:.2} 28 500 cm /Im0 Do Q");

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets: Vec<usize> = vec![0];
    let mut push_obj = |body: &[u8]| {
        offsets.push(pdf.len());
        pdf.extend_from_slice(body);
    };

    push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    push_obj(b"2 0 obj\n<< /Type /Pages /Kids [4 0 R 6 0 R] /Count 2 >>\nendobj\n");
    push_obj(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
    push_obj(
        b"4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents 5 0 R >>\nendobj\n",
    );
    push_obj(
        format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{page1_stream}\nendstream\nendobj\n",
            page1_stream.len()
        )
        .as_bytes(),
    );
    push_obj(
        b"6 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 7 0 R >> >> /Contents 8 0 R >>\nendobj\n",
    );

    let mut img_obj = format!(
        "7 0 obj\n<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
        scan_page2_img.width,
        scan_page2_img.height,
        compressed_rgb.len()
    )
    .into_bytes();
    img_obj.extend_from_slice(&compressed_rgb);
    img_obj.extend_from_slice(b"\nendstream\nendobj\n");
    push_obj(&img_obj);

    push_obj(
        format!(
            "8 0 obj\n<< /Length {} >>\nstream\n{page2_stream}\nendstream\nendobj\n",
            page2_stream.len()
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

fn build_docx_with_media_png(png_bytes: &[u8]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();

        zip.start_file("[Content_Types].xml", opts)
            .expect("start [Content_Types].xml");
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#,
        )
        .expect("write [Content_Types].xml");

        zip.start_file("_rels/.rels", opts)
            .expect("start _rels/.rels");
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#,
        )
        .expect("write _rels/.rels");

        zip.start_file("word/document.xml", opts)
            .expect("start word/document.xml");
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Quarterly attachment report without inline identifiers.</w:t></w:r></w:p>
  </w:body>
</w:document>"#,
        )
        .expect("write word/document.xml");

        zip.start_file("word/media/scan.png", opts)
            .expect("start word/media/scan.png");
        zip.write_all(png_bytes).expect("write word/media/scan.png");

        zip.finish().expect("finish docx zip");
    }
    cursor.into_inner()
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
#[ignore = "requires ADS_OCR_MODELS_DIR, ADS_ONNXRUNTIME_LIB_DIR, ADS_PDFIUM_LIB_DIR and angryscan release binaries"]
#[allow(clippy::too_many_lines)]
fn e2e_ocr_bundle_scan_reveal_and_mask_refusal() {
    let ws_root = workspace_root();
    let target_triple = host_target_triple().expect("detect host target triple");
    let ort_lib = resolve_ort_lib(&target_triple);
    let pdfium_lib = resolve_pdfium_lib(&target_triple);
    let models_dir = resolve_ocr_models_dir();
    let (cli, host, packs_dir) = resolve_angryscan_binaries(&ws_root);
    let packs_str = packs_dir.to_str().unwrap();

    let tmp = TempDir::new().expect("tempdir");
    let bundle_path = tmp.path().join("ads-extractor-ocr.adsbundle");
    let keypair = generate_keypair().expect("generate Ed25519 keypair");

    let companions = vec![
        CompanionSpec {
            source_path: ort_lib,
            install_relpath: String::from(ort_platform_lib_name(&target_triple)),
        },
        CompanionSpec {
            source_path: pdfium_lib,
            install_relpath: String::from(pdfium_platform_lib_name(&target_triple)),
        },
        CompanionSpec {
            source_path: models_dir.join("det.onnx"),
            install_relpath: String::from("det.onnx"),
        },
        CompanionSpec {
            source_path: models_dir.join("rec.onnx"),
            install_relpath: String::from("rec.onnx"),
        },
        CompanionSpec {
            source_path: models_dir.join("rec_dict.txt"),
            install_relpath: String::from("rec_dict.txt"),
        },
        CompanionSpec {
            source_path: models_dir.join("cls.onnx"),
            install_relpath: String::from("cls.onnx"),
        },
    ];

    let report = build_and_sign_bundle(&BundleBuildOptions {
        workspace_root: ws_root.clone(),
        output_path: bundle_path.clone(),
        release: false,
        modules: vec![ModulePackageInput {
            plugin_dir: ws_root.join("plugins/extractors/ads-extractor-ocr"),
            artifact_path: None,
            target_triple: None,
            registry_target_triple: None,
            extra_companions: companions,
        }],
        signing_key_bytes: keypair.signing_key_bytes,
        generated_at: None,
        validate_wasm: false,
    })
    .expect("build_and_sign_bundle for ads-extractor-ocr");
    assert_eq!(report.module_count, 1);

    let workspace_dir = tmp.path().join("workspace");
    let fixtures_dir = tmp.path().join("fixtures");
    fs::create_dir_all(&fixtures_dir).expect("create fixtures dir");

    let ws_str = workspace_dir.to_str().unwrap();
    let bundle_str = bundle_path.to_str().unwrap();
    let pubkey_hex = keypair.verifying_key_hex();

    // Install, trust, and enable ads-extractor-ocr in the temp angryscan workspace.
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

    // 1. Raster PNG with PII
    let png_path = fixtures_dir.join("scan.png");
    let png_bytes = encode_png(&render_text_rgb(
        &["alice.ivanova@example.com", "INN 500100732259"],
        6,
        48,
    ));
    fs::write(&png_path, &png_bytes).expect("write scan.png");

    // 2. Scanned PDF (no fonts, embedded RGB scan image)
    let scanned_pdf_path = fixtures_dir.join("scanned.pdf");
    let scanned_pdf_bytes = build_scanned_pdf(&render_text_rgb(
        &["bob.petrov@example.com", "INN 500100732259"],
        6,
        48,
    ));
    fs::write(&scanned_pdf_path, &scanned_pdf_bytes).expect("write scanned.pdf");

    // 3. Hybrid PDF (page 1 digital /Helvetica + page 2 scanned image)
    let hybrid_pdf_path = fixtures_dir.join("hybrid.pdf");
    let hybrid_pdf_bytes = build_hybrid_pdf(
        "Digital page one email carol.smirnova@example.com",
        &render_text_rgb(&["dave.volkov@example.com"], 6, 48),
    );
    fs::write(&hybrid_pdf_path, &hybrid_pdf_bytes).expect("write hybrid.pdf");

    // 4. DOCX with word/media/scan.png (no PII in document.xml)
    let docx_path = fixtures_dir.join("report.docx");
    let media_png = encode_png(&render_text_rgb(&["eve.sokolova@example.com"], 6, 48));
    let docx_bytes = build_docx_with_media_png(&media_png);
    fs::write(&docx_path, &docx_bytes).expect("write report.docx");

    // Run end-to-end scan across all 4 files via OOP ads-plugin-host.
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

    assert_eq!(
        scan_json["affected_objects"].as_u64(),
        Some(4),
        "expected findings on all 4 files (png, scanned.pdf, hybrid.pdf, docx), got: {scan_json}"
    );
    assert_eq!(scan_json["errored_objects"].as_u64(), Some(0));
    assert_eq!(scan_json["skipped_objects"].as_u64(), Some(0));

    // Verify OnDemandReveal on each of the 4 files and capture scan.png's runtime object_id.
    let reveal_cases: [(&Path, &str, &str); 4] = [
        (&png_path, "scan.png", "alice.ivanova@example.com"),
        (&scanned_pdf_path, "scanned.pdf", "bob.petrov@example.com"),
        (&hybrid_pdf_path, "hybrid.pdf", "dave.volkov@example.com"),
        (&docx_path, "report.docx", "eve.sokolova@example.com"),
    ];
    let mut png_object_id: Option<String> = None;
    for (file_path, label, expected_substr) in reveal_cases {
        let reveal_json = run_cli_json(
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
                file_path.to_str().unwrap(),
                "--context",
                "--context-mode",
                "raw",
                "--json",
            ],
        );
        let reveal_str = reveal_json.to_string();
        assert!(
            has_exact_verified_status(&reveal_json),
            "expected Verified reveal status for {label}, got: {reveal_str}"
        );
        assert!(
            reveal_str
                .to_ascii_lowercase()
                .contains(&expected_substr.to_ascii_lowercase()),
            "expected revealed PII '{expected_substr}' for {label}, got: {reveal_str}"
        );
        if label == "scan.png" {
            let obj_id = reveal_json["object_id"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| reveal_json["object_id"].as_u64().map(|n| n.to_string()))
                .or_else(|| {
                    reveal_json
                        .as_array()
                        .and_then(|arr| arr.first())
                        .and_then(|item| {
                            item["object_id"]
                                .as_str()
                                .map(str::to_owned)
                                .or_else(|| item["object_id"].as_u64().map(|n| n.to_string()))
                        })
                })
                .unwrap_or_else(|| {
                    panic!("missing object_id in scan.png reveal JSON: {reveal_json}")
                });
            png_object_id = Some(obj_id);
        }
        if label == "hybrid.pdf" {
            assert!(
                reveal_str
                    .to_ascii_lowercase()
                    .contains("carol.smirnova@example.com"),
                "expected digital page 1 PII in hybrid.pdf reveal, got: {reveal_str}"
            );
        }
    }
    let png_object_id = png_object_id.expect("captured object_id for scan.png");

    // Verify raster masking refusal on scan.png by targeting its actual object_id:
    // NonGoalExtensionRewriter must refuse `.png` with `unsupported_locator`, exit code 1,
    // `aborted_objects == 1`, 0 replacements/remediations, and untouched file bytes.
    let mask_out = Command::new(&cli)
        .args([
            "mask",
            "--workspace",
            ws_str,
            "--packs",
            packs_str,
            "--allow-untrusted-packs",
            "--scan",
            &scan_id,
            "--object",
            &png_object_id,
            "--in-place",
            "--json",
        ])
        .env("ADS_PLUGIN_HOST_PATH", &host)
        .output()
        .expect("spawn angryscan mask on scan.png");
    assert_eq!(
        mask_out.status.code(),
        Some(1),
        "expected exit code 1 for refused raster PNG masking, got status={:?}\nstdout:\n{}\nstderr:\n{}",
        mask_out.status,
        String::from_utf8_lossy(&mask_out.stdout),
        String::from_utf8_lossy(&mask_out.stderr),
    );
    let mask_json: Value = serde_json::from_slice(&mask_out.stdout).unwrap_or_else(|err| {
        panic!(
            "failed to parse mask JSON: {err}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&mask_out.stdout),
            String::from_utf8_lossy(&mask_out.stderr),
        )
    });
    assert_eq!(
        mask_json["scan_ulid"].as_str(),
        Some(scan_id.as_str()),
        "unexpected mask JSON scan_ulid: {mask_json}"
    );
    assert_eq!(
        mask_json["mode"].as_str(),
        Some("in-place"),
        "unexpected mask JSON mode: {mask_json}"
    );
    assert_eq!(
        mask_json["masked_objects"].as_u64(),
        Some(0),
        "raster PNG must not be masked: {mask_json}"
    );
    assert_eq!(
        mask_json["total_replaced"].as_u64(),
        Some(0),
        "raster PNG must have 0 replacements: {mask_json}"
    );
    assert_eq!(
        mask_json["no_match_objects"].as_u64(),
        Some(0),
        "unexpected no_match_objects: {mask_json}"
    );
    assert_eq!(
        mask_json["unsupported_sources"].as_u64(),
        Some(0),
        "unexpected unsupported_sources: {mask_json}"
    );
    assert_eq!(
        mask_json["aborted_objects"].as_u64(),
        Some(1),
        "raster PNG refusal must increment aborted_objects to 1: {mask_json}"
    );
    assert_eq!(
        mask_json["remediation_events_recorded"].as_u64(),
        Some(0),
        "raster PNG must record 0 remediation events: {mask_json}"
    );
    let objects = mask_json["objects"]
        .as_array()
        .unwrap_or_else(|| panic!("missing objects array in mask JSON: {mask_json}"));
    assert_eq!(
        objects.len(),
        1,
        "expected exactly 1 object entry for scan.png in mask JSON: {mask_json}"
    );
    assert_eq!(
        objects[0]["status"].as_str(),
        Some("unsupported_locator"),
        "expected unsupported_locator status for scan.png: {mask_json}"
    );
    assert_eq!(
        objects[0]["replaced_count"].as_u64(),
        Some(0),
        "expected replaced_count == 0 for scan.png: {mask_json}"
    );
    assert_eq!(
        objects[0]["remediation_recorded"].as_bool(),
        Some(false),
        "expected remediation_recorded == false for scan.png: {mask_json}"
    );

    let png_after_mask = fs::read(&png_path).expect("read scan.png after mask attempt");
    assert_eq!(
        png_after_mask, png_bytes,
        "raster PNG file must not be modified by mask command"
    );
}
