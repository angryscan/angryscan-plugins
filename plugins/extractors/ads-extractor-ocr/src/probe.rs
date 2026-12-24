//! Strict pure-Rust magic-byte format detection (`ProbeMatch::Magic` only).

use ads_plugin_sdk::{ExtractorTierScore, ProbeInfo, ProbeMatch};

const PDF_MAGIC_SEARCH_LIMIT: usize = 1024;
const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
const TIFF_LE_MAGIC: &[u8] = b"II*\0";
const TIFF_BE_MAGIC: &[u8] = b"MM\0*";
const BIGTIFF_LE_MAGIC: &[u8] = b"II+\0";
const BIGTIFF_BE_MAGIC: &[u8] = b"MM\0+";
const JPEG_MAGIC: &[u8] = &[0xFF, 0xD8, 0xFF];
const OLE2_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const SEVENZ_MAGIC: &[u8] = &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const RAR4_MAGIC: &[u8] = b"Rar!\x1A\x07\x00";
const RAR5_MAGIC: &[u8] = b"Rar!\x1A\x07\x01\x00";
const GZIP_MAGIC: &[u8] = &[0x1F, 0x8B];
const ZSTD_MAGIC: &[u8] = &[0x28, 0xB5, 0x2F, 0xFD];
const BZIP2_MAGIC: &[u8] = b"BZh";
const ZIP_LOCAL_MAGIC: &[u8] = b"PK\x03\x04";
const ZIP_EMPTY_MAGIC: &[u8] = b"PK\x05\x06";
const ZIP_SPANNED_MAGIC: &[u8] = b"PK\x07\x08";

/// Canonical format recognized by `ads-extractor-ocr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcrFormat {
    /// PNG raster image.
    Png,
    /// Single-page or multi-page TIFF image.
    Tiff,
    /// JPEG raster image.
    Jpeg,
    /// Windows BMP raster image.
    Bmp,
    /// WebP raster image.
    Webp,
    /// PDF document.
    Pdf,
}

impl OcrFormat {
    /// Returns the canonical format identifier for `ExtractOutcome::Completed::detected_format`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Tiff => "tiff",
            Self::Jpeg => "jpeg",
            Self::Bmp => "bmp",
            Self::Webp => "webp",
            Self::Pdf => "pdf",
        }
    }
}

/// Default extractor priority matching `manifest.toml` (`priority = 200`, after `ads-extractor-pdfium`).
pub const PLUGIN_PRIORITY: u16 = 200;

/// Probes `ProbeInfo` strictly by magic bytes; never returns `ProbeMatch::ExtensionOnly`.
#[must_use]
pub fn probe_magic(info: &ProbeInfo<'_>) -> ExtractorTierScore {
    if detect_format_magic(info.head, info.extension, info.mime_hint).is_some() {
        ExtractorTierScore {
            priority: PLUGIN_PRIORITY,
            ..ExtractorTierScore::supported(ProbeMatch::Magic, 95)
        }
    } else {
        ExtractorTierScore::unsupported()
    }
}

/// Detects one of the supported OCR formats strictly from leading magic bytes.
#[must_use]
pub fn detect_format_magic(
    head: &[u8],
    extension: Option<&str>,
    mime_hint: Option<&str>,
) -> Option<OcrFormat> {
    if let Some(raster) = detect_raster_magic(head) {
        return Some(raster);
    }
    if is_safe_pdf_magic(head, extension, mime_hint) {
        return Some(OcrFormat::Pdf);
    }
    None
}

/// Detects raster formats (`png`, `tiff`, `jpeg`, `bmp`, `webp`) at offset 0.
#[must_use]
pub fn detect_raster_magic(head: &[u8]) -> Option<OcrFormat> {
    if head.starts_with(PNG_MAGIC) {
        return Some(OcrFormat::Png);
    }
    if head.starts_with(TIFF_LE_MAGIC)
        || head.starts_with(TIFF_BE_MAGIC)
        || head.starts_with(BIGTIFF_LE_MAGIC)
        || head.starts_with(BIGTIFF_BE_MAGIC)
    {
        return Some(OcrFormat::Tiff);
    }
    if head.starts_with(JPEG_MAGIC) {
        return Some(OcrFormat::Jpeg);
    }
    if is_valid_bmp_magic(head) {
        return Some(OcrFormat::Bmp);
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Some(OcrFormat::Webp);
    }
    None
}

fn is_valid_bmp_magic(head: &[u8]) -> bool {
    if head.len() < 18 || &head[0..2] != b"BM" {
        return false;
    }
    let dib_size = u32::from_le_bytes([head[14], head[15], head[16], head[17]]);
    matches!(dib_size, 12 | 40 | 52 | 56 | 108 | 124)
}

fn has_container_or_non_pdf_magic_at_zero(head: &[u8]) -> bool {
    if detect_raster_magic(head).is_some() {
        return true;
    }
    if head.starts_with(ZIP_LOCAL_MAGIC)
        || head.starts_with(ZIP_EMPTY_MAGIC)
        || head.starts_with(ZIP_SPANNED_MAGIC)
        || head.starts_with(OLE2_MAGIC)
        || head.starts_with(GZIP_MAGIC)
        || head.starts_with(ZSTD_MAGIC)
        || (head.len() >= 4 && head.starts_with(BZIP2_MAGIC) && (b'1'..=b'9').contains(&head[3]))
        || head.starts_with(SEVENZ_MAGIC)
        || head.starts_with(RAR4_MAGIC)
        || head.starts_with(RAR5_MAGIC)
        || head.starts_with(b"070701")
        || head.starts_with(b"070702")
        || head.starts_with(b"070707")
        || head.starts_with(&[0x71, 0xC7])
        || head.starts_with(&[0xC7, 0x71])
        || head.starts_with(b"GIF87a")
        || head.starts_with(b"GIF89a")
    {
        return true;
    }
    // POSIX ustar TAR magic at byte offset 257.
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return true;
    }
    false
}

fn find_pdf_version_header(buf: &[u8]) -> Option<usize> {
    let search_len = buf.len().min(PDF_MAGIC_SEARCH_LIMIT);
    let slice = &buf[..search_len];
    if slice.len() < 8 {
        return None;
    }
    for (idx, window) in slice.windows(8).enumerate() {
        if &window[0..5] == b"%PDF-"
            && window[5].is_ascii_digit()
            && window[6] == b'.'
            && window[7].is_ascii_digit()
        {
            let next_ok = match buf.get(idx + 8) {
                None => true,
                Some(&b) => matches!(b, 0x00 | 0x09 | 0x0A | 0x0C | 0x0D | 0x20 | b'%'),
            };
            if next_ok {
                return Some(idx);
            }
        }
    }
    None
}

fn has_conflicting_pdf_hints(extension: Option<&str>, mime_hint: Option<&str>) -> bool {
    if let Some(ext) = extension {
        let trimmed = ext.trim().trim_start_matches('.');
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("pdf") {
            return true;
        }
    }
    if let Some(mime) = mime_hint {
        let base = mime.split(';').next().unwrap_or(mime).trim();
        if !base.is_empty()
            && !base.eq_ignore_ascii_case("application/pdf")
            && !base.eq_ignore_ascii_case("application/octet-stream")
        {
            return true;
        }
    }
    false
}

fn is_text_or_markup_prefix(prefix: &[u8]) -> bool {
    let stripped = prefix.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(prefix);
    // Reject markup / JSON prefixes before checking for binary control bytes.
    let trimmed_start = stripped
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |idx| &stripped[idx..]);
    if matches!(trimmed_start.first(), Some(b'<' | b'{' | b'[')) {
        return true;
    }
    // Allow pure whitespace / NUL preamble (common in real-world PDFs).
    if stripped
        .iter()
        .all(|&b| b == 0 || b == b' ' || b == b'\t' || b == b'\r' || b == b'\n')
    {
        return false;
    }
    // Reject prefixes containing no binary control bytes (covers both UTF-8 and single-byte
    // encodings such as Windows-1251 / Latin-1 text or markup preceding "%PDF-").
    let has_binary_control = stripped
        .iter()
        .any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b == 0x7F);
    !has_binary_control
}

/// Safe `%PDF-X.Y` magic validator analogous to `builtin.pdf.fast`.
#[must_use]
pub fn is_safe_pdf_magic(head: &[u8], extension: Option<&str>, mime_hint: Option<&str>) -> bool {
    if has_container_or_non_pdf_magic_at_zero(head) {
        return false;
    }
    let Some(offset) = find_pdf_version_header(head) else {
        return false;
    };
    if offset == 0 || head[..offset].iter().all(u8::is_ascii_whitespace) {
        return true;
    }
    if has_conflicting_pdf_hints(extension, mime_hint) {
        return false;
    }
    if is_text_or_markup_prefix(&head[..offset]) {
        return false;
    }
    true
}
