//! Env-gated live integration tests for `ads-extractor-ocr` against real `PaddleOCR` ONNX models,
//! `libonnxruntime`, and `libpdfium`.
//!
//! Run with:
//! ```bash
//! ADS_OCR_MODELS_DIR=... \
//! ADS_ONNXRUNTIME_LIB_DIR=... \
//! ADS_PDFIUM_LIB_DIR=... \
//!   cargo test -p ads-extractor-ocr --offline -- --ignored
//! ```

use std::cell::RefCell;
use std::ffi::c_char;
use std::fmt::Write as _;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::rc::Rc;
use std::sync::OnceLock;

use ads_extractor_ocr::OcrExtractor;
use ads_extractor_ocr::config::{
    CLS_MODEL_FILENAME, DET_MODEL_FILENAME, ORT_DYLIB_FILENAME, REC_DICT_FILENAME,
    REC_MODEL_FILENAME,
};
use ads_plugin::native_abi::{ADS_ABI_V1, ADS_HOST_API_V1_2_STRUCT_SIZE, AdsHostApiV1};
use ads_plugin_sdk::traits::{ChildStreamOps, ExtractorSinkOps, ExtractorSourceOps};
use ads_plugin_sdk::{
    AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorPlugin, ExtractorSink,
    ExtractorSource, HostContext, LocatorSegment, NativePlugin, OffsetMap, ProbeInfo, ProbeMatch,
    ReadPlan, RecordField, RecordFieldV2, SdkResult,
};
use image::imageops::rotate180;
use image::{ImageFormat, Rgb, RgbImage};
use pdfium_render::prelude::Pdfium;
use tempfile::TempDir;

const ENV_MODELS_DIR: &str = "ADS_OCR_MODELS_DIR";
const ENV_ORT_DIR: &str = "ADS_ONNXRUNTIME_LIB_DIR";
const ENV_PDFIUM_DIR: &str = "ADS_PDFIUM_LIB_DIR";
const ENV_NO_PDFIUM_CHILD: &str = "ADS_OCR_NO_PDFIUM_CHILD";

/// Process-wide `module_dir` shared across tests in the same binary because `ORT_ENV_STATE`
/// (`src/ocr.rs`) and `PDFIUM_INSTANCE_CACHE` (`src/pdf.rs`) pin one canonical path per process.
/// Note: Rust does not run `Drop` on `static` items, so this temporary directory persists in `/tmp`
/// after test process exit (acceptable for `#[ignore]` live tests under `unsafe_code = "deny"`).
static SHARED_MODULE_DIR: OnceLock<TempDir> = OnceLock::new();

fn required_env_dir(var_name: &str) -> PathBuf {
    let raw = std::env::var(var_name).unwrap_or_else(|_| {
        panic!("missing required environment variable {var_name} for ignored live OCR test")
    });
    let dir = PathBuf::from(raw.trim());
    assert!(
        dir.is_dir(),
        "environment variable {var_name} does not point to a directory: '{}'",
        dir.display()
    );
    dir
}

fn prepare_module_dir() -> &'static Path {
    SHARED_MODULE_DIR
        .get_or_init(|| {
            let models_dir = required_env_dir(ENV_MODELS_DIR);
            let ort_dir = required_env_dir(ENV_ORT_DIR);
            let pdfium_dir = required_env_dir(ENV_PDFIUM_DIR);

            let tmp = TempDir::new().expect("create temp module_dir");

            // Copy ONNX Runtime library (regular file, never symlink).
            let ort_src = ort_dir.join(ORT_DYLIB_FILENAME);
            assert!(
                ort_src.is_file(),
                "missing ONNX Runtime library at '{}'",
                ort_src.display()
            );
            fs::copy(&ort_src, tmp.path().join(ORT_DYLIB_FILENAME))
                .expect("copy libonnxruntime into temp module_dir");

            // Copy PDFium library (regular file, never symlink).
            let pdfium_src = Pdfium::pdfium_platform_library_name_at_path(&pdfium_dir);
            let pdfium_dst = Pdfium::pdfium_platform_library_name_at_path(tmp.path());
            assert!(
                pdfium_src.is_file(),
                "missing PDFium library at '{}'",
                pdfium_src.display()
            );
            fs::copy(&pdfium_src, &pdfium_dst).expect("copy libpdfium into temp module_dir");

            // Copy PaddleOCR models & dictionary.
            for name in [
                DET_MODEL_FILENAME,
                REC_MODEL_FILENAME,
                REC_DICT_FILENAME,
                CLS_MODEL_FILENAME,
            ] {
                let src = models_dir.join(name);
                assert!(src.is_file(), "missing OCR artifact at '{}'", src.display());
                fs::copy(&src, tmp.path().join(name))
                    .unwrap_or_else(|err| panic!("failed to copy {name}: {err}"));
            }

            tmp
        })
        .path()
}

#[allow(unsafe_code)]
fn init_extractor(cfg_json: &[u8]) -> OcrExtractor {
    let dir = prepare_module_dir();
    let dir_str = dir.to_str().expect("utf-8 module_dir");
    let raw_host = AdsHostApiV1 {
        abi_version: ADS_ABI_V1,
        struct_size: ADS_HOST_API_V1_2_STRUCT_SIZE,
        host_ctx: ptr::null_mut(),
        alloc: None,
        free: None,
        log: None,
        module_dir_utf8: dir_str.as_ptr().cast::<c_char>(),
        module_dir_len: dir_str.len(),
    };
    let host = unsafe { HostContext::new(&raw_host) }.expect("valid v1.2 host");
    OcrExtractor::init(&host, cfg_json).expect("init OcrExtractor with real companions")
}

struct MemSource {
    data: Vec<u8>,
    pos: usize,
}

impl MemSource {
    fn new(data: Vec<u8>) -> Self {
        Self { data, pos: 0 }
    }
}

impl ExtractorSourceOps for MemSource {
    fn total_len(&self) -> Option<u64> {
        Some(self.data.len() as u64)
    }

    fn is_random_access(&self) -> bool {
        true
    }

    fn read(&mut self, buf: &mut [u8]) -> SdkResult<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - self.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> SdkResult<usize> {
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        if off >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&self.data[off..off + n]);
        Ok(n)
    }
}

#[derive(Debug, Clone)]
struct RecordedChunk {
    page: Option<u32>,
    text: String,
}

#[derive(Debug, Clone, Default)]
struct RecordedChild {
    path: String,
    data: Vec<u8>,
    finished: bool,
    aborted: bool,
}

struct VecChildOps {
    target: Rc<RefCell<Vec<RecordedChild>>>,
    idx: usize,
}

impl ChildStreamOps for VecChildOps {
    fn write(&mut self, data: &[u8]) -> SdkResult<()> {
        self.target.borrow_mut()[self.idx]
            .data
            .extend_from_slice(data);
        Ok(())
    }

    fn finish(&mut self) -> SdkResult<()> {
        self.target.borrow_mut()[self.idx].finished = true;
        Ok(())
    }

    fn abort(&mut self) {
        self.target.borrow_mut()[self.idx].aborted = true;
    }
}

#[derive(Default)]
struct RecordingSink {
    locator_stack: Vec<u32>,
    chunks: Vec<RecordedChunk>,
    children: Rc<RefCell<Vec<RecordedChild>>>,
    progress_count: usize,
}

impl RecordingSink {
    fn all_text(&self) -> String {
        self.chunks
            .iter()
            .map(|c| c.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn text_for_page(&self, page: u32) -> String {
        self.chunks
            .iter()
            .filter(|c| c.page == Some(page))
            .map(|c| c.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl ExtractorSinkOps for RecordingSink {
    fn emit_chunk(
        &mut self,
        text: &str,
        _base_offset: Option<u64>,
        _encoding: Option<&str>,
    ) -> SdkResult<()> {
        self.chunks.push(RecordedChunk {
            page: self.locator_stack.last().copied(),
            text: text.to_owned(),
        });
        Ok(())
    }

    fn emit_chunk_v2(
        &mut self,
        text: &str,
        _base_offset: Option<u64>,
        _encoding: Option<&str>,
        _offset_map: Option<&OffsetMap>,
    ) -> SdkResult<()> {
        self.chunks.push(RecordedChunk {
            page: self.locator_stack.last().copied(),
            text: text.to_owned(),
        });
        Ok(())
    }

    fn push_locator(&mut self, segment: LocatorSegment<'_>) -> SdkResult<()> {
        if let LocatorSegment::DocumentPage { page } = segment {
            self.locator_stack.push(page);
        }
        Ok(())
    }

    fn push_locator_v2(&mut self, segment: LocatorSegment<'_>) -> SdkResult<()> {
        self.push_locator(segment)
    }

    fn pop_locator(&mut self) {
        let _ = self.locator_stack.pop();
    }

    fn open_child_stream<'b>(
        &'b mut self,
        entry_path: &str,
        _known_len: Option<u64>,
        _locator: Option<LocatorSegment<'_>>,
    ) -> SdkResult<ChildStream<'b>> {
        let mut list = self.children.borrow_mut();
        let idx = list.len();
        list.push(RecordedChild {
            path: entry_path.to_owned(),
            data: Vec::new(),
            finished: false,
            aborted: false,
        });
        drop(list);
        Ok(ChildStream::new(Box::new(VecChildOps {
            target: Rc::clone(&self.children),
            idx,
        })))
    }

    fn open_child_stream_v2<'b>(
        &'b mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment<'_>>,
        _mime_hint: Option<&str>,
    ) -> SdkResult<ChildStream<'b>> {
        self.open_child_stream(entry_path, known_len, locator)
    }

    fn emit_record_batch(&mut self, _fields: &[RecordField<'_>]) -> SdkResult<()> {
        Ok(())
    }

    fn emit_record_batch_v2(&mut self, _fields: &[RecordFieldV2<'_>]) -> SdkResult<()> {
        Ok(())
    }

    fn emit_progress(
        &mut self,
        _scanned_bytes_delta: u64,
        _structural_unit: Option<&str>,
        _current: u64,
        _total: Option<u64>,
    ) -> SdkResult<()> {
        self.progress_count += 1;
        Ok(())
    }

    fn skip(&mut self, _reason_code: u32) -> SdkResult<()> {
        Ok(())
    }

    fn escalate(&mut self, _reason_code: u32, _detail: &str) -> SdkResult<()> {
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        false
    }
}

/// 5x7 monochrome bitmap glyphs (each row uses the low 5 bits, MSB = left).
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
        'A' | 'А' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' | 'В' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' | 'С' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110,
        ],
        'E' | 'Е' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110,
        ],
        'H' | 'Н' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b00010, 0b10010, 0b01100,
        ],
        'K' | 'К' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' | 'М' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' | 'О' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' | 'Р' => [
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
        'T' | 'Т' => [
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
        'X' | 'Х' => [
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
        'П' => [
            0b11111, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001,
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
        ':' => [
            0b00000, 0b00100, 0b00100, 0b00000, 0b00100, 0b00100, 0b00000,
        ],
        ' ' => [0b00000; 7],
        other => panic!("unsupported glyph in synthetic test font: '{other}'"),
    }
}

/// Renders one or more lines of high-contrast black text on a white background.
fn render_text_lines_image(lines: &[&str], scale: u32, margin: u32) -> RgbImage {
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

    let img_w = (content_w + margin * 2).max(128);
    let img_h = (content_h + margin * 2).max(128);
    let mut img = RgbImage::from_pixel(img_w, img_h, Rgb([255, 255, 255]));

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
                                img.put_pixel(px0 + dx, py0 + dy, Rgb([0, 0, 0]));
                            }
                        }
                    }
                }
            }
        }
    }

    img
}

fn encode_image(img: &RgbImage, fmt: ImageFormat) -> Vec<u8> {
    let mut bytes = Vec::new();
    img.write_to(&mut Cursor::new(&mut bytes), fmt)
        .expect("encode raster image");
    bytes
}

fn encode_multipage_tiff(pages: &[RgbImage]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut encoder = tiff::encoder::TiffEncoder::new(&mut buf).expect("create TIFF encoder");
        for page in pages {
            encoder
                .write_image::<tiff::encoder::colortype::RGB8>(
                    page.width(),
                    page.height(),
                    page.as_raw(),
                )
                .expect("write TIFF page");
        }
    }
    buf.into_inner()
}

/// Builds a scanned PDF (no fonts, single JPEG `/Image` `XObject`) with optional `/EmbeddedFiles`.
fn build_scanned_pdf(scan_img: &RgbImage, embedded_files: &[(&str, &[u8])]) -> Vec<u8> {
    let jpeg = encode_image(scan_img, ImageFormat::Jpeg);
    let img_w = scan_img.width();
    let img_h = scan_img.height();

    // Place image at 540pt width preserving aspect ratio on an A4 page (595x842pt).
    let draw_w = 540.0_f64;
    let draw_h = draw_w * f64::from(img_h) / f64::from(img_w);
    let content_stream = format!("q {draw_w:.2} 0 0 {draw_h:.2} 28 500 cm /Im0 Do Q");

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets: Vec<usize> = vec![0];
    let mut push_obj = |body: &[u8]| {
        offsets.push(pdf.len());
        pdf.extend_from_slice(body);
    };

    // Obj 1: Catalog
    if embedded_files.is_empty() {
        push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    } else {
        push_obj(
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 6 0 R >> >>\nendobj\n",
        );
    }
    // Obj 2: Pages
    push_obj(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    // Obj 3: Page 1 (NO /Font!)
    push_obj(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
    );
    // Obj 4: JPEG Image XObject
    let mut img_obj = format!(
        "4 0 obj\n<< /Type /XObject /Subtype /Image /Width {img_w} /Height {img_h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {} >>\nstream\n",
        jpeg.len()
    )
    .into_bytes();
    img_obj.extend_from_slice(&jpeg);
    img_obj.extend_from_slice(b"\nendstream\nendobj\n");
    push_obj(&img_obj);

    // Obj 5: Page content stream
    push_obj(
        format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{content_stream}\nendstream\nendobj\n",
            content_stream.len()
        )
        .as_bytes(),
    );

    // Optional Obj 6+: /EmbeddedFiles NameTree + Filespec + EmbeddedFile streams
    if !embedded_files.is_empty() {
        let mut names_entries = String::new();
        for (idx, (name, _)) in embedded_files.iter().enumerate() {
            let filespec_obj = 7 + idx * 2;
            let _ = write!(names_entries, "({name}) {filespec_obj} 0 R ");
        }
        push_obj(format!("6 0 obj\n<< /Names [ {names_entries}] >>\nendobj\n").as_bytes());

        for (idx, (name, data)) in embedded_files.iter().enumerate() {
            let filespec_obj = 7 + idx * 2;
            let stream_obj = filespec_obj + 1;
            push_obj(
                format!(
                    "{filespec_obj} 0 obj\n<< /Type /Filespec /F ({name}) /UF ({name}) /EF << /F {stream_obj} 0 R >> >>\nendobj\n"
                )
                .as_bytes(),
            );
            let mut ef_obj = format!(
                "{stream_obj} 0 obj\n<< /Type /EmbeddedFile /Length {} >>\nstream\n",
                data.len()
            )
            .into_bytes();
            ef_obj.extend_from_slice(data);
            ef_obj.extend_from_slice(b"\nendstream\nendobj\n");
            push_obj(&ef_obj);
        }
    }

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

/// Builds a 2-page hybrid PDF: page 1 digital text (`/Helvetica`), page 2 scanned JPEG image.
fn build_hybrid_pdf(digital_page1_text: &str, scan_page2_img: &RgbImage) -> Vec<u8> {
    let jpeg = encode_image(scan_page2_img, ImageFormat::Jpeg);
    let img_w = scan_page2_img.width();
    let img_h = scan_page2_img.height();

    let page1_stream = format!("BT /F1 18 Tf 50 700 Td ({digital_page1_text}) Tj ET");
    let draw_w = 540.0_f64;
    let draw_h = draw_w * f64::from(img_h) / f64::from(img_w);
    let page2_stream = format!("q {draw_w:.2} 0 0 {draw_h:.2} 28 500 cm /Im0 Do Q");

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets: Vec<usize> = vec![0];
    let mut push_obj = |body: &[u8]| {
        offsets.push(pdf.len());
        pdf.extend_from_slice(body);
    };

    // Obj 1: Catalog
    push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    // Obj 2: Pages (2 kids: Obj 4 and Obj 6)
    push_obj(b"2 0 obj\n<< /Type /Pages /Kids [4 0 R 6 0 R] /Count 2 >>\nendobj\n");
    // Obj 3: Helvetica Font
    push_obj(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
    // Obj 4: Page 1 (digital)
    push_obj(
        b"4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents 5 0 R >>\nendobj\n",
    );
    // Obj 5: Page 1 content stream
    push_obj(
        format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{page1_stream}\nendstream\nendobj\n",
            page1_stream.len()
        )
        .as_bytes(),
    );
    // Obj 6: Page 2 (scanned, NO /Font!)
    push_obj(
        b"6 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 7 0 R >> >> /Contents 8 0 R >>\nendobj\n",
    );
    // Obj 7: JPEG Image XObject
    let mut img_obj = format!(
        "7 0 obj\n<< /Type /XObject /Subtype /Image /Width {img_w} /Height {img_h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {} >>\nstream\n",
        jpeg.len()
    )
    .into_bytes();
    img_obj.extend_from_slice(&jpeg);
    img_obj.extend_from_slice(b"\nendstream\nendobj\n");
    push_obj(&img_obj);
    // Obj 8: Page 2 content stream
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

fn default_ctx<'a>(
    file_name: Option<&'a str>,
    extension: Option<&'a str>,
    mime_hint: Option<&'a str>,
    read_plan: ReadPlan,
) -> ExtractContext<'a> {
    ExtractContext {
        file_name,
        extension,
        mime_hint,
        read_plan,
        limits: AntiBombLimits::default(),
        max_cpu_threads: 2,
        ocr_available: true,
    }
}

#[test]
#[ignore = "requires ADS_OCR_MODELS_DIR, ADS_ONNXRUNTIME_LIB_DIR, ADS_PDFIUM_LIB_DIR"]
fn live_five_raster_formats_and_unnamed_attachment_bin() {
    let extractor = init_extractor(b"{}");
    let host = HostContext::empty();
    let img = render_text_lines_image(&["ПАСПОРТ 500100732259", "alice@example.com"], 6, 48);

    let cases: [(&str, &str, &str, Vec<u8>, &str); 5] = [
        (
            "scan.png",
            "png",
            "image/png",
            encode_image(&img, ImageFormat::Png),
            "png",
        ),
        (
            "scan.jpg",
            "jpg",
            "image/jpeg",
            encode_image(&img, ImageFormat::Jpeg),
            "jpeg",
        ),
        (
            "scan.bmp",
            "bmp",
            "image/bmp",
            encode_image(&img, ImageFormat::Bmp),
            "bmp",
        ),
        (
            "scan.webp",
            "webp",
            "image/webp",
            encode_image(&img, ImageFormat::WebP),
            "webp",
        ),
        (
            "attachment.bin",
            "bin",
            "application/octet-stream",
            encode_image(&img, ImageFormat::Png),
            "png",
        ),
    ];

    for (file_name, ext, mime, bytes, expected_format) in cases {
        let probe_info = ProbeInfo {
            head: &bytes[..bytes.len().min(1024)],
            tail: None,
            file_name: Some(file_name),
            extension: Some(ext),
            mime_hint: Some(mime),
            total_len: Some(bytes.len() as u64),
        };
        let score = extractor.probe(&probe_info).expect("probe raster");
        assert!(score.supported, "{file_name} must be supported");
        assert_eq!(
            score.probe_match,
            ProbeMatch::Magic,
            "{file_name} must match strictly by magic"
        );

        let mut src_ops = MemSource::new(bytes);
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let ctx = default_ctx(Some(file_name), Some(ext), Some(mime), ReadPlan::Full);

        let outcome = extractor
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .unwrap_or_else(|err| panic!("extract_stream_v2 failed for {file_name}: {err}"));

        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(expected_format.to_owned()),
            },
            "unexpected outcome for {file_name}"
        );
        assert!(
            sink_ops.chunks.iter().all(|c| c.page == Some(1)),
            "expected DocumentPage {{ page: 1 }} for {file_name}, got {:?}",
            sink_ops.chunks
        );

        let recognized = sink_ops.all_text();
        assert!(
            recognized.contains("ПАСПОРТ") && recognized.contains("500100732259"),
            "{file_name}: expected recognized Cyrillic 'ПАСПОРТ' and digits '500100732259', got: {recognized:?}"
        );
        assert!(
            recognized
                .to_ascii_lowercase()
                .contains("alice@example.com"),
            "{file_name}: expected exact recognized email 'alice@example.com', got: {recognized:?}"
        );
    }
}

#[test]
#[ignore = "requires ADS_OCR_MODELS_DIR, ADS_ONNXRUNTIME_LIB_DIR, ADS_PDFIUM_LIB_DIR"]
fn live_raster_scan_never_loads_pdfium() {
    // Run inside an isolated child process of this test binary so `/proc/self/maps` is never
    // polluted by sibling PDF tests when executed under `cargo test -- --ignored`.
    if std::env::var_os(ENV_NO_PDFIUM_CHILD).is_none() {
        let exe = std::env::current_exe().expect("current test executable");
        let output = Command::new(exe)
            .args([
                "--exact",
                "live_raster_scan_never_loads_pdfium",
                "--ignored",
                "--nocapture",
            ])
            .env(ENV_NO_PDFIUM_CHILD, "1")
            .output()
            .expect("spawn isolated child for pdfium-absence check");
        assert!(
            output.status.success(),
            "isolated pdfium-absence child test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let extractor = init_extractor(b"{}");
    let host = HostContext::empty();
    let img = render_text_lines_image(&["INN 500100732259"], 6, 48);
    let png_bytes = encode_image(&img, ImageFormat::Png);

    let mut src_ops = MemSource::new(png_bytes);
    let mut src = ExtractorSource::new(&mut src_ops);
    let mut sink_ops = RecordingSink::default();
    let mut sink = ExtractorSink::new(&mut sink_ops);
    let ctx = default_ctx(
        Some("scan.png"),
        Some("png"),
        Some("image/png"),
        ReadPlan::Full,
    );

    let outcome = extractor
        .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
        .expect("extract PNG");
    assert_eq!(
        outcome,
        ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from("png")),
        }
    );
    let recognized = sink_ops.all_text();
    assert!(
        recognized.contains("500100732259"),
        "expected recognized text in PNG, got: {recognized:?}"
    );
    assert!(extractor.is_ocr_loaded(), "OCR pipeline should be loaded");
    assert!(
        !extractor.is_pdfium_loaded(),
        "PDFium must NOT be loaded for raster PNG scan"
    );

    #[cfg(target_os = "linux")]
    {
        let maps = fs::read_to_string("/proc/self/maps").expect("read /proc/self/maps");
        assert!(
            !maps.to_ascii_lowercase().contains("libpdfium"),
            "libpdfium must not be mapped in process address space during raster-only scan"
        );
    }
}

#[test]
#[ignore = "requires ADS_OCR_MODELS_DIR, ADS_ONNXRUNTIME_LIB_DIR, ADS_PDFIUM_LIB_DIR"]
#[allow(clippy::too_many_lines)]
fn live_multipage_tiff_full_fast_scan_and_reveal() {
    let extractor = init_extractor(b"{}");
    let host = HostContext::empty();

    // 1. 3-page TIFF with distinct text on each page (Full scan + reveal).
    let pages_3 = vec![
        render_text_lines_image(&["PAGE 111111"], 6, 48),
        render_text_lines_image(&["PAGE 222222"], 6, 48),
        render_text_lines_image(&["PAGE 333333"], 6, 48),
    ];
    let tiff_3 = encode_multipage_tiff(&pages_3);

    let mut src_ops = MemSource::new(tiff_3.clone());
    let mut src = ExtractorSource::new(&mut src_ops);
    let mut sink_ops = RecordingSink::default();
    let mut sink = ExtractorSink::new(&mut sink_ops);
    let ctx = default_ctx(
        Some("multi.tif"),
        Some("tif"),
        Some("image/tiff"),
        ReadPlan::Full,
    );

    let outcome = extractor
        .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
        .expect("extract 3-page TIFF");
    assert_eq!(
        outcome,
        ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from("tiff")),
        }
    );
    assert!(
        sink_ops.text_for_page(1).contains("111111"),
        "page 1 text mismatch: {:?}",
        sink_ops.chunks
    );
    assert!(
        sink_ops.text_for_page(2).contains("222222"),
        "page 2 text mismatch: {:?}",
        sink_ops.chunks
    );
    assert!(
        sink_ops.text_for_page(3).contains("333333"),
        "page 3 text mismatch: {:?}",
        sink_ops.chunks
    );

    // Reveal page 3 -> must return page 3 text.
    let mut rev3_ops = MemSource::new(tiff_3.clone());
    let mut rev3_src = ExtractorSource::new(&mut rev3_ops);
    let resolved_p3 = extractor
        .resolve_locator_text(
            &host,
            &mut rev3_src,
            &[LocatorSegment::DocumentPage { page: 3 }],
        )
        .expect("resolve_locator_text page 3")
        .expect("page 3 should resolve");
    assert_eq!(resolved_p3.format.as_deref(), Some("tiff"));
    assert!(
        resolved_p3.text.contains("333333"),
        "expected page 3 text from reveal, got: {:?}",
        resolved_p3.text
    );

    // Reveal missing page 99 -> Ok(None).
    let mut rev99_ops = MemSource::new(tiff_3);
    let mut rev99_src = ExtractorSource::new(&mut rev99_ops);
    let resolved_p99 = extractor
        .resolve_locator_text(
            &host,
            &mut rev99_src,
            &[LocatorSegment::DocumentPage { page: 99 }],
        )
        .expect("resolve_locator_text page 99");
    assert!(resolved_p99.is_none(), "page 99 must return Ok(None)");

    // 2. 8-page TIFF with FastScan (num_windows: 3) -> estimated: true, 3 sampled pages.
    let pages_8: Vec<RgbImage> = (1..=8)
        .map(|n| render_text_lines_image(&[&format!("FAST {n}{n}{n}{n}{n}{n}")], 6, 48))
        .collect();
    let tiff_8 = encode_multipage_tiff(&pages_8);

    let mut fast_src_ops = MemSource::new(tiff_8);
    let mut fast_src = ExtractorSource::new(&mut fast_src_ops);
    let mut fast_sink_ops = RecordingSink::default();
    let mut fast_sink = ExtractorSink::new(&mut fast_sink_ops);
    let fast_ctx = default_ctx(
        Some("eight.tiff"),
        Some("tiff"),
        Some("image/tiff"),
        ReadPlan::FastScan {
            seed: 42,
            num_windows: 3,
            window_size: 4096,
        },
    );
    let fast_outcome = extractor
        .extract_stream_v2(&host, &mut fast_src, &fast_ctx, &mut fast_sink)
        .expect("FastScan 8-page TIFF");
    assert_eq!(
        fast_outcome,
        ExtractOutcome::Completed {
            estimated: true,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from("tiff")),
        }
    );
    assert_eq!(fast_sink_ops.progress_count, 3);
    assert!(
        fast_sink_ops.text_for_page(1).contains("111111"),
        "FastScan should include first page: {:?}",
        fast_sink_ops.chunks
    );
    assert!(
        fast_sink_ops.text_for_page(8).contains("888888"),
        "FastScan should include last page: {:?}",
        fast_sink_ops.chunks
    );
}

#[test]
#[ignore = "requires ADS_OCR_MODELS_DIR, ADS_ONNXRUNTIME_LIB_DIR, ADS_PDFIUM_LIB_DIR"]
fn live_pdf_scanned_with_embedded_files_and_reveal() {
    let extractor = init_extractor(b"{}");
    let host = HostContext::empty();

    let scan_img = render_text_lines_image(&["INN 500100732259"], 6, 48);
    let attachment_payload = b"Embedded secret attachment 7707083893\n";
    let pdf_bytes = build_scanned_pdf(&scan_img, &[("attached.txt", attachment_payload)]);

    let mut src_ops = MemSource::new(pdf_bytes.clone());
    let mut src = ExtractorSource::new(&mut src_ops);
    let mut sink_ops = RecordingSink::default();
    let mut sink = ExtractorSink::new(&mut sink_ops);
    let ctx = default_ctx(
        Some("scanned.pdf"),
        Some("pdf"),
        Some("application/pdf"),
        ReadPlan::Full,
    );

    let outcome = extractor
        .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
        .expect("extract scanned PDF");
    assert_eq!(
        outcome,
        ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from("pdf")),
        }
    );
    let page1_text = sink_ops.text_for_page(1);
    assert!(
        page1_text.contains("500100732259"),
        "expected OCR text from scanned PDF page 1, got: {page1_text:?}"
    );

    let children = sink_ops.children.borrow();
    assert_eq!(children.len(), 1, "expected 1 embedded file child stream");
    assert_eq!(children[0].path, "attached.txt");
    assert!(children[0].finished);
    assert!(!children[0].aborted);
    assert_eq!(children[0].data, attachment_payload);
    drop(children);

    // Reveal DocumentPage { page: 1 } -> OCR text.
    let mut rev_ops = MemSource::new(pdf_bytes.clone());
    let mut rev_src = ExtractorSource::new(&mut rev_ops);
    let resolved = extractor
        .resolve_locator_text(
            &host,
            &mut rev_src,
            &[LocatorSegment::DocumentPage { page: 1 }],
        )
        .expect("resolve_locator_text on scanned PDF")
        .expect("page 1 should resolve");
    assert_eq!(resolved.format.as_deref(), Some("pdf"));
    assert!(
        resolved.text.contains("500100732259"),
        "expected OCR text from scanned PDF reveal, got: {:?}",
        resolved.text
    );

    // resolve_archive_entry for existing attachment "attached.txt".
    let existing_out = Rc::new(RefCell::new(vec![RecordedChild {
        path: String::from("attached.txt"),
        ..RecordedChild::default()
    }]));
    let out_child = ChildStream::new(Box::new(VecChildOps {
        target: Rc::clone(&existing_out),
        idx: 0,
    }));
    let mut att_ops = MemSource::new(pdf_bytes.clone());
    let mut att_src = ExtractorSource::new(&mut att_ops);
    extractor
        .resolve_archive_entry(&host, &mut att_src, "attached.txt", out_child)
        .expect("resolve_archive_entry for attached.txt");
    let rec_existing = &existing_out.borrow()[0];
    assert!(rec_existing.finished);
    assert!(!rec_existing.aborted);
    assert_eq!(rec_existing.data, attachment_payload);

    // resolve_archive_entry for missing attachment "missing.txt" -> Ok(()) without writing/finishing.
    let missing_out = Rc::new(RefCell::new(vec![RecordedChild {
        path: String::from("missing.txt"),
        ..RecordedChild::default()
    }]));
    let missing_child = ChildStream::new(Box::new(VecChildOps {
        target: Rc::clone(&missing_out),
        idx: 0,
    }));
    let mut miss_ops = MemSource::new(pdf_bytes);
    let mut miss_src = ExtractorSource::new(&mut miss_ops);
    extractor
        .resolve_archive_entry(&host, &mut miss_src, "missing.txt", missing_child)
        .expect("resolve_archive_entry for missing.txt must return Ok(())");
    let rec_missing = &missing_out.borrow()[0];
    assert!(
        !rec_missing.finished && rec_missing.data.is_empty(),
        "missing attachment must not write or finish out_child: {rec_missing:?}"
    );
}

#[test]
#[ignore = "requires ADS_OCR_MODELS_DIR, ADS_ONNXRUNTIME_LIB_DIR, ADS_PDFIUM_LIB_DIR"]
fn live_hybrid_pdf_digital_and_scanned_pages() {
    let extractor = init_extractor(b"{}");
    let host = HostContext::empty();

    let scan_page2 = render_text_lines_image(&["INN 500100732259"], 6, 48);
    let pdf_bytes = build_hybrid_pdf("Digital page one INN 7707083893", &scan_page2);

    let mut src_ops = MemSource::new(pdf_bytes.clone());
    let mut src = ExtractorSource::new(&mut src_ops);
    let mut sink_ops = RecordingSink::default();
    let mut sink = ExtractorSink::new(&mut sink_ops);
    let ctx = default_ctx(
        Some("hybrid.pdf"),
        Some("pdf"),
        Some("application/pdf"),
        ReadPlan::Full,
    );

    let outcome = extractor
        .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
        .expect("extract hybrid PDF");
    assert_eq!(
        outcome,
        ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from("pdf")),
        }
    );

    let p1 = sink_ops.text_for_page(1);
    let p2 = sink_ops.text_for_page(2);
    assert!(
        p1.contains("7707083893"),
        "expected digital text on page 1, got: {p1:?}"
    );
    assert!(
        p2.contains("500100732259"),
        "expected OCR text on scanned page 2, got: {p2:?}"
    );

    // Reveal both pages.
    let mut rev1_ops = MemSource::new(pdf_bytes.clone());
    let mut rev1_src = ExtractorSource::new(&mut rev1_ops);
    let res1 = extractor
        .resolve_locator_text(
            &host,
            &mut rev1_src,
            &[LocatorSegment::DocumentPage { page: 1 }],
        )
        .expect("reveal hybrid page 1")
        .expect("page 1 should resolve");
    assert!(
        res1.text.contains("7707083893"),
        "reveal p1: {:?}",
        res1.text
    );

    let mut rev2_ops = MemSource::new(pdf_bytes);
    let mut rev2_src = ExtractorSource::new(&mut rev2_ops);
    let res2 = extractor
        .resolve_locator_text(
            &host,
            &mut rev2_src,
            &[LocatorSegment::DocumentPage { page: 2 }],
        )
        .expect("reveal hybrid page 2")
        .expect("page 2 should resolve");
    assert!(
        res2.text.contains("500100732259"),
        "reveal p2: {:?}",
        res2.text
    );
}

#[test]
#[ignore = "requires ADS_OCR_MODELS_DIR, ADS_ONNXRUNTIME_LIB_DIR, ADS_PDFIUM_LIB_DIR"]
fn live_enable_cls_rotates_180_degree_text() {
    let extractor = init_extractor(br#"{"enable_cls": true}"#);
    let host = HostContext::empty();

    let upright = render_text_lines_image(&["INN 500100732259"], 6, 48);
    let upside_down = rotate180(&upright);
    let png_bytes = encode_image(&upside_down, ImageFormat::Png);

    let mut src_ops = MemSource::new(png_bytes);
    let mut src = ExtractorSource::new(&mut src_ops);
    let mut sink_ops = RecordingSink::default();
    let mut sink = ExtractorSink::new(&mut sink_ops);
    let ctx = default_ctx(
        Some("upside_down.png"),
        Some("png"),
        Some("image/png"),
        ReadPlan::Full,
    );

    let outcome = extractor
        .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
        .expect("extract 180-degree rotated PNG with enable_cls=true");
    assert_eq!(
        outcome,
        ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from("png")),
        }
    );
    let recognized = sink_ops.all_text();
    assert!(
        recognized.contains("500100732259"),
        "expected 180-degree rotated text to be corrected by cls.onnx and recognized, got: {recognized:?}"
    );
}

#[test]
#[ignore = "requires ADS_OCR_MODELS_DIR, ADS_ONNXRUNTIME_LIB_DIR, ADS_PDFIUM_LIB_DIR"]
fn live_multiline_exact_width_micro_batch_preserves_reading_order() {
    let extractor = init_extractor(b"{}");
    let host = HostContext::empty();

    // Mix repeated equal-length numeric rows (which frequently produce identical `tensor_w`
    // micro-batches) with shorter/longer header and email rows, and verify reading order.
    let img = render_text_lines_image(
        &[
            "HEADER 100",
            "500100732259",
            "770708389311",
            "alice@example.com",
            "123456789012",
            "987654321098",
        ],
        6,
        48,
    );
    let png_bytes = encode_image(&img, ImageFormat::Png);

    let mut src_ops = MemSource::new(png_bytes);
    let mut src = ExtractorSource::new(&mut src_ops);
    let mut sink_ops = RecordingSink::default();
    let mut sink = ExtractorSink::new(&mut sink_ops);
    let ctx = default_ctx(
        Some("table.png"),
        Some("png"),
        Some("image/png"),
        ReadPlan::Full,
    );

    let outcome = extractor
        .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
        .expect("extract multiline PNG");
    assert_eq!(
        outcome,
        ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from("png")),
        }
    );

    let recognized = sink_ops.all_text();
    let p1 = recognized.find("500100732259").unwrap_or_else(|| {
        panic!("missing 500100732259 in {recognized:?}");
    });
    let p2 = recognized.find("770708389311").unwrap_or_else(|| {
        panic!("missing 770708389311 in {recognized:?}");
    });
    let p_email = recognized
        .to_ascii_lowercase()
        .find("alice@example.com")
        .unwrap_or_else(|| {
            panic!("missing alice@example.com in {recognized:?}");
        });
    let p3 = recognized.find("123456789012").unwrap_or_else(|| {
        panic!("missing 123456789012 in {recognized:?}");
    });
    let p4 = recognized.find("987654321098").unwrap_or_else(|| {
        panic!("missing 987654321098 in {recognized:?}");
    });
    assert!(
        p1 < p2 && p2 < p_email && p_email < p3 && p3 < p4,
        "expected strict top-to-bottom reading order across micro-batched lines, got:\n{recognized}"
    );
}
