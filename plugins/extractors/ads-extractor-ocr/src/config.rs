//! Configuration parsing, bounds validation, and `module_dir` companion artifact checks.

use std::fs;
use std::path::{Component, Path, PathBuf};

use ads_plugin_sdk::{SdkError, SdkResult};
use pdfium_render::prelude::Pdfium;
use serde::Deserialize;

/// Platform-specific ONNX Runtime shared library filename strictly inside `module_dir`.
#[cfg(target_os = "linux")]
pub const ORT_DYLIB_FILENAME: &str = "libonnxruntime.so";
/// Platform-specific ONNX Runtime shared library filename strictly inside `module_dir`.
#[cfg(target_os = "windows")]
pub const ORT_DYLIB_FILENAME: &str = "onnxruntime.dll";
/// Platform-specific ONNX Runtime shared library filename strictly inside `module_dir`.
#[cfg(target_os = "macos")]
pub const ORT_DYLIB_FILENAME: &str = "libonnxruntime.dylib";

/// Companion `DBNet` detector ONNX model filename.
pub const DET_MODEL_FILENAME: &str = "det.onnx";
/// Companion SVTR/CRNN recognition ONNX model filename.
pub const REC_MODEL_FILENAME: &str = "rec.onnx";
/// Companion CTC character dictionary filename.
pub const REC_DICT_FILENAME: &str = "rec_dict.txt";
/// Companion text-line orientation classifier ONNX model filename.
pub const CLS_MODEL_FILENAME: &str = "cls.onnx";

/// Default PDF render DPI.
pub const DEFAULT_DPI: u32 = 200;
/// Minimum allowed PDF render DPI.
pub const MIN_DPI: u32 = 72;
/// Maximum allowed PDF render DPI.
pub const MAX_DPI: u32 = 400;

/// Default minimum image dimension (px).
pub const DEFAULT_MIN_IMAGE_DIM: u32 = 64;
/// Minimum allowed `min_image_dim`.
pub const MIN_ALLOWED_IMAGE_DIM: u32 = 16;
/// Maximum allowed `min_image_dim`.
pub const MAX_ALLOWED_IMAGE_DIM: u32 = 4096;

/// Default maximum decoded/rendered image pixels.
pub const DEFAULT_MAX_IMAGE_PIXELS: u64 = 25_000_000;
/// Minimum allowed `max_image_pixels`.
pub const MIN_ALLOWED_IMAGE_PIXELS: u64 = 65_536;
/// Maximum allowed `max_image_pixels`.
pub const MAX_ALLOWED_IMAGE_PIXELS: u64 = 200_000_000;

/// Default maximum raster image byte size (64 MiB).
pub const DEFAULT_MAX_IMAGE_BYTES: u64 = 67_108_864;
/// Minimum allowed `max_image_bytes`.
pub const MIN_ALLOWED_IMAGE_BYTES: u64 = 1024;
/// Maximum allowed `max_image_bytes` (256 MiB).
pub const MAX_ALLOWED_IMAGE_BYTES: u64 = 268_435_456;

/// Default maximum PDF byte size (128 MiB).
pub const DEFAULT_MAX_PDF_BYTES: u64 = 134_217_728;
/// Minimum allowed `max_pdf_bytes`.
pub const MIN_ALLOWED_PDF_BYTES: u64 = 1024;
/// Maximum allowed `max_pdf_bytes` (512 MiB).
pub const MAX_ALLOWED_PDF_BYTES: u64 = 536_870_912;

/// Default maximum pages per PDF or multi-page TIFF.
pub const DEFAULT_MAX_PAGES: usize = 500;
/// Minimum allowed `max_pages`.
pub const MIN_ALLOWED_PAGES: usize = 1;
/// Maximum allowed `max_pages`.
pub const MAX_ALLOWED_PAGES: usize = 10_000;

/// Default ONNX Runtime intra-op CPU threads.
pub const DEFAULT_INTRA_OP_THREADS: usize = 2;
/// Minimum allowed `intra_op_threads`.
pub const MIN_INTRA_OP_THREADS: usize = 1;
/// Maximum allowed `intra_op_threads`.
pub const MAX_INTRA_OP_THREADS: usize = 16;

/// Default detector maximum side length.
pub const DEFAULT_DET_MAX_SIDE_LEN: u32 = 960;
/// Minimum allowed `det_max_side_len`.
pub const MIN_DET_MAX_SIDE_LEN: u32 = 320;
/// Maximum allowed `det_max_side_len`.
pub const MAX_DET_MAX_SIDE_LEN: u32 = 2048;

/// Default recognition average CTC score threshold.
pub const DEFAULT_REC_SCORE_THRESH: f32 = 0.5;

/// Runtime configuration parsed from JSON (`config.schema.json`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OcrConfig {
    /// Resolution in DPI for rasterizing scanned PDF pages.
    pub dpi: u32,
    /// Minimum width/height in pixels; smaller images are skipped without invoking OCR.
    pub min_image_dim: u32,
    /// Maximum pixel count (`width * height`) allowed for raster decoding and PDF rendering.
    pub max_image_pixels: u64,
    /// Maximum input bytes for raster images.
    pub max_image_bytes: u64,
    /// Maximum input bytes for PDF documents.
    pub max_pdf_bytes: u64,
    /// Maximum number of pages processed per document.
    pub max_pages: usize,
    /// Maximum ONNX Runtime intra-op threads (further capped by `ctx.max_cpu_threads`).
    pub intra_op_threads: usize,
    /// Whether to run the 0/180-degree text-line orientation classifier (`cls.onnx`).
    pub enable_cls: bool,
    /// Maximum side length for the `DBNet` detector input image.
    pub det_max_side_len: u32,
    /// Minimum average CTC confidence score to emit a recognized text line.
    pub rec_score_thresh: f32,
}

impl Default for OcrConfig {
    fn default() -> Self {
        Self {
            dpi: DEFAULT_DPI,
            min_image_dim: DEFAULT_MIN_IMAGE_DIM,
            max_image_pixels: DEFAULT_MAX_IMAGE_PIXELS,
            max_image_bytes: DEFAULT_MAX_IMAGE_BYTES,
            max_pdf_bytes: DEFAULT_MAX_PDF_BYTES,
            max_pages: DEFAULT_MAX_PAGES,
            intra_op_threads: DEFAULT_INTRA_OP_THREADS,
            enable_cls: false,
            det_max_side_len: DEFAULT_DET_MAX_SIDE_LEN,
            rec_score_thresh: DEFAULT_REC_SCORE_THRESH,
        }
    }
}

impl OcrConfig {
    /// Parses and validates configuration JSON bytes.
    pub fn from_json_slice(cfg_json: &[u8]) -> SdkResult<Self> {
        let config: Self = if cfg_json.is_empty() {
            Self::default()
        } else {
            serde_json::from_slice(cfg_json).map_err(|err| {
                SdkError::invalid_argument(format!("invalid ocr plugin config JSON: {err}"))
            })?
        };
        config.validate()?;
        Ok(config)
    }

    /// Validates all field bounds, including finiteness of floating-point thresholds.
    pub fn validate(&self) -> SdkResult<()> {
        if !(MIN_DPI..=MAX_DPI).contains(&self.dpi) {
            return Err(SdkError::invalid_argument(format!(
                "invalid ocr config: dpi must be in {MIN_DPI}..={MAX_DPI}"
            )));
        }
        if !(MIN_ALLOWED_IMAGE_DIM..=MAX_ALLOWED_IMAGE_DIM).contains(&self.min_image_dim) {
            return Err(SdkError::invalid_argument(format!(
                "invalid ocr config: min_image_dim must be in {MIN_ALLOWED_IMAGE_DIM}..={MAX_ALLOWED_IMAGE_DIM}"
            )));
        }
        if !(MIN_ALLOWED_IMAGE_PIXELS..=MAX_ALLOWED_IMAGE_PIXELS).contains(&self.max_image_pixels) {
            return Err(SdkError::invalid_argument(format!(
                "invalid ocr config: max_image_pixels must be in {MIN_ALLOWED_IMAGE_PIXELS}..={MAX_ALLOWED_IMAGE_PIXELS}"
            )));
        }
        if !(MIN_ALLOWED_IMAGE_BYTES..=MAX_ALLOWED_IMAGE_BYTES).contains(&self.max_image_bytes) {
            return Err(SdkError::invalid_argument(format!(
                "invalid ocr config: max_image_bytes must be in {MIN_ALLOWED_IMAGE_BYTES}..={MAX_ALLOWED_IMAGE_BYTES}"
            )));
        }
        if !(MIN_ALLOWED_PDF_BYTES..=MAX_ALLOWED_PDF_BYTES).contains(&self.max_pdf_bytes) {
            return Err(SdkError::invalid_argument(format!(
                "invalid ocr config: max_pdf_bytes must be in {MIN_ALLOWED_PDF_BYTES}..={MAX_ALLOWED_PDF_BYTES}"
            )));
        }
        if !(MIN_ALLOWED_PAGES..=MAX_ALLOWED_PAGES).contains(&self.max_pages) {
            return Err(SdkError::invalid_argument(format!(
                "invalid ocr config: max_pages must be in {MIN_ALLOWED_PAGES}..={MAX_ALLOWED_PAGES}"
            )));
        }
        if !(MIN_INTRA_OP_THREADS..=MAX_INTRA_OP_THREADS).contains(&self.intra_op_threads) {
            return Err(SdkError::invalid_argument(format!(
                "invalid ocr config: intra_op_threads must be in {MIN_INTRA_OP_THREADS}..={MAX_INTRA_OP_THREADS}"
            )));
        }
        if !(MIN_DET_MAX_SIDE_LEN..=MAX_DET_MAX_SIDE_LEN).contains(&self.det_max_side_len) {
            return Err(SdkError::invalid_argument(format!(
                "invalid ocr config: det_max_side_len must be in {MIN_DET_MAX_SIDE_LEN}..={MAX_DET_MAX_SIDE_LEN}"
            )));
        }
        if !self.rec_score_thresh.is_finite() || !(0.0..=1.0).contains(&self.rec_score_thresh) {
            return Err(SdkError::invalid_argument(
                "invalid ocr config: rec_score_thresh must be finite and in 0.0..=1.0",
            ));
        }
        Ok(())
    }
}

/// Canonicalized companion artifact paths strictly inside `module_dir`.
#[derive(Debug, Clone)]
pub struct ModuleArtifacts {
    /// Path to `libonnxruntime.{so,dylib}` / `onnxruntime.dll`.
    pub ort_lib_path: PathBuf,
    /// Path to `det.onnx`.
    pub det_model_path: PathBuf,
    /// Path to `rec.onnx`.
    pub rec_model_path: PathBuf,
    /// Path to `rec_dict.txt`.
    pub rec_dict_path: PathBuf,
    /// Path to `cls.onnx`.
    pub cls_model_path: PathBuf,
    /// Path to `libpdfium.{so,dylib}` / `pdfium.dll`.
    pub pdfium_lib_path: PathBuf,
}

fn resolve_companion_file(
    canonical_dir: &Path,
    candidate: &Path,
    label: &str,
) -> SdkResult<PathBuf> {
    let meta = fs::symlink_metadata(candidate).map_err(|_| {
        SdkError::invalid_argument(format!(
            "missing required companion '{label}' in module_dir: {}",
            candidate.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(SdkError::invalid_argument(format!(
            "companion '{label}' must be a regular file inside module_dir, not a symlink: {}",
            candidate.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(SdkError::invalid_argument(format!(
            "required companion '{label}' is not a regular file: {}",
            candidate.display()
        )));
    }
    let canonical_file = fs::canonicalize(candidate).map_err(|err| {
        SdkError::io(format!(
            "failed to canonicalize companion '{label}' at '{}': {err}",
            candidate.display()
        ))
    })?;
    if !canonical_file.starts_with(canonical_dir) {
        return Err(SdkError::invalid_argument(format!(
            "companion '{label}' escapes module_dir: {}",
            canonical_file.display()
        )));
    }
    Ok(canonical_file)
}

/// Validates `module_dir` and resolves all required OCR + `PDFium` companions strictly inside it.
///
/// This function performs only lightweight filesystem metadata checks (`< 5 ms`) and never loads
/// ONNX Runtime, models, or `libpdfium`.
pub fn resolve_module_artifacts(module_dir: &str) -> SdkResult<ModuleArtifacts> {
    if module_dir.trim().is_empty() {
        return Err(SdkError::invalid_argument(
            "ads-extractor-ocr requires non-empty host module_dir_utf8 (ABI v1.2)",
        ));
    }
    let dir_path = Path::new(module_dir);
    if dir_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SdkError::invalid_argument(
            "ocr module_dir_utf8 must not contain parent directory traversal ('..')",
        ));
    }
    let canonical_dir = fs::canonicalize(dir_path).map_err(|err| {
        SdkError::invalid_argument(format!(
            "failed to canonicalize ocr module_dir_utf8 '{module_dir}': {err}"
        ))
    })?;
    if !canonical_dir.is_dir() {
        return Err(SdkError::invalid_argument(format!(
            "ocr module_dir_utf8 is not an existing directory: {module_dir}"
        )));
    }

    let ort_lib_path = resolve_companion_file(
        &canonical_dir,
        &canonical_dir.join(ORT_DYLIB_FILENAME),
        ORT_DYLIB_FILENAME,
    )?;
    let det_model_path = resolve_companion_file(
        &canonical_dir,
        &canonical_dir.join(DET_MODEL_FILENAME),
        DET_MODEL_FILENAME,
    )?;
    let rec_model_path = resolve_companion_file(
        &canonical_dir,
        &canonical_dir.join(REC_MODEL_FILENAME),
        REC_MODEL_FILENAME,
    )?;
    let rec_dict_path = resolve_companion_file(
        &canonical_dir,
        &canonical_dir.join(REC_DICT_FILENAME),
        REC_DICT_FILENAME,
    )?;
    let cls_model_path = resolve_companion_file(
        &canonical_dir,
        &canonical_dir.join(CLS_MODEL_FILENAME),
        CLS_MODEL_FILENAME,
    )?;

    let pdfium_candidate = Pdfium::pdfium_platform_library_name_at_path(&canonical_dir);
    let pdfium_label = pdfium_candidate.file_name().map_or_else(
        || String::from("libpdfium"),
        |n| n.to_string_lossy().into_owned(),
    );
    let pdfium_lib_path = resolve_companion_file(&canonical_dir, &pdfium_candidate, &pdfium_label)?;

    Ok(ModuleArtifacts {
        ort_lib_path,
        det_model_path,
        rec_model_path,
        rec_dict_path,
        cls_model_path,
        pdfium_lib_path,
    })
}
