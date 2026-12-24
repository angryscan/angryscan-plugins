//! Out-of-process `PaddleOCR` ONNX + `PDFium` hybrid OCR extractor plugin (`ADS_ABI_V1` v1.2).
//!
//! # Security & Isolation
//! - `init()` performs only config parsing and `module_dir` companion validation (`< 5 ms`),
//!   rejecting symlinks and path traversal via `canonicalize()`.
//! - `OcrPipeline` (ONNX Runtime) and `Pdfium` are initialized lazily and independently:
//!   `Pdfium` is never loaded for raster images, and ONNX Runtime is never loaded for native-text
//!   PDF pages or small skipped images (`< min_image_dim`).

pub mod config;
pub mod ocr;
pub mod pdf;
pub mod probe;
pub mod raster;

use std::fmt;
use std::sync::{Arc, Mutex};

use ads_plugin_sdk::{
    AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorCapabilities,
    ExtractorPlugin, ExtractorSink, ExtractorSource, ExtractorTierScore, HostContext,
    LocatorSegment, NativePlugin, ProbeInfo, ReadPlan, ResolvedLocatorText, SdkError, SdkResult,
};
use pdfium_render::prelude::Pdfium;

use crate::config::{ModuleArtifacts, OcrConfig, resolve_module_artifacts};
use crate::ocr::OcrPipeline;
use crate::pdf::{
    extract_pdf_stream, load_or_reuse_pdfium, resolve_pdf_archive_entry, resolve_pdf_locator,
};
use crate::probe::{OcrFormat, detect_format_magic, probe_magic};
use crate::raster::{
    effective_byte_limit, extract_document_page_from_segments, extract_raster_stream,
    read_source_bounded, resolve_raster_locator,
};

const MAGIC_PEEK_BYTES: usize = 1024;

/// Native `ADS_ABI_V1` v1.2 hybrid OCR extractor plugin.
pub struct OcrExtractor {
    config: OcrConfig,
    artifacts: ModuleArtifacts,
    ocr_pipeline: Mutex<Option<Arc<OcrPipeline>>>,
    pdfium: Mutex<Option<Arc<Mutex<Pdfium>>>>,
}

impl fmt::Debug for OcrExtractor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OcrExtractor")
            .field("config", &self.config)
            .field("ocr_loaded", &self.is_ocr_loaded())
            .field("pdfium_loaded", &self.is_pdfium_loaded())
            .finish_non_exhaustive()
    }
}

impl OcrExtractor {
    /// Returns `true` if the ONNX Runtime OCR pipeline has been lazily initialized.
    #[must_use]
    pub fn is_ocr_loaded(&self) -> bool {
        self.ocr_pipeline.lock().is_ok_and(|guard| guard.is_some())
    }

    /// Returns `true` if `libpdfium` has been lazily initialized.
    #[must_use]
    pub fn is_pdfium_loaded(&self) -> bool {
        self.pdfium.lock().is_ok_and(|guard| guard.is_some())
    }

    fn get_or_init_ocr(&self, max_cpu_threads: u32) -> SdkResult<Arc<OcrPipeline>> {
        let mut guard = self
            .ocr_pipeline
            .lock()
            .map_err(|_| SdkError::io("OCR pipeline mutex poisoned"))?;
        if let Some(ref existing) = *guard {
            return Ok(Arc::clone(existing));
        }

        let host_threads = usize::try_from(max_cpu_threads.max(1)).unwrap_or(1);
        let effective_threads = self.config.intra_op_threads.min(host_threads).max(1);
        let loaded = Arc::new(OcrPipeline::load(
            &self.artifacts,
            &self.config,
            effective_threads,
        )?);
        *guard = Some(Arc::clone(&loaded));
        Ok(loaded)
    }

    fn get_or_init_pdfium(&self) -> SdkResult<Arc<Mutex<Pdfium>>> {
        let mut guard = self
            .pdfium
            .lock()
            .map_err(|_| SdkError::io("pdfium lazy mutex poisoned"))?;
        if let Some(ref existing) = *guard {
            return Ok(Arc::clone(existing));
        }
        let loaded = load_or_reuse_pdfium(&self.artifacts.pdfium_lib_path)?;
        *guard = Some(Arc::clone(&loaded));
        Ok(loaded)
    }
}

fn peek_format_random_access(
    source: &mut ExtractorSource<'_>,
    extension: Option<&str>,
    mime_hint: Option<&str>,
) -> SdkResult<Option<OcrFormat>> {
    let mut head = [0u8; MAGIC_PEEK_BYTES];
    let mut filled = 0usize;
    while filled < MAGIC_PEEK_BYTES {
        let n = source.read_at(
            u64::try_from(filled).unwrap_or(u64::MAX),
            &mut head[filled..],
        )?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(detect_format_magic(&head[..filled], extension, mime_hint))
}

fn read_source_with_format<F>(
    source: &mut ExtractorSource<'_>,
    extension: Option<&str>,
    mime_hint: Option<&str>,
    image_limit: u64,
    pdf_limit: u64,
    is_cancelled: F,
) -> SdkResult<(OcrFormat, Vec<u8>)>
where
    F: Fn() -> bool,
{
    if source.is_random_access() {
        let Some(fmt) = peek_format_random_access(source, extension, mime_hint)? else {
            return Err(SdkError::unsupported_dialect(
                "unrecognized magic bytes for ads-extractor-ocr",
            ));
        };
        let limit = if fmt == OcrFormat::Pdf {
            pdf_limit
        } else {
            image_limit
        };
        let bytes = read_source_bounded(source, limit, is_cancelled)?;
        return Ok((fmt, bytes));
    }

    // Sequential fallback: read enough to inspect magic, then enforce format-specific limit.
    let hard_cap = image_limit.max(pdf_limit);
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut detected: Option<(OcrFormat, u64)> = None;

    loop {
        if is_cancelled() {
            return Err(SdkError::cancelled("extraction cancelled"));
        }
        let n = source.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        let current_len = u64::try_from(out.len()).unwrap_or(u64::MAX);

        if detected.is_none() && out.len() >= MAGIC_PEEK_BYTES {
            let Some(fmt) = detect_format_magic(&out[..MAGIC_PEEK_BYTES], extension, mime_hint)
            else {
                return Err(SdkError::unsupported_dialect(
                    "unrecognized magic bytes for ads-extractor-ocr",
                ));
            };
            let limit = if fmt == OcrFormat::Pdf {
                pdf_limit
            } else {
                image_limit
            };
            detected = Some((fmt, limit));
        }

        let active_limit = detected.map_or(hard_cap, |(_, lim)| lim);
        if current_len > active_limit {
            return Err(SdkError::resource_limit(format!(
                "input stream exceeds maximum allowed size ({active_limit} bytes)"
            )));
        }
    }

    let (fmt, limit) = if let Some(pair) = detected {
        pair
    } else {
        let Some(fmt) = detect_format_magic(&out, extension, mime_hint) else {
            return Err(SdkError::unsupported_dialect(
                "unrecognized magic bytes for ads-extractor-ocr",
            ));
        };
        let limit = if fmt == OcrFormat::Pdf {
            pdf_limit
        } else {
            image_limit
        };
        (fmt, limit)
    };

    if u64::try_from(out.len()).unwrap_or(u64::MAX) > limit {
        return Err(SdkError::resource_limit(format!(
            "input size ({} bytes) exceeds limit ({limit} bytes)",
            out.len()
        )));
    }

    Ok((fmt, out))
}

impl NativePlugin for OcrExtractor {
    fn init(host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = OcrConfig::from_json_slice(cfg_json)?;
        let Some(module_dir) = host.module_dir().filter(|dir| !dir.is_empty()) else {
            return Err(SdkError::invalid_argument(
                "ads-extractor-ocr requires host module_dir_utf8 (ABI v1.2)",
            ));
        };
        let artifacts = resolve_module_artifacts(module_dir)?;

        Ok(Self {
            config,
            artifacts,
            ocr_pipeline: Mutex::new(None),
            pdfium: Mutex::new(None),
        })
    }
}

impl ExtractorPlugin for OcrExtractor {
    fn probe(&self, info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        Ok(probe_magic(info))
    }

    fn capabilities(&self) -> Option<ExtractorCapabilities> {
        Some(ExtractorCapabilities {
            format_name: String::from("ocr"),
            supported_formats: vec![
                String::from("png"),
                String::from("tiff"),
                String::from("jpeg"),
                String::from("bmp"),
                String::from("webp"),
                String::from("pdf"),
            ],
            is_container: true,
            supports_fast_scan: true,
            supports_structured_records: false,
            supports_random_access_striping: false,
            requires_random_access: true,
            supports_reveal_resolve: true,
        })
    }

    fn extract_stream(
        &self,
        host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<()> {
        let ctx = ExtractContext {
            file_name: None,
            extension: None,
            mime_hint: None,
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: u32::try_from(self.config.intra_op_threads).unwrap_or(1),
            ocr_available: true,
        };
        let _ = self.extract_stream_v2(host, source, &ctx, sink)?;
        Ok(())
    }

    fn extract_stream_v2(
        &self,
        _host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<ExtractOutcome> {
        if sink.is_cancelled() {
            return Err(SdkError::cancelled("extraction cancelled"));
        }

        let image_limit = effective_byte_limit(self.config.max_image_bytes, ctx);
        let pdf_limit = effective_byte_limit(self.config.max_pdf_bytes, ctx);
        let (fmt, bytes) = read_source_with_format(
            source,
            ctx.extension,
            ctx.mime_hint,
            image_limit,
            pdf_limit,
            || sink.is_cancelled(),
        )?;

        let max_cpu_threads = ctx.max_cpu_threads;
        if fmt == OcrFormat::Pdf {
            let pdfium = self.get_or_init_pdfium()?;
            extract_pdf_stream(&bytes, &self.config, ctx, sink, &pdfium, || {
                self.get_or_init_ocr(max_cpu_threads)
            })
        } else {
            extract_raster_stream(&bytes, fmt, &self.config, ctx, sink, || {
                self.get_or_init_ocr(max_cpu_threads)
            })
        }
    }

    fn resolve_locator_text(
        &self,
        _host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        segments: &[LocatorSegment<'_>],
    ) -> SdkResult<Option<ResolvedLocatorText>> {
        let Some(page_1_based) = extract_document_page_from_segments(segments) else {
            return Ok(None);
        };
        if page_1_based == 0 {
            return Ok(None);
        }

        if source.is_random_access() {
            let Some(fmt) = peek_format_random_access(source, None, None)? else {
                return Ok(None);
            };
            if !matches!(fmt, OcrFormat::Pdf | OcrFormat::Tiff) && page_1_based != 1 {
                return Ok(None);
            }
        }

        let (fmt, bytes) = match read_source_with_format(
            source,
            None,
            None,
            self.config.max_image_bytes,
            self.config.max_pdf_bytes,
            || false,
        ) {
            Ok(pair) => pair,
            Err(err) if err.status() == ads_plugin_sdk::ADS_ERR_UNSUPPORTED_DIALECT => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };

        let threads = u32::try_from(self.config.intra_op_threads).unwrap_or(1);
        if fmt == OcrFormat::Pdf {
            let pdfium = self.get_or_init_pdfium()?;
            resolve_pdf_locator(&bytes, page_1_based, &self.config, &pdfium, || {
                self.get_or_init_ocr(threads)
            })
        } else {
            resolve_raster_locator(&bytes, fmt, page_1_based, &self.config, || {
                self.get_or_init_ocr(threads)
            })
        }
    }

    fn resolve_archive_entry(
        &self,
        _host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        entry_path: &str,
        out_child: ChildStream<'_>,
    ) -> SdkResult<()> {
        if source.is_random_access() {
            let Some(fmt) = peek_format_random_access(source, None, None)? else {
                return Ok(());
            };
            if fmt != OcrFormat::Pdf {
                return Ok(());
            }
        }

        let (fmt, bytes) = match read_source_with_format(
            source,
            None,
            None,
            self.config.max_image_bytes,
            self.config.max_pdf_bytes,
            || false,
        ) {
            Ok(pair) => pair,
            Err(err) if err.status() == ads_plugin_sdk::ADS_ERR_UNSUPPORTED_DIALECT => {
                return Ok(());
            }
            Err(err) => return Err(err),
        };

        if fmt != OcrFormat::Pdf {
            return Ok(());
        }

        let pdfium = self.get_or_init_pdfium()?;
        resolve_pdf_archive_entry(&bytes, entry_path, &self.config, &pdfium, out_child)
    }
}

ads_plugin_sdk::export_native_plugin!(
    kind: extractor,
    plugin: OcrExtractor,
    id: "ads-extractor-ocr",
    version: env!("CARGO_PKG_VERSION"),
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_2,
);

#[cfg(test)]
mod tests {
    use std::ffi::c_char;
    use std::fs;
    use std::io::Cursor;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use ads_plugin::manifest::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin::native_abi::{ADS_ABI_V1, ADS_HOST_API_V1_2_STRUCT_SIZE, AdsHostApiV1};
    use ads_plugin_sdk::traits::{ExtractorSinkOps, ExtractorSourceOps};
    use ads_plugin_sdk::{
        ADS_ERR_CANCELLED, ADS_ERR_RESOURCE_LIMIT, AntiBombLimits, ChildStream, ExtractContext,
        ExtractOutcome, ExtractorPlugin, ExtractorSink, ExtractorSource, HostContext,
        LocatorSegment, NativePlugin, OffsetMap, ProbeInfo, ProbeMatch, ReadPlan, RecordField,
        RecordFieldV2, SdkError, SdkResult,
    };
    use image::{ImageFormat, Rgb, RgbImage};
    use pdfium_render::prelude::Pdfium;
    use tempfile::TempDir;

    use crate::OcrExtractor;
    use crate::config::{
        CLS_MODEL_FILENAME, DET_MODEL_FILENAME, ORT_DYLIB_FILENAME, OcrConfig, REC_DICT_FILENAME,
        REC_MODEL_FILENAME,
    };
    use crate::ocr::{
        MAX_DET_CANDIDATES, REC_IMAGE_HEIGHT, REC_MIN_WIDTH, TextBox, ctc_greedy_decode,
        dbnet_postprocess, parse_rec_dict, preprocess_rec, sort_boxes_reading_order,
    };
    use crate::pdf::{
        check_expansion_ratio, compute_bounded_render_dims, plan_pdf_extraction,
        rgba_bitmap_to_rgb8_on_white, sanitize_and_dedup_attachment_names,
    };
    use crate::probe::{
        OcrFormat, PLUGIN_PRIORITY, detect_format_magic, is_safe_pdf_magic, probe_magic,
    };
    use crate::raster::{
        decode_single_raster_checked, decode_tiff_page_checked, read_source_bounded,
        resolve_raster_locator, tiff_samples_to_rgb8,
    };

    fn make_host_with_module_dir(dir: &str) -> AdsHostApiV1 {
        AdsHostApiV1 {
            abi_version: ADS_ABI_V1,
            struct_size: ADS_HOST_API_V1_2_STRUCT_SIZE,
            host_ctx: ptr::null_mut(),
            alloc: None,
            free: None,
            log: None,
            module_dir_utf8: dir.as_ptr().cast::<c_char>(),
            module_dir_len: dir.len(),
        }
    }

    fn create_stub_module_dir() -> TempDir {
        let dir = TempDir::new().expect("temp module_dir");
        for name in [
            ORT_DYLIB_FILENAME,
            DET_MODEL_FILENAME,
            REC_MODEL_FILENAME,
            REC_DICT_FILENAME,
            CLS_MODEL_FILENAME,
        ] {
            fs::write(dir.path().join(name), b"stub").expect("write stub companion");
        }
        let pdfium_path = Pdfium::pdfium_platform_library_name_at_path(dir.path());
        fs::write(&pdfium_path, b"stub").expect("write stub pdfium");
        dir
    }

    fn init_with_dir(dir: &Path, cfg_json: &[u8]) -> SdkResult<OcrExtractor> {
        let dir_str = dir.to_str().expect("utf-8 dir");
        let raw_host = make_host_with_module_dir(dir_str);
        #[allow(unsafe_code)]
        let host = unsafe { HostContext::new(&raw_host) }.expect("valid v1.2 host");
        OcrExtractor::init(&host, cfg_json)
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

    #[derive(Default)]
    struct RecordingSink {
        chunks: Vec<String>,
        progress_count: usize,
    }

    impl ExtractorSinkOps for RecordingSink {
        fn emit_chunk(
            &mut self,
            text: &str,
            _base_offset: Option<u64>,
            _encoding: Option<&str>,
        ) -> SdkResult<()> {
            self.chunks.push(text.to_owned());
            Ok(())
        }

        fn emit_chunk_v2(
            &mut self,
            text: &str,
            _base_offset: Option<u64>,
            _encoding: Option<&str>,
            _offset_map: Option<&OffsetMap>,
        ) -> SdkResult<()> {
            self.chunks.push(text.to_owned());
            Ok(())
        }

        fn push_locator(&mut self, _segment: LocatorSegment<'_>) -> SdkResult<()> {
            Ok(())
        }

        fn push_locator_v2(&mut self, _segment: LocatorSegment<'_>) -> SdkResult<()> {
            Ok(())
        }

        fn pop_locator(&mut self) {}

        fn open_child_stream<'b>(
            &'b mut self,
            _entry_path: &str,
            _known_len: Option<u64>,
            _locator: Option<LocatorSegment<'_>>,
        ) -> SdkResult<ChildStream<'b>> {
            Err(SdkError::unsupported_dialect("unused in test"))
        }

        fn open_child_stream_v2<'b>(
            &'b mut self,
            _entry_path: &str,
            _known_len: Option<u64>,
            _locator: Option<LocatorSegment<'_>>,
            _mime_hint: Option<&str>,
        ) -> SdkResult<ChildStream<'b>> {
            Err(SdkError::unsupported_dialect("unused in test"))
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

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let manifest_toml = fs::read_to_string(dir.join("manifest.toml")).unwrap();
        let unchecked = PluginManifest::from_toml_unchecked_core(&manifest_toml).unwrap();
        let manifest = PluginManifest::from_toml_str(&manifest_toml, &unchecked.version).unwrap();
        assert_eq!(manifest.id, "ads-extractor-ocr");
        assert_eq!(manifest.isolation.as_str(), "out-of-process");
        let ext = manifest.extractor.expect("extractor section");
        assert_eq!(ext.format_name, "ocr");
        assert_eq!(ext.priority, Some(200));
        assert_eq!(ext.priority, Some(PLUGIN_PRIORITY));
        assert!(ext.supports_ocr);
        assert!(ext.lazy_init);
        assert!(ext.is_container);
        assert!(ext.supports_fast_scan);
        assert!(ext.requires_random_access);
        assert!(ext.supports_reveal_resolve);
        assert_eq!(ext.max_oop_workers, Some(1));
        assert_eq!(ext.init_deadline_ms, Some(30_000));
        assert_eq!(ext.frame_deadline_ms, Some(30_000));

        let schema_str = fs::read_to_string(dir.join("config.schema.json")).unwrap();
        let schema = ConfigSchema::from_json_str(&schema_str).unwrap();
        schema.validate_json_str("{}").unwrap();
        schema
            .validate_json_str(
                r#"{
                    "dpi": 300,
                    "min_image_dim": 64,
                    "max_image_pixels": 25000000,
                    "max_image_bytes": 67108864,
                    "max_pdf_bytes": 134217728,
                    "max_pages": 500,
                    "intra_op_threads": 2,
                    "enable_cls": true,
                    "det_max_side_len": 960,
                    "rec_score_thresh": 0.65
                }"#,
            )
            .unwrap();
        assert!(schema.validate_json_str(r#"{"dpi": 50}"#).is_err());
        assert!(schema.validate_json_str(r#"{"unknown": 1}"#).is_err());

        let locales = PluginLocales::from_dir(&dir.join("locales")).unwrap();
        for key in [
            "dpi",
            "min-image-dim",
            "max-image-pixels",
            "max-image-bytes",
            "max-pdf-bytes",
            "max-pages",
            "intra-op-threads",
            "enable-cls",
            "det-max-side-len",
            "rec-score-thresh",
        ] {
            assert!(
                locales.localize("en", key).is_some(),
                "missing en key {key}"
            );
            assert!(
                locales.localize("ru", key).is_some(),
                "missing ru key {key}"
            );
        }
    }

    #[test]
    fn config_parsing_and_bounds_validation() {
        let def = OcrConfig::from_json_slice(b"").unwrap();
        assert_eq!(def.dpi, 200);
        assert_eq!(def.min_image_dim, 64);
        assert_eq!(def.max_image_pixels, 25_000_000);
        assert_eq!(def.max_image_bytes, 67_108_864);
        assert_eq!(def.max_pdf_bytes, 134_217_728);
        assert_eq!(def.max_pages, 500);
        assert_eq!(def.intra_op_threads, 2);
        assert!(!def.enable_cls);
        assert_eq!(def.det_max_side_len, 960);
        assert!((def.rec_score_thresh - 0.5).abs() < f32::EPSILON);

        assert!(OcrConfig::from_json_slice(br#"{"dpi": 71}"#).is_err());
        assert!(OcrConfig::from_json_slice(br#"{"dpi": 401}"#).is_err());
        assert!(OcrConfig::from_json_slice(br#"{"min_image_dim": 15}"#).is_err());
        assert!(OcrConfig::from_json_slice(br#"{"max_image_pixels": 65535}"#).is_err());
        assert!(OcrConfig::from_json_slice(br#"{"max_image_bytes": 1023}"#).is_err());
        assert!(OcrConfig::from_json_slice(br#"{"max_pdf_bytes": 536870913}"#).is_err());
        assert!(OcrConfig::from_json_slice(br#"{"max_pages": 0}"#).is_err());
        assert!(OcrConfig::from_json_slice(br#"{"intra_op_threads": 17}"#).is_err());
        assert!(OcrConfig::from_json_slice(br#"{"det_max_side_len": 319}"#).is_err());
        assert!(OcrConfig::from_json_slice(br#"{"rec_score_thresh": 1.1}"#).is_err());
        assert!(OcrConfig::from_json_slice(br#"{"unknown_field": true}"#).is_err());

        let nan_cfg = OcrConfig {
            rec_score_thresh: f32::NAN,
            ..OcrConfig::default()
        };
        assert!(nan_cfg.validate().is_err());

        let inf_cfg = OcrConfig {
            rec_score_thresh: f32::INFINITY,
            ..OcrConfig::default()
        };
        assert!(inf_cfg.validate().is_err());
    }

    #[test]
    fn init_is_lazy_and_rejects_symlinks_outside_module_dir() {
        let dir = create_stub_module_dir();
        let plugin = init_with_dir(dir.path(), b"{}").expect("init with stub companions");
        assert!(!plugin.is_ocr_loaded());
        assert!(!plugin.is_pdfium_loaded());

        #[cfg(unix)]
        {
            let outside = TempDir::new().unwrap();
            let outside_ort = outside.path().join(ORT_DYLIB_FILENAME);
            fs::write(&outside_ort, b"evil").unwrap();

            let sym_dir = create_stub_module_dir();
            fs::remove_file(sym_dir.path().join(ORT_DYLIB_FILENAME)).unwrap();
            std::os::unix::fs::symlink(&outside_ort, sym_dir.path().join(ORT_DYLIB_FILENAME))
                .unwrap();

            assert!(
                init_with_dir(sym_dir.path(), b"{}").is_err(),
                "symlink to file outside module_dir must be rejected"
            );
        }
    }

    #[test]
    fn probe_strict_magic_only_and_rejects_spoofed_containers() {
        // PNG (including unnamed attachment.bin)
        assert_eq!(
            detect_format_magic(b"\x89PNG\r\n\x1a\n\x00\x00", Some("bin"), None),
            Some(OcrFormat::Png)
        );
        let bin_info = ProbeInfo {
            head: b"\x89PNG\r\n\x1a\n\x00\x00",
            tail: None,
            file_name: Some("attachment.bin"),
            extension: Some("bin"),
            mime_hint: Some("application/octet-stream"),
            total_len: Some(1024),
        };
        let score = probe_magic(&bin_info);
        assert!(score.supported);
        assert_eq!(score.probe_match, ProbeMatch::Magic);
        assert_eq!(score.priority, 200);

        // TIFF 4 signatures
        for sig in [b"II*\0", b"MM\0*", b"II+\0", b"MM\0+"] {
            assert_eq!(detect_format_magic(sig, None, None), Some(OcrFormat::Tiff));
        }

        // JPEG
        assert_eq!(
            detect_format_magic(&[0xFF, 0xD8, 0xFF, 0xE0], None, None),
            Some(OcrFormat::Jpeg)
        );

        // BMP valid DIB size (40) vs invalid DIB size (99)
        let mut valid_bmp = [0u8; 18];
        valid_bmp[0..2].copy_from_slice(b"BM");
        valid_bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        assert_eq!(
            detect_format_magic(&valid_bmp, None, None),
            Some(OcrFormat::Bmp)
        );
        let mut invalid_bmp = valid_bmp;
        invalid_bmp[14..18].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(detect_format_magic(&invalid_bmp, Some("bmp"), None), None);

        // WebP
        assert_eq!(
            detect_format_magic(b"RIFF\x24\x00\x00\x00WEBP", None, None),
            Some(OcrFormat::Webp)
        );

        // Valid PDF
        assert_eq!(
            detect_format_magic(b"%PDF-1.4\n%", None, None),
            Some(OcrFormat::Pdf)
        );

        // Text file containing "%PDF-1.4" must be rejected (UTF-8 and Windows-1251)
        assert_eq!(
            detect_format_magic(b"This is a text note about %PDF-1.4 files", None, None),
            None
        );
        assert_eq!(
            detect_format_magic(b"<html><body>%PDF-1.4</body></html>", Some("html"), None),
            None
        );
        // Windows-1251 text ("Привет ") followed by %PDF-1.4 (invalid UTF-8, no control bytes)
        let cp1251_pdf = b"\xCF\xF0\xE8\xE2\xE5\xF2 %PDF-1.4";
        assert!(!is_safe_pdf_magic(cp1251_pdf, None, None));
        assert_eq!(detect_format_magic(cp1251_pdf, None, None), None);
        // Raster magic at offset 0 with "%PDF-1.4" inside must be rejected by is_safe_pdf_magic
        assert!(!is_safe_pdf_magic(b"\x89PNG\r\n\x1a\n%PDF-1.4", None, None));

        // Containers with embedded "%PDF-1.4" must be rejected
        assert_eq!(
            detect_format_magic(b"PK\x03\x04dummy%PDF-1.4", None, None),
            None
        );
        let mut tar_with_pdf = vec![0u8; 300];
        tar_with_pdf[257..262].copy_from_slice(b"ustar");
        tar_with_pdf[20..28].copy_from_slice(b"%PDF-1.4");
        assert_eq!(detect_format_magic(&tar_with_pdf, None, None), None);
        assert_eq!(
            detect_format_magic(b"\x37\x7A\xBC\xAF\x27\x1C%PDF-1.4", None, None),
            None
        );
        assert_eq!(
            detect_format_magic(b"Rar!\x1A\x07\x00%PDF-1.4", None, None),
            None
        );
        assert_eq!(detect_format_magic(b"070701%PDF-1.4", None, None), None);

        // Text file with .png extension -> ProbeMatch::None (never ExtensionOnly!)
        let fake_png = ProbeInfo {
            head: b"not a real png image at all",
            tail: None,
            file_name: Some("fake.png"),
            extension: Some("png"),
            mime_hint: Some("image/png"),
            total_len: Some(27),
        };
        let fake_score = probe_magic(&fake_png);
        assert!(!fake_score.supported);
        assert_eq!(fake_score.probe_match, ProbeMatch::None);
    }

    #[test]
    fn min_image_dim_skips_small_icon_without_loading_ort() {
        let img = RgbImage::from_pixel(32, 32, Rgb([255, 255, 255]));
        let mut png_bytes = Vec::new();
        img.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .expect("encode 32x32 png");

        let dir = create_stub_module_dir();
        let plugin = init_with_dir(dir.path(), b"{}").expect("init");
        let host = HostContext::empty();
        let mut src_ops = MemSource::new(png_bytes);
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let ctx = ExtractContext {
            file_name: Some("icon.png"),
            extension: Some("png"),
            mime_hint: Some("image/png"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: true,
        };

        let outcome = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect("small icon should complete without error");
        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("png")),
            }
        );
        assert_eq!(sink_ops.chunks, Vec::<String>::new());
        assert!(!plugin.is_ocr_loaded());
        assert!(!plugin.is_pdfium_loaded());
    }

    fn png_crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    #[test]
    fn png_decompression_bomb_rejected_before_pixel_allocation() {
        // Encode a valid 1x1 PNG, then patch IHDR width/height to 20000x20000 (400M px > 25M)
        // and update the IHDR CRC32 so the header is structurally valid.
        let img = RgbImage::from_pixel(1, 1, Rgb([255, 255, 255]));
        let mut bomb_png = Vec::new();
        img.write_to(&mut Cursor::new(&mut bomb_png), ImageFormat::Png)
            .expect("encode 1x1 png");
        // PNG layout: 8-byte sig, 4-byte len, 4-byte "IHDR" (12..16), width (16..20), height (20..24),
        // 5-byte flags (24..29), 4-byte CRC32 (29..33).
        bomb_png[16..20].copy_from_slice(&20_000u32.to_be_bytes());
        bomb_png[20..24].copy_from_slice(&20_000u32.to_be_bytes());
        let crc = png_crc32(&bomb_png[12..29]);
        bomb_png[29..33].copy_from_slice(&crc.to_be_bytes());

        let cfg = OcrConfig::default();
        let err = decode_single_raster_checked(&bomb_png, OcrFormat::Png, &cfg)
            .expect_err("20000x20000 PNG must be rejected before allocation");
        assert_eq!(err.status(), ADS_ERR_RESOURCE_LIMIT, "err: {err}");
    }

    #[test]
    fn compute_bounded_render_dims_handles_a4_giant_blueprint_and_invalid_dims() {
        // Standard A4 (595 x 842 pts) at 200 DPI -> ~1652 x 2338 (< 25M px)
        let (w, h) = compute_bounded_render_dims(595.0, 842.0, 200, 25_000_000).unwrap();
        assert_eq!(w, 1652);
        assert_eq!(h, 2338);
        assert!(u64::try_from(w).unwrap() * u64::try_from(h).unwrap() <= 25_000_000);

        // Giant CAD blueprint (10000 x 10000 pts) at 300 DPI -> must scale down <= 25M px
        let (bw, bh) = compute_bounded_render_dims(10_000.0, 10_000.0, 300, 25_000_000).unwrap();
        assert_eq!(bw, bh);
        assert!(u64::try_from(bw).unwrap() * u64::try_from(bh).unwrap() <= 25_000_000);
        assert!(bw >= 4999);

        // Zero / negative / NaN -> None
        assert_eq!(
            compute_bounded_render_dims(0.0, 100.0, 200, 25_000_000),
            None
        );
        assert_eq!(
            compute_bounded_render_dims(-10.0, 100.0, 200, 25_000_000),
            None
        );
        assert_eq!(
            compute_bounded_render_dims(f32::NAN, 100.0, 200, 25_000_000),
            None
        );
    }

    #[test]
    fn zero_sized_rgba_bitmap_guard_returns_none_without_panicking() {
        assert!(rgba_bitmap_to_rgb8_on_white(0, 100, &[]).is_none());
        assert!(rgba_bitmap_to_rgb8_on_white(100, 0, &[]).is_none());
        assert!(rgba_bitmap_to_rgb8_on_white(-1, 10, &[]).is_none());

        // Transparent pixel (0, 0, 0, 0) composites onto white (255, 255, 255).
        let img = rgba_bitmap_to_rgb8_on_white(1, 1, &[0, 0, 0, 0]).unwrap();
        assert_eq!(*img.get_pixel(0, 0), Rgb([255, 255, 255]));
    }

    #[test]
    fn dbnet_postprocess_extracts_unclips_and_sorts_reading_order() {
        let map_w = 64usize;
        let map_h = 64usize;
        let mut prob = vec![0.0f32; map_w * map_h];

        // Line 1 right box: x=35..50, y=10..18 (prob=0.9)
        for y in 10..18 {
            for x in 35..50 {
                prob[y * map_w + x] = 0.9;
            }
        }
        // Line 1 left box: x=5..20, y=11..19 (prob=0.85)
        for y in 11..19 {
            for x in 5..20 {
                prob[y * map_w + x] = 0.85;
            }
        }
        // Line 2 box: x=10..40, y=40..48 (prob=0.9)
        for y in 40..48 {
            for x in 10..40 {
                prob[y * map_w + x] = 0.9;
            }
        }
        // Low-score noise box: x=52..60, y=52..58 (prob=0.35 > DET_THRESH but < DET_BOX_THRESH)
        for y in 52..58 {
            for x in 52..60 {
                prob[y * map_w + x] = 0.35;
            }
        }

        let boxes = dbnet_postprocess(&prob, map_w, map_h, 640, 640);
        assert_eq!(boxes.len(), 3, "noise box must be filtered out: {boxes:?}");
        // Reading order: line 1 left -> line 1 right -> line 2
        assert!(boxes[0].x0 < boxes[1].x0, "line 1 must be left-to-right");
        assert!(boxes[1].y1 < boxes[2].y0, "line 2 must follow line 1");
        // Unclip must expand beyond raw scaled bounds (raw left x0=50 -> unclipped < 50)
        assert!(boxes[0].x0 < 50);

        // Direct reading-order sort check
        let mut manual = vec![
            TextBox {
                x0: 200,
                y0: 100,
                x1: 300,
                y1: 120,
            },
            TextBox {
                x0: 50,
                y0: 102,
                x1: 150,
                y1: 122,
            },
            TextBox {
                x0: 10,
                y0: 20,
                x1: 80,
                y1: 40,
            },
        ];
        sort_boxes_reading_order(&mut manual);
        assert_eq!(manual[0].y0, 20);
        assert_eq!(manual[1].x0, 50);
        assert_eq!(manual[2].x0, 200);

        // NaN probability map must never produce boxes; overflow dimensions return empty.
        let nan_map = vec![f32::NAN; 16 * 16];
        assert_eq!(dbnet_postprocess(&nan_map, 16, 16, 160, 160), Vec::new());
        assert_eq!(
            dbnet_postprocess(&prob, usize::MAX, 2, 640, 640),
            Vec::new()
        );
    }

    #[test]
    fn ctc_greedy_decode_handles_blanks_duplicates_implicit_space_cyrillic_and_threshold() {
        let dict = parse_rec_dict("П\nр\nи\nв\nе\nт\nA\n1\n2\n");
        assert_eq!(dict.len(), 9);
        // num_classes = dict.len() + 2 = 11 -> index 0=blank, 1..=9=dict, 10=implicit space " "
        let num_classes = dict.len() + 2;

        // Sequence: П, П, blank, р, и, в, е, т, space, A, 1, 1, 2
        let seq = [1usize, 1, 0, 2, 3, 4, 5, 6, 10, 7, 8, 8, 9];
        let mut logits = vec![-10.0f32; seq.len() * num_classes];
        for (t, &cls) in seq.iter().enumerate() {
            logits[t * num_classes + cls] = 10.0;
        }

        let (text, score) =
            ctc_greedy_decode(&logits, seq.len(), num_classes, &dict, 0.5).expect("decoded text");
        assert_eq!(text, "Привет A12");
        assert!(score > 0.99);

        // Low-confidence uniform logits should be rejected by rec_score_thresh=0.5
        let mut low_conf = vec![0.0f32; 3 * num_classes];
        low_conf[1] = 0.2;
        low_conf[num_classes + 2] = 0.2;
        low_conf[2 * num_classes + 3] = 0.2;
        assert!(ctc_greedy_decode(&low_conf, 3, num_classes, &dict, 0.5).is_none());

        // Dimension overflow must return None cleanly.
        assert!(ctc_greedy_decode(&logits, usize::MAX, num_classes, &dict, 0.5).is_none());
    }

    #[test]
    fn sanitize_and_dedup_attachment_names_handles_traversal_empty_and_collisions() {
        let raw = vec![
            String::from("../evil.txt"),
            String::from("/abs/path\\doc.pdf"),
            String::new(),
            String::from(".../../"),
            String::from("evil.txt"),
            String::from("evil.txt"),
            String::from("bad\x00name\n.bin"),
        ];
        let cleaned = sanitize_and_dedup_attachment_names(&raw);
        assert_eq!(
            cleaned,
            vec![
                "evil.txt",
                "abs/path/doc.pdf",
                "attachment_2",
                "...",
                "evil.txt__2",
                "evil.txt__3",
                "badname.bin",
            ]
        );
    }

    fn build_multipage_small_tiff(page_count: usize, width: u32, height: u32) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut encoder =
                tiff::encoder::TiffEncoder::new(&mut buf).expect("create TIFF encoder");
            let pixels = vec![255u8; (width as usize) * (height as usize) * 3];
            for _ in 0..page_count {
                encoder
                    .write_image::<tiff::encoder::colortype::RGB8>(width, height, &pixels)
                    .expect("write TIFF page");
            }
        }
        buf.into_inner()
    }

    fn build_forged_tiff_bomb(width: u32, height: u32) -> Vec<u8> {
        // Minimal little-endian TIFF header + single IFD claiming `width x height` 8-bit grayscale.
        let mut out = Vec::new();
        out.extend_from_slice(b"II"); // little-endian
        out.extend_from_slice(&42u16.to_le_bytes()); // TIFF magic
        out.extend_from_slice(&8u32.to_le_bytes()); // IFD offset = 8

        let entries: [(u16, u16, u32, u32); 7] = [
            (256, 4, 1, width),  // ImageWidth (LONG)
            (257, 4, 1, height), // ImageLength (LONG)
            (258, 3, 1, 8),      // BitsPerSample = 8 (SHORT)
            (259, 3, 1, 1),      // Compression = None (SHORT)
            (262, 3, 1, 1),      // PhotometricInterpretation = BlackIsZero (SHORT)
            (273, 4, 1, 100),    // StripOffsets = 100 (LONG)
            (279, 4, 1, 1),      // StripByteCounts = 1 (LONG)
        ];
        #[allow(clippy::cast_possible_truncation)]
        let entry_count = entries.len() as u16;
        out.extend_from_slice(&entry_count.to_le_bytes());
        for (tag, typ, count, val) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&typ.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&val.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes()); // next IFD offset = 0
        out.resize(128, 0);
        out
    }

    #[test]
    fn multipage_tiff_fast_scan_skip_small_and_reveal_missing_page() {
        let tiff_bytes = build_multipage_small_tiff(5, 32, 32);
        let dir = create_stub_module_dir();
        let plugin = init_with_dir(dir.path(), b"{}").expect("init");
        let host = HostContext::empty();

        // FastScan on 5-page small TIFF -> estimated = true, 3 sampled pages, 0 chunks, no ORT/PDFium.
        let mut src_ops = MemSource::new(tiff_bytes.clone());
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let ctx = ExtractContext {
            file_name: Some("scan.tiff"),
            extension: Some("tiff"),
            mime_hint: Some("image/tiff"),
            read_plan: ReadPlan::FastScan {
                seed: 1,
                num_windows: 3,
                window_size: 4096,
            },
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: true,
        };
        let outcome = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect("multipage small TIFF fast scan");
        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: true,
                encoding: None,
                detected_format: Some(String::from("tiff")),
            }
        );
        assert_eq!(sink_ops.progress_count, 3);
        assert_eq!(sink_ops.chunks, Vec::<String>::new());
        assert!(!plugin.is_ocr_loaded());
        assert!(!plugin.is_pdfium_loaded());

        // Reveal existing small page (page 2) -> Ok(None) without loading ORT.
        let mut rev_src_ops = MemSource::new(tiff_bytes.clone());
        let mut rev_src = ExtractorSource::new(&mut rev_src_ops);
        let res = plugin
            .resolve_locator_text(
                &host,
                &mut rev_src,
                &[LocatorSegment::DocumentPage { page: 2 }],
            )
            .expect("reveal existing small TIFF page");
        assert!(res.is_none());

        // Reveal out-of-range page (page 99) -> Ok(None).
        let mut oob_src_ops = MemSource::new(tiff_bytes);
        let mut oob_src = ExtractorSource::new(&mut oob_src_ops);
        let oob = plugin
            .resolve_locator_text(
                &host,
                &mut oob_src,
                &[LocatorSegment::DocumentPage { page: 99 }],
            )
            .expect("reveal out-of-range TIFF page");
        assert!(oob.is_none());
        assert!(!plugin.is_ocr_loaded());
    }

    #[test]
    fn tiff_decompression_bomb_rejected_in_extract_and_reveal() {
        let bomb_tiff = build_forged_tiff_bomb(20_000, 20_000);
        let dir = create_stub_module_dir();
        let plugin = init_with_dir(dir.path(), b"{}").expect("init");
        let host = HostContext::empty();

        // Extract must reject before pixel allocation with ADS_ERR_RESOURCE_LIMIT.
        let mut src_ops = MemSource::new(bomb_tiff.clone());
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let ctx = ExtractContext {
            file_name: Some("bomb.tif"),
            extension: Some("tif"),
            mime_hint: Some("image/tiff"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: true,
        };
        let err = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect_err("20000x20000 TIFF must be rejected in extract");
        assert_eq!(err.status(), ADS_ERR_RESOURCE_LIMIT, "err: {err}");

        // Reveal must also propagate ADS_ERR_RESOURCE_LIMIT (never swallow as Ok(None)).
        let mut rev_src_ops = MemSource::new(bomb_tiff);
        let mut rev_src = ExtractorSource::new(&mut rev_src_ops);
        let rev_err = plugin
            .resolve_locator_text(
                &host,
                &mut rev_src,
                &[LocatorSegment::DocumentPage { page: 1 }],
            )
            .expect_err("20000x20000 TIFF must be rejected in reveal");
        assert_eq!(rev_err.status(), ADS_ERR_RESOURCE_LIMIT, "err: {rev_err}");
        assert!(!plugin.is_ocr_loaded());
    }

    fn build_1bit_gray_tiff(width: u32, height: u32, packed_rows: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"II"); // little-endian
        out.extend_from_slice(&42u16.to_le_bytes()); // TIFF magic
        out.extend_from_slice(&8u32.to_le_bytes()); // IFD offset = 8

        let strip_offset = 100u32;
        let strip_len = u32::try_from(packed_rows.len()).expect("strip len fits u32");
        let entries: [(u16, u16, u32, u32); 7] = [
            (256, 4, 1, width),        // ImageWidth (LONG)
            (257, 4, 1, height),       // ImageLength (LONG)
            (258, 3, 1, 1),            // BitsPerSample = 1 (SHORT)
            (259, 3, 1, 1),            // Compression = None (SHORT)
            (262, 3, 1, 1),            // PhotometricInterpretation = BlackIsZero (SHORT)
            (273, 4, 1, strip_offset), // StripOffsets (LONG)
            (279, 4, 1, strip_len),    // StripByteCounts (LONG)
        ];
        #[allow(clippy::cast_possible_truncation)]
        let entry_count = entries.len() as u16;
        out.extend_from_slice(&entry_count.to_le_bytes());
        for (tag, typ, count, val) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&typ.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&val.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes()); // next IFD offset = 0
        out.resize(strip_offset as usize, 0);
        out.extend_from_slice(packed_rows);
        out
    }

    #[test]
    fn tiff_samples_to_rgb8_converts_all_supported_color_types_and_rejects_unsupported_depth() {
        use tiff::ColorType;

        // Gray(8)
        let gray = tiff_samples_to_rgb8(&[42], ColorType::Gray(8), 1, 1).unwrap();
        assert_eq!(*gray.get_pixel(0, 0), Rgb([42, 42, 42]));

        // Gray(1): width == 1 edge case (packed MSB-first with trailing padding bits)
        let gray1_white = tiff_samples_to_rgb8(&[0b1000_0000], ColorType::Gray(1), 1, 1).unwrap();
        assert_eq!(*gray1_white.get_pixel(0, 0), Rgb([255, 255, 255]));
        let gray1_black_pad =
            tiff_samples_to_rgb8(&[0b0000_0001], ColorType::Gray(1), 1, 1).unwrap();
        assert_eq!(*gray1_black_pad.get_pixel(0, 0), Rgb([0, 0, 0]));
        // Gray(1): multi-pixel packed row (0b1000_0000 for 2x1 -> [255, 0])
        let gray1_packed = tiff_samples_to_rgb8(&[0b1000_0000], ColorType::Gray(1), 2, 1).unwrap();
        assert_eq!(*gray1_packed.get_pixel(0, 0), Rgb([255, 255, 255]));
        assert_eq!(*gray1_packed.get_pixel(1, 0), Rgb([0, 0, 0]));

        // End-to-end 1-bit TIFF decode through `tiff::decoder::Decoder` (16x16, alternating 0xAA rows)
        let tiff_1bit = build_1bit_gray_tiff(16, 16, &[0b1010_1010; 32]);
        let mut decoder =
            tiff::decoder::Decoder::new(Cursor::new(tiff_1bit.as_slice())).expect("open 1-bit");
        let cfg = OcrConfig {
            min_image_dim: 16,
            ..OcrConfig::default()
        };
        let img_1bit = decode_tiff_page_checked(&mut decoder, 0, &cfg)
            .expect("decode 1-bit TIFF")
            .expect("16x16 should not be skipped");
        assert_eq!(*img_1bit.get_pixel(0, 0), Rgb([255, 255, 255]));
        assert_eq!(*img_1bit.get_pixel(1, 0), Rgb([0, 0, 0]));
        assert_eq!(*img_1bit.get_pixel(2, 0), Rgb([255, 255, 255]));
        assert_eq!(*img_1bit.get_pixel(15, 15), Rgb([0, 0, 0]));

        // GrayA(8): transparent black -> white
        let graya = tiff_samples_to_rgb8(&[0, 0], ColorType::GrayA(8), 1, 1).unwrap();
        assert_eq!(*graya.get_pixel(0, 0), Rgb([255, 255, 255]));

        // RGB(8)
        let rgb = tiff_samples_to_rgb8(&[10, 20, 30], ColorType::RGB(8), 1, 1).unwrap();
        assert_eq!(*rgb.get_pixel(0, 0), Rgb([10, 20, 30]));

        // RGBA(8): transparent -> white
        let rgba = tiff_samples_to_rgb8(&[0, 0, 0, 0], ColorType::RGBA(8), 1, 1).unwrap();
        assert_eq!(*rgba.get_pixel(0, 0), Rgb([255, 255, 255]));

        // CMYK(8): pure black (0,0,0,255) -> (0,0,0), white (0,0,0,0) -> (255,255,255)
        let cmyk =
            tiff_samples_to_rgb8(&[0, 0, 0, 255, 0, 0, 0, 0], ColorType::CMYK(8), 2, 1).unwrap();
        assert_eq!(*cmyk.get_pixel(0, 0), Rgb([0, 0, 0]));
        assert_eq!(*cmyk.get_pixel(1, 0), Rgb([255, 255, 255]));

        // YCbCr(8): chromatic red (Y=76, Cb=84, Cr=255) -> Rgb([254, 0, 0]) and neutral gray
        let ycbcr_red = tiff_samples_to_rgb8(&[76, 84, 255], ColorType::YCbCr(8), 1, 1).unwrap();
        assert_eq!(*ycbcr_red.get_pixel(0, 0), Rgb([254, 0, 0]));
        let ycbcr_gray = tiff_samples_to_rgb8(&[128, 128, 128], ColorType::YCbCr(8), 1, 1).unwrap();
        assert_eq!(*ycbcr_gray.get_pixel(0, 0), Rgb([128, 128, 128]));

        // Unsupported sub-byte bit depth (Gray(4)) -> Err
        assert!(tiff_samples_to_rgb8(&[0], ColorType::Gray(4), 1, 1).is_err());
    }

    #[test]
    fn pdf_extraction_plan_emits_embedded_files_in_full_even_when_truncated_by_max_pages() {
        let full_small = plan_pdf_extraction(10, 500, ReadPlan::Full);
        assert_eq!(full_small.selected_indices.len(), 10);
        assert!(!full_small.estimated);
        assert!(full_small.emit_embedded_files);

        let full_over_max = plan_pdf_extraction(600, 500, ReadPlan::Full);
        assert_eq!(full_over_max.selected_indices.len(), 500);
        assert!(full_over_max.estimated);
        assert!(full_over_max.emit_embedded_files);

        let fast_plan = ReadPlan::FastScan {
            seed: 1,
            num_windows: 5,
            window_size: 4096,
        };
        let fast_many = plan_pdf_extraction(100, 500, fast_plan);
        assert!(fast_many.estimated);
        assert!(!fast_many.emit_embedded_files);

        let fast_few = plan_pdf_extraction(2, 500, fast_plan);
        assert!(!fast_few.estimated);
        assert!(!fast_few.emit_embedded_files);
    }

    #[test]
    fn safe_pdf_magic_matches_host_hints_delimiters_markup_and_bzip2_rules() {
        // 1. Whitespace-only preamble before %PDF-X.Y must bypass conflicting extension hints.
        assert!(is_safe_pdf_magic(b"  \t\r\n%PDF-1.4\n", Some("bak"), None));
        assert_eq!(
            detect_format_magic(b"  %PDF-1.4\n", Some("bak"), Some("text/plain")),
            Some(OcrFormat::Pdf)
        );

        // 2. %PDF-X.Y must be followed by EOF, PDF whitespace, or '%'.
        assert!(!is_safe_pdf_magic(b"%PDF-1.4foo", None, None));
        assert!(is_safe_pdf_magic(b"%PDF-1.4", None, None));
        assert!(is_safe_pdf_magic(b"%PDF-1.4\n", None, None));
        assert!(is_safe_pdf_magic(b"%PDF-1.4%", None, None));
        assert!(is_safe_pdf_magic(b"%PDF-1.4\x00", None, None));

        // 3. At offset > 0 with non-whitespace preamble, any extension other than "pdf" is rejected.
        let binary_prefixed_pdf = b"\x01\x02%PDF-1.4\n";
        assert!(!is_safe_pdf_magic(binary_prefixed_pdf, Some("bin"), None));
        assert!(!is_safe_pdf_magic(binary_prefixed_pdf, Some("dat"), None));
        assert!(!is_safe_pdf_magic(binary_prefixed_pdf, Some("tmp"), None));
        assert!(is_safe_pdf_magic(binary_prefixed_pdf, Some("pdf"), None));
        assert!(is_safe_pdf_magic(binary_prefixed_pdf, None, None));

        // 4. Markup/JSON prefixes (<, {, [) after optional BOM + whitespace are rejected even with control bytes.
        assert!(!is_safe_pdf_magic(b"<html\x01>%PDF-1.4\n", None, None));
        assert!(!is_safe_pdf_magic(
            b"\xEF\xBB\xBF  \n{\x01}%PDF-1.4\n",
            None,
            None
        ));
        assert!(!is_safe_pdf_magic(b" \t[\x01]%PDF-1.4\n", None, None));

        // 5. BZIP2 magic at offset 0 requires level byte '1'..='9'.
        assert!(!is_safe_pdf_magic(b"BZh9\x01%PDF-1.4\n", None, None));
        assert!(!is_safe_pdf_magic(b"BZh1\x01%PDF-1.4\n", None, None));
        assert!(is_safe_pdf_magic(b"BZh0\x01%PDF-1.4\n", None, None));
    }

    #[test]
    fn preprocess_rec_pads_narrow_vertical_crop_to_min_width_with_zeros() {
        let narrow = RgbImage::from_pixel(3, 150, Rgb([255, 255, 255]));
        let tensor = preprocess_rec(&narrow);
        let shape = tensor.shape();
        assert_eq!(shape[0], 1);
        assert_eq!(shape[1], 3);
        assert_eq!(shape[2], REC_IMAGE_HEIGHT as usize);
        assert!(shape[3] >= REC_MIN_WIDTH as usize);
        assert_eq!(shape[3], REC_MIN_WIDTH as usize);

        // Filled column x=0 has normalized white = (1.0 - 0.5) / 0.5 = 1.0.
        assert!((tensor[[0, 0, 0, 0]] - 1.0).abs() < 1e-5);
        // Right-padded columns x=1..REC_MIN_WIDTH must be exact zeros.
        for c in 0..3 {
            for y in 0..(REC_IMAGE_HEIGHT as usize) {
                for x in 1..(REC_MIN_WIDTH as usize) {
                    assert!(
                        tensor[[0, c, y, x]] == 0.0,
                        "expected zero right padding at c={c} y={y} x={x}"
                    );
                }
            }
        }
    }

    #[test]
    fn dbnet_postprocess_caps_candidates_at_max_and_preserves_box_next_to_infinity() {
        // 1. 1200 valid components (> MAX_DET_CANDIDATES) -> capped at MAX_DET_CANDIDATES,
        //    retaining only the high-scoring (0.95) tail group rather than the first 200 (0.60).
        let cols = 40usize;
        let rows = 30usize;
        let low_count = cols * rows - MAX_DET_CANDIDATES; // 200 (rows 0..5)
        let map_w = cols * 3;
        let map_h = rows * 3;
        let mut prob = vec![0.0f32; map_w * map_h];
        for r in 0..rows {
            for c in 0..cols {
                let comp_idx = r * cols + c;
                let score = if comp_idx < low_count { 0.60 } else { 0.95 };
                for dy in 0..2 {
                    for dx in 0..2 {
                        prob[(r * 3 + dy) * map_w + (c * 3 + dx)] = score;
                    }
                }
            }
        }
        let boxes = dbnet_postprocess(&prob, map_w, map_h, 1200, 900);
        assert_eq!(boxes.len(), MAX_DET_CANDIDATES);
        // Low-score rows (r in 0..5) have y0 <= 112; high-score rows (r >= 5) have y0 >= 142.
        assert!(
            boxes.iter().all(|b| b.y0 >= 140),
            "all retained boxes must belong to the high-scoring group (r >= 5), min y0={:?}",
            boxes.iter().map(|b| b.y0).min()
        );

        // 2. Valid text box with an adjacent f32::INFINITY pixel must not be dropped.
        let inf_w = 32usize;
        let inf_h = 32usize;
        let mut inf_map = vec![0.0f32; inf_w * inf_h];
        for y in 8..16 {
            for x in 8..18 {
                inf_map[y * inf_w + x] = 0.9;
            }
        }
        inf_map[12 * inf_w + 18] = f32::INFINITY;
        let inf_boxes = dbnet_postprocess(&inf_map, inf_w, inf_h, 320, 320);
        assert_eq!(
            inf_boxes.len(),
            1,
            "valid box adjacent to +Inf must be preserved: {inf_boxes:?}"
        );

        // 3. Concave (L-shaped) component with +Inf and NaN inside the empty corner of its AABB
        //    must not have its mean_score poisoned.
        let mut concave_map = vec![0.0f32; inf_w * inf_h];
        // Vertical bar: x=4..8, y=4..16
        for y in 4..16 {
            for x in 4..8 {
                concave_map[y * inf_w + x] = 0.9;
            }
        }
        // Horizontal bar: x=4..16, y=12..16
        for y in 12..16 {
            for x in 4..16 {
                concave_map[y * inf_w + x] = 0.9;
            }
        }
        // Place non-finite values in the empty upper-right corner of the AABB (x=10..15, y=5..10).
        concave_map[6 * inf_w + 12] = f32::INFINITY;
        concave_map[7 * inf_w + 13] = f32::NAN;
        let concave_boxes = dbnet_postprocess(&concave_map, inf_w, inf_h, 320, 320);
        assert_eq!(
            concave_boxes.len(),
            1,
            "concave component with non-finite AABB corner must be preserved: {concave_boxes:?}"
        );
    }

    #[test]
    fn sanitize_attachment_name_strips_repeated_windows_drive_prefixes() {
        let raw = vec![
            String::from("C:D:secret.txt"),
            String::from("C: D: E: .."),
            String::from("C:D:"),
        ];
        let cleaned = sanitize_and_dedup_attachment_names(&raw);
        assert_eq!(cleaned, vec!["secret.txt", "attachment_1", "attachment_2"]);
    }

    #[test]
    fn resolve_raster_locator_enforces_max_pages_and_single_pass_bounds_for_tiff() {
        let tiff_bytes = build_multipage_small_tiff(4, 32, 32);
        let cfg = OcrConfig {
            min_image_dim: 16,
            max_pages: 2,
            ..OcrConfig::default()
        };

        // page > cfg.max_pages -> Ok(None) immediately without invoking OCR (and not masked by SkipSmall).
        let over_max = resolve_raster_locator(&tiff_bytes, OcrFormat::Tiff, 3, &cfg, || {
            panic!("OCR must not be initialized for page > max_pages")
        })
        .expect("page > max_pages should return Ok(None)");
        assert!(over_max.is_none());

        // page beyond actual page count (5 > 4) with max_pages = 10 -> Ok(None).
        let cfg_high = OcrConfig {
            min_image_dim: 16,
            max_pages: 10,
            ..OcrConfig::default()
        };
        let past_eof = resolve_raster_locator(&tiff_bytes, OcrFormat::Tiff, 5, &cfg_high, || {
            panic!("OCR must not be initialized for page past TIFF EOF")
        })
        .expect("page past TIFF EOF should return Ok(None)");
        assert!(past_eof.is_none());
    }

    #[test]
    fn check_expansion_ratio_rejects_excessive_projected_ratio() {
        // 1000x expansion above min_ratio_check_bytes -> ADS_ERR_RESOURCE_LIMIT
        let err = check_expansion_ratio(10_000_000, 10_000, 100, 1_000_000)
            .expect_err("1000x expansion must be rejected");
        assert_eq!(err.status(), ADS_ERR_RESOURCE_LIMIT);

        // Below min_ratio_check_bytes -> allowed
        assert!(check_expansion_ratio(500_000, 100, 100, 1_000_000).is_ok());

        // max_expansion_ratio == 0 disables check -> allowed
        assert!(check_expansion_ratio(10_000_000, 1, 0, 1).is_ok());
    }

    #[test]
    fn cancellation_returns_sdk_cancelled_error() {
        let mut src_ops = MemSource::new(b"%PDF-1.4\n".to_vec());
        let mut src = ExtractorSource::new(&mut src_ops);
        let err = read_source_bounded(&mut src, 1024, || true)
            .expect_err("cancelled read must return error");
        assert_eq!(err.status(), ADS_ERR_CANCELLED, "err: {err}");
    }
}
