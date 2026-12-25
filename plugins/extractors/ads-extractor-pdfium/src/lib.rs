//! Out-of-process `PDFium` Tier-2 PDF extractor plugin (`ADS_ABI_V1` v1.2).
//!
//! # Security & Isolation
//! - Loads `libpdfium` strictly from the host-provided `module_dir_utf8` directory via
//!   [`Pdfium::bind_to_library`] — never calls `Pdfium::bind_to_system_library` or searches
//!   system library directories.
//! - Designed to run with a non-V8 / non-XFA `libpdfium` companion inside an isolated
//!   `ads-plugin-host` worker process (`isolation = "out-of-process"`).

use std::fmt;
use std::fs;
use std::hint::black_box;
use std::mem;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ads_plugin::native_abi::{
    ADS_ESCALATE_REASON_CORRUPT_STRUCTURE, ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
    ADS_SKIP_REASON_ENCRYPTED,
};
use ads_plugin_sdk::{
    ExtractContext, ExtractOutcome, ExtractorCapabilities, ExtractorPlugin, ExtractorSink,
    ExtractorSource, ExtractorTierScore, HostContext, LocatorSegment, NativePlugin, OffsetMap,
    ProbeInfo, ProbeMatch, ReadPlan, ResolvedLocatorText, SdkError, SdkResult,
};
use pdfium_render::prelude::{
    PdfDocument, PdfPage, PdfPageAnnotationCommon, PdfPageObject, PdfPageObjectsCommon, Pdfium,
    PdfiumError, PdfiumInternalError,
};
use serde::Deserialize;

const DEFAULT_MAX_PAGES: usize = 10_000;
const MAX_ALLOWED_PAGES: usize = 100_000;
const DEFAULT_MAX_PDF_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ALLOWED_PDF_BYTES: u64 = 512 * 1024 * 1024;
const READ_CHUNK_SIZE: usize = 256 * 1024;
const TEXT_EMIT_CHUNK_BYTES: usize = 128 * 1024;
const PDF_MAGIC_SEARCH_LIMIT: usize = 1024;
const MAX_XOBJECT_FORM_DEPTH: usize = 16;
const MAX_PAGE_CHARS: u64 = 16 * 1024 * 1024;
const MAX_INITIAL_TEXT_CAPACITY: usize = 1024 * 1024;
const TEXT_CANCEL_CHECK_INTERVAL: usize = 4_096;
const MAX_OBJECTS_INSPECTED_PER_PAGE: usize = 8_192;
const OBJECT_CANCEL_CHECK_INTERVAL: usize = 1_024;
const MIN_REVEAL_TEXT_BUDGET_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PREFLIGHT_TEXT_CACHE_BYTES: u64 = DEFAULT_MAX_PDF_BYTES;

type CachedPdfiumEntry = (PathBuf, Arc<Mutex<Pdfium>>);

static PDFIUM_INSTANCE_CACHE: Mutex<Option<CachedPdfiumEntry>> = Mutex::new(None);

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PdfiumConfig {
    max_pages: usize,
    max_pdf_bytes: u64,
    password_skip: bool,
}

impl Default for PdfiumConfig {
    fn default() -> Self {
        Self {
            max_pages: DEFAULT_MAX_PAGES,
            max_pdf_bytes: DEFAULT_MAX_PDF_BYTES,
            password_skip: true,
        }
    }
}

/// Native `ADS_ABI_V1` v1.2 `PDFium` extractor plugin.
pub struct PdfiumExtractor {
    config: PdfiumConfig,
    pdfium: Arc<Mutex<Pdfium>>,
}

impl fmt::Debug for PdfiumExtractor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PdfiumExtractor")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl NativePlugin for PdfiumExtractor {
    fn init(host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config: PdfiumConfig = if cfg_json.is_empty() {
            PdfiumConfig::default()
        } else {
            serde_json::from_slice(cfg_json).map_err(|err| {
                SdkError::invalid_argument(format!("invalid pdfium plugin config JSON: {err}"))
            })?
        };
        if !(1..=MAX_ALLOWED_PAGES).contains(&config.max_pages)
            || !(1024..=MAX_ALLOWED_PDF_BYTES).contains(&config.max_pdf_bytes)
        {
            return Err(SdkError::invalid_argument(
                "invalid pdfium config bounds (max_pages in 1..=100000, max_pdf_bytes in 1024..=536870912)",
            ));
        }

        let Some(module_dir) = host.module_dir().filter(|dir| !dir.is_empty()) else {
            return Err(SdkError::invalid_argument(
                "ads-extractor-pdfium requires host module_dir_utf8 (ABI v1.2) to load libpdfium",
            ));
        };

        let lib_path = Pdfium::pdfium_platform_library_name_at_path(module_dir);
        let lib_path_ref = Path::new(&lib_path);
        if !lib_path_ref.is_file() {
            return Err(SdkError::io(format!(
                "companion libpdfium not found in module_dir '{}'",
                lib_path.to_string_lossy()
            )));
        }

        let canonical_path = fs::canonicalize(lib_path_ref).map_err(|err| {
            SdkError::io(format!(
                "failed to canonicalize companion libpdfium '{}': {err}",
                lib_path.to_string_lossy()
            ))
        })?;

        let pdfium = load_or_reuse_pdfium(&canonical_path)?;

        Ok(Self { config, pdfium })
    }
}

impl ExtractorPlugin for PdfiumExtractor {
    fn probe(&self, info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        let search_len = info.head.len().min(PDF_MAGIC_SEARCH_LIMIT);
        if info.head[..search_len]
            .windows(5)
            .any(|window| window == b"%PDF-")
        {
            return Ok(ExtractorTierScore::supported(ProbeMatch::Magic, 95));
        }

        let ext_is_pdf = info
            .extension
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"));
        let mime_is_pdf = info
            .mime_hint
            .is_some_and(|mime| mime.eq_ignore_ascii_case("application/pdf"));
        if ext_is_pdf || mime_is_pdf {
            return Ok(ExtractorTierScore::supported(ProbeMatch::ExtensionOnly, 60));
        }

        Ok(ExtractorTierScore::unsupported())
    }

    fn capabilities(&self) -> Option<ExtractorCapabilities> {
        Some(ExtractorCapabilities {
            format_name: String::from("pdf"),
            supported_formats: vec![String::from("pdf")],
            is_container: false,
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
            extension: Some("pdf"),
            mime_hint: Some("application/pdf"),
            read_plan: ReadPlan::Full,
            limits: ads_plugin_sdk::AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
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
        self.extract_with_preflight_cache_limit(source, ctx, sink, MAX_PREFLIGHT_TEXT_CACHE_BYTES)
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

        let pdf_bytes = read_source_bounded(source, self.config.max_pdf_bytes, || false)?;

        let pdfium = self
            .pdfium
            .lock()
            .map_err(|_| SdkError::io("pdfium mutex poisoned"))?;
        let doc = match pdfium.load_pdf_from_byte_slice(&pdf_bytes, None) {
            Ok(doc) => doc,
            Err(err) if is_password_error(&err) => return Ok(None),
            Err(err) => {
                return Err(SdkError::io(format!(
                    "failed to load PDF for reveal: {err}"
                )));
            }
        };

        let page_idx = usize::try_from(page_1_based - 1).unwrap_or(usize::MAX);
        if page_idx >= usize::try_from(doc.pages().len()).unwrap_or(0) {
            return Ok(None);
        }

        let page = load_page(&doc, page_idx)?;
        let reveal_budget = self.config.max_pdf_bytes.max(MIN_REVEAL_TEXT_BUDGET_BYTES);
        let text = extract_page_text(&page, page_idx, reveal_budget, &|| false)?;
        if !has_meaningful_text(&text) {
            return Ok(None);
        }
        Ok(Some(ResolvedLocatorText {
            text: text.into_inner(),
            format: Some(String::from("pdf")),
            ..ResolvedLocatorText::default()
        }))
    }
}

impl PdfiumExtractor {
    fn extract_with_preflight_cache_limit(
        &self,
        source: &mut ExtractorSource<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut ExtractorSink<'_>,
        preflight_cache_byte_limit: u64,
    ) -> SdkResult<ExtractOutcome> {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }

        let max_pdf_bytes = effective_pdf_byte_limit(self.config.max_pdf_bytes, ctx);
        let pdf_bytes = read_source_bounded(source, max_pdf_bytes, || sink.is_cancelled())?;

        let pdfium = self
            .pdfium
            .lock()
            .map_err(|_| SdkError::io("pdfium mutex poisoned"))?;
        let doc = match pdfium.load_pdf_from_byte_slice(&pdf_bytes, None) {
            Ok(doc) => doc,
            Err(err) if is_password_error(&err) => {
                if self.config.password_skip {
                    sink.skip(ADS_SKIP_REASON_ENCRYPTED)?;
                    return Ok(ExtractOutcome::Skipped {
                        reason_code: ADS_SKIP_REASON_ENCRYPTED,
                    });
                }
                return Err(SdkError::io(format!(
                    "encrypted PDF requires password: {err}"
                )));
            }
            Err(err) => {
                return Err(SdkError::io(format!(
                    "failed to load PDF with PDFium: {err}"
                )));
            }
        };

        let total_pages = usize::try_from(doc.pages().len()).unwrap_or(0);
        let effective_pages = total_pages.min(self.config.max_pages);
        let selected_indices = select_page_indices(effective_pages, ctx.read_plan);
        let estimated = selected_indices.len() < total_pages;
        let total_pages_u64 = u64::try_from(total_pages).unwrap_or(u64::MAX);
        let max_expanded = if ctx.limits.max_expanded_bytes == 0 {
            u64::MAX
        } else {
            ctx.limits.max_expanded_bytes
        };

        if ctx.ocr_available {
            return match preflight_extract_for_ocr(
                &doc,
                &selected_indices,
                max_expanded,
                preflight_cache_byte_limit,
                sink,
            )? {
                PreflightOutcome::Escalate(detail) => escalate_scanned_image_only(sink, detail),
                PreflightOutcome::Ready(mut preflight_pages) => emit_preflight_pages(
                    &doc,
                    &selected_indices,
                    &mut preflight_pages,
                    total_pages_u64,
                    max_expanded,
                    estimated,
                    sink,
                ),
            };
        }

        emit_streaming_pages(
            &doc,
            &selected_indices,
            total_pages_u64,
            max_expanded,
            estimated,
            sink,
        )
    }
}

fn load_or_reuse_pdfium(canonical_path: &Path) -> SdkResult<Arc<Mutex<Pdfium>>> {
    let mut cache = PDFIUM_INSTANCE_CACHE
        .lock()
        .map_err(|_| SdkError::io("pdfium instance cache mutex poisoned"))?;
    if let Some((cached_path, cached_instance)) = cache.as_ref() {
        if cached_path != canonical_path {
            return Err(SdkError::invalid_argument(format!(
                "libpdfium already initialized from '{}'; cannot rebind to '{}'",
                cached_path.display(),
                canonical_path.display()
            )));
        }
        return Ok(Arc::clone(cached_instance));
    }

    let bindings = Pdfium::bind_to_library(canonical_path).map_err(|err| {
        SdkError::io(format!(
            "failed to bind companion libpdfium at '{}': {err}",
            canonical_path.display()
        ))
    })?;
    let instance = Arc::new(Mutex::new(Pdfium::new(bindings)));
    *cache = Some((canonical_path.to_path_buf(), Arc::clone(&instance)));
    Ok(instance)
}

fn effective_pdf_byte_limit(config_max: u64, ctx: &ExtractContext<'_>) -> u64 {
    if ctx.limits.max_expanded_bytes == 0 {
        config_max
    } else {
        config_max.min(ctx.limits.max_expanded_bytes)
    }
}

fn read_source_bounded<F>(
    source: &mut ExtractorSource<'_>,
    max_bytes: u64,
    is_cancelled: F,
) -> SdkResult<Vec<u8>>
where
    F: Fn() -> bool,
{
    if let Some(total) = source.total_len()
        && total > max_bytes
    {
        return Err(SdkError::resource_limit(format!(
            "PDF size ({total} bytes) exceeds limit ({max_bytes} bytes)"
        )));
    }

    let initial_cap = source
        .total_len()
        .and_then(|len| usize::try_from(len.min(max_bytes)).ok())
        .map_or(0, |cap| cap.min(4 * 1024 * 1024));
    let mut out = Vec::with_capacity(initial_cap);
    let mut buf = vec![0u8; READ_CHUNK_SIZE];
    let use_random_access = source.is_random_access();
    let mut offset = 0u64;

    loop {
        if is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let n = if use_random_access {
            source.read_at(offset, &mut buf)?
        } else {
            source.read(&mut buf)?
        };
        if n == 0 {
            break;
        }
        offset = offset.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if offset > max_bytes {
            return Err(SdkError::resource_limit(format!(
                "PDF stream exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }

    Ok(out)
}

fn is_password_error(err: &PdfiumError) -> bool {
    matches!(
        err,
        PdfiumError::PdfiumLibraryInternalError(PdfiumInternalError::PasswordError)
    )
}

fn select_page_indices(total_pages: usize, read_plan: ReadPlan) -> Vec<usize> {
    if total_pages == 0 {
        return Vec::new();
    }
    match read_plan {
        ReadPlan::Full => (0..total_pages).collect(),
        ReadPlan::FastScan { num_windows, .. } => {
            let target = usize::try_from(num_windows)
                .unwrap_or(16)
                .clamp(3, 32)
                .min(total_pages);
            if total_pages <= target {
                return (0..total_pages).collect();
            }
            let mut indices = Vec::with_capacity(target);
            let last = total_pages - 1;
            for i in 0..target {
                let idx = i.saturating_mul(last) / (target - 1);
                if indices.last().copied() != Some(idx) {
                    indices.push(idx);
                }
            }
            if indices.last().copied() != Some(last) {
                indices.push(last);
            }
            indices
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImageProbe {
    NotFound,
    Found,
    LimitExceeded,
}

#[derive(Default)]
struct ZeroizingPageText(String);

impl ZeroizingPageText {
    fn with_capacity(capacity: usize) -> Self {
        Self(String::with_capacity(capacity))
    }

    fn as_mut_string(&mut self) -> &mut String {
        &mut self.0
    }

    fn into_inner(mut self) -> String {
        mem::take(&mut self.0)
    }
}

impl Deref for ZeroizingPageText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingPageText {
    fn drop(&mut self) {
        if self.0.capacity() == 0 {
            return;
        }
        let mut bytes = mem::take(&mut self.0).into_bytes();
        zeroize_vec_to_capacity(&mut bytes);
    }
}

fn zeroize_vec_to_capacity(bytes: &mut Vec<u8>) {
    bytes.fill(0);
    bytes.resize(bytes.capacity(), 0);
    black_box(bytes.as_mut_slice());
}

enum PreflightPage {
    Meaningful(ZeroizingPageText),
    DeferredMeaningful,
    EmptyNoImages,
}

enum PreflightOutcome {
    Escalate(&'static str),
    Ready(Vec<PreflightPage>),
}

struct PageEmitState {
    cumulative_text_bytes: u64,
    emitted_any_text: bool,
    emitted_initial_progress: bool,
}

impl PageEmitState {
    const fn new() -> Self {
        Self {
            cumulative_text_bytes: 0,
            emitted_any_text: false,
            emitted_initial_progress: false,
        }
    }

    fn emit_meaningful_page(
        &mut self,
        sink: &mut ExtractorSink<'_>,
        page_idx: usize,
        done: u64,
        total_pages_u64: u64,
        max_expanded: u64,
        page_text: &str,
    ) -> SdkResult<()> {
        let page_bytes = u64::try_from(page_text.len()).unwrap_or(u64::MAX);
        self.cumulative_text_bytes = self.cumulative_text_bytes.saturating_add(page_bytes);
        if self.cumulative_text_bytes > max_expanded {
            return Err(SdkError::resource_limit(
                "extracted PDF text exceeds AntiBombLimits::max_expanded_bytes",
            ));
        }
        if !self.emitted_initial_progress {
            sink.emit_progress(0, Some("pages"), 0, Some(total_pages_u64))?;
            self.emitted_initial_progress = true;
        }
        self.emitted_any_text = true;
        let page_num_1_based = u32::try_from(page_idx + 1)
            .map_err(|_| SdkError::invalid_argument("PDF page number exceeds u32::MAX"))?;
        sink.push_locator_v2(LocatorSegment::DocumentPage {
            page: page_num_1_based,
        })?;
        let emit_res = emit_page_text_chunks(sink, page_text);
        sink.pop_locator();
        emit_res?;
        sink.emit_progress(page_bytes, Some("pages"), done, Some(total_pages_u64))?;
        Ok(())
    }

    fn emit_empty_page_progress_if_started(
        &self,
        sink: &mut ExtractorSink<'_>,
        done: u64,
        total_pages_u64: u64,
    ) -> SdkResult<()> {
        if self.emitted_any_text {
            sink.emit_progress(0, Some("pages"), done, Some(total_pages_u64))?;
        }
        Ok(())
    }
}

fn should_escalate_for_ocr_preflight(has_text: bool, probe: ImageProbe) -> Option<&'static str> {
    if has_text {
        return None;
    }
    match probe {
        ImageProbe::Found => Some("PDF contains textless page with image objects"),
        ImageProbe::LimitExceeded => {
            Some("PDF contains textless page exceeding image-inspection limits")
        }
        ImageProbe::NotFound => None,
    }
}

fn preflight_extract_for_ocr(
    doc: &PdfDocument<'_>,
    selected_indices: &[usize],
    max_expanded: u64,
    cache_byte_limit: u64,
    sink: &ExtractorSink<'_>,
) -> SdkResult<PreflightOutcome> {
    let effective_cache_limit = max_expanded.min(cache_byte_limit);
    let mut pages = Vec::with_capacity(selected_indices.len());
    let mut preflight_text_bytes = 0u64;
    let mut cached_text_bytes = 0u64;

    for &page_idx in selected_indices {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let page = load_page(doc, page_idx)?;
        let remaining_budget = max_expanded.saturating_sub(preflight_text_bytes);
        let page_text =
            extract_page_text(&page, page_idx, remaining_budget, &|| sink.is_cancelled())?;
        if has_meaningful_text(&page_text) {
            let page_bytes = u64::try_from(page_text.len()).unwrap_or(u64::MAX);
            preflight_text_bytes = preflight_text_bytes.saturating_add(page_bytes);
            if preflight_text_bytes > max_expanded {
                return Err(SdkError::resource_limit(
                    "extracted PDF text exceeds AntiBombLimits::max_expanded_bytes",
                ));
            }
            if cached_text_bytes.saturating_add(page_bytes) <= effective_cache_limit {
                cached_text_bytes = cached_text_bytes.saturating_add(page_bytes);
                pages.push(PreflightPage::Meaningful(page_text));
            } else {
                drop(page_text);
                pages.push(PreflightPage::DeferredMeaningful);
            }
        } else {
            drop(page_text);
            let probe = probe_page_for_images(&page, &|| sink.is_cancelled())?;
            if let Some(detail) = should_escalate_for_ocr_preflight(false, probe) {
                return Ok(PreflightOutcome::Escalate(detail));
            }
            pages.push(PreflightPage::EmptyNoImages);
        }
    }
    Ok(PreflightOutcome::Ready(pages))
}

fn emit_preflight_pages(
    doc: &PdfDocument<'_>,
    selected_indices: &[usize],
    preflight_pages: &mut [PreflightPage],
    total_pages_u64: u64,
    max_expanded: u64,
    estimated: bool,
    sink: &mut ExtractorSink<'_>,
) -> SdkResult<ExtractOutcome> {
    let mut emit_state = PageEmitState::new();

    for (step, (&page_idx, slot)) in selected_indices
        .iter()
        .zip(preflight_pages.iter_mut())
        .enumerate()
    {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let done = u64::try_from(step + 1).unwrap_or(u64::MAX);
        match mem::replace(slot, PreflightPage::EmptyNoImages) {
            PreflightPage::Meaningful(page_text) => {
                emit_state.emit_meaningful_page(
                    sink,
                    page_idx,
                    done,
                    total_pages_u64,
                    max_expanded,
                    &page_text,
                )?;
            }
            PreflightPage::DeferredMeaningful => {
                let page = load_page(doc, page_idx)?;
                let remaining_budget =
                    max_expanded.saturating_sub(emit_state.cumulative_text_bytes);
                let page_text =
                    extract_page_text(&page, page_idx, remaining_budget, &|| sink.is_cancelled())?;
                if has_meaningful_text(&page_text) {
                    emit_state.emit_meaningful_page(
                        sink,
                        page_idx,
                        done,
                        total_pages_u64,
                        max_expanded,
                        &page_text,
                    )?;
                } else {
                    emit_state.emit_empty_page_progress_if_started(sink, done, total_pages_u64)?;
                }
            }
            PreflightPage::EmptyNoImages => {
                emit_state.emit_empty_page_progress_if_started(sink, done, total_pages_u64)?;
            }
        }
    }

    if !emit_state.emitted_any_text {
        return finish_textless_pdf_outcome(
            sink,
            ImageProbe::NotFound,
            selected_indices.len(),
            total_pages_u64,
            estimated,
        );
    }

    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: Some(String::from("utf-8")),
        detected_format: Some(String::from("pdf")),
    })
}

fn emit_streaming_pages(
    doc: &PdfDocument<'_>,
    selected_indices: &[usize],
    total_pages_u64: u64,
    max_expanded: u64,
    estimated: bool,
    sink: &mut ExtractorSink<'_>,
) -> SdkResult<ExtractOutcome> {
    let mut emit_state = PageEmitState::new();
    let mut image_probe = ImageProbe::NotFound;

    for (step, &page_idx) in selected_indices.iter().enumerate() {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }

        let page = load_page(doc, page_idx)?;
        let remaining_budget = max_expanded.saturating_sub(emit_state.cumulative_text_bytes);
        let page_text =
            extract_page_text(&page, page_idx, remaining_budget, &|| sink.is_cancelled())?;
        let done = u64::try_from(step + 1).unwrap_or(u64::MAX);

        if has_meaningful_text(&page_text) {
            emit_state.emit_meaningful_page(
                sink,
                page_idx,
                done,
                total_pages_u64,
                max_expanded,
                &page_text,
            )?;
        } else if emit_state.emitted_any_text {
            emit_state.emit_empty_page_progress_if_started(sink, done, total_pages_u64)?;
        } else if image_probe == ImageProbe::NotFound {
            image_probe = probe_page_for_images(&page, &|| sink.is_cancelled())?;
        }
    }

    if !emit_state.emitted_any_text {
        return finish_textless_pdf_outcome(
            sink,
            image_probe,
            selected_indices.len(),
            total_pages_u64,
            estimated,
        );
    }

    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: Some(String::from("utf-8")),
        detected_format: Some(String::from("pdf")),
    })
}

struct ObjectInspectBudget<'a> {
    remaining: usize,
    visited: usize,
    is_cancelled: &'a dyn Fn() -> bool,
}

impl ObjectInspectBudget<'_> {
    fn consume(&mut self) -> SdkResult<bool> {
        if self.visited % OBJECT_CANCEL_CHECK_INTERVAL == 0 && (self.is_cancelled)() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let Some(next) = self.remaining.checked_sub(1) else {
            return Ok(false);
        };
        self.remaining = next;
        self.visited = self.visited.saturating_add(1);
        Ok(true)
    }
}

fn escalate_scanned_image_only(
    sink: &mut ExtractorSink<'_>,
    detail: &str,
) -> SdkResult<ExtractOutcome> {
    sink.escalate(ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY, detail)?;
    Ok(ExtractOutcome::Escalate {
        reason_code: ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
        detail: String::from(detail),
    })
}

fn finish_textless_pdf_outcome(
    sink: &mut ExtractorSink<'_>,
    image_probe: ImageProbe,
    selected_count: usize,
    total_pages_u64: u64,
    estimated: bool,
) -> SdkResult<ExtractOutcome> {
    match image_probe {
        ImageProbe::Found => {
            escalate_scanned_image_only(sink, "PDF contains image objects with no extractable text")
        }
        ImageProbe::LimitExceeded => {
            let detail = "PDF page object graph exceeds image-inspection limits";
            sink.escalate(ADS_ESCALATE_REASON_CORRUPT_STRUCTURE, detail)?;
            Ok(ExtractOutcome::Escalate {
                reason_code: ADS_ESCALATE_REASON_CORRUPT_STRUCTURE,
                detail: String::from(detail),
            })
        }
        ImageProbe::NotFound => {
            let selected_done = u64::try_from(selected_count).unwrap_or(u64::MAX);
            sink.emit_progress(0, Some("pages"), selected_done, Some(total_pages_u64))?;
            Ok(ExtractOutcome::Completed {
                estimated,
                encoding: None,
                detected_format: Some(String::from("pdf")),
            })
        }
    }
}

fn load_page<'a>(doc: &PdfDocument<'a>, page_idx: usize) -> SdkResult<PdfPage<'a>> {
    #[cfg(test)]
    tests::record_page_load_call();

    let idx_i32 = i32::try_from(page_idx)
        .map_err(|_| SdkError::invalid_argument("PDF page index exceeds i32::MAX"))?;
    doc.pages()
        .get(idx_i32)
        .map_err(|err| SdkError::io(format!("failed to load PDF page {}: {err}", page_idx + 1)))
}

fn extract_page_text(
    page: &PdfPage<'_>,
    page_idx: usize,
    remaining_budget: u64,
    is_cancelled: &dyn Fn() -> bool,
) -> SdkResult<ZeroizingPageText> {
    #[cfg(test)]
    tests::record_page_extract_call();

    let text_page = page.text().map_err(|err| {
        SdkError::io(format!(
            "failed to extract PDF text page {}: {err}",
            page_idx + 1
        ))
    })?;
    let char_count = text_page.len();
    if char_count <= 0 {
        return Ok(ZeroizingPageText::default());
    }
    let char_count_u64 = u64::try_from(char_count).unwrap_or(u64::MAX);
    let max_chars_for_budget = remaining_budget
        .saturating_mul(2)
        .saturating_add(4_096)
        .min(MAX_PAGE_CHARS);
    if char_count_u64 > max_chars_for_budget {
        return Err(SdkError::resource_limit(
            "PDF page character count exceeds AntiBombLimits::max_expanded_bytes",
        ));
    }

    // Iterate `text_page.chars()` instead of `text_page.all()`: `PdfPageText::all()` delegates
    // to `FPDFText_GetBoundedText(MediaBox)`, which clips rotated/vertical text outside MediaBox.
    let initial_cap = usize::try_from(
        char_count_u64
            .min(remaining_budget)
            .min(u64::try_from(MAX_INITIAL_TEXT_CAPACITY).unwrap_or(u64::MAX)),
    )
    .unwrap_or(0);
    let mut out = ZeroizingPageText::with_capacity(initial_cap);
    let mut pending_high_surrogate: Option<u16> = None;

    for (idx, ch) in text_page.chars().iter().enumerate() {
        if idx % TEXT_CANCEL_CHECK_INTERVAL == 0 && is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let code = ch.unicode_value();
        push_decoded_codepoint(
            out.as_mut_string(),
            &mut pending_high_surrogate,
            code,
            || ch.is_hyphen().unwrap_or(false),
        );
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > remaining_budget {
            return Err(SdkError::resource_limit(
                "extracted PDF text exceeds AntiBombLimits::max_expanded_bytes",
            ));
        }
    }

    Ok(out)
}

fn push_decoded_codepoint(
    out: &mut String,
    pending_high_surrogate: &mut Option<u16>,
    code: u32,
    is_hyphen: impl FnOnce() -> bool,
) {
    if code == 0 {
        *pending_high_surrogate = None;
        return;
    }
    if (code == 0x0002 || code == 0xFFFE) && is_hyphen() {
        *pending_high_surrogate = None;
        out.push('-');
        return;
    }
    if (0xFDD0..=0xFDEF).contains(&code) || code == 0xFFFE || code == 0xFFFF {
        *pending_high_surrogate = None;
        return;
    }
    if (0xD800..=0xDBFF).contains(&code) {
        *pending_high_surrogate = u16::try_from(code).ok();
        return;
    }
    if (0xDC00..=0xDFFF).contains(&code) {
        if let Some(hi) = pending_high_surrogate.take() {
            let scalar = 0x10000 + (((u32::from(hi) - 0xD800) << 10) | (code - 0xDC00));
            if let Some(c) = char::from_u32(scalar) {
                out.push(c);
            }
        }
        return;
    }
    *pending_high_surrogate = None;
    if let Some(c) = char::from_u32(code) {
        out.push(c);
    }
}

fn is_meaningful_text_char(ch: char) -> bool {
    if ch.is_whitespace() || ch.is_control() {
        return false;
    }
    !matches!(
        ch,
        '\u{00AD}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFFD}'..='\u{FFFF}'
    )
}

fn has_meaningful_text(text: &str) -> bool {
    text.chars().any(is_meaningful_text_char)
}

fn probe_page_for_images(
    page: &PdfPage<'_>,
    is_cancelled: &dyn Fn() -> bool,
) -> SdkResult<ImageProbe> {
    let mut budget = ObjectInspectBudget {
        remaining: MAX_OBJECTS_INSPECTED_PER_PAGE,
        visited: 0,
        is_cancelled,
    };
    let page_objects = page.objects();
    let page_probe =
        inspect_indexed_objects(page_objects.len(), &|i| page_objects.get(i), 0, &mut budget)?;
    if page_probe == ImageProbe::Found {
        return Ok(ImageProbe::Found);
    }
    let mut saw_limit = page_probe == ImageProbe::LimitExceeded;

    let annotations = page.annotations();
    let annot_count = annotations.len();
    if i32::try_from(annot_count).is_err() {
        return Ok(ImageProbe::LimitExceeded);
    }
    for i in 0..annot_count {
        if !budget.consume()? {
            return Ok(ImageProbe::LimitExceeded);
        }
        match annotations.get(i) {
            Ok(annot) => {
                let annot_objects = annot.objects();
                match inspect_indexed_objects(
                    annot_objects.len(),
                    &|idx| annot_objects.get(idx),
                    0,
                    &mut budget,
                )? {
                    ImageProbe::Found => return Ok(ImageProbe::Found),
                    ImageProbe::LimitExceeded => saw_limit = true,
                    ImageProbe::NotFound => {}
                }
            }
            Err(_) => return Ok(ImageProbe::LimitExceeded),
        }
    }

    Ok(if saw_limit {
        ImageProbe::LimitExceeded
    } else {
        ImageProbe::NotFound
    })
}

fn inspect_indexed_objects<'a>(
    count: usize,
    get: &dyn Fn(usize) -> Result<PdfPageObject<'a>, PdfiumError>,
    depth: usize,
    budget: &mut ObjectInspectBudget<'_>,
) -> SdkResult<ImageProbe> {
    if depth > MAX_XOBJECT_FORM_DEPTH {
        return Ok(ImageProbe::LimitExceeded);
    }
    // Guard against `-1i32 as usize` sign-extension in FPDF*_CountObjects error returns.
    if i32::try_from(count).is_err() {
        return Ok(ImageProbe::LimitExceeded);
    }
    let mut saw_limit = false;
    for i in 0..count {
        if !budget.consume()? {
            return Ok(ImageProbe::LimitExceeded);
        }
        match get(i) {
            Ok(PdfPageObject::Image(_)) => return Ok(ImageProbe::Found),
            Ok(PdfPageObject::XObjectForm(form)) => {
                match inspect_indexed_objects(form.len(), &|idx| form.get(idx), depth + 1, budget)?
                {
                    ImageProbe::Found => return Ok(ImageProbe::Found),
                    ImageProbe::LimitExceeded => saw_limit = true,
                    ImageProbe::NotFound => {}
                }
            }
            Ok(_) => {}
            Err(_) => return Ok(ImageProbe::LimitExceeded),
        }
    }
    Ok(if saw_limit {
        ImageProbe::LimitExceeded
    } else {
        ImageProbe::NotFound
    })
}

fn emit_page_text_chunks(sink: &mut ExtractorSink<'_>, page_text: &str) -> SdkResult<()> {
    let mut byte_offset = 0usize;
    while byte_offset < page_text.len() {
        if byte_offset > 0 && sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let mut end = (byte_offset + TEXT_EMIT_CHUNK_BYTES).min(page_text.len());
        while end < page_text.len() && !page_text.is_char_boundary(end) {
            end -= 1;
        }
        if end == byte_offset {
            // Single char > remaining slice? Advance to next char boundary.
            end = page_text.len();
        }
        let chunk = &page_text[byte_offset..end];
        let raw_start = u64::try_from(byte_offset).unwrap_or(u64::MAX);
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let offset_map = OffsetMap::Identity {
            raw_start,
            len: chunk_len,
        };
        sink.emit_chunk_v2(chunk, Some(raw_start), Some("utf-8"), Some(&offset_map))?;
        byte_offset = end;
    }
    Ok(())
}

fn extract_document_page_from_segments(segments: &[LocatorSegment<'_>]) -> Option<u32> {
    match segments {
        [LocatorSegment::DocumentPage { page }]
        | [
            LocatorSegment::DocumentPage { page },
            LocatorSegment::FileByteRange { .. },
        ] => Some(*page),
        _ => None,
    }
}

ads_plugin_sdk::export_native_plugin!(
    kind: extractor,
    plugin: PdfiumExtractor,
    id: "ads-extractor-pdfium",
    version: env!("CARGO_PKG_VERSION"),
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_2,
);

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::ffi::c_char;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::time::Instant;

    use ads_plugin::manifest::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin::native_abi::{
        ADS_ABI_V1, ADS_ESCALATE_REASON_CORRUPT_STRUCTURE, ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
        ADS_HOST_API_V1_2_STRUCT_SIZE, ADS_SKIP_REASON_ENCRYPTED, AdsHostApiV1,
    };
    use ads_plugin_sdk::traits::{ExtractorSinkOps, ExtractorSourceOps};
    use ads_plugin_sdk::{
        AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorPlugin,
        ExtractorSink, ExtractorSource, HostContext, LocatorSegment, NativePlugin, OffsetMap,
        ProbeInfo, ProbeMatch, ReadPlan, RecordField, RecordFieldV2, SdkError, SdkResult,
    };
    use pdfium_render::prelude::Pdfium;
    use tempfile::TempDir;

    use super::{
        ImageProbe, MAX_XOBJECT_FORM_DEPTH, PdfiumExtractor, has_meaningful_text,
        push_decoded_codepoint, select_page_indices, should_escalate_for_ocr_preflight,
        zeroize_vec_to_capacity,
    };

    thread_local! {
        static TEST_PAGE_LOAD_CALLS: Cell<usize> = const { Cell::new(0) };
        static TEST_PAGE_EXTRACT_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn record_page_load_call() {
        TEST_PAGE_LOAD_CALLS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(super) fn record_page_extract_call() {
        TEST_PAGE_EXTRACT_CALLS.with(|c| c.set(c.get().saturating_add(1)));
    }

    fn reset_page_call_counters() {
        TEST_PAGE_LOAD_CALLS.with(|c| c.set(0));
        TEST_PAGE_EXTRACT_CALLS.with(|c| c.set(0));
    }

    fn page_call_counters() -> (usize, usize) {
        (
            TEST_PAGE_LOAD_CALLS.with(Cell::get),
            TEST_PAGE_EXTRACT_CALLS.with(Cell::get),
        )
    }

    fn pdfium_lib_dir() -> Option<String> {
        let has_lib = |dir: &Path| Pdfium::pdfium_platform_library_name_at_path(dir).is_file();
        if let Ok(dir) = std::env::var("ADS_PDFIUM_LIB_DIR") {
            let trimmed = dir.trim();
            if !trimmed.is_empty() && has_lib(Path::new(trimmed)) {
                return Some(trimmed.to_owned());
            }
        }
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
            && !xdg.trim().is_empty()
        {
            let dir = PathBuf::from(xdg.trim())
                .join("angryscan-pdfium")
                .join("chromium-8206")
                .join("lib");
            if has_lib(&dir) {
                return dir.to_str().map(str::to_owned);
            }
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            let dir = PathBuf::from(home.trim())
                .join(".cache")
                .join("angryscan-pdfium")
                .join("chromium-8206")
                .join("lib");
            if has_lib(&dir) {
                return dir.to_str().map(str::to_owned);
            }
        }
        None
    }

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

    fn init_test_plugin() -> PdfiumExtractor {
        let Some(lib_dir) = pdfium_lib_dir() else {
            panic!(
                "ADS_PDFIUM_LIB_DIR not found; companion libpdfium.so is required for this test"
            );
        };
        let raw_host = make_host_with_module_dir(&lib_dir);
        #[allow(unsafe_code)]
        let host = unsafe { HostContext::new(&raw_host) }.expect("valid v1.2 host");
        PdfiumExtractor::init(&host, b"{}").expect("pdfium init")
    }

    fn run_extract(
        plugin: &PdfiumExtractor,
        pdf_bytes: Vec<u8>,
        read_plan: ReadPlan,
        limits: AntiBombLimits,
    ) -> SdkResult<(ExtractOutcome, RecordingSink)> {
        run_extract_with_ocr(plugin, pdf_bytes, read_plan, limits, false)
    }

    fn run_extract_with_ocr(
        plugin: &PdfiumExtractor,
        pdf_bytes: Vec<u8>,
        read_plan: ReadPlan,
        limits: AntiBombLimits,
        ocr_available: bool,
    ) -> SdkResult<(ExtractOutcome, RecordingSink)> {
        let host = HostContext::empty();
        let mut src_ops = MemSource::new(pdf_bytes);
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let ctx = ExtractContext {
            file_name: Some("test.pdf"),
            extension: Some("pdf"),
            mime_hint: Some("application/pdf"),
            read_plan,
            limits,
            max_cpu_threads: 1,
            ocr_available,
        };
        let outcome = plugin.extract_stream_v2(&host, &mut src, &ctx, &mut sink)?;
        Ok((outcome, sink_ops))
    }

    struct MemSource {
        data: Vec<u8>,
        pos: usize,
        random_access: bool,
    }

    impl MemSource {
        fn new(data: Vec<u8>) -> Self {
            Self {
                data,
                pos: 0,
                random_access: true,
            }
        }
    }

    impl ExtractorSourceOps for MemSource {
        fn total_len(&self) -> Option<u64> {
            Some(self.data.len() as u64)
        }

        fn is_random_access(&self) -> bool {
            self.random_access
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

    #[derive(Debug, PartialEq)]
    struct RecordedChunk {
        page: Option<u32>,
        text: String,
        base_offset: Option<u64>,
        offset_map: Option<OffsetMap>,
    }

    #[derive(Debug, Default)]
    struct RecordingSink {
        locator_stack: Vec<u32>,
        chunks: Vec<RecordedChunk>,
        progress_events: Vec<(u64, u64, Option<u64>)>,
        skipped_reason: Option<u32>,
        escalated: Option<(u32, String)>,
        cancelled: bool,
        cancel_after_chunks: Option<usize>,
    }

    impl ExtractorSinkOps for RecordingSink {
        fn emit_chunk(
            &mut self,
            text: &str,
            base_offset: Option<u64>,
            _encoding: Option<&str>,
        ) -> SdkResult<()> {
            self.chunks.push(RecordedChunk {
                page: self.locator_stack.last().copied(),
                text: text.to_owned(),
                base_offset,
                offset_map: None,
            });
            Ok(())
        }

        fn emit_chunk_v2(
            &mut self,
            text: &str,
            base_offset: Option<u64>,
            _encoding: Option<&str>,
            offset_map: Option<&OffsetMap>,
        ) -> SdkResult<()> {
            self.chunks.push(RecordedChunk {
                page: self.locator_stack.last().copied(),
                text: text.to_owned(),
                base_offset,
                offset_map: offset_map.cloned(),
            });
            if self
                .cancel_after_chunks
                .is_some_and(|limit| self.chunks.len() >= limit)
            {
                self.cancelled = true;
            }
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
            _entry_path: &str,
            _known_len: Option<u64>,
            _locator: Option<LocatorSegment<'_>>,
        ) -> SdkResult<ChildStream<'b>> {
            Err(SdkError::unsupported_dialect("not a container"))
        }

        fn open_child_stream_v2<'b>(
            &'b mut self,
            _entry_path: &str,
            _known_len: Option<u64>,
            _locator: Option<LocatorSegment<'_>>,
            _mime_hint: Option<&str>,
        ) -> SdkResult<ChildStream<'b>> {
            Err(SdkError::unsupported_dialect("not a container"))
        }

        fn emit_record_batch(&mut self, _fields: &[RecordField<'_>]) -> SdkResult<()> {
            Ok(())
        }

        fn emit_record_batch_v2(&mut self, _fields: &[RecordFieldV2<'_>]) -> SdkResult<()> {
            Ok(())
        }

        fn emit_progress(
            &mut self,
            scanned_bytes_delta: u64,
            _structural_unit: Option<&str>,
            current: u64,
            total: Option<u64>,
        ) -> SdkResult<()> {
            self.progress_events
                .push((scanned_bytes_delta, current, total));
            Ok(())
        }

        fn skip(&mut self, reason_code: u32) -> SdkResult<()> {
            self.skipped_reason = Some(reason_code);
            Ok(())
        }

        fn escalate(&mut self, reason_code: u32, detail: &str) -> SdkResult<()> {
            self.escalated = Some((reason_code, detail.to_owned()));
            Ok(())
        }

        fn is_cancelled(&self) -> bool {
            self.cancelled
        }
    }

    struct TestPdfBuilder {
        pdf: Vec<u8>,
        offsets: Vec<usize>,
    }

    impl TestPdfBuilder {
        fn new() -> Self {
            let mut pdf = Vec::new();
            pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
            Self {
                pdf,
                offsets: vec![0],
            }
        }

        fn push_obj(&mut self, body: &[u8]) -> usize {
            let obj_id = self.offsets.len();
            self.offsets.push(self.pdf.len());
            self.pdf.extend_from_slice(body);
            obj_id
        }

        fn push_stream_obj(&mut self, dict_inner: &str, stream_bytes: &[u8]) -> usize {
            let obj_id = self.offsets.len();
            let len = stream_bytes.len();
            self.offsets.push(self.pdf.len());
            let prefix = if dict_inner.is_empty() {
                format!("{obj_id} 0 obj\n<< /Length {len} >>\nstream\n")
            } else {
                format!("{obj_id} 0 obj\n<< {dict_inner} /Length {len} >>\nstream\n")
            };
            self.pdf.extend_from_slice(prefix.as_bytes());
            self.pdf.extend_from_slice(stream_bytes);
            self.pdf.extend_from_slice(b"\nendstream\nendobj\n");
            obj_id
        }

        fn finish(mut self, encrypt_obj_id: Option<usize>) -> Vec<u8> {
            let xref_offset = self.pdf.len();
            let total_objs = self.offsets.len();
            self.pdf
                .extend_from_slice(format!("xref\n0 {total_objs}\n").as_bytes());
            self.pdf.extend_from_slice(b"0000000000 65535 f \n");
            for &off in &self.offsets[1..] {
                self.pdf
                    .extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            let enc_entry = encrypt_obj_id
                .map(|id| format!(" /Encrypt {id} 0 R /ID [<0123456789ABCDEF> <0123456789ABCDEF>]"))
                .unwrap_or_default();
            self.pdf.extend_from_slice(
                format!(
                    "trailer\n<< /Size {total_objs} /Root 1 0 R{enc_entry} >>\nstartxref\n{xref_offset}\n%%EOF\n"
                )
                .as_bytes(),
            );
            self.pdf
        }
    }

    /// Builds a valid multi-page PDF 1.4 with custom content streams per page.
    fn build_pdf_with_pages(page_streams: &[&str], encrypt_trailer: bool) -> Vec<u8> {
        let mut builder = TestPdfBuilder::new();
        let page_count = page_streams.len();
        builder.push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        let kids: String = (0..page_count)
            .map(|i| format!("{} 0 R", 4 + i))
            .collect::<Vec<_>>()
            .join(" ");
        builder.push_obj(
            format!("2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {page_count} >>\nendobj\n")
                .as_bytes(),
        );
        builder
            .push_obj(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");

        for i in 0..page_count {
            let page_obj_id = 4 + i;
            let content_obj_id = 4 + page_count + i;
            builder.push_obj(
                format!(
                    "{page_obj_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_id} 0 R >>\nendobj\n"
                )
                .as_bytes(),
            );
        }
        for stream in page_streams {
            builder.push_stream_obj("", stream.as_bytes());
        }

        let encrypt_obj_id = encrypt_trailer.then(|| {
            let id = 4 + 2 * page_count;
            builder.push_obj(
                format!(
                    "{id} 0 obj\n<< /Filter /Standard /V 1 /R 2 /Length 40 /P -4 /O <0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20> /U <2122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40> >>\nendobj\n"
                )
                .as_bytes(),
            );
            id
        });
        builder.finish(encrypt_obj_id)
    }

    fn build_pdf_with_image_page(extra_text: Option<&str>, form_depth: usize) -> Vec<u8> {
        let mut builder = TestPdfBuilder::new();
        // 1: Catalog, 2: Pages, 3: Font, 4: Image XObject (1x1 grayscale)
        builder.push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        builder.push_obj(b"2 0 obj\n<< /Type /Pages /Kids [5 0 R] /Count 1 >>\nendobj\n");
        builder
            .push_obj(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
        let image_id = builder.push_stream_obj(
            "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8",
            b"\xFF",
        );

        let xobj_res = if form_depth == 0 {
            format!("/Im1 {image_id} 0 R")
        } else {
            "/Fm1 7 0 R".to_owned()
        };
        let draw_cmd = if form_depth == 0 {
            "q 200 0 0 200 72 400 cm /Im1 Do Q"
        } else {
            "q /Fm1 Do Q"
        };
        let text_cmd = extra_text.unwrap_or("");
        builder.push_obj(
            format!(
                "5 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> /XObject << {xobj_res} >> >> /Contents 6 0 R >>\nendobj\n"
            )
            .as_bytes(),
        );
        builder.push_stream_obj("", format!("{draw_cmd}{text_cmd}").as_bytes());

        // Chain `form_depth` Form XObjects: 7 -> 8 -> ... -> (6 + form_depth) -> image_id (4)
        for level in 0..form_depth {
            let next_id = if level + 1 == form_depth {
                image_id
            } else {
                8 + level
            };
            let (child_res, child_stream) = if level + 1 == form_depth {
                (
                    format!("/Im1 {next_id} 0 R"),
                    b"q 200 0 0 200 72 400 cm /Im1 Do Q".as_slice(),
                )
            } else {
                (format!("/Fm1 {next_id} 0 R"), b"q /Fm1 Do Q".as_slice())
            };
            let dict = format!(
                "/Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /XObject << {child_res} >> >>"
            );
            builder.push_stream_obj(&dict, child_stream);
        }

        builder.finish(None)
    }

    fn build_multipage_scanned_pdf(
        page_has_image: &[bool],
        extra_text_pages: &[(usize, &str)],
    ) -> Vec<u8> {
        let mut builder = TestPdfBuilder::new();
        let page_count = page_has_image.len();
        builder.push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        let kids: String = (0..page_count)
            .map(|i| format!("{} 0 R", 5 + i))
            .collect::<Vec<_>>()
            .join(" ");
        builder.push_obj(
            format!("2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {page_count} >>\nendobj\n")
                .as_bytes(),
        );
        builder
            .push_obj(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
        let image_id = builder.push_stream_obj(
            "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8",
            b"\xFF",
        );

        for (i, &has_image) in page_has_image.iter().enumerate() {
            let page_obj_id = 5 + i;
            let content_obj_id = 5 + page_count + i;
            let xobj_entry = if has_image {
                format!(" /XObject << /Im1 {image_id} 0 R >>")
            } else {
                String::new()
            };
            builder.push_obj(
                format!(
                    "{page_obj_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >>{xobj_entry} >> /Contents {content_obj_id} 0 R >>\nendobj\n"
                )
                .as_bytes(),
            );
        }

        for (i, &has_image) in page_has_image.iter().enumerate() {
            let mut stream = if has_image {
                String::from("q 200 0 0 200 72 400 cm /Im1 Do Q")
            } else {
                String::new()
            };
            for &(target_idx, text_cmd) in extra_text_pages {
                if target_idx == i {
                    stream.push_str(text_cmd);
                }
            }
            builder.push_stream_obj("", stream.as_bytes());
        }

        builder.finish(None)
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let manifest_toml = fs::read_to_string(dir.join("manifest.toml")).unwrap();
        let manifest = PluginManifest::from_toml_unchecked_core(&manifest_toml).unwrap();
        assert_eq!(manifest.id, "ads-extractor-pdfium");
        assert_eq!(manifest.isolation.as_str(), "out-of-process");
        let ext = manifest.extractor.expect("extractor section");
        assert_eq!(ext.format_name, "pdf");
        assert!(ext.supports_fast_scan);
        assert!(ext.requires_random_access);
        assert!(ext.supports_reveal_resolve);

        let schema_str = fs::read_to_string(dir.join("config.schema.json")).unwrap();
        let schema = ConfigSchema::from_json_str(&schema_str).unwrap();
        schema.validate_json_str("{}").unwrap();
        schema
            .validate_json_str(r#"{"max_pages": 500, "password_skip": true}"#)
            .unwrap();
        assert!(schema.validate_json_str(r#"{"max_pages": 0}"#).is_err());

        let locales = PluginLocales::from_dir(&dir.join("locales")).unwrap();
        assert!(locales.localize("en", "max-pages").is_some());
        assert!(locales.localize("ru", "max-pages").is_some());
    }

    #[test]
    fn refuses_init_without_module_dir_or_missing_companion_library() {
        let empty_host = HostContext::empty();
        assert!(PdfiumExtractor::init(&empty_host, b"{}").is_err());

        let empty_dir = TempDir::new().unwrap();
        let dir_str = empty_dir.path().to_str().unwrap().to_owned();
        let raw_host = make_host_with_module_dir(&dir_str);
        #[allow(unsafe_code)]
        let host = unsafe { HostContext::new(&raw_host) }.expect("valid v1.2 host");
        let err = PdfiumExtractor::init(&host, b"{}").unwrap_err();
        assert!(
            err.message().contains("libpdfium"),
            "unexpected error message: {err}"
        );

        // Upper-bound config checks matching config.schema.json
        assert!(PdfiumExtractor::init(&host, br#"{"max_pages": 100001}"#).is_err());
        assert!(PdfiumExtractor::init(&host, br#"{"max_pdf_bytes": 536870913}"#).is_err());
    }

    #[test]
    fn repeated_init_in_same_process_reuses_pdfium_bindings() {
        let first = init_test_plugin();
        let second = init_test_plugin();
        assert!(first.capabilities().is_some());
        assert!(second.capabilities().is_some());
    }

    #[test]
    fn fast_scan_page_selection_is_deterministic_and_covers_edges() {
        assert_eq!(select_page_indices(0, ReadPlan::Full), Vec::<usize>::new());
        assert_eq!(select_page_indices(5, ReadPlan::Full), vec![0, 1, 2, 3, 4]);
        let sampled = select_page_indices(
            100,
            ReadPlan::FastScan {
                seed: 42,
                num_windows: 5,
                window_size: 4096,
            },
        );
        assert_eq!(sampled, vec![0, 24, 49, 74, 99]);
    }

    #[test]
    fn probes_pdf_by_magic_and_extension() {
        let plugin = init_test_plugin();

        let magic_score = plugin
            .probe(&ProbeInfo {
                head: b"%PDF-1.4\nhello",
                tail: None,
                file_name: Some("doc.bin"),
                extension: Some("bin"),
                mime_hint: None,
                total_len: Some(14),
            })
            .unwrap();
        assert!(magic_score.supported);
        assert_eq!(magic_score.probe_match, ProbeMatch::Magic);

        let ext_score = plugin
            .probe(&ProbeInfo {
                head: b"not magic",
                tail: None,
                file_name: Some("doc.pdf"),
                extension: Some("pdf"),
                mime_hint: None,
                total_len: Some(9),
            })
            .unwrap();
        assert!(ext_score.supported);
        assert_eq!(ext_score.probe_match, ProbeMatch::ExtensionOnly);
    }

    #[test]
    fn extracts_rotated_cm_pdf_fast_scan_and_resolves_locator_text() {
        let plugin = init_test_plugin();

        // Multi-page PDF with rotated `cm` text on page 1 and 9 additional pages
        let mut streams: Vec<String> = Vec::new();
        streams.push(String::from(
            "q 0 1 -1 0 100 100 cm BT /F1 12 Tf (RotatedToken-4111-1111-1111-1111) Tj ET Q",
        ));
        for p in 2..=10 {
            streams.push(format!("BT /F1 12 Tf 72 720 Td (PageMarker-{p}) Tj ET"));
        }
        let stream_refs: Vec<&str> = streams.iter().map(String::as_str).collect();
        let pdf_bytes = build_pdf_with_pages(&stream_refs, false);

        // Full scan
        let (outcome, sink_ops) = run_extract(
            &plugin,
            pdf_bytes.clone(),
            ReadPlan::Full,
            AntiBombLimits::default(),
        )
        .expect("full extract");
        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("pdf")),
            }
        );
        assert_eq!(sink_ops.chunks.len(), 10);
        assert_eq!(sink_ops.chunks[0].page, Some(1));
        assert!(
            sink_ops.chunks[0]
                .text
                .contains("RotatedToken-4111-1111-1111-1111"),
            "extracted rotated text: {:?}",
            sink_ops.chunks[0].text
        );
        assert_eq!(sink_ops.chunks[0].base_offset, Some(0));
        assert!(matches!(
            sink_ops.chunks[0].offset_map,
            Some(OffsetMap::Identity { raw_start: 0, .. })
        ));
        assert!(sink_ops.progress_events.len() >= 11);

        // FastScan
        let (fast_outcome, sink_ops_fast) = run_extract(
            &plugin,
            pdf_bytes.clone(),
            ReadPlan::FastScan {
                seed: 7,
                num_windows: 3,
                window_size: 4096,
            },
            AntiBombLimits::default(),
        )
        .expect("fast scan");
        assert_eq!(
            fast_outcome,
            ExtractOutcome::Completed {
                estimated: true,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("pdf")),
            }
        );
        assert_eq!(sink_ops_fast.chunks.len(), 3);
        assert_eq!(sink_ops_fast.chunks[0].page, Some(1));
        assert_eq!(sink_ops_fast.chunks[2].page, Some(10));

        // Reveal: resolve_locator_text matches extracted page text byte-for-byte
        let host = HostContext::empty();
        let mut src_ops_rev = MemSource::new(pdf_bytes);
        let mut src_rev = ExtractorSource::new(&mut src_ops_rev);
        let resolved = plugin
            .resolve_locator_text(
                &host,
                &mut src_rev,
                &[
                    LocatorSegment::DocumentPage { page: 1 },
                    LocatorSegment::FileByteRange { start: 0, end: 12 },
                ],
            )
            .expect("resolve_locator_text")
            .expect("page 1 resolved");
        assert_eq!(resolved.format.as_deref(), Some("pdf"));
        assert_eq!(resolved.text, sink_ops.chunks[0].text);
    }

    #[test]
    fn encrypted_pdf_returns_skipped_and_corrupt_pdf_errors_cleanly() {
        let plugin = init_test_plugin();

        // Encrypted PDF -> Skipped(Encrypted) before any chunk emission
        let enc_pdf = build_pdf_with_pages(&["BT /F1 12 Tf (Secret) Tj ET"], true);
        let (outcome, sink_ops) =
            run_extract(&plugin, enc_pdf, ReadPlan::Full, AntiBombLimits::default())
                .expect("encrypted pdf should skip cleanly");
        assert_eq!(
            outcome,
            ExtractOutcome::Skipped {
                reason_code: ADS_SKIP_REASON_ENCRYPTED,
            }
        );
        assert_eq!(sink_ops.skipped_reason, Some(ADS_SKIP_REASON_ENCRYPTED));
        assert_eq!(sink_ops.chunks.len(), 0);
        assert_eq!(sink_ops.progress_events.len(), 0);

        // Corrupt PDF -> Err without panic
        assert!(
            run_extract(
                &plugin,
                b"%PDF-1.4\nthis is truncated garbage".to_vec(),
                ReadPlan::Full,
                AntiBombLimits::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn extracts_rotated_text_beyond_mediabox_and_preserves_reveal_parity() {
        let plugin = init_test_plugin();

        // Long 90-degree rotated line starting at y=100 extending far beyond MediaBox height 792,
        // plus 45-degree rotated line extending beyond MediaBox width 612.
        let prefix = "A".repeat(120);
        let tail_token_90 = "BeyondMediaBoxY-90deg-Token";
        let tail_token_45 = "BeyondMediaBoxX-45deg-Token";
        let stream = format!(
            "BT /F1 12 Tf 0 1 -1 0 120 100 Tm ({prefix} {tail_token_90}) Tj 0.707 0.707 -0.707 0.707 400 300 Tm ({prefix} {tail_token_45}) Tj ET"
        );
        let pdf_bytes = build_pdf_with_pages(&[&stream], false);

        let (outcome, sink_ops) = run_extract(
            &plugin,
            pdf_bytes.clone(),
            ReadPlan::Full,
            AntiBombLimits::default(),
        )
        .expect("rotated out-of-mediabox extract");
        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("pdf")),
            }
        );
        assert_eq!(sink_ops.chunks.len(), 1);
        assert!(
            sink_ops.chunks[0].text.contains(tail_token_90),
            "missing 90-deg tail beyond y=792 in: {:?}",
            sink_ops.chunks[0].text
        );
        assert!(
            sink_ops.chunks[0].text.contains(tail_token_45),
            "missing 45-deg tail beyond x=612 in: {:?}",
            sink_ops.chunks[0].text
        );
        assert!(sink_ops.escalated.is_none());

        let host = HostContext::empty();
        let mut rev_ops = MemSource::new(pdf_bytes);
        let mut rev_src = ExtractorSource::new(&mut rev_ops);
        let resolved = plugin
            .resolve_locator_text(
                &host,
                &mut rev_src,
                &[LocatorSegment::DocumentPage { page: 1 }],
            )
            .expect("resolve_locator_text")
            .expect("page 1 resolved");
        assert_eq!(resolved.text, sink_ops.chunks[0].text);
    }

    #[test]
    fn scanned_image_only_pdf_escalates_scanned_image_only() {
        let plugin = init_test_plugin();

        // Direct image, Form XObject depth=1, and whitespace/control-only + image
        let cases = [
            ("direct_image", build_pdf_with_image_page(None, 0)),
            ("nested_form_xobject", build_pdf_with_image_page(None, 1)),
            (
                "whitespace_and_control_only_with_image",
                build_pdf_with_image_page(Some(" BT /F1 12 Tf 72 600 Td (   \\001) Tj ET"), 0),
            ),
        ];

        for (label, pdf_bytes) in cases {
            let (outcome, sink_ops) = run_extract(
                &plugin,
                pdf_bytes,
                ReadPlan::Full,
                AntiBombLimits::default(),
            )
            .expect("scanned image-only pdf should escalate cleanly");
            assert!(
                matches!(
                    outcome,
                    ExtractOutcome::Escalate {
                        reason_code: ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
                        ..
                    }
                ),
                "{label}: expected ScannedImageOnly escalation, got {outcome:?}"
            );
            assert_eq!(
                sink_ops.escalated.as_ref().map(|(code, _)| *code),
                Some(ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY),
                "{label}: wrong sink escalation"
            );
            assert_eq!(sink_ops.chunks.len(), 0, "{label}: expected 0 chunks");
            assert_eq!(
                sink_ops.progress_events.len(),
                0,
                "{label}: escalation must occur before emit_progress commits AttemptEmitter"
            );
        }
    }

    #[test]
    fn multipage_and_fast_scan_scanned_vs_mixed_behave_correctly() {
        let plugin = init_test_plugin();

        // 1. Blank page 1 + image page 2 -> ScannedImageOnly, 0 chunks, 0 progress events
        let blank_then_image = build_multipage_scanned_pdf(&[false, true], &[]);
        let (outcome, sink_ops) = run_extract(
            &plugin,
            blank_then_image,
            ReadPlan::Full,
            AntiBombLimits::default(),
        )
        .expect("blank+image multipage");
        assert!(matches!(
            outcome,
            ExtractOutcome::Escalate {
                reason_code: ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
                ..
            }
        ));
        assert_eq!(sink_ops.chunks.len(), 0);
        assert_eq!(sink_ops.progress_events.len(), 0);

        // 2. Multi-page all-scanned under FastScan -> ScannedImageOnly, 0 progress events
        let all_scanned = build_multipage_scanned_pdf(&[true, true, true, true, true], &[]);
        let (fast_outcome, fast_sink) = run_extract(
            &plugin,
            all_scanned,
            ReadPlan::FastScan {
                seed: 1,
                num_windows: 3,
                window_size: 4096,
            },
            AntiBombLimits::default(),
        )
        .expect("fast scan on scanned pdf");
        assert!(matches!(
            fast_outcome,
            ExtractOutcome::Escalate {
                reason_code: ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
                ..
            }
        ));
        assert_eq!(fast_sink.progress_events.len(), 0);

        // 3. Image page 1 + text page 2 -> Completed with page 2 text
        let image_then_text = build_multipage_scanned_pdf(
            &[true, false],
            &[(1, " BT /F1 12 Tf 72 600 Td (PageTwoSecret) Tj ET")],
        );
        let (mixed_outcome, mixed_sink) = run_extract(
            &plugin,
            image_then_text,
            ReadPlan::Full,
            AntiBombLimits::default(),
        )
        .expect("image+text multipage");
        assert_eq!(
            mixed_outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("pdf")),
            }
        );
        assert!(mixed_sink.escalated.is_none());
        assert_eq!(mixed_sink.chunks.len(), 1);
        assert_eq!(mixed_sink.chunks[0].page, Some(2));
        assert!(mixed_sink.chunks[0].text.contains("PageTwoSecret"));
    }

    #[test]
    fn deeply_nested_form_xobject_fails_closed_before_commit() {
        let plugin = init_test_plugin();
        let deep_pdf = build_pdf_with_image_page(None, MAX_XOBJECT_FORM_DEPTH + 2);
        let (outcome, sink_ops) =
            run_extract(&plugin, deep_pdf, ReadPlan::Full, AntiBombLimits::default())
                .expect("deep form xobject should escalate fail-closed");
        assert!(
            matches!(
                outcome,
                ExtractOutcome::Escalate {
                    reason_code: ADS_ESCALATE_REASON_CORRUPT_STRUCTURE,
                    ..
                }
            ),
            "expected CorruptStructure escalation when nesting exceeds limit, got {outcome:?}"
        );
        assert_eq!(
            sink_ops.escalated.as_ref().map(|(code, _)| *code),
            Some(ADS_ESCALATE_REASON_CORRUPT_STRUCTURE)
        );
        assert_eq!(sink_ops.chunks.len(), 0);
        assert_eq!(sink_ops.progress_events.len(), 0);
    }

    #[test]
    fn enforces_max_expanded_bytes_inside_single_page() {
        let plugin = init_test_plugin();
        // Wrap a 500-char Tj once inside a Form XObject and invoke `/Fm1 Do` 12 times
        // so raw PDF size is < 2,000 bytes while extracted text is 6,000+ bytes.
        let mut builder = TestPdfBuilder::new();
        builder.push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        builder.push_obj(b"2 0 obj\n<< /Type /Pages /Kids [4 0 R] /Count 1 >>\nendobj\n");
        builder
            .push_obj(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
        builder.push_obj(
            b"4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> /XObject << /Fm1 6 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        );
        let invocations = "q /Fm1 Do Q\n".repeat(12);
        builder.push_stream_obj("", invocations.as_bytes());
        let form_text = format!("BT /F1 12 Tf 72 700 Td ({}) Tj ET", "X".repeat(500));
        builder.push_stream_obj(
            "/Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >>",
            form_text.as_bytes(),
        );
        let pdf_bytes = builder.finish(None);
        assert!(
            pdf_bytes.len() < 2_000,
            "expected compact test PDF < 2000 bytes, got {}",
            pdf_bytes.len()
        );

        let tight_limits = AntiBombLimits {
            max_expanded_bytes: 2_500,
            ..AntiBombLimits::default()
        };
        let err = run_extract(&plugin, pdf_bytes, ReadPlan::Full, tight_limits).unwrap_err();
        assert!(
            err.message().contains("AntiBombLimits::max_expanded_bytes"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn decodes_codepoints_and_filters_non_meaningful_text() {
        let mut out = String::new();
        let mut hi = None;
        // NUL skipped
        push_decoded_codepoint(&mut out, &mut hi, 0, || false);
        // Soft hyphen sentinel 0x0002 / 0xFFFE when is_hyphen=true -> '-'
        push_decoded_codepoint(&mut out, &mut hi, 0x0002, || true);
        push_decoded_codepoint(&mut out, &mut hi, 0xFFFE, || true);
        // Unicode noncharacters dropped when not hyphen
        push_decoded_codepoint(&mut out, &mut hi, 0xFFFE, || false);
        push_decoded_codepoint(&mut out, &mut hi, 0xFFFF, || false);
        push_decoded_codepoint(&mut out, &mut hi, 0xFDD0, || false);
        // Surrogate pair (U+1F600 GRINNING FACE) and lone low/high surrogates
        push_decoded_codepoint(&mut out, &mut hi, 0xDC00, || false);
        push_decoded_codepoint(&mut out, &mut hi, 0xD83D, || false);
        push_decoded_codepoint(&mut out, &mut hi, 0xDE00, || false);
        push_decoded_codepoint(&mut out, &mut hi, 0xD83D, || false);
        push_decoded_codepoint(&mut out, &mut hi, u32::from('A'), || false);
        assert_eq!(out, "--😀A");

        assert!(!has_meaningful_text(""));
        assert!(!has_meaningful_text(
            " \t\r\n\x01\u{00AD}\u{200B}\u{FEFF}\u{FFFD}"
        ));
        assert!(has_meaningful_text(" \u{200B}a"));
    }

    #[test]
    fn blank_pdf_without_images_and_mixed_image_text_pdf_complete_cleanly() {
        let plugin = init_test_plugin();

        // 1. Truly blank PDF (no text, no images) -> Completed(encoding: None), no escalation
        let blank_pdf = build_pdf_with_pages(&[""], false);
        let (blank_outcome, blank_sink_ops) = run_extract(
            &plugin,
            blank_pdf,
            ReadPlan::Full,
            AntiBombLimits::default(),
        )
        .expect("blank pdf should complete");
        assert_eq!(
            blank_outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("pdf")),
            }
        );
        assert!(blank_sink_ops.escalated.is_none());
        assert_eq!(blank_sink_ops.chunks.len(), 0);
        assert_eq!(blank_sink_ops.progress_events.len(), 1);

        // 2. Mixed image + text PDF -> Completed with extracted text, no escalation
        let mixed_pdf = build_pdf_with_image_page(
            Some(" BT /F1 12 Tf 72 600 Td (MixedText-5111-1111) Tj ET"),
            0,
        );
        let (mixed_outcome, mixed_sink_ops) = run_extract(
            &plugin,
            mixed_pdf,
            ReadPlan::Full,
            AntiBombLimits::default(),
        )
        .expect("mixed image+text pdf should complete");
        assert_eq!(
            mixed_outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("pdf")),
            }
        );
        assert!(mixed_sink_ops.escalated.is_none());
        assert_eq!(mixed_sink_ops.chunks.len(), 1);
        assert!(
            mixed_sink_ops.chunks[0]
                .text
                .contains("MixedText-5111-1111")
        );
    }

    fn build_hybrid_pdf_with_deep_form_page(text_page_cmd: &str, form_depth: usize) -> Vec<u8> {
        let mut builder = TestPdfBuilder::new();
        // 1: Catalog, 2: Pages, 3: Font, 4: Image XObject
        builder.push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        builder.push_obj(b"2 0 obj\n<< /Type /Pages /Kids [5 0 R 6 0 R] /Count 2 >>\nendobj\n");
        builder
            .push_obj(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
        let image_id = builder.push_stream_obj(
            "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8",
            b"\xFF",
        );

        // 5: Page 1 (digital text)
        builder.push_obj(
            b"5 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents 7 0 R >>\nendobj\n",
        );
        // 6: Page 2 (textless page referencing nested Form XObject chain starting at obj 9)
        builder.push_obj(
            b"6 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Fm1 9 0 R >> >> /Contents 8 0 R >>\nendobj\n",
        );
        // 7: Page 1 content stream
        builder.push_stream_obj("", text_page_cmd.as_bytes());
        // 8: Page 2 content stream
        builder.push_stream_obj("", b"q /Fm1 Do Q");

        // 9..=(8 + form_depth): chain of Form XObjects ending in image_id
        for level in 0..form_depth {
            let next_id = if level + 1 == form_depth {
                image_id
            } else {
                10 + level
            };
            let (child_res, child_stream) = if level + 1 == form_depth {
                (
                    format!("/Im1 {next_id} 0 R"),
                    b"q 200 0 0 200 72 400 cm /Im1 Do Q".as_slice(),
                )
            } else {
                (format!("/Fm1 {next_id} 0 R"), b"q /Fm1 Do Q".as_slice())
            };
            let dict = format!(
                "/Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /XObject << {child_res} >> >>"
            );
            builder.push_stream_obj(&dict, child_stream);
        }

        builder.finish(None)
    }

    #[test]
    fn hybrid_pdf_escalates_when_ocr_available_and_completes_when_unavailable() {
        let plugin = init_test_plugin();
        let hybrid_pdf = build_multipage_scanned_pdf(
            &[false, true],
            &[(0, " BT /F1 12 Tf 72 700 Td (PageOneDigitalSecret) Tj ET")],
        );

        // ocr_available = true -> immediate ScannedImageOnly escalation before any chunk/progress
        let (ocr_outcome, ocr_sink) = run_extract_with_ocr(
            &plugin,
            hybrid_pdf.clone(),
            ReadPlan::Full,
            AntiBombLimits::default(),
            true,
        )
        .expect("hybrid pdf with ocr_available=true should escalate cleanly");
        assert!(
            matches!(
                ocr_outcome,
                ExtractOutcome::Escalate {
                    reason_code: ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
                    ..
                }
            ),
            "expected ScannedImageOnly escalation, got {ocr_outcome:?}"
        );
        assert_eq!(
            ocr_sink.escalated.as_ref().map(|(code, _)| *code),
            Some(ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY)
        );
        assert_eq!(ocr_sink.chunks.len(), 0);
        assert_eq!(ocr_sink.progress_events.len(), 0);

        // ocr_available = false -> Completed with page 1 digital text
        let (no_ocr_outcome, no_ocr_sink) = run_extract_with_ocr(
            &plugin,
            hybrid_pdf,
            ReadPlan::Full,
            AntiBombLimits::default(),
            false,
        )
        .expect("hybrid pdf with ocr_available=false should extract digital page");
        assert_eq!(
            no_ocr_outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("pdf")),
            }
        );
        assert!(no_ocr_sink.escalated.is_none());
        assert_eq!(no_ocr_sink.chunks.len(), 1);
        assert_eq!(no_ocr_sink.chunks[0].page, Some(1));
        assert!(no_ocr_sink.chunks[0].text.contains("PageOneDigitalSecret"));
    }

    #[test]
    fn hybrid_pdf_with_object_limit_exceeded_escalates_scanned_when_ocr_available() {
        let plugin = init_test_plugin();
        let hybrid_deep_pdf = build_hybrid_pdf_with_deep_form_page(
            "BT /F1 12 Tf 72 700 Td (PageOneText) Tj ET",
            MAX_XOBJECT_FORM_DEPTH + 2,
        );

        let (outcome, sink_ops) = run_extract_with_ocr(
            &plugin,
            hybrid_deep_pdf,
            ReadPlan::Full,
            AntiBombLimits::default(),
            true,
        )
        .expect("hybrid pdf with LimitExceeded and ocr_available=true should escalate");
        assert!(
            matches!(
                outcome,
                ExtractOutcome::Escalate {
                    reason_code: ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
                    ..
                }
            ),
            "expected ScannedImageOnly escalation on LimitExceeded, got {outcome:?}"
        );
        assert_eq!(
            sink_ops.escalated.as_ref().map(|(code, _)| *code),
            Some(ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY)
        );
        assert_eq!(sink_ops.chunks.len(), 0);
        assert_eq!(sink_ops.progress_events.len(), 0);
    }

    #[test]
    fn resolve_locator_text_returns_none_for_blank_and_scanned_pages() {
        let plugin = init_test_plugin();
        let pdf_bytes = build_multipage_scanned_pdf(
            &[false, false, false, true],
            &[
                (0, " BT /F1 12 Tf 72 700 Td (DigitalRevealToken) Tj ET"),
                (2, " BT /F1 12 Tf 72 700 Td (   \\001) Tj ET"),
            ],
        );

        let host = HostContext::empty();
        // Page 1: digital text -> Some(...)
        let mut src_ops_1 = MemSource::new(pdf_bytes.clone());
        let mut src_1 = ExtractorSource::new(&mut src_ops_1);
        let page1 = plugin
            .resolve_locator_text(
                &host,
                &mut src_1,
                &[LocatorSegment::DocumentPage { page: 1 }],
            )
            .expect("resolve page 1")
            .expect("page 1 should resolve text");
        assert!(page1.text.contains("DigitalRevealToken"));

        // Page 2 (blank), Page 3 (whitespace/control only), Page 4 (scanned image) -> None
        for page_num in [2u32, 3, 4] {
            let mut src_ops = MemSource::new(pdf_bytes.clone());
            let mut src = ExtractorSource::new(&mut src_ops);
            let resolved = plugin
                .resolve_locator_text(
                    &host,
                    &mut src,
                    &[LocatorSegment::DocumentPage { page: page_num }],
                )
                .expect("resolve_locator_text should succeed");
            assert!(
                resolved.is_none(),
                "page {page_num} has no meaningful text and must return Ok(None), got {resolved:?}"
            );
        }
    }

    #[test]
    fn ocr_preflight_decision_handles_text_and_image_probes() {
        assert!(should_escalate_for_ocr_preflight(true, ImageProbe::NotFound).is_none());
        assert!(should_escalate_for_ocr_preflight(true, ImageProbe::Found).is_none());
        assert!(should_escalate_for_ocr_preflight(true, ImageProbe::LimitExceeded).is_none());
        assert!(should_escalate_for_ocr_preflight(false, ImageProbe::NotFound).is_none());
        assert!(should_escalate_for_ocr_preflight(false, ImageProbe::Found).is_some());
        assert!(should_escalate_for_ocr_preflight(false, ImageProbe::LimitExceeded).is_some());

        assert!(!has_meaningful_text("   \t\r\n\u{200B}\u{FEFF}"));
        assert!(has_meaningful_text("  42 "));
    }

    #[test]
    fn digital_pdf_with_ocr_available_completes_without_double_budget_charge() {
        let plugin = init_test_plugin();
        let pdf_bytes = build_pdf_with_pages(
            &[
                "BT /F1 12 Tf 72 700 Td (DigitalPageOne-1234567890) Tj ET",
                "",
                "BT /F1 12 Tf 72 700 Td (DigitalPageThree-0987654321) Tj ET",
            ],
            false,
        );
        // Set max_expanded_bytes large enough for the PDF size and 1x extracted text,
        // confirming preflight + emit pass does not double-charge the budget.
        let limits = AntiBombLimits {
            max_expanded_bytes: (pdf_bytes.len() as u64) + 64,
            ..AntiBombLimits::default()
        };
        let (outcome, sink_ops) =
            run_extract_with_ocr(&plugin, pdf_bytes, ReadPlan::Full, limits, true)
                .expect("digital + blank pdf with ocr_available=true should complete");
        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("pdf")),
            }
        );
        assert!(sink_ops.escalated.is_none());
        assert_eq!(sink_ops.chunks.len(), 2);
        assert_eq!(sink_ops.chunks[0].page, Some(1));
        assert!(
            sink_ops.chunks[0]
                .text
                .contains("DigitalPageOne-1234567890")
        );
        assert_eq!(sink_ops.chunks[1].page, Some(3));
        assert!(
            sink_ops.chunks[1]
                .text
                .contains("DigitalPageThree-0987654321")
        );
    }

    fn build_parity_12_page_pdf() -> Vec<u8> {
        // 12-page PDF covering regular text, rotated text, blank pages,
        // whitespace-only pages, and a >128 KiB multi-chunk text page.
        let big_page_invocations = "q /FmBig Do Q\n".repeat(280);
        let mut builder = TestPdfBuilder::new();
        let page_count = 12usize;
        builder.push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        let kids: String = (0..page_count)
            .map(|i| format!("{} 0 R", 5 + i))
            .collect::<Vec<_>>()
            .join(" ");
        builder.push_obj(
            format!("2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {page_count} >>\nendobj\n")
                .as_bytes(),
        );
        builder
            .push_obj(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
        let repeated_line = format!("BT /F1 10 Tf 36 700 Td ({}) Tj ET", "M".repeat(520));
        let form_id = builder.push_stream_obj(
            "/Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >>",
            repeated_line.as_bytes(),
        );
        assert_eq!(form_id, 4);

        for i in 0..page_count {
            let page_obj_id = 5 + i;
            let content_obj_id = 5 + page_count + i;
            let xobj_res = if i == 5 {
                " /XObject << /FmBig 4 0 R >>"
            } else {
                ""
            };
            builder.push_obj(
                format!(
                    "{page_obj_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >>{xobj_res} >> /Contents {content_obj_id} 0 R >>\nendobj\n"
                )
                .as_bytes(),
            );
        }
        for i in 0..page_count {
            let stream = match i {
                1 | 8 => String::new(),
                4 => String::from("BT /F1 12 Tf 72 700 Td (   \\001) Tj ET"),
                5 => big_page_invocations.clone(),
                3 => String::from(
                    "q 0 1 -1 0 100 100 cm BT /F1 12 Tf (RotatedParityToken-04) Tj ET Q",
                ),
                _ => format!(
                    "BT /F1 12 Tf 72 700 Td (ParityPageMarker-{:02}) Tj ET",
                    i + 1
                ),
            };
            builder.push_stream_obj("", stream.as_bytes());
        }
        builder.finish(None)
    }

    #[test]
    fn ocr_available_matches_non_ocr_output_bit_for_bit_with_single_page_pass() {
        let plugin = init_test_plugin();
        let pdf_bytes = build_parity_12_page_pdf();
        let page_count = 12usize;

        let plans = [
            ("full", ReadPlan::Full, page_count),
            (
                "fast_scan",
                ReadPlan::FastScan {
                    seed: 19,
                    num_windows: 5,
                    window_size: 4096,
                },
                5,
            ),
        ];

        for (label, plan, expected_inspected_pages) in plans {
            reset_page_call_counters();
            let (no_ocr_outcome, no_ocr_sink) = run_extract_with_ocr(
                &plugin,
                pdf_bytes.clone(),
                plan,
                AntiBombLimits::default(),
                false,
            )
            .expect("extract with ocr_available=false");
            let (no_ocr_loads, no_ocr_extracts) = page_call_counters();

            reset_page_call_counters();
            let (ocr_outcome, ocr_sink) = run_extract_with_ocr(
                &plugin,
                pdf_bytes.clone(),
                plan,
                AntiBombLimits::default(),
                true,
            )
            .expect("extract with ocr_available=true");
            let (ocr_loads, ocr_extracts) = page_call_counters();

            assert_eq!(ocr_outcome, no_ocr_outcome, "{label}: outcome mismatch");
            assert_eq!(
                ocr_sink.chunks, no_ocr_sink.chunks,
                "{label}: chunks/locators mismatch"
            );
            assert_eq!(
                ocr_sink.progress_events, no_ocr_sink.progress_events,
                "{label}: progress events mismatch"
            );
            assert_eq!(
                no_ocr_loads, expected_inspected_pages,
                "{label}: baseline page loads"
            );
            assert_eq!(
                no_ocr_extracts, expected_inspected_pages,
                "{label}: baseline page extracts"
            );
            assert_eq!(
                ocr_loads, expected_inspected_pages,
                "{label}: ocr_available=true must load each selected page strictly once"
            );
            assert_eq!(
                ocr_extracts, expected_inspected_pages,
                "{label}: ocr_available=true must extract each selected page strictly once"
            );
        }
    }

    #[test]
    fn scanned_and_hybrid_pdfs_escalate_identically_with_ocr_available() {
        let plugin = init_test_plugin();

        // 1. All-scanned PDF escalates on page 1 without inspecting remaining pages
        let scanned_4p = build_multipage_scanned_pdf(&[true, true, true, true], &[]);
        reset_page_call_counters();
        let (scanned_outcome, scanned_sink) = run_extract_with_ocr(
            &plugin,
            scanned_4p,
            ReadPlan::Full,
            AntiBombLimits::default(),
            true,
        )
        .expect("all-scanned with ocr_available=true");
        let (scanned_loads, scanned_extracts) = page_call_counters();
        assert_eq!(
            scanned_outcome,
            ExtractOutcome::Escalate {
                reason_code: ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
                detail: String::from("PDF contains textless page with image objects"),
            }
        );
        assert_eq!(scanned_sink.chunks.len(), 0);
        assert_eq!(scanned_sink.progress_events.len(), 0);
        assert_eq!(scanned_loads, 1);
        assert_eq!(scanned_extracts, 1);

        // 2. Hybrid 4-page PDF (text, blank, scanned image, text) escalates at page 3
        let hybrid_4p = build_multipage_scanned_pdf(
            &[false, false, true, false],
            &[
                (0, " BT /F1 12 Tf 72 700 Td (DigitalOne) Tj ET"),
                (3, " BT /F1 12 Tf 72 700 Td (DigitalFour) Tj ET"),
            ],
        );
        reset_page_call_counters();
        let (hybrid_outcome, hybrid_sink) = run_extract_with_ocr(
            &plugin,
            hybrid_4p,
            ReadPlan::Full,
            AntiBombLimits::default(),
            true,
        )
        .expect("hybrid 4p with ocr_available=true");
        let (hybrid_loads, hybrid_extracts) = page_call_counters();
        assert_eq!(
            hybrid_outcome,
            ExtractOutcome::Escalate {
                reason_code: ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
                detail: String::from("PDF contains textless page with image objects"),
            }
        );
        assert_eq!(hybrid_sink.chunks.len(), 0);
        assert_eq!(hybrid_sink.progress_events.len(), 0);
        assert_eq!(hybrid_loads, 3);
        assert_eq!(hybrid_extracts, 3);
    }

    #[test]
    fn bounded_preflight_cache_overflow_and_cancel_zeroization_preserve_invariants() {
        // 1. Direct verification that zeroize_vec_to_capacity zeroes 0..capacity
        let mut secret_buf = Vec::with_capacity(64);
        secret_buf.extend_from_slice(b"SensitiveToken-4111-2222-3333-4444");
        zeroize_vec_to_capacity(&mut secret_buf);
        assert_eq!(secret_buf.len(), 64);
        assert!(secret_buf.iter().all(|&b| b == 0));

        let plugin = init_test_plugin();
        let pdf_bytes = build_pdf_with_pages(
            &[
                "BT /F1 12 Tf 72 700 Td (CachedPageOne-AlphaBravoCharlie) Tj ET",
                "BT /F1 12 Tf 72 700 Td (DeferredPageTwo-DeltaEchoFoxtrot) Tj ET",
                "BT /F1 12 Tf 72 700 Td (DeferredPageThree-GolfHotelIndia) Tj ET",
            ],
            false,
        );

        // 2. Tiny preflight cache limit (40 bytes) forces pages 2 & 3 through DeferredMeaningful
        // while producing bit-for-bit identical output to full caching / non-OCR streaming.
        let (_, expected_sink) = run_extract_with_ocr(
            &plugin,
            pdf_bytes.clone(),
            ReadPlan::Full,
            AntiBombLimits::default(),
            false,
        )
        .expect("baseline non-ocr");

        let mut src_ops = MemSource::new(pdf_bytes.clone());
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut capped_sink_ops = RecordingSink::default();
        let mut capped_sink = ExtractorSink::new(&mut capped_sink_ops);
        let ctx = ExtractContext {
            file_name: Some("capped.pdf"),
            extension: Some("pdf"),
            mime_hint: Some("application/pdf"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: true,
        };
        let capped_outcome = plugin
            .extract_with_preflight_cache_limit(&mut src, &ctx, &mut capped_sink, 40)
            .expect("capped preflight cache extract");
        assert!(matches!(capped_outcome, ExtractOutcome::Completed { .. }));
        assert_eq!(capped_sink_ops.chunks, expected_sink.chunks);
        assert_eq!(
            capped_sink_ops.progress_events,
            expected_sink.progress_events
        );

        // 3. Cancellation after emitting page 1 stops immediately without emitting pages 2..=3.
        let mut cancel_src_ops = MemSource::new(pdf_bytes);
        let mut cancel_src = ExtractorSource::new(&mut cancel_src_ops);
        let mut cancel_sink_ops = RecordingSink {
            cancel_after_chunks: Some(1),
            ..RecordingSink::default()
        };
        let mut cancel_sink = ExtractorSink::new(&mut cancel_sink_ops);
        reset_page_call_counters();
        let err = plugin
            .extract_with_preflight_cache_limit(&mut cancel_src, &ctx, &mut cancel_sink, u64::MAX)
            .unwrap_err();
        let (loads_on_cancel, extracts_on_cancel) = page_call_counters();
        assert!(err.message().contains("cancelled"), "unexpected err: {err}");
        assert_eq!(cancel_sink_ops.chunks.len(), 1);
        assert_eq!(loads_on_cancel, 3);
        assert_eq!(extracts_on_cancel, 3);
    }

    fn build_synthetic_100_page_text_pdf() -> Vec<u8> {
        use std::fmt::Write as _;

        let mut streams = Vec::with_capacity(100);
        for page_num in 1..=100 {
            let mut stream = String::from("BT /F1 11 Tf 48 740 Td 14 TL ");
            for line in 1..=20 {
                let _ = write!(
                    stream,
                    "(Page {page_num:03} Line {line:02}: Quarterly customer statement summary ref-{page_num:03}-{line:02} balance 12345.67 USD) ' "
                );
            }
            stream.push_str("ET");
            streams.push(stream);
        }
        let refs: Vec<&str> = streams.iter().map(String::as_str).collect();
        build_pdf_with_pages(&refs, false)
    }

    #[test]
    #[ignore = "release performance benchmark: cargo test --release -p ads-extractor-pdfium bench_100_page_text_pdf_ocr_available -- --ignored --nocapture"]
    fn bench_100_page_text_pdf_ocr_available() {
        const PAGES: usize = 100;
        const PAGES_U32: u32 = 100;
        const ITERS: usize = 25;
        const ITERS_U32: u32 = 25;

        let plugin = init_test_plugin();
        let pdf_bytes = build_synthetic_100_page_text_pdf();

        for ocr_flag in [false, true] {
            let _ = run_extract_with_ocr(
                &plugin,
                pdf_bytes.clone(),
                ReadPlan::Full,
                AntiBombLimits::default(),
                ocr_flag,
            )
            .expect("warmup extract");
        }

        for ocr_available in [false, true] {
            let mut samples_ms = Vec::with_capacity(ITERS);
            reset_page_call_counters();
            let total_start = Instant::now();
            for _ in 0..ITERS {
                let iter_start = Instant::now();
                let (outcome, sink_ops) = run_extract_with_ocr(
                    &plugin,
                    pdf_bytes.clone(),
                    ReadPlan::Full,
                    AntiBombLimits::default(),
                    ocr_available,
                )
                .expect("benchmark extract");
                samples_ms.push(iter_start.elapsed().as_secs_f64() * 1_000.0);
                assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
                assert_eq!(sink_ops.chunks.len(), PAGES);
            }
            let total_elapsed = total_start.elapsed();
            let (total_loads, total_extracts) = page_call_counters();
            let loads_per_doc = total_loads / ITERS;
            let extracts_per_doc = total_extracts / ITERS;
            assert_eq!(loads_per_doc, PAGES);
            assert_eq!(extracts_per_doc, PAGES);

            samples_ms.sort_by(f64::total_cmp);
            let median_ms = samples_ms[ITERS / 2];
            let mean_ms = (total_elapsed.as_secs_f64() * 1_000.0) / f64::from(ITERS_U32);
            let total_pages = f64::from(PAGES_U32 * ITERS_U32);
            let pages_per_sec = total_pages / total_elapsed.as_secs_f64();
            println!(
                "[bench_100_page_text_pdf] ocr_available={ocr_available:<5} pdf_bytes={} iters={ITERS} total_ms={:.2} mean_ms={mean_ms:.2} median_ms={median_ms:.2} pages_per_s={pages_per_sec:.1} loads_per_doc={loads_per_doc} extracts_per_doc={extracts_per_doc}",
                pdf_bytes.len(),
                total_elapsed.as_secs_f64() * 1_000.0,
            );
        }
    }
}
