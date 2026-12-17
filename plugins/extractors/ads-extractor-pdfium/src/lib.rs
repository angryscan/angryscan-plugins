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
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ads_plugin::native_abi::ADS_SKIP_REASON_ENCRYPTED;
use ads_plugin_sdk::{
    ExtractContext, ExtractOutcome, ExtractorCapabilities, ExtractorPlugin, ExtractorSink,
    ExtractorSource, ExtractorTierScore, HostContext, LocatorSegment, NativePlugin, OffsetMap,
    ProbeInfo, ProbeMatch, ReadPlan, ResolvedLocatorText, SdkError, SdkResult,
};
use pdfium_render::prelude::{PdfDocument, Pdfium, PdfiumError, PdfiumInternalError};
use serde::Deserialize;

const DEFAULT_MAX_PAGES: usize = 10_000;
const MAX_ALLOWED_PAGES: usize = 100_000;
const DEFAULT_MAX_PDF_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ALLOWED_PDF_BYTES: u64 = 512 * 1024 * 1024;
const READ_CHUNK_SIZE: usize = 256 * 1024;
const TEXT_EMIT_CHUNK_BYTES: usize = 128 * 1024;
const PDF_MAGIC_SEARCH_LIMIT: usize = 1024;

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
        sink.emit_progress(0, Some("pages"), 0, Some(total_pages_u64))?;

        let max_expanded = if ctx.limits.max_expanded_bytes == 0 {
            u64::MAX
        } else {
            ctx.limits.max_expanded_bytes
        };
        let mut cumulative_text_bytes = 0u64;
        let mut emitted_any_text = false;

        for (step, &page_idx) in selected_indices.iter().enumerate() {
            if sink.is_cancelled() {
                return Err(SdkError::io("extraction cancelled"));
            }

            let page_text = extract_page_text(&doc, page_idx)?;
            let page_bytes = u64::try_from(page_text.len()).unwrap_or(u64::MAX);
            cumulative_text_bytes = cumulative_text_bytes.saturating_add(page_bytes);
            if cumulative_text_bytes > max_expanded {
                return Err(SdkError::resource_limit(
                    "extracted PDF text exceeds AntiBombLimits::max_expanded_bytes",
                ));
            }

            if !page_text.is_empty() {
                emitted_any_text = true;
                let page_num_1_based = u32::try_from(page_idx + 1)
                    .map_err(|_| SdkError::invalid_argument("PDF page number exceeds u32::MAX"))?;
                sink.push_locator_v2(LocatorSegment::DocumentPage {
                    page: page_num_1_based,
                })?;
                let emit_res = emit_page_text_chunks(sink, &page_text);
                sink.pop_locator();
                emit_res?;
            }

            let done = u64::try_from(step + 1).unwrap_or(u64::MAX);
            sink.emit_progress(page_bytes, Some("pages"), done, Some(total_pages_u64))?;
        }

        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: emitted_any_text.then(|| String::from("utf-8")),
            detected_format: Some(String::from("pdf")),
        })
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

        let text = extract_page_text(&doc, page_idx)?;
        Ok(Some(ResolvedLocatorText {
            text,
            format: Some(String::from("pdf")),
            ..ResolvedLocatorText::default()
        }))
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

fn extract_page_text(doc: &PdfDocument<'_>, page_idx: usize) -> SdkResult<String> {
    let idx_i32 = i32::try_from(page_idx)
        .map_err(|_| SdkError::invalid_argument("PDF page index exceeds i32::MAX"))?;
    let page = doc
        .pages()
        .get(idx_i32)
        .map_err(|err| SdkError::io(format!("failed to load PDF page {}: {err}", page_idx + 1)))?;
    let text_page = page.text().map_err(|err| {
        SdkError::io(format!(
            "failed to extract PDF text page {}: {err}",
            page_idx + 1
        ))
    })?;
    Ok(text_page.all())
}

fn emit_page_text_chunks(sink: &mut ExtractorSink<'_>, page_text: &str) -> SdkResult<()> {
    let mut byte_offset = 0usize;
    while byte_offset < page_text.len() {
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
    use std::ffi::c_char;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use ads_plugin::manifest::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin::native_abi::{
        ADS_ABI_V1, ADS_HOST_API_V1_2_STRUCT_SIZE, ADS_SKIP_REASON_ENCRYPTED, AdsHostApiV1,
    };
    use ads_plugin_sdk::traits::{ExtractorSinkOps, ExtractorSourceOps};
    use ads_plugin_sdk::{
        AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorPlugin,
        ExtractorSink, ExtractorSource, HostContext, LocatorSegment, NativePlugin, OffsetMap,
        ProbeInfo, ProbeMatch, ReadPlan, RecordField, RecordFieldV2, SdkError, SdkResult,
    };
    use pdfium_render::prelude::Pdfium;
    use tempfile::TempDir;

    use super::{PdfiumExtractor, select_page_indices};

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

    #[derive(Default)]
    struct RecordingSink {
        locator_stack: Vec<u32>,
        chunks: Vec<RecordedChunk>,
        progress_events: Vec<(u64, u64, Option<u64>)>,
        skipped_reason: Option<u32>,
        cancelled: bool,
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

        fn escalate(&mut self, _reason_code: u32, _detail: &str) -> SdkResult<()> {
            Ok(())
        }

        fn is_cancelled(&self) -> bool {
            self.cancelled
        }
    }

    /// Builds a valid multi-page PDF 1.4 with custom content streams per page.
    fn build_pdf_with_pages(page_streams: &[&str], encrypt_trailer: bool) -> Vec<u8> {
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        let mut offsets: Vec<usize> = vec![0]; // obj 0
        let page_count = page_streams.len();
        // Object layout:
        // 1: Catalog
        // 2: Pages
        // 3: Font (Helvetica)
        // 4..4+page_count: Page objects
        // 4+page_count..4+2*page_count: Content stream objects
        // optional encrypt obj at 4+2*page_count

        let mut push_obj = |body: &[u8]| {
            offsets.push(pdf.len());
            pdf.extend_from_slice(body);
        };

        push_obj(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        let kids: String = (0..page_count)
            .map(|i| format!("{} 0 R", 4 + i))
            .collect::<Vec<_>>()
            .join(" ");
        push_obj(
            format!("2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {page_count} >>\nendobj\n")
                .as_bytes(),
        );

        push_obj(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");

        for i in 0..page_count {
            let page_obj_id = 4 + i;
            let content_obj_id = 4 + page_count + i;
            push_obj(
                format!(
                    "{page_obj_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_id} 0 R >>\nendobj\n"
                )
                .as_bytes(),
            );
        }

        for (i, stream) in page_streams.iter().enumerate() {
            let content_obj_id = 4 + page_count + i;
            let len = stream.len();
            push_obj(
                format!(
                    "{content_obj_id} 0 obj\n<< /Length {len} >>\nstream\n{stream}\nendstream\nendobj\n"
                )
                .as_bytes(),
            );
        }

        let encrypt_obj_id = if encrypt_trailer {
            let id = 4 + 2 * page_count;
            push_obj(
                format!(
                    "{id} 0 obj\n<< /Filter /Standard /V 1 /R 2 /Length 40 /P -4 /O <0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20> /U <2122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40> >>\nendobj\n"
                )
                .as_bytes(),
            );
            Some(id)
        } else {
            None
        };

        let xref_offset = pdf.len();
        let total_objs = offsets.len();
        pdf.extend_from_slice(format!("xref\n0 {total_objs}\n").as_bytes());
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for &off in &offsets[1..] {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }

        let enc_entry = encrypt_obj_id
            .map(|id| format!(" /Encrypt {id} 0 R /ID [<0123456789ABCDEF> <0123456789ABCDEF>]"))
            .unwrap_or_default();
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {total_objs} /Root 1 0 R{enc_entry} >>\nstartxref\n{xref_offset}\n%%EOF\n"
            )
            .as_bytes(),
        );
        pdf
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
        let Some(lib_dir) = pdfium_lib_dir() else {
            panic!(
                "ADS_PDFIUM_LIB_DIR not found; companion libpdfium.so is required for this test"
            );
        };
        let raw_host = make_host_with_module_dir(&lib_dir);
        #[allow(unsafe_code)]
        let host = unsafe { HostContext::new(&raw_host) }.expect("valid v1.2 host");
        let first = PdfiumExtractor::init(&host, b"{}").expect("first pdfium init");
        let second = PdfiumExtractor::init(&host, b"{}").expect("second pdfium init");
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
        let Some(lib_dir) = pdfium_lib_dir() else {
            panic!(
                "ADS_PDFIUM_LIB_DIR not found; companion libpdfium.so is required for this test"
            );
        };
        let raw_host = make_host_with_module_dir(&lib_dir);
        #[allow(unsafe_code)]
        let host = unsafe { HostContext::new(&raw_host) }.expect("valid v1.2 host");
        let plugin = PdfiumExtractor::init(&host, b"{}").expect("pdfium init");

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
        let Some(lib_dir) = pdfium_lib_dir() else {
            panic!(
                "ADS_PDFIUM_LIB_DIR not found; companion libpdfium.so is required for this test"
            );
        };
        let raw_host = make_host_with_module_dir(&lib_dir);
        #[allow(unsafe_code)]
        let host = unsafe { HostContext::new(&raw_host) }.expect("valid v1.2 host");
        let plugin = PdfiumExtractor::init(&host, b"{}").expect("pdfium init");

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
        let mut src_ops = MemSource::new(pdf_bytes.clone());
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let ctx = ExtractContext {
            file_name: Some("rotated.pdf"),
            extension: Some("pdf"),
            mime_hint: Some("application/pdf"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
        };
        let outcome = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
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
        let mut src_ops_fast = MemSource::new(pdf_bytes.clone());
        let mut src_fast = ExtractorSource::new(&mut src_ops_fast);
        let mut sink_ops_fast = RecordingSink::default();
        let mut sink_fast = ExtractorSink::new(&mut sink_ops_fast);
        let fast_ctx = ExtractContext {
            read_plan: ReadPlan::FastScan {
                seed: 7,
                num_windows: 3,
                window_size: 4096,
            },
            ..ctx
        };
        let fast_outcome = plugin
            .extract_stream_v2(&host, &mut src_fast, &fast_ctx, &mut sink_fast)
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
        let Some(lib_dir) = pdfium_lib_dir() else {
            panic!(
                "ADS_PDFIUM_LIB_DIR not found; companion libpdfium.so is required for this test"
            );
        };
        let raw_host = make_host_with_module_dir(&lib_dir);
        #[allow(unsafe_code)]
        let host = unsafe { HostContext::new(&raw_host) }.expect("valid v1.2 host");
        let plugin = PdfiumExtractor::init(&host, b"{}").expect("pdfium init");

        let ctx = ExtractContext {
            file_name: Some("enc.pdf"),
            extension: Some("pdf"),
            mime_hint: Some("application/pdf"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
        };

        // Encrypted PDF -> Skipped(Encrypted) before any chunk emission
        let enc_pdf = build_pdf_with_pages(&["BT /F1 12 Tf (Secret) Tj ET"], true);
        let mut src_ops = MemSource::new(enc_pdf);
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let outcome = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect("encrypted pdf should skip cleanly");
        assert_eq!(
            outcome,
            ExtractOutcome::Skipped {
                reason_code: ADS_SKIP_REASON_ENCRYPTED,
            }
        );
        assert_eq!(sink_ops.skipped_reason, Some(ADS_SKIP_REASON_ENCRYPTED));
        assert_eq!(sink_ops.chunks.len(), 0);

        // Corrupt PDF -> Err without panic
        let mut corrupt_ops = MemSource::new(b"%PDF-1.4\nthis is truncated garbage".to_vec());
        let mut corrupt_src = ExtractorSource::new(&mut corrupt_ops);
        let mut corrupt_sink_ops = RecordingSink::default();
        let mut corrupt_sink = ExtractorSink::new(&mut corrupt_sink_ops);
        assert!(
            plugin
                .extract_stream_v2(&host, &mut corrupt_src, &ctx, &mut corrupt_sink)
                .is_err()
        );
    }
}
