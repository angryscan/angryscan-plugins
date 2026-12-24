//! Hybrid `PDFium` + OCR extraction, `/EmbeddedFiles` container streaming, and reveal resolution.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ads_plugin::native_abi::ADS_SKIP_REASON_ENCRYPTED;
use ads_plugin_sdk::{
    AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorSink, LocatorSegment,
    ReadPlan, ResolvedLocatorText, SdkError, SdkResult,
};
use image::{Rgb, RgbImage};
use pdfium_render::prelude::{
    PdfBitmap, PdfDocument, PdfPage, PdfPageAnnotationCommon, PdfPageObject, PdfPageObjectsCommon,
    PdfRenderConfig, Pdfium, PdfiumError, PdfiumInternalError,
};

use crate::config::OcrConfig;
use crate::ocr::OcrPipeline;
use crate::raster::{blend_on_white, emit_page_text_chunks, select_page_indices};

const MAX_XOBJECT_FORM_DEPTH: usize = 16;
const MAX_PAGE_CHARS: u64 = 16 * 1024 * 1024;
const MAX_INITIAL_TEXT_CAPACITY: usize = 1024 * 1024;
const TEXT_CANCEL_CHECK_INTERVAL: usize = 4_096;
const MAX_OBJECTS_INSPECTED_PER_PAGE: usize = 8_192;
const OBJECT_CANCEL_CHECK_INTERVAL: usize = 1_024;
const MIN_REVEAL_TEXT_BUDGET_BYTES: u64 = 64 * 1024 * 1024;

type CachedPdfiumEntry = (PathBuf, Arc<Mutex<Pdfium>>);

static PDFIUM_INSTANCE_CACHE: Mutex<Option<CachedPdfiumEntry>> = Mutex::new(None);

/// Loads or reuses the process-wide `Pdfium` instance bound strictly to `canonical_path`.
pub fn load_or_reuse_pdfium(canonical_path: &Path) -> SdkResult<Arc<Mutex<Pdfium>>> {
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

/// Computes bounded `(target_width, target_height)` in pixels for rendering a PDF page at `dpi`,
/// proportionally downscaling when `target_w * target_h > max_image_pixels` so the resulting
/// bitmap never exceeds `max_image_pixels`.
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn compute_bounded_render_dims(
    w_pts: f32,
    h_pts: f32,
    dpi: u32,
    max_image_pixels: u64,
) -> Option<(i32, i32)> {
    if !w_pts.is_finite()
        || !h_pts.is_finite()
        || w_pts <= 0.0
        || h_pts <= 0.0
        || dpi == 0
        || max_image_pixels == 0
    {
        return None;
    }

    let mut target_w = f64::from(w_pts) * f64::from(dpi) / 72.0;
    let mut target_h = f64::from(h_pts) * f64::from(dpi) / 72.0;
    if !target_w.is_finite() || !target_h.is_finite() || target_w <= 0.0 || target_h <= 0.0 {
        return None;
    }

    let pixels = target_w * target_h;
    let max_px_f = max_image_pixels as f64;
    if pixels > max_px_f {
        let scale = (max_px_f / pixels).sqrt();
        target_w *= scale;
        target_h *= scale;
    }

    let mut w = (target_w.floor() as u64).max(1);
    let mut h = (target_h.floor() as u64).max(1);

    if w.saturating_mul(h) > max_image_pixels {
        if w >= h {
            w = max_image_pixels / h;
        } else {
            h = max_image_pixels / w;
        }
    }
    if w == 0 || h == 0 {
        return None;
    }

    let w_i32 = i32::try_from(w).ok()?;
    let h_i32 = i32::try_from(h).ok()?;
    Some((w_i32, h_i32))
}

/// Converts a raw RGBA pixel buffer into an `RgbImage` composited on a white background,
/// returning `None` if `width <= 0 || height <= 0` or the buffer is truncated.
#[must_use]
#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
pub fn rgba_bitmap_to_rgb8_on_white(width: i32, height: i32, rgba: &[u8]) -> Option<RgbImage> {
    if width <= 0 || height <= 0 {
        return None;
    }
    let img_w = width as u32;
    let img_h = height as u32;
    let expected = (img_w as usize)
        .checked_mul(img_h as usize)?
        .checked_mul(4)?;
    if rgba.len() < expected {
        return None;
    }

    let mut out = RgbImage::new(img_w, img_h);
    for y in 0..img_h {
        for x in 0..img_w {
            let idx = ((y as usize) * (img_w as usize) + (x as usize)) * 4;
            let alpha = rgba[idx + 3];
            out.put_pixel(
                x,
                y,
                Rgb([
                    blend_on_white(rgba[idx], alpha),
                    blend_on_white(rgba[idx + 1], alpha),
                    blend_on_white(rgba[idx + 2], alpha),
                ]),
            );
        }
    }
    Some(out)
}

/// Safely extracts an `RgbImage` from a `PdfBitmap`, guarding against zero dimensions BEFORE
/// calling `bitmap.as_rgba_bytes()` (which can divide by zero in `pdfium-render 0.9.7`).
fn bitmap_to_rgb8_checked(bitmap: &PdfBitmap<'_>) -> Option<RgbImage> {
    let width = bitmap.width();
    let height = bitmap.height();
    if width <= 0 || height <= 0 {
        return None;
    }
    let rgba = bitmap.as_rgba_bytes();
    rgba_bitmap_to_rgb8_on_white(width, height, &rgba)
}

fn sanitize_single_attachment_name(raw: &str, idx: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();

    let mut parts = Vec::new();
    for seg in cleaned.split('/') {
        let trimmed = seg.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
            continue;
        }
        let mut current = trimmed;
        if parts.is_empty() {
            // Strip repeated leading Windows drive prefixes like "C:D:" from the first segment.
            while current.len() >= 2
                && current.as_bytes()[0].is_ascii_alphabetic()
                && current.as_bytes()[1] == b':'
            {
                current = current[2..].trim();
            }
            if current.is_empty() || current == "." || current == ".." {
                continue;
            }
        }
        parts.push(current);
    }

    if parts.is_empty() {
        format!("attachment_{idx}")
    } else {
        parts.join("/")
    }
}

/// Sanitizes and deterministically deduplicates PDF `/EmbeddedFiles` attachment names.
///
/// Used identically in both `extract_stream_v2` and `resolve_archive_entry` so locator paths
/// always match.
#[must_use]
pub fn sanitize_and_dedup_attachment_names(raw_names: &[String]) -> Vec<String> {
    let mut used: HashSet<String> = HashSet::with_capacity(raw_names.len());
    let mut out = Vec::with_capacity(raw_names.len());

    for (idx, raw) in raw_names.iter().enumerate() {
        let base = sanitize_single_attachment_name(raw, idx);
        let unique = if used.contains(&base) {
            let mut suffix = 2usize;
            loop {
                let candidate = format!("{base}__{suffix}");
                if !used.contains(&candidate) {
                    break candidate;
                }
                suffix += 1;
            }
        } else {
            base
        };
        used.insert(unique.clone());
        out.push(unique);
    }

    out
}

/// Planned page selection and `/EmbeddedFiles` emission decision for a PDF stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PdfExtractionPlan {
    pub selected_indices: Vec<usize>,
    pub estimated: bool,
    pub emit_embedded_files: bool,
}

pub(crate) fn plan_pdf_extraction(
    total_pages: usize,
    max_pages: usize,
    read_plan: ReadPlan,
) -> PdfExtractionPlan {
    let effective_pages = total_pages.min(max_pages);
    let selected_indices = select_page_indices(effective_pages, read_plan);
    let estimated = selected_indices.len() < total_pages;
    let emit_embedded_files = matches!(read_plan, ReadPlan::Full);
    PdfExtractionPlan {
        selected_indices,
        estimated,
        emit_embedded_files,
    }
}

pub(crate) fn check_expansion_ratio(
    expanded_bytes: u64,
    compressed_bytes: u64,
    max_expansion_ratio: u64,
    min_ratio_check_bytes: u64,
) -> SdkResult<()> {
    if max_expansion_ratio > 0 && expanded_bytes >= min_ratio_check_bytes {
        let ratio = expanded_bytes / compressed_bytes.max(1);
        if ratio > max_expansion_ratio {
            return Err(SdkError::resource_limit(format!(
                "PDF embedded files expansion ratio ({ratio}x) exceeds AntiBombLimits::max_expansion_ratio ({max_expansion_ratio}x)"
            )));
        }
    }
    Ok(())
}

/// Hybrid PDF extraction: emits native text directly when present, OCRs scanned/image pages,
/// and streams `/EmbeddedFiles` attachments as `ChildStream`s.
pub fn extract_pdf_stream<F>(
    pdf_bytes: &[u8],
    cfg: &OcrConfig,
    ctx: &ExtractContext<'_>,
    sink: &mut ExtractorSink<'_>,
    pdfium: &Arc<Mutex<Pdfium>>,
    get_ocr: F,
) -> SdkResult<ExtractOutcome>
where
    F: Fn() -> SdkResult<Arc<OcrPipeline>>,
{
    if sink.is_cancelled() {
        return Err(SdkError::cancelled("extraction cancelled"));
    }

    let pdfium_guard = pdfium
        .lock()
        .map_err(|_| SdkError::io("pdfium mutex poisoned"))?;
    let doc = match pdfium_guard.load_pdf_from_byte_slice(pdf_bytes, None) {
        Ok(doc) => doc,
        Err(err) if is_password_error(&err) => {
            sink.skip(ADS_SKIP_REASON_ENCRYPTED)?;
            return Ok(ExtractOutcome::Skipped {
                reason_code: ADS_SKIP_REASON_ENCRYPTED,
            });
        }
        Err(err) => {
            return Err(SdkError::io(format!(
                "failed to load PDF with PDFium: {err}"
            )));
        }
    };

    let total_pages = usize::try_from(doc.pages().len()).unwrap_or(0);
    let plan = plan_pdf_extraction(total_pages, cfg.max_pages, ctx.read_plan);
    let total_pages_u64 = u64::try_from(total_pages).unwrap_or(u64::MAX);

    let max_expanded = if ctx.limits.max_expanded_bytes == 0 {
        u64::MAX
    } else {
        ctx.limits.max_expanded_bytes
    };

    let mut cumulative_bytes = 0u64;
    let mut emitted_any_text = false;

    for (step, &page_idx) in plan.selected_indices.iter().enumerate() {
        if sink.is_cancelled() {
            return Err(SdkError::cancelled("extraction cancelled"));
        }

        let page = load_page(&doc, page_idx)?;
        let remaining_budget = max_expanded.saturating_sub(cumulative_bytes);
        let page_text =
            extract_page_text(&page, page_idx, remaining_budget, &|| sink.is_cancelled())?;
        let done = u64::try_from(step + 1).unwrap_or(u64::MAX);

        let final_text = if has_meaningful_text(&page_text) {
            Some(page_text)
        } else {
            let probe = probe_page_for_images(&page, &|| sink.is_cancelled())?;
            if matches!(probe, ImageProbe::Found | ImageProbe::LimitExceeded) {
                render_and_ocr_page(&page, cfg, &get_ocr, &|| sink.is_cancelled())?
            } else {
                None
            }
        };

        if let Some(text) = final_text
            && has_meaningful_text(&text)
        {
            let page_bytes = u64::try_from(text.len()).unwrap_or(u64::MAX);
            cumulative_bytes = cumulative_bytes.saturating_add(page_bytes);
            if cumulative_bytes > max_expanded {
                return Err(SdkError::resource_limit(
                    "extracted PDF/OCR text exceeds AntiBombLimits::max_expanded_bytes",
                ));
            }
            let page_num_1_based = u32::try_from(page_idx + 1)
                .map_err(|_| SdkError::invalid_argument("PDF page number exceeds u32::MAX"))?;
            sink.push_locator_v2(LocatorSegment::DocumentPage {
                page: page_num_1_based,
            })?;
            let emit_res = emit_page_text_chunks(sink, &text);
            sink.pop_locator();
            emit_res?;
            emitted_any_text = true;
            sink.emit_progress(page_bytes, Some("pages"), done, Some(total_pages_u64))?;
        } else {
            sink.emit_progress(0, Some("pages"), done, Some(total_pages_u64))?;
        }
    }

    if plan.emit_embedded_files {
        let compressed_bytes = u64::try_from(pdf_bytes.len()).unwrap_or(u64::MAX);
        emit_embedded_files(
            &doc,
            compressed_bytes,
            cfg,
            ctx,
            sink,
            max_expanded,
            &mut cumulative_bytes,
        )?;
    }

    Ok(ExtractOutcome::Completed {
        estimated: plan.estimated,
        encoding: if emitted_any_text {
            Some(String::from("utf-8"))
        } else {
            None
        },
        detected_format: Some(String::from("pdf")),
    })
}

fn render_and_ocr_page<F>(
    page: &PdfPage<'_>,
    cfg: &OcrConfig,
    get_ocr: &F,
    is_cancelled: &dyn Fn() -> bool,
) -> SdkResult<Option<String>>
where
    F: Fn() -> SdkResult<Arc<OcrPipeline>>,
{
    let Some((target_w, target_h)) = compute_bounded_render_dims(
        page.width().value,
        page.height().value,
        cfg.dpi,
        cfg.max_image_pixels,
    ) else {
        return Ok(None);
    };

    if u32::try_from(target_w).unwrap_or(0) < cfg.min_image_dim
        || u32::try_from(target_h).unwrap_or(0) < cfg.min_image_dim
    {
        return Ok(None);
    }

    let render_cfg = PdfRenderConfig::new()
        .set_target_width(target_w)
        .set_target_height(target_h);
    let bitmap = page
        .render_with_config(&render_cfg)
        .map_err(|err| SdkError::io(format!("failed to render PDF page for OCR: {err}")))?;

    let Some(rgb) = bitmap_to_rgb8_checked(&bitmap) else {
        return Ok(None);
    };

    if rgb.width() < cfg.min_image_dim || rgb.height() < cfg.min_image_dim {
        return Ok(None);
    }

    let pipeline = get_ocr()?;
    let text = pipeline.recognize_rgb(&rgb, is_cancelled)?;
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(text))
    }
}

const ATTACHMENT_CANCEL_CHECK_INTERVAL: usize = 256;

fn collect_attachment_names(
    doc: &PdfDocument<'_>,
    is_cancelled: &dyn Fn() -> bool,
) -> SdkResult<Vec<(u16, String)>> {
    let attachments = doc.attachments();
    let count = attachments.len();
    let mut raw_names = Vec::with_capacity(usize::from(count));
    let mut indices = Vec::with_capacity(usize::from(count));

    for i in 0..count {
        if usize::from(i) % ATTACHMENT_CANCEL_CHECK_INTERVAL == 0 && is_cancelled() {
            return Err(SdkError::cancelled("extraction cancelled"));
        }
        if let Ok(att) = attachments.get(i) {
            raw_names.push(att.name());
            indices.push(i);
        }
    }

    let clean_names = sanitize_and_dedup_attachment_names(&raw_names);
    Ok(indices.into_iter().zip(clean_names).collect())
}

fn emit_embedded_files(
    doc: &PdfDocument<'_>,
    compressed_pdf_bytes: u64,
    cfg: &OcrConfig,
    ctx: &ExtractContext<'_>,
    sink: &mut ExtractorSink<'_>,
    max_expanded: u64,
    cumulative_bytes: &mut u64,
) -> SdkResult<()> {
    let attachments = doc.attachments();
    if attachments.is_empty() {
        return Ok(());
    }
    if ctx.limits.max_depth > 0 && ctx.limits.current_depth >= ctx.limits.max_depth {
        return Ok(());
    }

    let named = collect_attachment_names(doc, &|| sink.is_cancelled())?;
    let mut entries_emitted = 0u64;

    for (att_idx, clean_name) in named {
        if sink.is_cancelled() {
            return Err(SdkError::cancelled("extraction cancelled"));
        }

        let Ok(att) = attachments.get(att_idx) else {
            continue;
        };

        entries_emitted = entries_emitted.saturating_add(1);
        if ctx.limits.max_entries > 0 && entries_emitted > ctx.limits.max_entries {
            return Err(SdkError::resource_limit(
                "PDF embedded file count exceeds AntiBombLimits::max_entries",
            ));
        }

        let att_len = u64::try_from(att.len()).unwrap_or(u64::MAX);
        let remaining_budget = max_expanded.saturating_sub(*cumulative_bytes);
        if att_len > cfg.max_pdf_bytes || att_len > remaining_budget {
            return Err(SdkError::resource_limit(format!(
                "PDF embedded file '{clean_name}' ({att_len} bytes) exceeds byte budget"
            )));
        }
        let projected = cumulative_bytes.saturating_add(att_len);
        check_expansion_ratio(
            projected,
            compressed_pdf_bytes,
            ctx.limits.max_expansion_ratio,
            ctx.limits.min_ratio_check_bytes,
        )?;

        let data = att.save_to_bytes().map_err(|err| {
            SdkError::io(format!(
                "failed to extract PDF embedded file '{clean_name}': {err}"
            ))
        })?;
        let actual_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        *cumulative_bytes = cumulative_bytes.saturating_add(actual_len);
        if *cumulative_bytes > max_expanded {
            return Err(SdkError::resource_limit(
                "PDF embedded files exceed AntiBombLimits::max_expanded_bytes",
            ));
        }
        check_expansion_ratio(
            *cumulative_bytes,
            compressed_pdf_bytes,
            ctx.limits.max_expansion_ratio,
            ctx.limits.min_ratio_check_bytes,
        )?;

        let mut child = sink.open_child_stream_v2(
            &clean_name,
            Some(actual_len),
            Some(LocatorSegment::ArchiveEntry { path: &clean_name }),
            None,
        )?;
        if let Err(err) = child.write(&data) {
            child.abort();
            return Err(err);
        }
        child.finish()?;
    }

    Ok(())
}

/// Resolves a `DocumentPage { page }` locator on a PDF, falling back to OCR when the page has no
/// extractable text.
pub fn resolve_pdf_locator<F>(
    pdf_bytes: &[u8],
    page_1_based: u32,
    cfg: &OcrConfig,
    pdfium: &Arc<Mutex<Pdfium>>,
    get_ocr: F,
) -> SdkResult<Option<ResolvedLocatorText>>
where
    F: Fn() -> SdkResult<Arc<OcrPipeline>>,
{
    if page_1_based == 0 {
        return Ok(None);
    }

    let pdfium_guard = pdfium
        .lock()
        .map_err(|_| SdkError::io("pdfium mutex poisoned"))?;
    let doc = match pdfium_guard.load_pdf_from_byte_slice(pdf_bytes, None) {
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
    let reveal_budget = cfg.max_pdf_bytes.max(MIN_REVEAL_TEXT_BUDGET_BYTES);
    let page_text = extract_page_text(&page, page_idx, reveal_budget, &|| false)?;
    if has_meaningful_text(&page_text) {
        return Ok(Some(ResolvedLocatorText {
            text: page_text,
            format: Some(String::from("pdf")),
            ..ResolvedLocatorText::default()
        }));
    }

    let probe = probe_page_for_images(&page, &|| false)?;
    if probe == ImageProbe::NotFound {
        return Ok(None);
    }

    let Some(ocr_text) = render_and_ocr_page(&page, cfg, &get_ocr, &|| false)? else {
        return Ok(None);
    };
    if !has_meaningful_text(&ocr_text) {
        return Ok(None);
    }
    Ok(Some(ResolvedLocatorText {
        text: ocr_text,
        format: Some(String::from("pdf")),
        ..ResolvedLocatorText::default()
    }))
}

/// Resolves an `/EmbeddedFiles` attachment by its sanitized/deduplicated path.
///
/// If the requested entry is not found, returns `Ok(())` without writing or finishing `out_child`.
pub fn resolve_pdf_archive_entry(
    pdf_bytes: &[u8],
    entry_path: &str,
    cfg: &OcrConfig,
    pdfium: &Arc<Mutex<Pdfium>>,
    mut out_child: ChildStream<'_>,
) -> SdkResult<()> {
    let pdfium_guard = pdfium
        .lock()
        .map_err(|_| SdkError::io("pdfium mutex poisoned"))?;
    let doc = match pdfium_guard.load_pdf_from_byte_slice(pdf_bytes, None) {
        Ok(doc) => doc,
        Err(err) if is_password_error(&err) => return Ok(()),
        Err(err) => {
            return Err(SdkError::io(format!(
                "failed to load PDF for archive entry resolve: {err}"
            )));
        }
    };

    let named = collect_attachment_names(&doc, &|| false)?;
    let Some((att_idx, _)) = named.into_iter().find(|(_, name)| name == entry_path) else {
        return Ok(());
    };

    let Ok(att) = doc.attachments().get(att_idx) else {
        return Ok(());
    };

    let limits = AntiBombLimits::default();
    let compressed_pdf_bytes = u64::try_from(pdf_bytes.len()).unwrap_or(u64::MAX);
    let att_len = u64::try_from(att.len()).unwrap_or(u64::MAX);
    if att_len > cfg.max_pdf_bytes {
        out_child.abort();
        return Err(SdkError::resource_limit(format!(
            "PDF embedded file '{entry_path}' ({att_len} bytes) exceeds max_pdf_bytes ({})",
            cfg.max_pdf_bytes
        )));
    }
    if let Err(err) = check_expansion_ratio(
        att_len,
        compressed_pdf_bytes,
        limits.max_expansion_ratio,
        limits.min_ratio_check_bytes,
    ) {
        out_child.abort();
        return Err(err);
    }

    let data = att.save_to_bytes().map_err(|err| {
        SdkError::io(format!(
            "failed to extract PDF embedded file '{entry_path}': {err}"
        ))
    })?;
    let actual_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if actual_len > cfg.max_pdf_bytes {
        out_child.abort();
        return Err(SdkError::resource_limit(format!(
            "PDF embedded file '{entry_path}' decompressed size ({actual_len} bytes) exceeds max_pdf_bytes ({})",
            cfg.max_pdf_bytes
        )));
    }
    if let Err(err) = check_expansion_ratio(
        actual_len,
        compressed_pdf_bytes,
        limits.max_expansion_ratio,
        limits.min_ratio_check_bytes,
    ) {
        out_child.abort();
        return Err(err);
    }
    if let Err(err) = out_child.write(&data) {
        out_child.abort();
        return Err(err);
    }
    out_child.finish()
}

fn is_password_error(err: &PdfiumError) -> bool {
    matches!(
        err,
        PdfiumError::PdfiumLibraryInternalError(PdfiumInternalError::PasswordError)
    )
}

fn load_page<'a>(doc: &PdfDocument<'a>, page_idx: usize) -> SdkResult<PdfPage<'a>> {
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
) -> SdkResult<String> {
    let text_page = page.text().map_err(|err| {
        SdkError::io(format!(
            "failed to extract PDF text page {}: {err}",
            page_idx + 1
        ))
    })?;
    let char_count = text_page.len();
    if char_count <= 0 {
        return Ok(String::new());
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

    let initial_cap = usize::try_from(
        char_count_u64
            .min(remaining_budget)
            .min(u64::try_from(MAX_INITIAL_TEXT_CAPACITY).unwrap_or(u64::MAX)),
    )
    .unwrap_or(0);
    let mut out = String::with_capacity(initial_cap);
    let mut pending_high_surrogate: Option<u16> = None;

    for (idx, ch) in text_page.chars().iter().enumerate() {
        if idx % TEXT_CANCEL_CHECK_INTERVAL == 0 && is_cancelled() {
            return Err(SdkError::cancelled("extraction cancelled"));
        }
        let code = ch.unicode_value();
        push_decoded_codepoint(&mut out, &mut pending_high_surrogate, code, || {
            ch.is_hyphen().unwrap_or(false)
        });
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

/// Returns `true` when `text` contains at least one non-whitespace, non-control, non-invisible char.
#[must_use]
pub fn has_meaningful_text(text: &str) -> bool {
    text.chars().any(is_meaningful_text_char)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImageProbe {
    NotFound,
    Found,
    LimitExceeded,
}

struct ObjectInspectBudget<'a> {
    remaining: usize,
    visited: usize,
    is_cancelled: &'a dyn Fn() -> bool,
}

impl ObjectInspectBudget<'_> {
    fn consume(&mut self) -> SdkResult<bool> {
        if self.visited % OBJECT_CANCEL_CHECK_INTERVAL == 0 && (self.is_cancelled)() {
            return Err(SdkError::cancelled("extraction cancelled"));
        }
        let Some(next) = self.remaining.checked_sub(1) else {
            return Ok(false);
        };
        self.remaining = next;
        self.visited = self.visited.saturating_add(1);
        Ok(true)
    }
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
