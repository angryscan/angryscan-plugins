//! Raster image and multi-page TIFF decoding with anti-bomb / anti-noise dimension checks.

use std::io::Cursor;
use std::sync::Arc;

use ads_plugin_sdk::{
    ExtractContext, ExtractOutcome, ExtractorSink, ExtractorSource, LocatorSegment, OffsetMap,
    ReadPlan, ResolvedLocatorText, SdkError, SdkResult,
};
use image::{DynamicImage, ImageFormat, ImageReader, Limits as ImageLimits, Rgb, RgbImage};
use tiff::decoder::{Decoder as TiffDecoder, DecodingResult, Limits as TiffLimits};
use tiff::{ColorType, TiffError, TiffFormatError};

use crate::config::OcrConfig;
use crate::ocr::OcrPipeline;
use crate::probe::OcrFormat;

const READ_CHUNK_SIZE: usize = 256 * 1024;
const TEXT_EMIT_CHUNK_BYTES: usize = 128 * 1024;

type ByteSliceTiffDecoder<'a> = TiffDecoder<Cursor<&'a [u8]>>;

/// Result of pre-allocation dimension checks against `min_image_dim` and `max_image_pixels`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DimCheck {
    /// Image is too small (icon/noise) or zero-sized and should be skipped without OCR.
    SkipSmall,
    /// Dimensions are within bounds and safe to decode.
    Ok,
}

/// Validates image dimensions BEFORE allocating pixel buffers.
pub fn check_image_dimensions(width: u32, height: u32, cfg: &OcrConfig) -> SdkResult<DimCheck> {
    if width == 0 || height == 0 || width < cfg.min_image_dim || height < cfg.min_image_dim {
        return Ok(DimCheck::SkipSmall);
    }
    let pixels = u64::from(width).saturating_mul(u64::from(height));
    if pixels > cfg.max_image_pixels {
        return Err(SdkError::resource_limit(format!(
            "image dimensions {width}x{height} ({pixels} pixels) exceed max_image_pixels ({})",
            cfg.max_image_pixels
        )));
    }
    Ok(DimCheck::Ok)
}

/// Computes the effective input byte limit bounded by both plugin config and `AntiBombLimits`.
#[must_use]
pub fn effective_byte_limit(config_max: u64, ctx: &ExtractContext<'_>) -> u64 {
    if ctx.limits.max_expanded_bytes == 0 {
        config_max
    } else {
        config_max.min(ctx.limits.max_expanded_bytes)
    }
}

/// Reads an `ExtractorSource` into memory up to `max_bytes`, polling `is_cancelled`.
pub fn read_source_bounded<F>(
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
            "input size ({total} bytes) exceeds limit ({max_bytes} bytes)"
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
            return Err(SdkError::cancelled("extraction cancelled"));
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
                "input stream exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }

    Ok(out)
}

/// Deterministically selects 0-based page indices for `ReadPlan::Full` or `ReadPlan::FastScan`.
#[must_use]
pub fn select_page_indices(total_pages: usize, read_plan: ReadPlan) -> Vec<usize> {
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

/// Emits page text in bounded UTF-8 chunks with identity offset maps.
pub fn emit_page_text_chunks(sink: &mut ExtractorSink<'_>, page_text: &str) -> SdkResult<()> {
    let mut byte_offset = 0usize;
    while byte_offset < page_text.len() {
        let mut end = (byte_offset + TEXT_EMIT_CHUNK_BYTES).min(page_text.len());
        while end < page_text.len() && !page_text.is_char_boundary(end) {
            end -= 1;
        }
        if end == byte_offset {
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

/// Extracts the 1-based `DocumentPage` number from a reveal locator path.
#[must_use]
pub fn extract_document_page_from_segments(segments: &[LocatorSegment<'_>]) -> Option<u32> {
    match segments {
        [LocatorSegment::DocumentPage { page }]
        | [
            LocatorSegment::DocumentPage { page },
            LocatorSegment::FileByteRange { .. },
        ] => Some(*page),
        _ => None,
    }
}

fn build_image_limits(max_pixels: u64) -> ImageLimits {
    let mut limits = ImageLimits::default();
    let max_dim = u32::try_from(max_pixels.min(u64::from(u32::MAX))).unwrap_or(u32::MAX);
    limits.max_image_width = Some(max_dim);
    limits.max_image_height = Some(max_dim);
    limits.max_alloc = Some(max_pixels.saturating_mul(16).max(16 * 1024 * 1024));
    limits
}

fn build_tiff_limits(max_pixels: u64) -> TiffLimits {
    let buf_limit =
        usize::try_from(max_pixels.saturating_mul(16).max(16 * 1024 * 1024)).unwrap_or(usize::MAX);
    let mut limits = TiffLimits::default();
    limits.decoding_buffer_size = buf_limit;
    limits.intermediate_buffer_size = buf_limit;
    limits.ifd_value_size = 16 * 1024 * 1024;
    limits
}

/// Composites a `DynamicImage` onto a white background when it contains an alpha channel.
#[must_use]
pub fn dynamic_image_to_rgb8_on_white(img: &DynamicImage) -> RgbImage {
    if !img.color().has_alpha() {
        return img.to_rgb8();
    }
    let rgba = img.to_rgba8();
    let (img_w, img_h) = rgba.dimensions();
    let mut out = RgbImage::new(img_w, img_h);
    for (x, y, px) in rgba.enumerate_pixels() {
        let alpha = px[3];
        out.put_pixel(
            x,
            y,
            Rgb([
                blend_on_white(px[0], alpha),
                blend_on_white(px[1], alpha),
                blend_on_white(px[2], alpha),
            ]),
        );
    }
    out
}

fn map_single_image_format(fmt: OcrFormat) -> Option<ImageFormat> {
    match fmt {
        OcrFormat::Png => Some(ImageFormat::Png),
        OcrFormat::Jpeg => Some(ImageFormat::Jpeg),
        OcrFormat::Bmp => Some(ImageFormat::Bmp),
        OcrFormat::Webp => Some(ImageFormat::WebP),
        OcrFormat::Tiff | OcrFormat::Pdf => None,
    }
}

fn map_image_error(context: &str, err: &image::ImageError) -> SdkError {
    if matches!(err, image::ImageError::Limits(_)) {
        SdkError::resource_limit(format!("{context}: {err}"))
    } else {
        SdkError::io(format!("{context}: {err}"))
    }
}

fn map_tiff_error(context: &str, err: &tiff::TiffError) -> SdkError {
    if matches!(err, tiff::TiffError::LimitsExceeded) {
        SdkError::resource_limit(format!("{context}: {err}"))
    } else {
        SdkError::io(format!("{context}: {err}"))
    }
}

/// Checks single-page raster dimensions BEFORE pixel allocation and decodes to `RgbImage`.
pub fn decode_single_raster_checked(
    bytes: &[u8],
    fmt: OcrFormat,
    cfg: &OcrConfig,
) -> SdkResult<Option<RgbImage>> {
    let img_fmt = map_single_image_format(fmt).ok_or_else(|| {
        SdkError::invalid_argument(format!("unsupported single-page raster format: {fmt:?}"))
    })?;

    let mut dim_reader = ImageReader::with_format(Cursor::new(bytes), img_fmt);
    dim_reader.limits(build_image_limits(cfg.max_image_pixels));
    let (width, height) = dim_reader.into_dimensions().map_err(|err| {
        map_image_error(
            &format!("failed to read {} image dimensions", fmt.as_str()),
            &err,
        )
    })?;

    if check_image_dimensions(width, height, cfg)? == DimCheck::SkipSmall {
        return Ok(None);
    }

    let mut decode_reader = ImageReader::with_format(Cursor::new(bytes), img_fmt);
    decode_reader.limits(build_image_limits(cfg.max_image_pixels));
    let dynamic = decode_reader.decode().map_err(|err| {
        map_image_error(&format!("failed to decode {} image", fmt.as_str()), &err)
    })?;

    Ok(Some(dynamic_image_to_rgb8_on_white(&dynamic)))
}

fn open_tiff_and_count_pages(
    bytes: &[u8],
    max_pages: usize,
    limits: TiffLimits,
) -> SdkResult<(ByteSliceTiffDecoder<'_>, usize, bool)> {
    let mut decoder = TiffDecoder::new(Cursor::new(bytes))
        .map_err(|err| map_tiff_error("failed to open TIFF decoder", &err))?
        .with_limits(limits);

    let mut count = 1usize;
    while count < max_pages && decoder.more_images() {
        decoder
            .next_image()
            .map_err(|err| map_tiff_error("failed to advance TIFF IFD", &err))?;
        count += 1;
    }
    let truncated = decoder.more_images();
    Ok((decoder, count, truncated))
}

#[allow(clippy::cast_possible_truncation)]
fn u16_to_u8(v: u16) -> u8 {
    (v >> 8) as u8
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn f32_to_u8(v: f32) -> u8 {
    (v.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// Composites a single color channel `c` with alpha `a` onto a white (`255`) background.
#[must_use]
pub(crate) fn blend_on_white(c: u8, a: u8) -> u8 {
    let a16 = u16::from(a);
    let inv = 255 - a16;
    #[allow(clippy::cast_possible_truncation)]
    let out = ((u16::from(c) * a16 + 255 * inv + 127) / 255) as u8;
    out
}

fn cmyk_to_rgb(cyan: u8, magenta: u8, yellow: u8, key: u8) -> [u8; 3] {
    let inv_key = 255 - u16::from(key);
    #[allow(clippy::cast_possible_truncation)]
    let red = (((255 - u16::from(cyan)) * inv_key + 127) / 255) as u8;
    #[allow(clippy::cast_possible_truncation)]
    let green = (((255 - u16::from(magenta)) * inv_key + 127) / 255) as u8;
    #[allow(clippy::cast_possible_truncation)]
    let blue = (((255 - u16::from(yellow)) * inv_key + 127) / 255) as u8;
    [red, green, blue]
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn ycbcr_to_rgb(luma: u8, cb: u8, cr: u8) -> [u8; 3] {
    let y_f = f32::from(luma);
    let chroma_b = f32::from(cb) - 128.0;
    let chroma_r = f32::from(cr) - 128.0;
    let red = (y_f + 1.402 * chroma_r).clamp(0.0, 255.0).round() as u8;
    let green = (y_f - 0.344_136 * chroma_b - 0.714_136 * chroma_r)
        .clamp(0.0, 255.0)
        .round() as u8;
    let blue = (y_f + 1.772 * chroma_b).clamp(0.0, 255.0).round() as u8;
    [red, green, blue]
}

fn is_supported_standard_depth(bits: u8) -> bool {
    matches!(bits, 8 | 16 | 32)
}

fn decode_tiff_gray1_to_rgb8(
    samples: &[u8],
    w_usize: usize,
    h_usize: usize,
    dst: &mut [u8],
) -> SdkResult<()> {
    // `tiff 0.10` always returns 1-bit grayscale scanlines as packed MSB-first bytes
    // (`width.div_ceil(8)` bytes per row).
    let row_bytes = w_usize.div_ceil(8);
    let expected = row_bytes
        .checked_mul(h_usize)
        .ok_or_else(|| SdkError::resource_limit("TIFF row stride overflow"))?;
    if samples.len() < expected {
        return Err(SdkError::io("truncated 1-bit grayscale TIFF buffer"));
    }
    for row in 0..h_usize {
        let row_off = row * row_bytes;
        for col in 0..w_usize {
            let byte = samples[row_off + col / 8];
            let bit = (byte >> (7 - (col % 8))) & 1;
            let g = bit * 255;
            let px_off = (row * w_usize + col) * 3;
            dst[px_off] = g;
            dst[px_off + 1] = g;
            dst[px_off + 2] = g;
        }
    }
    Ok(())
}

/// Converts decoded 8-bit normalized TIFF samples into an `RgbImage`.
pub(crate) fn tiff_samples_to_rgb8(
    samples: &[u8],
    colortype: ColorType,
    width: u32,
    height: u32,
) -> SdkResult<RgbImage> {
    let w_usize =
        usize::try_from(width).map_err(|_| SdkError::resource_limit("TIFF width overflow"))?;
    let h_usize =
        usize::try_from(height).map_err(|_| SdkError::resource_limit("TIFF height overflow"))?;
    let pixel_count = w_usize
        .checked_mul(h_usize)
        .ok_or_else(|| SdkError::resource_limit("TIFF image dimensions overflow"))?;
    let mut out = RgbImage::new(width, height);
    let dst = out.as_mut();

    match colortype {
        ColorType::Gray(1) => {
            decode_tiff_gray1_to_rgb8(samples, w_usize, h_usize, dst)?;
        }
        ColorType::Gray(bits) if is_supported_standard_depth(bits) => {
            if samples.len() < pixel_count {
                return Err(SdkError::io("truncated grayscale TIFF buffer"));
            }
            for (i, &g) in samples[..pixel_count].iter().enumerate() {
                dst[i * 3] = g;
                dst[i * 3 + 1] = g;
                dst[i * 3 + 2] = g;
            }
        }
        ColorType::GrayA(bits) if is_supported_standard_depth(bits) => {
            if samples.len() < pixel_count * 2 {
                return Err(SdkError::io("truncated gray-alpha TIFF buffer"));
            }
            for i in 0..pixel_count {
                let v = blend_on_white(samples[i * 2], samples[i * 2 + 1]);
                dst[i * 3] = v;
                dst[i * 3 + 1] = v;
                dst[i * 3 + 2] = v;
            }
        }
        ColorType::RGB(bits) if is_supported_standard_depth(bits) => {
            if samples.len() < pixel_count * 3 {
                return Err(SdkError::io("truncated RGB TIFF buffer"));
            }
            dst.copy_from_slice(&samples[..pixel_count * 3]);
        }
        ColorType::YCbCr(bits) if is_supported_standard_depth(bits) => {
            if samples.len() < pixel_count * 3 {
                return Err(SdkError::io("truncated YCbCr TIFF buffer"));
            }
            for i in 0..pixel_count {
                let rgb = ycbcr_to_rgb(samples[i * 3], samples[i * 3 + 1], samples[i * 3 + 2]);
                dst[i * 3..i * 3 + 3].copy_from_slice(&rgb);
            }
        }
        ColorType::RGBA(bits) if is_supported_standard_depth(bits) => {
            if samples.len() < pixel_count * 4 {
                return Err(SdkError::io("truncated RGBA TIFF buffer"));
            }
            for i in 0..pixel_count {
                let a = samples[i * 4 + 3];
                dst[i * 3] = blend_on_white(samples[i * 4], a);
                dst[i * 3 + 1] = blend_on_white(samples[i * 4 + 1], a);
                dst[i * 3 + 2] = blend_on_white(samples[i * 4 + 2], a);
            }
        }
        ColorType::CMYK(bits) if is_supported_standard_depth(bits) => {
            if samples.len() < pixel_count * 4 {
                return Err(SdkError::io("truncated CMYK TIFF buffer"));
            }
            for i in 0..pixel_count {
                let rgb = cmyk_to_rgb(
                    samples[i * 4],
                    samples[i * 4 + 1],
                    samples[i * 4 + 2],
                    samples[i * 4 + 3],
                );
                dst[i * 3..i * 3 + 3].copy_from_slice(&rgb);
            }
        }
        other => {
            return Err(SdkError::io(format!(
                "unsupported TIFF color type or bit depth: {other:?}"
            )));
        }
    }

    Ok(out)
}

fn decode_current_tiff_page_checked(
    decoder: &mut TiffDecoder<Cursor<&[u8]>>,
    page_idx: usize,
    cfg: &OcrConfig,
) -> SdkResult<Option<RgbImage>> {
    let (width, height) = decoder
        .dimensions()
        .map_err(|err| map_tiff_error("failed to read TIFF page dimensions", &err))?;

    if check_image_dimensions(width, height, cfg)? == DimCheck::SkipSmall {
        return Ok(None);
    }

    let colortype = decoder
        .colortype()
        .map_err(|err| map_tiff_error("failed to read TIFF color type", &err))?;

    let image_result = decoder.read_image().map_err(|err| {
        map_tiff_error(
            &format!("failed to decode TIFF page {}", page_idx + 1),
            &err,
        )
    })?;

    let u8_samples: Vec<u8> = match image_result {
        DecodingResult::U8(v) => v,
        DecodingResult::U16(v) => v.into_iter().map(u16_to_u8).collect(),
        DecodingResult::F32(v) => v.into_iter().map(f32_to_u8).collect(),
        other => {
            return Err(SdkError::io(format!(
                "unsupported TIFF sample format on page {}: {other:?}",
                page_idx + 1
            )));
        }
    };

    let rgb = tiff_samples_to_rgb8(&u8_samples, colortype, width, height)?;
    Ok(Some(rgb))
}

/// Seeks directly to 0-based `page_idx` in a TIFF byte buffer via `Decoder::seek_to_image`,
/// enforces `cfg.max_pages` and pre-allocation anti-bomb dimension limits, and decodes the page.
///
/// Returns `Ok(None)` when `page_idx >= cfg.max_pages`, when `page_idx` is out of bounds for the
/// TIFF IFD chain (`ImageFileDirectoryNotFound`), or when the page is skipped by `min_image_dim`.
pub fn decode_tiff_page_at(
    bytes: &[u8],
    page_idx: usize,
    cfg: &OcrConfig,
) -> SdkResult<Option<RgbImage>> {
    if page_idx >= cfg.max_pages {
        return Ok(None);
    }
    let limits = build_tiff_limits(cfg.max_image_pixels);
    let mut decoder = TiffDecoder::new(Cursor::new(bytes))
        .map_err(|err| map_tiff_error("failed to open TIFF for reveal", &err))?
        .with_limits(limits);

    match decoder.seek_to_image(page_idx) {
        Ok(()) => decode_current_tiff_page_checked(&mut decoder, page_idx, cfg),
        Err(TiffError::FormatError(TiffFormatError::ImageFileDirectoryNotFound)) => Ok(None),
        Err(err) => Err(map_tiff_error(
            &format!("failed to seek to TIFF page {}", page_idx + 1),
            &err,
        )),
    }
}

pub(crate) fn decode_tiff_page_checked(
    decoder: &mut TiffDecoder<Cursor<&[u8]>>,
    page_idx: usize,
    cfg: &OcrConfig,
) -> SdkResult<Option<RgbImage>> {
    decoder.seek_to_image(page_idx).map_err(|err| {
        map_tiff_error(
            &format!("failed to seek to TIFF page {}", page_idx + 1),
            &err,
        )
    })?;

    decode_current_tiff_page_checked(decoder, page_idx, cfg)
}

/// Extracts text from a single-page raster image or multi-page TIFF using the lazy OCR pipeline.
pub fn extract_raster_stream<F>(
    bytes: &[u8],
    fmt: OcrFormat,
    cfg: &OcrConfig,
    ctx: &ExtractContext<'_>,
    sink: &mut ExtractorSink<'_>,
    get_ocr: F,
) -> SdkResult<ExtractOutcome>
where
    F: Fn() -> SdkResult<Arc<OcrPipeline>>,
{
    let max_expanded = if ctx.limits.max_expanded_bytes == 0 {
        u64::MAX
    } else {
        ctx.limits.max_expanded_bytes
    };

    if fmt == OcrFormat::Tiff {
        return extract_tiff_stream(bytes, cfg, ctx, sink, max_expanded, get_ocr);
    }

    if sink.is_cancelled() {
        return Err(SdkError::cancelled("extraction cancelled"));
    }

    let Some(rgb) = decode_single_raster_checked(bytes, fmt, cfg)? else {
        // Skipped due to `min_image_dim` without initializing ONNX Runtime.
        sink.emit_progress(0, Some("pages"), 1, Some(1))?;
        return Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: Some(fmt.as_str().to_owned()),
        });
    };

    let pipeline = get_ocr()?;
    let text = pipeline.recognize_rgb(&rgb, &|| sink.is_cancelled())?;
    let text_bytes = u64::try_from(text.len()).unwrap_or(u64::MAX);
    if text_bytes > max_expanded {
        return Err(SdkError::resource_limit(
            "OCR text exceeds AntiBombLimits::max_expanded_bytes",
        ));
    }

    let emitted_any = !text.is_empty();
    if emitted_any {
        sink.push_locator_v2(LocatorSegment::DocumentPage { page: 1 })?;
        let emit_res = emit_page_text_chunks(sink, &text);
        sink.pop_locator();
        emit_res?;
    }
    sink.emit_progress(text_bytes, Some("pages"), 1, Some(1))?;

    Ok(ExtractOutcome::Completed {
        estimated: false,
        encoding: if emitted_any {
            Some(String::from("utf-8"))
        } else {
            None
        },
        detected_format: Some(fmt.as_str().to_owned()),
    })
}

fn extract_tiff_stream<F>(
    bytes: &[u8],
    cfg: &OcrConfig,
    ctx: &ExtractContext<'_>,
    sink: &mut ExtractorSink<'_>,
    max_expanded: u64,
    get_ocr: F,
) -> SdkResult<ExtractOutcome>
where
    F: Fn() -> SdkResult<Arc<OcrPipeline>>,
{
    let limits = build_tiff_limits(cfg.max_image_pixels);
    let (mut decoder, capped_pages, truncated_by_max_pages) =
        open_tiff_and_count_pages(bytes, cfg.max_pages, limits)?;
    let selected_indices = select_page_indices(capped_pages, ctx.read_plan);
    let estimated = truncated_by_max_pages || selected_indices.len() < capped_pages;
    let total_pages_u64 = u64::try_from(capped_pages).unwrap_or(u64::MAX);

    let mut cumulative_text_bytes = 0u64;
    let mut emitted_any_text = false;

    for (step, &page_idx) in selected_indices.iter().enumerate() {
        if sink.is_cancelled() {
            return Err(SdkError::cancelled("extraction cancelled"));
        }

        let done = u64::try_from(step + 1).unwrap_or(u64::MAX);
        let Some(rgb) = decode_tiff_page_checked(&mut decoder, page_idx, cfg)? else {
            sink.emit_progress(0, Some("pages"), done, Some(total_pages_u64))?;
            continue;
        };

        let pipeline = get_ocr()?;
        let page_text = pipeline.recognize_rgb(&rgb, &|| sink.is_cancelled())?;
        let page_bytes = u64::try_from(page_text.len()).unwrap_or(u64::MAX);

        if page_text.is_empty() {
            sink.emit_progress(0, Some("pages"), done, Some(total_pages_u64))?;
        } else {
            cumulative_text_bytes = cumulative_text_bytes.saturating_add(page_bytes);
            if cumulative_text_bytes > max_expanded {
                return Err(SdkError::resource_limit(
                    "OCR TIFF text exceeds AntiBombLimits::max_expanded_bytes",
                ));
            }
            let page_num_1_based = u32::try_from(page_idx + 1)
                .map_err(|_| SdkError::invalid_argument("TIFF page number exceeds u32::MAX"))?;
            sink.push_locator_v2(LocatorSegment::DocumentPage {
                page: page_num_1_based,
            })?;
            let emit_res = emit_page_text_chunks(sink, &page_text);
            sink.pop_locator();
            emit_res?;
            emitted_any_text = true;
            sink.emit_progress(page_bytes, Some("pages"), done, Some(total_pages_u64))?;
        }
    }

    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: if emitted_any_text {
            Some(String::from("utf-8"))
        } else {
            None
        },
        detected_format: Some(String::from("tiff")),
    })
}

/// Resolves a `DocumentPage { page }` locator on a single-page raster or multi-page TIFF.
pub fn resolve_raster_locator<F>(
    bytes: &[u8],
    fmt: OcrFormat,
    page_1_based: u32,
    cfg: &OcrConfig,
    get_ocr: F,
) -> SdkResult<Option<ResolvedLocatorText>>
where
    F: Fn() -> SdkResult<Arc<OcrPipeline>>,
{
    if page_1_based == 0 {
        return Ok(None);
    }

    let rgb_opt = if fmt == OcrFormat::Tiff {
        let page_idx = usize::try_from(page_1_based - 1).unwrap_or(usize::MAX);
        decode_tiff_page_at(bytes, page_idx, cfg)?
    } else {
        if page_1_based != 1 {
            return Ok(None);
        }
        decode_single_raster_checked(bytes, fmt, cfg)?
    };

    let Some(rgb) = rgb_opt else {
        return Ok(None);
    };

    let pipeline = get_ocr()?;
    let text = pipeline.recognize_rgb(&rgb, &|| false)?;
    if text.is_empty() {
        return Ok(None);
    }

    Ok(Some(ResolvedLocatorText {
        text,
        format: Some(fmt.as_str().to_owned()),
        ..ResolvedLocatorText::default()
    }))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use ads_plugin_sdk::ADS_ERR_RESOURCE_LIMIT;
    use image::{Rgb, RgbImage};
    use tiff::decoder::Decoder as TiffDecoder;
    use tiff::encoder::TiffEncoder;
    use tiff::encoder::colortype::RGB8;

    use super::{decode_tiff_page_at, decode_tiff_page_checked, resolve_raster_locator};
    use crate::config::OcrConfig;
    use crate::probe::OcrFormat;

    #[allow(clippy::cast_possible_truncation)]
    fn build_distinct_multipage_tiff(
        page_count: usize,
        width: u32,
        height: u32,
    ) -> (Vec<u8>, Vec<RgbImage>) {
        let mut expected_pages = Vec::with_capacity(page_count);
        let mut buf = Cursor::new(Vec::new());
        {
            let mut encoder = TiffEncoder::new(&mut buf).expect("create TIFF encoder");
            for idx in 0..page_count {
                let mut img = RgbImage::new(width, height);
                for (x, y, px) in img.enumerate_pixels_mut() {
                    let r = ((idx * 37 + x as usize) & 0xFF) as u8;
                    let g = ((idx * 53 + y as usize) & 0xFF) as u8;
                    let b = ((240usize.wrapping_sub(idx * 29)) & 0xFF) as u8;
                    *px = Rgb([r, g, b]);
                }
                let mut img_enc = encoder
                    .new_image::<RGB8>(width, height)
                    .expect("new TIFF image IFD");
                img_enc.rows_per_strip(8).expect("set rows_per_strip");
                img_enc
                    .write_data(img.as_raw())
                    .expect("write TIFF page data");
                expected_pages.push(img);
            }
        }
        (buf.into_inner(), expected_pages)
    }

    fn append_gray8_ifd(
        buf: &mut Vec<u8>,
        width: u32,
        height: u32,
        strip_offset: u32,
        strip_len: u32,
        next_ifd_offset: u32,
    ) {
        let entries: [(u16, u16, u32, u32); 7] = [
            (256, 4, 1, width),
            (257, 4, 1, height),
            (258, 3, 1, 8),
            (259, 3, 1, 1),
            (262, 3, 1, 1),
            (273, 4, 1, strip_offset),
            (279, 4, 1, strip_len),
        ];
        #[allow(clippy::cast_possible_truncation)]
        let entry_count = entries.len() as u16;
        buf.extend_from_slice(&entry_count.to_le_bytes());
        for (tag, typ, count, val) in entries {
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&typ.to_le_bytes());
            buf.extend_from_slice(&count.to_le_bytes());
            buf.extend_from_slice(&val.to_le_bytes());
        }
        buf.extend_from_slice(&next_ifd_offset.to_le_bytes());
    }

    /// Builds a 3-page little-endian TIFF:
    /// - page 0: valid 64x64 grayscale
    /// - page 1: small 16x16 grayscale (`< min_image_dim = 64`)
    /// - page 2: forged 20000x20000 decompression bomb (`> max_image_pixels`)
    fn build_three_page_mixed_bomb_tiff() -> Vec<u8> {
        // Each 7-entry IFD is 2 + 7*12 + 4 = 90 bytes:
        // Header: 0..8 -> IFD0 at 8..98 -> IFD1 at 98..188 -> IFD2 at 188..278 -> pixel strips at 300..
        let mut out = Vec::new();
        out.extend_from_slice(b"II");
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());

        let p0_off = 300u32;
        let p0_len = 64u32 * 64u32;
        let p1_off = p0_off + p0_len;
        let p1_len = 16u32 * 16u32;
        let p2_off = p1_off + p1_len;

        append_gray8_ifd(&mut out, 64, 64, p0_off, p0_len, 98);
        assert_eq!(out.len(), 98);
        append_gray8_ifd(&mut out, 16, 16, p1_off, p1_len, 188);
        assert_eq!(out.len(), 188);
        append_gray8_ifd(&mut out, 20_000, 20_000, p2_off, 1, 0);
        assert_eq!(out.len(), 278);

        out.resize(p0_off as usize, 0);
        out.extend(std::iter::repeat_n(180u8, p0_len as usize));
        out.extend(std::iter::repeat_n(90u8, p1_len as usize));
        out.push(0);
        out
    }

    #[test]
    fn decode_tiff_page_at_seeks_page_0_middle_last_and_handles_out_of_bounds() {
        let (tiff_bytes, expected) = build_distinct_multipage_tiff(7, 64, 64);
        let cfg = OcrConfig::default();

        // Page 0 (first), page 3 (middle), page 6 (last)
        for target_idx in [0usize, 3, 6] {
            let decoded = decode_tiff_page_at(&tiff_bytes, target_idx, &cfg)
                .unwrap_or_else(|err| panic!("decode page {target_idx} failed: {err}"))
                .unwrap_or_else(|| panic!("page {target_idx} must not be skipped"));
            assert_eq!(
                decoded.as_raw(),
                expected[target_idx].as_raw(),
                "exact pixel mismatch on seeked TIFF page {target_idx}"
            );
        }

        // Backward & non-monotonic seeks on a single TiffDecoder (`6 -> 3 -> 0`) + OOB error check
        let mut decoder =
            TiffDecoder::new(Cursor::new(tiff_bytes.as_slice())).expect("open multipage TIFF");
        for &idx in &[6usize, 3, 0] {
            let img = decode_tiff_page_checked(&mut decoder, idx, &cfg)
                .expect("seek valid page")
                .expect("64x64 >= min_image_dim");
            assert_eq!(img.as_raw(), expected[idx].as_raw());
        }
        assert!(
            decode_tiff_page_checked(&mut decoder, 7, &cfg).is_err(),
            "decode_tiff_page_checked must return Err when page_idx == total_pages"
        );

        // Out-of-bounds `page_idx >= total_pages` (7 and 99, both < cfg.max_pages = 500) -> Ok(None)
        assert_eq!(decode_tiff_page_at(&tiff_bytes, 7, &cfg).unwrap(), None);
        assert_eq!(decode_tiff_page_at(&tiff_bytes, 99, &cfg).unwrap(), None);

        // `resolve_raster_locator` 1-based out-of-bounds (page 8 on 7-page TIFF) -> Ok(None) without loading OCR
        let oob_reveal = resolve_raster_locator(&tiff_bytes, OcrFormat::Tiff, 8, &cfg, || {
            panic!("OCR must not initialize when seeking past TIFF total_pages")
        })
        .expect("out-of-bounds reveal must return Ok(None)");
        assert!(oob_reveal.is_none());
    }

    #[test]
    fn decode_tiff_page_at_enforces_min_dim_and_anti_bomb_on_seeked_nonzero_pages() {
        let tiff_bytes = build_three_page_mixed_bomb_tiff();
        let cfg = OcrConfig::default();

        // Page 0 (64x64) -> decoded cleanly
        let p0 = decode_tiff_page_at(&tiff_bytes, 0, &cfg)
            .expect("page 0 valid")
            .expect("page 0 should decode");
        assert_eq!(p0.dimensions(), (64, 64));
        assert_eq!(*p0.get_pixel(0, 0), Rgb([180, 180, 180]));

        // Page 1 (16x16 < min_image_dim=64) -> skipped (`Ok(None)`)
        assert_eq!(decode_tiff_page_at(&tiff_bytes, 1, &cfg).unwrap(), None);
        let skip_reveal = resolve_raster_locator(&tiff_bytes, OcrFormat::Tiff, 2, &cfg, || {
            panic!("OCR must not initialize for small seeked page")
        })
        .expect("small seeked page should return Ok(None)");
        assert!(skip_reveal.is_none());

        // Page 2 (20000x20000 > max_image_pixels) -> rejected before pixel allocation!
        let err = decode_tiff_page_at(&tiff_bytes, 2, &cfg)
            .expect_err("forged bomb on seeked page 2 must fail");
        assert_eq!(err.status(), ADS_ERR_RESOURCE_LIMIT);

        let rev_err = resolve_raster_locator(&tiff_bytes, OcrFormat::Tiff, 3, &cfg, || {
            panic!("OCR must not initialize for bomb page")
        })
        .expect_err("reveal on seeked bomb page 3 (1-based) must propagate resource limit error");
        assert_eq!(rev_err.status(), ADS_ERR_RESOURCE_LIMIT);
    }
}
