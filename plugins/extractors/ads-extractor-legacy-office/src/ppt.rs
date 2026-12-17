//! Bounded `PowerPoint` 97-2003 (`.ppt`) binary record text extractor.

use std::io::Cursor;

use ads_plugin_sdk::{SdkError, SdkResult};
use cfb::CompoundFile;
use encoding_rs::{UTF_16LE, WINDOWS_1252};

use crate::doc::read_stream_bounded;

const RECORD_HEADER_LEN: usize = 8;
const CONTAINER_VERSION: u16 = 0x000F;
const RT_SLIDE: u16 = 0x03EE;
const RT_TEXT_CHARS_ATOM: u16 = 0x0FA0;
const RT_TEXT_BYTES_ATOM: u16 = 0x0FA8;
const MAX_RECORDS: usize = 200_000;

/// Extracts 1-based slide text pages from a `PowerPoint` `.ppt` CFBF container.
pub fn extract_ppt_slides(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_depth: usize,
    max_expanded_bytes: u64,
) -> SdkResult<Vec<String>> {
    let stream = read_stream_bounded(comp, "/PowerPoint Document", max_expanded_bytes)?;
    let mut slides: Vec<String> = Vec::new();
    let mut current_slide: Option<usize> = None;
    let mut record_count = 0usize;
    let mut total_text_bytes = 0u64;

    walk_records(
        &stream,
        0,
        max_depth,
        max_expanded_bytes,
        &mut record_count,
        &mut total_text_bytes,
        &mut current_slide,
        &mut slides,
    )?;

    Ok(slides)
}

#[allow(clippy::too_many_arguments)]
fn walk_records(
    data: &[u8],
    depth: usize,
    max_depth: usize,
    max_expanded_bytes: u64,
    record_count: &mut usize,
    total_text_bytes: &mut u64,
    current_slide: &mut Option<usize>,
    slides: &mut Vec<String>,
) -> SdkResult<()> {
    if depth > max_depth {
        return Err(SdkError::resource_limit(
            "PPT binary record nesting exceeds max_nesting_depth",
        ));
    }

    let mut pos = 0usize;
    while pos + RECORD_HEADER_LEN <= data.len() {
        *record_count += 1;
        if *record_count > MAX_RECORDS {
            return Err(SdkError::resource_limit(
                "PPT binary record count exceeds safety limit",
            ));
        }

        let ver_and_inst = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let rec_type = u16::from_le_bytes([data[pos + 2], data[pos + 3]]);
        let rec_len = usize::try_from(u32::from_le_bytes([
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]))
        .unwrap_or(usize::MAX);
        pos += RECORD_HEADER_LEN;

        let Some(end) = pos.checked_add(rec_len) else {
            break;
        };
        if end > data.len() {
            break;
        }
        let payload = &data[pos..end];
        pos = end;

        let version = ver_and_inst & 0x000F;
        if version == CONTAINER_VERSION {
            let prev_slide = *current_slide;
            if rec_type == RT_SLIDE {
                let idx = slides.len();
                slides.push(String::new());
                *current_slide = Some(idx);
            }
            walk_records(
                payload,
                depth + 1,
                max_depth,
                max_expanded_bytes,
                record_count,
                total_text_bytes,
                current_slide,
                slides,
            )?;
            if rec_type == RT_SLIDE {
                *current_slide = prev_slide;
            }
        } else if rec_type == RT_TEXT_CHARS_ATOM || rec_type == RT_TEXT_BYTES_ATOM {
            let text = if rec_type == RT_TEXT_CHARS_ATOM {
                let even_len = payload.len() & !1;
                let (cow, _, _) = UTF_16LE.decode(&payload[..even_len]);
                cow.replace('\r', "\n")
            } else {
                let (cow, _, _) = WINDOWS_1252.decode(payload);
                cow.replace('\r', "\n")
            };
            if text.is_empty() {
                continue;
            }
            *total_text_bytes =
                total_text_bytes.saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX));
            if *total_text_bytes > max_expanded_bytes {
                return Err(SdkError::resource_limit(
                    "extracted .ppt text exceeds AntiBombLimits::max_expanded_bytes",
                ));
            }
            let slide_idx = if let Some(idx) = *current_slide {
                idx
            } else {
                if slides.is_empty() {
                    slides.push(String::new());
                }
                0
            };
            if !slides[slide_idx].is_empty() {
                slides[slide_idx].push('\n');
            }
            slides[slide_idx].push_str(&text);
        }
    }

    Ok(())
}
