//! Pure-Rust legacy Excel (`.xls`) extractor powered by `calamine::Xls`.

use std::io::Cursor;

use ads_plugin_sdk::{
    ExtractorSink, LocatorSegment, RecordFieldV2, ResolvedLocatorText, SdkError, SdkResult,
};
use calamine::{Data, Reader, Xls};

/// Extracts all sheets from a `.xls` workbook, emitting 1 logical row = 1 `RecordBatch`
/// with 1-based `SpreadsheetCell { sheet, row, col }` locators.
pub fn extract_xls(
    bytes: &[u8],
    max_expanded_bytes: u64,
    sink: &mut ExtractorSink<'_>,
) -> SdkResult<bool> {
    let mut workbook = Xls::new(Cursor::new(bytes))
        .map_err(|err| SdkError::io(format!("failed to open .xls workbook: {err}")))?;
    let sheet_names = workbook.sheet_names();
    let total_sheets = u64::try_from(sheet_names.len()).unwrap_or(u64::MAX);
    sink.emit_progress(0, Some("sheets"), 0, Some(total_sheets))?;

    let mut cumulative_bytes = 0u64;
    let mut emitted_any = false;

    for (sheet_idx, sheet_name) in sheet_names.iter().enumerate() {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let Ok(range) = workbook.worksheet_range(sheet_name) else {
            continue;
        };
        let (start_row, start_col) = range.start().unwrap_or((0, 0));
        let mut sheet_bytes = 0u64;

        for (rel_row, row_cells) in range.rows().enumerate() {
            if sink.is_cancelled() {
                return Err(SdkError::io("extraction cancelled"));
            }
            let row_1_based = u32::try_from(usize::try_from(start_row).unwrap_or(0) + rel_row + 1)
                .map_err(|_| SdkError::invalid_argument("XLS row index exceeds u32::MAX"))?;

            let mut owned_cells: Vec<(u32, String, String)> = Vec::new();
            let mut row_bytes = 0u64;
            for (rel_col, cell) in row_cells.iter().enumerate() {
                let Some(text) = format_xls_cell(cell) else {
                    continue;
                };
                let col_1_based = u32::try_from(
                    usize::try_from(start_col).unwrap_or(0) + rel_col + 1,
                )
                .map_err(|_| SdkError::invalid_argument("XLS col index exceeds u32::MAX"))?;
                let col_name = col_index_to_letters(col_1_based);
                row_bytes = row_bytes.saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX));
                owned_cells.push((col_1_based, col_name, text));
            }

            if !owned_cells.is_empty() {
                cumulative_bytes = cumulative_bytes.saturating_add(row_bytes);
                if cumulative_bytes > max_expanded_bytes {
                    return Err(SdkError::resource_limit(
                        "extracted .xls text exceeds AntiBombLimits::max_expanded_bytes",
                    ));
                }

                let segs: Vec<LocatorSegment<'_>> = owned_cells
                    .iter()
                    .map(|(col_1_based, _, _)| LocatorSegment::SpreadsheetCell {
                        sheet: sheet_name.as_str(),
                        row: row_1_based,
                        col: *col_1_based,
                    })
                    .collect();
                let fields: Vec<RecordFieldV2<'_>> = owned_cells
                    .iter()
                    .enumerate()
                    .map(|(idx, (_, col_name, text))| RecordFieldV2 {
                        name: col_name.as_str(),
                        value: text.as_str(),
                        locator_segments: &segs[idx..=idx],
                        offset_map: None,
                    })
                    .collect();
                sink.emit_record_batch_v2(&fields)?;
                emitted_any = true;
                sheet_bytes = sheet_bytes.saturating_add(row_bytes);
            }
        }

        let done = u64::try_from(sheet_idx + 1).unwrap_or(u64::MAX);
        sink.emit_progress(sheet_bytes, Some("sheets"), done, Some(total_sheets))?;
    }

    Ok(emitted_any)
}

/// Resolves a single 1-based `SpreadsheetCell { sheet, row, col }` from a `.xls` workbook.
pub fn resolve_xls_cell(
    bytes: &[u8],
    sheet: &str,
    row_1_based: u32,
    col_1_based: u32,
) -> SdkResult<Option<ResolvedLocatorText>> {
    if row_1_based == 0 || col_1_based == 0 {
        return Ok(None);
    }
    let mut workbook = Xls::new(Cursor::new(bytes))
        .map_err(|err| SdkError::io(format!("failed to open .xls for reveal: {err}")))?;
    let Ok(range) = workbook.worksheet_range(sheet) else {
        return Ok(None);
    };
    let target_r = usize::try_from(row_1_based - 1).unwrap_or(usize::MAX);
    let target_c = usize::try_from(col_1_based - 1).unwrap_or(usize::MAX);
    let Some(cell) = range.get_value((
        u32::try_from(target_r).unwrap_or(u32::MAX),
        u32::try_from(target_c).unwrap_or(u32::MAX),
    )) else {
        return Ok(None);
    };
    let Some(text) = format_xls_cell(cell) else {
        return Ok(None);
    };
    Ok(Some(ResolvedLocatorText {
        text,
        format: Some(String::from("xls")),
        schema: None,
        table: Some(sheet.to_owned()),
        row_locator: Some(row_1_based.to_string()),
        column_name: Some(col_index_to_letters(col_1_based)),
        header_line: None,
    }))
}

fn format_xls_cell(cell: &Data) -> Option<String> {
    let s = match cell {
        Data::Empty => return None,
        Data::String(v) => v.clone(),
        Data::Int(i) => i.to_string(),
        Data::Float(f) => f.to_string(),
        Data::Bool(b) => b.to_string(),
        Data::DateTime(dt) => dt.to_string(),
        Data::DateTimeIso(s) | Data::DurationIso(s) => s.clone(),
        Data::Error(e) => format!("{e:?}"),
    };
    if s.is_empty() { None } else { Some(s) }
}

fn col_index_to_letters(mut col_1_based: u32) -> String {
    let mut chars = Vec::new();
    while col_1_based > 0 {
        let rem = ((col_1_based - 1) % 26) as u8;
        chars.push((b'A' + rem) as char);
        col_1_based = (col_1_based - 1) / 26;
    }
    chars.reverse();
    chars.into_iter().collect()
}
