//! Pure-Rust legacy Excel (`.xls`) extractor powered by `calamine::Xls`.

use std::fmt::Write as _;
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
    let mut scratch_buf = ZeroizingScratch::with_capacity(256);
    let mut cells_store: Vec<XlsRowCell<'static>> = Vec::new();
    let mut segs_store: Vec<LocatorSegment<'static>> = Vec::new();
    let mut fields_store: Vec<RecordFieldV2<'static>> = Vec::new();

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

            scratch_buf.clear();
            let mut cells: Vec<XlsRowCell<'_>> = recycle_vec(cells_store);
            let mut row_bytes = 0u64;
            for (rel_col, cell) in row_cells.iter().enumerate() {
                let Some(text) = append_xls_cell(cell, scratch_buf.as_mut_string()) else {
                    continue;
                };
                let col_1_based = u32::try_from(
                    usize::try_from(start_col).unwrap_or(0) + rel_col + 1,
                )
                .map_err(|_| SdkError::invalid_argument("XLS col index exceeds u32::MAX"))?;
                row_bytes = row_bytes.saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX));
                cells.push(XlsRowCell {
                    col_1_based,
                    col_letters: ColLetters::from_1_based(col_1_based),
                    text,
                });
            }

            if !cells.is_empty() {
                cumulative_bytes = cumulative_bytes.saturating_add(row_bytes);
                if cumulative_bytes > max_expanded_bytes {
                    return Err(SdkError::resource_limit(
                        "extracted .xls text exceeds AntiBombLimits::max_expanded_bytes",
                    ));
                }

                let scratch_str = scratch_buf.as_str();
                let mut segs: Vec<LocatorSegment<'_>> = recycle_vec(segs_store);
                for cell in &cells {
                    segs.push(LocatorSegment::SpreadsheetCell {
                        sheet: sheet_name.as_str(),
                        row: row_1_based,
                        col: cell.col_1_based,
                    });
                }

                let mut fields: Vec<RecordFieldV2<'_>> = recycle_vec(fields_store);
                for (idx, cell) in cells.iter().enumerate() {
                    fields.push(RecordFieldV2 {
                        name: cell.col_letters.as_str(),
                        value: cell.text.as_str(scratch_str),
                        locator_segments: &segs[idx..=idx],
                        offset_map: None,
                    });
                }

                let emit_res = sink.emit_record_batch_v2(&fields);
                fields_store = recycle_vec(fields);
                segs_store = recycle_vec(segs);
                emit_res?;

                emitted_any = true;
                sheet_bytes = sheet_bytes.saturating_add(row_bytes);
            }

            cells_store = recycle_vec(cells);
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

struct ZeroizingScratch(String);

impl ZeroizingScratch {
    fn with_capacity(cap: usize) -> Self {
        Self(String::with_capacity(cap))
    }

    #[inline]
    fn clear(&mut self) {
        self.0.clear();
    }

    #[inline]
    fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[inline]
    fn as_mut_string(&mut self) -> &mut String {
        &mut self.0
    }
}

impl Drop for ZeroizingScratch {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        bytes.resize(bytes.capacity(), 0);
        std::hint::black_box(bytes.as_mut_slice());
    }
}

enum CellText<'a> {
    Borrowed(&'a str),
    Scratch { start: usize, end: usize },
}

impl<'a> CellText<'a> {
    #[inline]
    fn as_str(&self, scratch: &'a str) -> &'a str {
        match *self {
            Self::Borrowed(s) => s,
            Self::Scratch { start, end } => &scratch[start..end],
        }
    }

    #[inline]
    fn len(&self) -> usize {
        match *self {
            Self::Borrowed(s) => s.len(),
            Self::Scratch { start, end } => end - start,
        }
    }
}

struct XlsRowCell<'a> {
    col_1_based: u32,
    col_letters: ColLetters,
    text: CellText<'a>,
}

/// Stack-allocated Excel bijective base-26 column label (`u32::MAX` -> `"FXSHRXW"`, 7 ASCII bytes).
#[derive(Clone, Copy)]
struct ColLetters {
    buf: [u8; 8],
    start: u8,
}

impl ColLetters {
    #[inline]
    fn from_1_based(mut col_1_based: u32) -> Self {
        let mut buf = [0u8; 8];
        let mut pos = 8u8;
        while col_1_based > 0 {
            pos -= 1;
            let rem = u8::try_from((col_1_based - 1) % 26).unwrap_or(0);
            buf[usize::from(pos)] = b'A' + rem;
            col_1_based = (col_1_based - 1) / 26;
        }
        Self { buf, start: pos }
    }

    #[inline]
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[usize::from(self.start)..8]).unwrap_or("")
    }
}

#[inline]
fn recycle_vec<T, U>(mut v: Vec<T>) -> Vec<U> {
    v.clear();
    v.into_iter().map(|_| unreachable!()).collect()
}

fn append_xls_cell<'a>(cell: &'a Data, scratch: &mut String) -> Option<CellText<'a>> {
    match cell {
        Data::Empty => None,
        Data::String(s) | Data::DateTimeIso(s) | Data::DurationIso(s) => {
            (!s.is_empty()).then_some(CellText::Borrowed(s.as_str()))
        }
        Data::Bool(b) => Some(CellText::Borrowed(if *b { "true" } else { "false" })),
        Data::Int(i) => {
            let start = scratch.len();
            let _ = write!(scratch, "{i}");
            let end = scratch.len();
            (end > start).then_some(CellText::Scratch { start, end })
        }
        Data::Float(f) => {
            let start = scratch.len();
            let _ = write!(scratch, "{f}");
            let end = scratch.len();
            (end > start).then_some(CellText::Scratch { start, end })
        }
        Data::DateTime(dt) => {
            let start = scratch.len();
            let _ = write!(scratch, "{dt}");
            let end = scratch.len();
            (end > start).then_some(CellText::Scratch { start, end })
        }
        Data::Error(e) => {
            let start = scratch.len();
            let _ = write!(scratch, "{e:?}");
            let end = scratch.len();
            (end > start).then_some(CellText::Scratch { start, end })
        }
    }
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

fn col_index_to_letters(col_1_based: u32) -> String {
    ColLetters::from_1_based(col_1_based).as_str().to_owned()
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use std::time::Instant;

    use ads_plugin_sdk::traits::ExtractorSinkOps;
    use ads_plugin_sdk::{
        ChildStream, ExtractorSink, LocatorSegment, OffsetMap, RecordField, RecordFieldV2,
        SdkError, SdkResult,
    };
    use cfb::CompoundFile;

    use super::extract_xls;

    #[derive(Default)]
    struct BenchSink {
        rows: usize,
        fields: usize,
        bytes: usize,
    }

    impl ExtractorSinkOps for BenchSink {
        fn emit_chunk(&mut self, _: &str, _: Option<u64>, _: Option<&str>) -> SdkResult<()> {
            Ok(())
        }
        fn emit_chunk_v2(
            &mut self,
            _: &str,
            _: Option<u64>,
            _: Option<&str>,
            _: Option<&OffsetMap>,
        ) -> SdkResult<()> {
            Ok(())
        }
        fn push_locator(&mut self, _: LocatorSegment<'_>) -> SdkResult<()> {
            Ok(())
        }
        fn push_locator_v2(&mut self, _: LocatorSegment<'_>) -> SdkResult<()> {
            Ok(())
        }
        fn pop_locator(&mut self) {}
        fn open_child_stream<'b>(
            &'b mut self,
            _: &str,
            _: Option<u64>,
            _: Option<LocatorSegment<'_>>,
        ) -> SdkResult<ChildStream<'b>> {
            Err(SdkError::unsupported_dialect("not a container"))
        }
        fn open_child_stream_v2<'b>(
            &'b mut self,
            _: &str,
            _: Option<u64>,
            _: Option<LocatorSegment<'_>>,
            _: Option<&str>,
        ) -> SdkResult<ChildStream<'b>> {
            Err(SdkError::unsupported_dialect("not a container"))
        }
        fn emit_record_batch(&mut self, _: &[RecordField<'_>]) -> SdkResult<()> {
            Ok(())
        }
        fn emit_record_batch_v2(&mut self, fields: &[RecordFieldV2<'_>]) -> SdkResult<()> {
            let fields = std::hint::black_box(fields);
            self.rows += 1;
            self.fields += fields.len();
            for f in fields {
                self.bytes += f.value.len();
            }
            Ok(())
        }
        fn emit_progress(
            &mut self,
            _: u64,
            _: Option<&str>,
            _: u64,
            _: Option<u64>,
        ) -> SdkResult<()> {
            Ok(())
        }
        fn skip(&mut self, _: u32) -> SdkResult<()> {
            Ok(())
        }
        fn escalate(&mut self, _: u32, _: &str) -> SdkResult<()> {
            Ok(())
        }
        fn is_cancelled(&self) -> bool {
            false
        }
    }

    fn push_biff_record(out: &mut Vec<u8>, rec_id: u16, payload: &[u8]) {
        out.extend_from_slice(&rec_id.to_le_bytes());
        out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_le_bytes());
        out.extend_from_slice(payload);
    }

    fn build_large_biff8_xls(num_sheets: usize, rows_per_sheet: u16) -> Vec<u8> {
        let mut wb = Vec::with_capacity(num_sheets * usize::from(rows_per_sheet) * 60);
        let mut bof_globals = [0u8; 16];
        bof_globals[0..2].copy_from_slice(&0x0600u16.to_le_bytes());
        bof_globals[2..4].copy_from_slice(&0x0005u16.to_le_bytes());
        push_biff_record(&mut wb, 0x0809, &bof_globals);
        push_biff_record(&mut wb, 0x0042, &1200u16.to_le_bytes());

        let mut boundsheet_offset_positions = Vec::with_capacity(num_sheets);
        for s in 0..num_sheets {
            let name = format!("Sheet{}", s + 1);
            boundsheet_offset_positions.push(wb.len() + 4);
            let mut bs = Vec::with_capacity(8 + name.len());
            bs.extend_from_slice(&0u32.to_le_bytes());
            bs.push(0);
            bs.push(0);
            bs.push(u8::try_from(name.len()).unwrap());
            bs.push(0);
            bs.extend_from_slice(name.as_bytes());
            push_biff_record(&mut wb, 0x0085, &bs);
        }

        // SST (0x00FC) with 2 shared strings so 100k x 4 cells stay < 6.8 MiB (single CFBF v3 FAT).
        let email = b"employee.0042@corp.example.com";
        let dept = b"engineering-platform-core";
        let mut sst = Vec::with_capacity(16 + email.len() + dept.len());
        sst.extend_from_slice(&2u32.to_le_bytes()); // cstTotal
        sst.extend_from_slice(&2u32.to_le_bytes()); // cstUnique
        sst.extend_from_slice(&u16::try_from(email.len()).unwrap().to_le_bytes());
        sst.push(0); // 8-bit compressed
        sst.extend_from_slice(email);
        sst.extend_from_slice(&u16::try_from(dept.len()).unwrap().to_le_bytes());
        sst.push(0); // 8-bit compressed
        sst.extend_from_slice(dept);
        push_biff_record(&mut wb, 0x00FC, &sst);

        push_biff_record(&mut wb, 0x000A, &[]);

        for &offset_pos in &boundsheet_offset_positions {
            let ws_bof_offset = u32::try_from(wb.len()).unwrap();
            wb[offset_pos..offset_pos + 4].copy_from_slice(&ws_bof_offset.to_le_bytes());

            let mut bof_ws = [0u8; 16];
            bof_ws[0..2].copy_from_slice(&0x0600u16.to_le_bytes());
            bof_ws[2..4].copy_from_slice(&0x0010u16.to_le_bytes());
            push_biff_record(&mut wb, 0x0809, &bof_ws);

            for r in 0..rows_per_sheet {
                // Col 0 (A): LABELSST (0x00FD), sst_idx = 0
                let mut ls0 = [0u8; 10];
                ls0[0..2].copy_from_slice(&r.to_le_bytes());
                ls0[2..4].copy_from_slice(&0u16.to_le_bytes());
                ls0[6..10].copy_from_slice(&0u32.to_le_bytes());
                push_biff_record(&mut wb, 0x00FD, &ls0);

                // Col 1 (B): NUMBER (0x0203)
                let mut num_rec = [0u8; 14];
                num_rec[0..2].copy_from_slice(&r.to_le_bytes());
                num_rec[2..4].copy_from_slice(&1u16.to_le_bytes());
                num_rec[6..14].copy_from_slice(&(f64::from(r) * 1.25 + 10.5).to_le_bytes());
                push_biff_record(&mut wb, 0x0203, &num_rec);

                // Col 2 (C): BOOLERR (0x0205)
                let mut bool_rec = [0u8; 8];
                bool_rec[0..2].copy_from_slice(&r.to_le_bytes());
                bool_rec[2..4].copy_from_slice(&2u16.to_le_bytes());
                bool_rec[6] = u8::from(r % 2 == 0);
                bool_rec[7] = 0;
                push_biff_record(&mut wb, 0x0205, &bool_rec);

                // Col 3 (D): LABELSST (0x00FD), sst_idx = 1
                let mut ls1 = [0u8; 10];
                ls1[0..2].copy_from_slice(&r.to_le_bytes());
                ls1[2..4].copy_from_slice(&3u16.to_le_bytes());
                ls1[6..10].copy_from_slice(&1u32.to_le_bytes());
                push_biff_record(&mut wb, 0x00FD, &ls1);
            }
            push_biff_record(&mut wb, 0x000A, &[]);
        }

        let cursor = Cursor::new(Vec::new());
        let mut comp =
            CompoundFile::create_with_version(cfb::Version::V3, cursor).expect("create cfb v3");
        {
            let mut stream = comp.create_stream("/Workbook").expect("Workbook");
            stream.write_all(&wb).expect("write Workbook");
            stream.flush().expect("flush stream");
        }
        comp.flush().expect("flush cfb");
        comp.into_inner().into_inner()
    }

    fn ref_col_index_to_letters(mut col_1_based: u32) -> String {
        let mut chars = Vec::new();
        while col_1_based > 0 {
            let rem = u8::try_from((col_1_based - 1) % 26).unwrap();
            chars.push(char::from(b'A' + rem));
            col_1_based = (col_1_based - 1) / 26;
        }
        chars.reverse();
        chars.into_iter().collect()
    }

    #[test]
    fn col_letters_and_cell_formatting_match_reference() {
        use calamine::{CellErrorType, Data, ExcelDateTime, ExcelDateTimeType};

        for &(col, expected) in &[
            (0u32, ""),
            (1, "A"),
            (26, "Z"),
            (27, "AA"),
            (52, "AZ"),
            (702, "ZZ"),
            (703, "AAA"),
            (16_384, "XFD"),
            (2_147_483_647, "FXSHRXW"),
            (u32::MAX, "MWLQKWU"),
        ] {
            assert_eq!(super::ColLetters::from_1_based(col).as_str(), expected);
            assert_eq!(
                super::ColLetters::from_1_based(col).as_str(),
                ref_col_index_to_letters(col)
            );
        }

        let samples = [
            Data::Empty,
            Data::String(String::new()),
            Data::String(String::from("alice@example.com")),
            Data::Int(i64::MIN),
            Data::Int(0),
            Data::Int(42),
            Data::Float(0.0),
            Data::Float(-0.0),
            Data::Float(123.456),
            Data::Float(f64::NAN),
            Data::Float(f64::INFINITY),
            Data::Float(f64::NEG_INFINITY),
            Data::Bool(true),
            Data::Bool(false),
            Data::DateTime(ExcelDateTime::new(
                45_000.5,
                ExcelDateTimeType::DateTime,
                false,
            )),
            Data::DateTimeIso(String::from("2026-12-25T10:20:30Z")),
            Data::DurationIso(String::from("PT15M")),
            Data::Error(CellErrorType::Div0),
        ];

        let mut scratch = String::new();
        for cell in &samples {
            scratch.clear();
            let expected = super::format_xls_cell(cell);
            let actual = super::append_xls_cell(cell, &mut scratch).map(|c| c.as_str(&scratch));
            assert_eq!(actual, expected.as_deref(), "mismatch for {cell:?}");
        }
    }

    #[test]
    #[ignore = "release throughput benchmark: cargo test --release -p ads-extractor-legacy-office -- --ignored --nocapture"]
    #[allow(clippy::cast_precision_loss)]
    fn bench_xls_extract_100k_rows() {
        const SHEETS: usize = 2;
        const ROWS_PER_SHEET: u16 = 50_000;
        const TOTAL_ROWS: usize = SHEETS * (ROWS_PER_SHEET as usize);

        let xls_bytes = build_large_biff8_xls(SHEETS, ROWS_PER_SHEET);

        let mut samples_secs = Vec::with_capacity(3);
        for run in 0..4 {
            let mut bench_sink = BenchSink::default();
            let mut sink = ExtractorSink::new(&mut bench_sink);

            let t0 = Instant::now();
            let emitted = extract_xls(&xls_bytes, u64::MAX, &mut sink).expect("extract_xls");
            let elapsed = t0.elapsed();
            assert!(emitted);
            assert_eq!(bench_sink.rows, TOTAL_ROWS);
            assert_eq!(bench_sink.fields, TOTAL_ROWS * 4);
            assert!(bench_sink.bytes > 0);
            if run > 0 {
                samples_secs.push(elapsed.as_secs_f64());
            }
        }
        samples_secs.sort_by(f64::total_cmp);
        let median_s = samples_secs[samples_secs.len() / 2];
        let rows_per_sec = (TOTAL_ROWS as f64) / median_s;
        println!(
            "[bench] ads-extractor-legacy-office (xls): rows={TOTAL_ROWS}, median_ms={:.2}, rows_per_sec={rows_per_sec:.0}",
            median_s * 1_000.0
        );
    }
}
