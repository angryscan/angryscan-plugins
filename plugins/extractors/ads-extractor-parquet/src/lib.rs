//! Apache Parquet structured record extractor plugin (`ADS_ABI_V1` v1.2).
//!
//! Reads directly over `ads_extractor_source_v1_t` (`read_at`/`total_len`) via a custom
//! [`parquet::file::reader::ChunkReader`] without creating temporary files on disk.

use std::fmt::Write as _;
use std::io::{self, Read};
use std::marker::PhantomData;
use std::ptr;
use std::sync::{Arc, Mutex};

use ads_plugin_sdk::{
    AntiBombLimits, ExtractContext, ExtractOutcome, ExtractorCapabilities, ExtractorPlugin,
    ExtractorSink, ExtractorSource, ExtractorTierScore, HostContext, LocatorSegment, NativePlugin,
    ProbeInfo, ProbeMatch, ReadPlan, RecordFieldV2, ResolvedLocatorText, SdkError, SdkResult,
};
use arrow_array::{Array, LargeStringArray, RecordBatch, StringArray, StringViewArray};
use arrow_cast::display::{ArrayFormatter, FormatOptions};
use bytes::Bytes;
use parquet::arrow::ProjectionMask;
use parquet::arrow::arrow_reader::{
    ArrowReaderMetadata, ArrowReaderOptions, ParquetRecordBatchReaderBuilder,
};
use parquet::errors::{ParquetError, Result as ParquetResult};
use parquet::file::reader::{ChunkReader, Length};
use serde::Deserialize;

const PARQUET_MAGIC: &[u8] = b"PAR1";
const DEFAULT_MAX_ROWS_PER_ROW_GROUP: u64 = 10_000_000;
const MAX_ALLOWED_ROWS_PER_ROW_GROUP: u64 = 100_000_000;
const DEFAULT_MAX_CELL_BYTES: usize = 1024 * 1024;
const MAX_ALLOWED_CELL_BYTES: usize = 16 * 1024 * 1024;
const ARROW_BATCH_ROWS: usize = 256;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_field_names)]
struct ParquetExtractorConfig {
    max_rows_per_row_group: u64,
    max_cell_bytes: usize,
}

impl Default for ParquetExtractorConfig {
    fn default() -> Self {
        Self {
            max_rows_per_row_group: DEFAULT_MAX_ROWS_PER_ROW_GROUP,
            max_cell_bytes: DEFAULT_MAX_CELL_BYTES,
        }
    }
}

struct SharedSourceSlot {
    /// Type-erased pointer to the live `ExtractorSource<'_>`. Cleared to `None` when
    /// `ScopedSourceGuard` drops, before the caller regains access to `source`.
    ptr: Option<*mut ExtractorSource<'static>>,
}

// SAFETY: Access to `ptr` is serialized by the enclosing `Mutex` and strictly scoped to
// `ScopedSourceGuard<'a>`.
#[allow(unsafe_code)]
unsafe impl Send for SharedSourceSlot {}

#[derive(Clone)]
struct ExtractorChunkReader {
    slot: Arc<Mutex<SharedSourceSlot>>,
    total_len: u64,
}

struct ScopedSourceGuard<'a> {
    slot: Arc<Mutex<SharedSourceSlot>>,
    _marker: PhantomData<&'a mut ExtractorSource<'a>>,
}

impl<'a> ScopedSourceGuard<'a> {
    fn new<'b>(source: &'a mut ExtractorSource<'b>) -> SdkResult<(Self, ExtractorChunkReader)> {
        if !source.is_random_access() {
            return Err(SdkError::unsupported_dialect(
                "parquet extractor requires a random-access source",
            ));
        }
        let total_len = source.total_len().ok_or_else(|| {
            SdkError::invalid_argument("parquet extractor requires known total source length")
        })?;
        let raw_ptr = ptr::from_mut(source).cast::<ExtractorSource<'static>>();
        let slot = Arc::new(Mutex::new(SharedSourceSlot { ptr: Some(raw_ptr) }));
        let reader = ExtractorChunkReader {
            slot: Arc::clone(&slot),
            total_len,
        };
        let guard = Self {
            slot,
            _marker: PhantomData,
        };
        Ok((guard, reader))
    }
}

impl Drop for ScopedSourceGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.slot.lock() {
            slot.ptr = None;
        }
    }
}

impl ExtractorChunkReader {
    fn read_at_exact(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let slot = self
            .slot
            .lock()
            .map_err(|_| io::Error::other("parquet source mutex poisoned"))?;
        let Some(raw_ptr) = slot.ptr else {
            return Err(io::Error::other("parquet source guard already dropped"));
        };
        // SAFETY: `slot` mutex guarantees exclusive access to `raw_ptr`; `ScopedSourceGuard`
        // keeps the underlying `ExtractorSource` alive until `slot.ptr` is cleared to `None`.
        #[allow(unsafe_code)]
        let source = unsafe { &mut *raw_ptr };

        let mut total = 0usize;
        while total < buf.len() {
            let cur = offset.saturating_add(u64::try_from(total).unwrap_or(u64::MAX));
            match source.read_at(cur, &mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(err) => return Err(io::Error::other(err.to_string())),
            }
        }
        Ok(total)
    }
}

struct ExtractorRangeReader {
    inner: ExtractorChunkReader,
    pos: u64,
}

impl Read for ExtractorRangeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.inner.total_len || buf.is_empty() {
            return Ok(0);
        }
        let remaining = usize::try_from(self.inner.total_len - self.pos).unwrap_or(usize::MAX);
        let to_read = buf.len().min(remaining);
        let n = self.inner.read_at_exact(self.pos, &mut buf[..to_read])?;
        self.pos = self
            .pos
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

impl Length for ExtractorChunkReader {
    fn len(&self) -> u64 {
        self.total_len
    }
}

impl ChunkReader for ExtractorChunkReader {
    type T = ExtractorRangeReader;

    fn get_read(&self, start: u64) -> ParquetResult<Self::T> {
        Ok(ExtractorRangeReader {
            inner: self.clone(),
            pos: start,
        })
    }

    fn get_bytes(&self, start: u64, length: usize) -> ParquetResult<Bytes> {
        if start.saturating_add(u64::try_from(length).unwrap_or(u64::MAX)) > self.total_len {
            return Err(ParquetError::EOF(format!(
                "parquet read_at out of bounds: start={start} len={length} total={}",
                self.total_len
            )));
        }
        let mut buf = vec![0u8; length];
        let n = self
            .read_at_exact(start, &mut buf)
            .map_err(|err| ParquetError::External(Box::new(err)))?;
        if n < length {
            return Err(ParquetError::EOF(format!(
                "parquet short read: expected {length} bytes, got {n}"
            )));
        }
        Ok(Bytes::from(buf))
    }
}

/// Native `ADS_ABI_V1` v1.2 Apache Parquet extractor plugin.
#[derive(Debug)]
pub struct ParquetExtractor {
    config: ParquetExtractorConfig,
}

impl NativePlugin for ParquetExtractor {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config: ParquetExtractorConfig = if cfg_json.is_empty() {
            ParquetExtractorConfig::default()
        } else {
            serde_json::from_slice(cfg_json).map_err(|err| {
                SdkError::invalid_argument(format!("invalid parquet plugin config JSON: {err}"))
            })?
        };
        if !(1..=MAX_ALLOWED_ROWS_PER_ROW_GROUP).contains(&config.max_rows_per_row_group)
            || !(256..=MAX_ALLOWED_CELL_BYTES).contains(&config.max_cell_bytes)
        {
            return Err(SdkError::invalid_argument(
                "invalid parquet config bounds (max_rows_per_row_group, max_cell_bytes)",
            ));
        }
        Ok(Self { config })
    }
}

impl ExtractorPlugin for ParquetExtractor {
    fn probe(&self, info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        let head_matches = info.head.len() >= PARQUET_MAGIC.len()
            && &info.head[..PARQUET_MAGIC.len()] == PARQUET_MAGIC;
        let tail_ok = info
            .tail
            .is_none_or(|t| t.len() < PARQUET_MAGIC.len() || t.ends_with(PARQUET_MAGIC));
        if head_matches && tail_ok {
            return Ok(ExtractorTierScore::supported(ProbeMatch::Magic, 98));
        }

        let ext_match = info
            .extension
            .is_some_and(|ext| ext.eq_ignore_ascii_case("parquet"));
        let mime_match = info.mime_hint.is_some_and(|mime| {
            matches!(
                mime.to_ascii_lowercase().as_str(),
                "application/vnd.apache.parquet" | "application/x-parquet"
            )
        });
        if ext_match || mime_match {
            return Ok(ExtractorTierScore::supported(ProbeMatch::ExtensionOnly, 60));
        }

        Ok(ExtractorTierScore::unsupported())
    }

    fn capabilities(&self) -> Option<ExtractorCapabilities> {
        Some(ExtractorCapabilities {
            format_name: String::from("parquet"),
            supported_formats: vec![String::from("parquet")],
            is_container: false,
            supports_fast_scan: true,
            supports_structured_records: true,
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
            extension: Some("parquet"),
            mime_hint: Some("application/vnd.apache.parquet"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };
        let _ = self.extract_stream_v2(host, source, &ctx, sink)?;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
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

        let (_guard, chunk_reader) = ScopedSourceGuard::new(source)?;
        let arrow_meta = ArrowReaderMetadata::load(&chunk_reader, ArrowReaderOptions::default())
            .map_err(|err| SdkError::io(format!("failed to read Parquet metadata: {err}")))?;
        let parquet_meta = arrow_meta.metadata();
        let num_row_groups = parquet_meta.num_row_groups();
        let schema = arrow_meta.schema().clone();
        let col_names: Vec<&str> = schema.fields().iter().map(|f| f.name().as_str()).collect();
        let num_cols = col_names.len();

        let (selected_rgs, row_limit_per_rg, mut estimated) = match ctx.read_plan {
            ReadPlan::Full => (
                (0..num_row_groups).collect::<Vec<_>>(),
                self.config.max_rows_per_row_group,
                false,
            ),
            ReadPlan::FastScan { num_windows, .. } => {
                let rgs = select_row_group_indices(num_row_groups, num_windows);
                let row_cap = num_windows
                    .saturating_mul(64)
                    .clamp(64, 4096)
                    .min(self.config.max_rows_per_row_group);
                let est = rgs.len() < num_row_groups;
                (rgs, row_cap, est)
            }
        };

        let max_expanded = if ctx.limits.max_expanded_bytes == 0 {
            u64::MAX
        } else {
            ctx.limits.max_expanded_bytes
        };

        let total_rgs_u64 = u64::try_from(num_row_groups).unwrap_or(u64::MAX);
        sink.emit_progress(0, Some("row_groups"), 0, Some(total_rgs_u64))?;

        let mut cumulative_bytes = 0u64;
        let mut emitted_any = false;
        let mut scratch_buf = ZeroizingScratch::with_capacity(256);
        let mut row_locator_buf = String::with_capacity(32);
        let mut cells_store: Vec<(usize, CellText<'static>)> = Vec::with_capacity(num_cols);
        let mut segs_store: Vec<LocatorSegment<'static>> = Vec::with_capacity(num_cols);
        let mut fields_store: Vec<RecordFieldV2<'static>> = Vec::with_capacity(num_cols);

        for (step, &rg_idx) in selected_rgs.iter().enumerate() {
            if sink.is_cancelled() {
                return Err(SdkError::io("extraction cancelled"));
            }

            let rg_rows = u64::try_from(parquet_meta.row_group(rg_idx).num_rows()).unwrap_or(0);
            if rg_rows > row_limit_per_rg {
                estimated = true;
            }

            let mut rg_builder = ParquetRecordBatchReaderBuilder::new_with_metadata(
                chunk_reader.clone(),
                arrow_meta.clone(),
            )
            .with_row_groups(vec![rg_idx])
            .with_batch_size(ARROW_BATCH_ROWS);
            if rg_rows > row_limit_per_rg
                && let Ok(limit_usize) = usize::try_from(row_limit_per_rg)
            {
                rg_builder = rg_builder.with_limit(limit_usize);
            }

            let reader = rg_builder.build().map_err(|err| {
                SdkError::io(format!(
                    "failed to build Parquet reader for rg={rg_idx}: {err}"
                ))
            })?;

            let mut row_idx = 0u64;
            let mut rg_bytes = 0u64;

            for batch_res in reader {
                if sink.is_cancelled() {
                    return Err(SdkError::io("extraction cancelled"));
                }
                let batch = batch_res.map_err(|err| {
                    SdkError::io(format!(
                        "failed to decode Parquet batch in rg={rg_idx}: {err}"
                    ))
                })?;
                let columns = build_batch_columns(&batch);

                for local_row in 0..batch.num_rows() {
                    if sink.is_cancelled() {
                        return Err(SdkError::io("extraction cancelled"));
                    }
                    if row_idx >= row_limit_per_rg {
                        estimated = true;
                        break;
                    }

                    scratch_buf.clear();
                    let mut cells: Vec<(usize, CellText<'_>)> = recycle_vec(cells_store);
                    let mut row_bytes = 0u64;

                    for (col_idx, col_kind) in columns.iter().enumerate() {
                        match col_kind {
                            BatchColumn::Unsupported => {}
                            BatchColumn::Utf8(arr) => {
                                if !arr.is_null(local_row) {
                                    let text = truncate_utf8_str(
                                        arr.value(local_row),
                                        self.config.max_cell_bytes,
                                    );
                                    if !text.is_empty() {
                                        row_bytes = row_bytes.saturating_add(
                                            u64::try_from(text.len()).unwrap_or(u64::MAX),
                                        );
                                        cells.push((col_idx, CellText::Borrowed(text)));
                                    }
                                }
                            }
                            BatchColumn::LargeUtf8(arr) => {
                                if !arr.is_null(local_row) {
                                    let text = truncate_utf8_str(
                                        arr.value(local_row),
                                        self.config.max_cell_bytes,
                                    );
                                    if !text.is_empty() {
                                        row_bytes = row_bytes.saturating_add(
                                            u64::try_from(text.len()).unwrap_or(u64::MAX),
                                        );
                                        cells.push((col_idx, CellText::Borrowed(text)));
                                    }
                                }
                            }
                            BatchColumn::Utf8View(arr) => {
                                if !arr.is_null(local_row) {
                                    let text = truncate_utf8_str(
                                        arr.value(local_row),
                                        self.config.max_cell_bytes,
                                    );
                                    if !text.is_empty() {
                                        row_bytes = row_bytes.saturating_add(
                                            u64::try_from(text.len()).unwrap_or(u64::MAX),
                                        );
                                        cells.push((col_idx, CellText::Borrowed(text)));
                                    }
                                }
                            }
                            BatchColumn::Formatted(formatter) => {
                                if !batch.column(col_idx).is_null(local_row) {
                                    let start = scratch_buf.len();
                                    let _ = write!(
                                        scratch_buf.as_mut_string(),
                                        "{}",
                                        formatter.value(local_row)
                                    );
                                    truncate_scratch_utf8(
                                        scratch_buf.as_mut_string(),
                                        start,
                                        self.config.max_cell_bytes,
                                    );
                                    let end = scratch_buf.len();
                                    if end > start {
                                        let cell_len = end - start;
                                        row_bytes = row_bytes.saturating_add(
                                            u64::try_from(cell_len).unwrap_or(u64::MAX),
                                        );
                                        cells.push((col_idx, CellText::Scratch { start, end }));
                                    }
                                }
                            }
                        }
                    }

                    if !cells.is_empty() {
                        cumulative_bytes = cumulative_bytes.saturating_add(row_bytes);
                        if cumulative_bytes > max_expanded {
                            return Err(SdkError::resource_limit(
                                "extracted Parquet text exceeds AntiBombLimits::max_expanded_bytes",
                            ));
                        }

                        row_locator_buf.clear();
                        let _ = write!(row_locator_buf, "rg={rg_idx}:row={row_idx}");
                        let row_locator = row_locator_buf.as_str();
                        let scratch_str = scratch_buf.as_str();

                        // Strictly 1 logical row = 1 RecordBatch.
                        let mut segs: Vec<LocatorSegment<'_>> = recycle_vec(segs_store);
                        for (col_idx, cell_text) in &cells {
                            segs.push(LocatorSegment::DbRecord {
                                schema: None,
                                table: "parquet",
                                row_locator,
                                column: col_names[*col_idx],
                                byte_range: Some((
                                    0,
                                    u64::try_from(cell_text.len()).unwrap_or(u64::MAX),
                                )),
                            });
                        }

                        let mut fields: Vec<RecordFieldV2<'_>> = recycle_vec(fields_store);
                        for (idx, (col_idx, cell_text)) in cells.iter().enumerate() {
                            fields.push(RecordFieldV2 {
                                name: col_names[*col_idx],
                                value: cell_text.as_str(scratch_str),
                                locator_segments: &segs[idx..=idx],
                                offset_map: None,
                            });
                        }

                        let emit_res = sink.emit_record_batch_v2(&fields);
                        fields_store = recycle_vec(fields);
                        segs_store = recycle_vec(segs);
                        emit_res?;

                        emitted_any = true;
                        rg_bytes = rg_bytes.saturating_add(row_bytes);
                    }

                    cells_store = recycle_vec(cells);
                    row_idx = row_idx.saturating_add(1);
                }

                if row_idx >= row_limit_per_rg {
                    break;
                }
            }

            let done = u64::try_from(step + 1).unwrap_or(u64::MAX);
            sink.emit_progress(rg_bytes, Some("row_groups"), done, Some(total_rgs_u64))?;
        }

        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: emitted_any.then(|| String::from("utf-8")),
            detected_format: Some(String::from("parquet")),
        })
    }

    fn resolve_locator_text(
        &self,
        _host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        segments: &[LocatorSegment<'_>],
    ) -> SdkResult<Option<ResolvedLocatorText>> {
        let Some((row_locator, column)) = extract_parquet_locator(segments) else {
            return Ok(None);
        };
        let Some((rg_idx, row_idx)) = parse_parquet_row_locator(row_locator) else {
            return Ok(None);
        };

        let (_guard, chunk_reader) = ScopedSourceGuard::new(source)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(chunk_reader)
            .map_err(|err| SdkError::io(format!("failed to read Parquet for reveal: {err}")))?;

        let meta = builder.metadata();
        if rg_idx >= meta.num_row_groups() {
            return Ok(None);
        }
        let rg_rows = u64::try_from(meta.row_group(rg_idx).num_rows()).unwrap_or(0);
        if row_idx >= rg_rows {
            return Ok(None);
        }

        let schema = builder.schema().clone();
        let Ok(col_idx) = schema.index_of(column) else {
            return Ok(None);
        };
        let mask = ProjectionMask::roots(builder.parquet_schema(), [col_idx]);

        let reader = builder
            .with_projection(mask)
            .with_row_groups(vec![rg_idx])
            .with_batch_size(ARROW_BATCH_ROWS)
            .build()
            .map_err(|err| SdkError::io(format!("failed to build Parquet reveal reader: {err}")))?;

        let mut seen_rows = 0u64;
        for batch_res in reader {
            let batch = batch_res.map_err(|err| {
                SdkError::io(format!("failed to read Parquet reveal batch: {err}"))
            })?;
            let batch_rows = u64::try_from(batch.num_rows()).unwrap_or(0);
            if row_idx < seen_rows.saturating_add(batch_rows) {
                let local_row = usize::try_from(row_idx - seen_rows).unwrap_or(0);
                if batch.num_columns() == 0 || batch.column(0).is_null(local_row) {
                    return Ok(None);
                }
                let opts = FormatOptions::default();
                let formatter = ArrayFormatter::try_new(batch.column(0).as_ref(), &opts)
                    .map_err(|err| SdkError::io(format!("failed to format Parquet cell: {err}")))?;
                let text = truncate_utf8(
                    formatter.value(local_row).to_string(),
                    self.config.max_cell_bytes,
                );
                return Ok(Some(ResolvedLocatorText {
                    text,
                    format: Some(String::from("parquet")),
                    schema: None,
                    table: Some(String::from("parquet")),
                    row_locator: Some(row_locator.to_owned()),
                    column_name: Some(column.to_owned()),
                    header_line: None,
                }));
            }
            seen_rows = seen_rows.saturating_add(batch_rows);
        }

        Ok(None)
    }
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
    fn len(&self) -> usize {
        self.0.len()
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

#[inline]
fn recycle_vec<T, U>(mut v: Vec<T>) -> Vec<U> {
    v.clear();
    v.into_iter().map(|_| unreachable!()).collect()
}

enum BatchColumn<'a> {
    Utf8(&'a StringArray),
    LargeUtf8(&'a LargeStringArray),
    Utf8View(&'a StringViewArray),
    Formatted(ArrayFormatter<'a>),
    Unsupported,
}

fn build_batch_columns(batch: &RecordBatch) -> Vec<BatchColumn<'_>> {
    let opts = FormatOptions::default();
    let mut out = Vec::with_capacity(batch.num_columns());
    for col in batch.columns() {
        let any = col.as_any();
        if let Some(arr) = any.downcast_ref::<StringArray>() {
            out.push(BatchColumn::Utf8(arr));
        } else if let Some(arr) = any.downcast_ref::<LargeStringArray>() {
            out.push(BatchColumn::LargeUtf8(arr));
        } else if let Some(arr) = any.downcast_ref::<StringViewArray>() {
            out.push(BatchColumn::Utf8View(arr));
        } else if let Ok(fmt) = ArrayFormatter::try_new(col.as_ref(), &opts) {
            out.push(BatchColumn::Formatted(fmt));
        } else {
            out.push(BatchColumn::Unsupported);
        }
    }
    out
}

#[inline]
fn truncate_utf8_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[inline]
fn truncate_scratch_utf8(buf: &mut String, start: usize, max_bytes: usize) {
    if buf.len() - start <= max_bytes {
        return;
    }
    let mut end = start + max_bytes;
    while end > start && !buf.is_char_boundary(end) {
        end -= 1;
    }
    buf.truncate(end);
}

fn select_row_group_indices(total_rgs: usize, num_windows: u64) -> Vec<usize> {
    if total_rgs == 0 {
        return Vec::new();
    }
    let target = usize::try_from(num_windows)
        .unwrap_or(16)
        .clamp(3, 32)
        .min(total_rgs);
    if total_rgs <= target {
        return (0..total_rgs).collect();
    }
    let mut indices = Vec::with_capacity(target);
    let last = total_rgs - 1;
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

fn truncate_utf8(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

fn extract_parquet_locator<'a>(segments: &'a [LocatorSegment<'a>]) -> Option<(&'a str, &'a str)> {
    match segments {
        [
            LocatorSegment::DbRecord {
                row_locator,
                column,
                ..
            },
        ]
        | [
            LocatorSegment::DbRecord {
                row_locator,
                column,
                ..
            },
            LocatorSegment::FileByteRange { .. },
        ] => Some((*row_locator, *column)),
        _ => None,
    }
}

/// Parses `"rg=<g>:row=<r>"` with full 64-bit row index `u64` (no 32-bit truncation).
#[must_use]
pub fn parse_parquet_row_locator(row_locator: &str) -> Option<(usize, u64)> {
    let rest = row_locator.strip_prefix("rg=")?;
    let (rg_str, row_part) = rest.split_once(":row=")?;
    let rg_idx = rg_str.parse::<usize>().ok()?;
    let row_idx = row_part.parse::<u64>().ok()?;
    Some((rg_idx, row_idx))
}

ads_plugin_sdk::export_native_plugin!(
    kind: extractor,
    plugin: ParquetExtractor,
    id: "ads-extractor-parquet",
    version: env!("CARGO_PKG_VERSION"),
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_2,
);

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use ads_plugin::manifest::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::traits::{ExtractorSinkOps, ExtractorSourceOps};
    use ads_plugin_sdk::{
        AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorPlugin,
        ExtractorSink, ExtractorSource, HostContext, LocatorSegment, NativePlugin, OffsetMap,
        ProbeInfo, ProbeMatch, ReadPlan, RecordField, RecordFieldV2, SdkError, SdkResult,
    };
    use arrow_array::{Int64Array, RecordBatch, StringArray};
    use arrow_schema::{DataType, Field, Schema};
    use parquet::arrow::ArrowWriter;
    use parquet::basic::{Compression, ZstdLevel};
    use parquet::file::properties::WriterProperties;

    use super::{ParquetExtractor, parse_parquet_row_locator};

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
    struct RecordedField {
        name: String,
        value: String,
        row_locator: String,
        column: String,
    }

    #[derive(Default)]
    struct RecordingSink {
        batches: Vec<Vec<RecordedField>>,
        progress_count: usize,
    }

    impl ExtractorSinkOps for RecordingSink {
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
            let mut row = Vec::with_capacity(fields.len());
            for f in fields {
                if let [
                    LocatorSegment::DbRecord {
                        row_locator,
                        column,
                        ..
                    },
                ] = f.locator_segments
                {
                    row.push(RecordedField {
                        name: f.name.to_owned(),
                        value: f.value.to_owned(),
                        row_locator: (*row_locator).to_owned(),
                        column: (*column).to_owned(),
                    });
                }
            }
            self.batches.push(row);
            Ok(())
        }
        fn emit_progress(
            &mut self,
            _: u64,
            _: Option<&str>,
            _: u64,
            _: Option<u64>,
        ) -> SdkResult<()> {
            self.progress_count += 1;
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

    fn build_sample_parquet(compression: Compression) -> Vec<u8> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("email", DataType::Utf8, true),
            Field::new("note", DataType::Utf8, true),
        ]));
        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(Int64Array::from(vec![10, 20])),
                Arc::new(StringArray::from(vec![
                    Some("alice@example.com"),
                    Some("bob@example.com"),
                ])),
                Arc::new(StringArray::from(vec![
                    Some("card 4532 0151 1283 0366"),
                    None,
                ])),
            ],
        )
        .expect("record batch");

        let props = WriterProperties::builder()
            .set_compression(compression)
            .build();
        let mut buf = Vec::new();
        {
            let mut writer = ArrowWriter::try_new(&mut buf, schema, Some(props)).expect("writer");
            writer.write(&batch).expect("write");
            writer.close().expect("close");
        }
        buf
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_toml = fs::read_to_string(dir.join("manifest.toml")).expect("manifest");
        let manifest = PluginManifest::from_toml_unchecked_core(&manifest_toml).expect("valid");
        assert_eq!(manifest.id, "ads-extractor-parquet");

        let schema_str = fs::read_to_string(dir.join("config.schema.json")).expect("schema");
        let _ = ConfigSchema::from_json_str(&schema_str).expect("valid schema");
        let _ = PluginLocales::from_dir(&dir.join("locales")).expect("valid locales");
    }

    #[test]
    fn parses_64_bit_row_locator_without_truncation() {
        assert_eq!(
            parse_parquet_row_locator("rg=12:row=5000000000"),
            Some((12, 5_000_000_000u64))
        );
        assert_eq!(parse_parquet_row_locator("invalid"), None);
    }

    #[test]
    fn extracts_zstd_and_snappy_parquet_one_row_per_batch_and_resolves_reveal() {
        let host = HostContext::empty();
        let plugin = ParquetExtractor::init(&host, &[]).expect("init");

        for compression in [
            Compression::SNAPPY,
            Compression::ZSTD(ZstdLevel::default()),
            Compression::GZIP(parquet::basic::GzipLevel::default()),
        ] {
            let bytes = build_sample_parquet(compression);
            let probe = plugin
                .probe(&ProbeInfo {
                    head: &bytes[..4],
                    tail: Some(&bytes[bytes.len() - 4..]),
                    file_name: Some("users.parquet"),
                    extension: Some("parquet"),
                    mime_hint: None,
                    total_len: Some(bytes.len() as u64),
                })
                .expect("probe");
            assert!(probe.supported);
            assert_eq!(probe.probe_match, ProbeMatch::Magic);

            let mut mem = MemSource::new(bytes.clone());
            let mut source = ExtractorSource::new(&mut mem);
            let mut rec = RecordingSink::default();
            let mut sink = ExtractorSink::new(&mut rec);
            let ctx = ExtractContext {
                file_name: Some("users.parquet"),
                extension: Some("parquet"),
                mime_hint: None,
                read_plan: ReadPlan::Full,
                limits: AntiBombLimits::default(),
                max_cpu_threads: 1,
                ocr_available: false,
            };

            let outcome = plugin
                .extract_stream_v2(&host, &mut source, &ctx, &mut sink)
                .expect("extract");
            assert_eq!(
                outcome,
                ExtractOutcome::Completed {
                    estimated: false,
                    encoding: Some(String::from("utf-8")),
                    detected_format: Some(String::from("parquet")),
                }
            );
            // Strictly 1 row = 1 RecordBatch -> 2 rows = 2 batches.
            assert_eq!(rec.batches.len(), 2);
            assert!(rec.batches[0].iter().any(|f| f.name == "email"
                && f.value == "alice@example.com"
                && f.row_locator == "rg=0:row=0"));
            assert!(rec.batches[1].iter().any(|f| f.column == "email"
                && f.value == "bob@example.com"
                && f.row_locator == "rg=0:row=1"));

            // Reveal rg=0:row=0 column note
            let mut mem2 = MemSource::new(bytes);
            let mut source2 = ExtractorSource::new(&mut mem2);
            let resolved = plugin
                .resolve_locator_text(
                    &host,
                    &mut source2,
                    &[LocatorSegment::DbRecord {
                        schema: None,
                        table: "parquet",
                        row_locator: "rg=0:row=0",
                        column: "note",
                        byte_range: None,
                    }],
                )
                .expect("resolve")
                .expect("some");
            assert_eq!(resolved.text, "card 4532 0151 1283 0366");
            assert_eq!(resolved.format.as_deref(), Some("parquet"));
            assert_eq!(resolved.table.as_deref(), Some("parquet"));
            assert_eq!(resolved.row_locator.as_deref(), Some("rg=0:row=0"));
            assert_eq!(resolved.column_name.as_deref(), Some("note"));
        }
    }

    #[test]
    fn fast_scan_single_row_group_over_256_rows_sets_estimated_true() {
        let host = HostContext::empty();
        let plugin = ParquetExtractor::init(&host, &[]).expect("init");

        // Build a single-row-group Parquet file with 300 rows (> 256 = ARROW_BATCH_ROWS).
        let schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("email", DataType::Utf8, false),
        ]));
        let ids: Vec<i64> = (0..300).collect();
        let emails: Vec<String> = (0..300).map(|i| format!("user{i}@example.com")).collect();
        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(Int64Array::from(ids)),
                Arc::new(StringArray::from(emails)),
            ],
        )
        .expect("record batch");

        let mut bytes = Vec::new();
        {
            let mut writer = ArrowWriter::try_new(&mut bytes, schema, None).expect("writer");
            writer.write(&batch).expect("write");
            writer.close().expect("close");
        }

        // num_windows = 4 -> row_cap = 256 (exact multiple of ARROW_BATCH_ROWS).
        let mut mem = MemSource::new(bytes);
        let mut source = ExtractorSource::new(&mut mem);
        let mut rec = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut rec);
        let ctx = ExtractContext {
            file_name: Some("many.parquet"),
            extension: Some("parquet"),
            mime_hint: None,
            read_plan: ReadPlan::FastScan {
                seed: 42,
                num_windows: 4,
                window_size: 4096,
            },
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        let outcome = plugin
            .extract_stream_v2(&host, &mut source, &ctx, &mut sink)
            .expect("fast scan");
        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: true,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("parquet")),
            }
        );
        assert_eq!(rec.batches.len(), 256);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn preserves_exact_formatting_truncation_and_vec_reuse_across_arrow_types() {
        use arrow_array::{
            BinaryArray, BooleanArray, Date32Array, Float64Array, LargeStringArray, StringViewArray,
        };
        use arrow_cast::display::{ArrayFormatter, FormatOptions};

        // Verify recycle_vec reuses the exact heap buffer in safe Rust.
        let mut store: Vec<LocatorSegment<'static>> = Vec::with_capacity(16);
        let ptr_before = store.as_ptr() as usize;
        let cap_before = store.capacity();
        {
            let local = String::from("rg=0:row=0");
            let mut segs: Vec<LocatorSegment<'_>> = super::recycle_vec(store);
            segs.push(LocatorSegment::DbRecord {
                schema: None,
                table: "parquet",
                row_locator: local.as_str(),
                column: "c",
                byte_range: Some((0, 1)),
            });
            store = super::recycle_vec(segs);
        }
        assert_eq!(store.as_ptr() as usize, ptr_before);
        assert_eq!(store.capacity(), cap_before);

        // Build multi-type batch including Utf8, LargeUtf8, Utf8View, Float64 (NaN/inf/-0.0),
        // Boolean, Date32, Binary, nulls, empty strings, and multibyte UTF-8 exceeding 256 B.
        let long_utf8 = "П".repeat(200); // 400 UTF-8 bytes; 256-byte limit cuts cleanly at 256 B (128 chars)
        let odd_utf8 = format!("a{}", "🌍".repeat(80)); // 1 + 320 bytes; 256-byte limit falls inside a 4-byte emoji -> 253 B

        let schema = Arc::new(Schema::new(vec![
            Field::new("i64", DataType::Int64, true),
            Field::new("f64", DataType::Float64, true),
            Field::new("flag", DataType::Boolean, true),
            Field::new("date", DataType::Date32, true),
            Field::new("bin", DataType::Binary, true),
            Field::new("utf8", DataType::Utf8, true),
            Field::new("large_utf8", DataType::LargeUtf8, true),
            Field::new("utf8_view", DataType::Utf8View, true),
        ]));

        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(Int64Array::from(vec![
                    Some(i64::MIN),
                    Some(0),
                    None,
                    Some(i64::MAX),
                ])),
                Arc::new(Float64Array::from(vec![
                    Some(f64::NAN),
                    Some(f64::INFINITY),
                    Some(f64::NEG_INFINITY),
                    Some(-0.0),
                ])),
                Arc::new(BooleanArray::from(vec![
                    Some(true),
                    Some(false),
                    None,
                    Some(true),
                ])),
                Arc::new(Date32Array::from(vec![
                    Some(0),
                    Some(19_723),
                    None,
                    Some(-1),
                ])),
                Arc::new(BinaryArray::from(vec![
                    Some(&b"\xde\xad\xbe\xef"[..]),
                    Some(&b""[..]),
                    None,
                    Some(&[0u8; 300][..]),
                ])),
                Arc::new(StringArray::from(vec![
                    Some(long_utf8.as_str()),
                    Some(""),
                    None,
                    Some("hello"),
                ])),
                Arc::new(LargeStringArray::from(vec![
                    Some(odd_utf8.as_str()),
                    None,
                    Some(""),
                    Some("large-val"),
                ])),
                Arc::new(StringViewArray::from(vec![
                    Some("short-view"),
                    Some("another-long-string-view-exceeding-twelve-bytes-inline"),
                    None,
                    Some(odd_utf8.as_str()),
                ])),
            ],
        )
        .expect("multi-type batch");

        let mut bytes = Vec::new();
        {
            let mut writer =
                ArrowWriter::try_new(&mut bytes, Arc::clone(&schema), None).expect("writer");
            writer.write(&batch).expect("write");
            writer.close().expect("close");
        }

        let host = HostContext::empty();
        let plugin = ParquetExtractor::init(&host, br#"{"max_cell_bytes":256}"#).expect("init");
        let mut mem = MemSource::new(bytes);
        let mut source = ExtractorSource::new(&mut mem);
        let mut rec = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut rec);
        let ctx = ExtractContext {
            file_name: Some("types.parquet"),
            extension: Some("parquet"),
            mime_hint: None,
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };
        plugin
            .extract_stream_v2(&host, &mut source, &ctx, &mut sink)
            .expect("extract");

        // Compare bit-for-bit against direct ArrayFormatter + 256-byte UTF-8 truncation.
        let opts = FormatOptions::default();
        let mut expected_batches = Vec::new();
        for row_idx in 0..batch.num_rows() {
            let mut expected_row = Vec::new();
            for col_idx in 0..batch.num_columns() {
                let col = batch.column(col_idx);
                if col.is_null(row_idx) {
                    continue;
                }
                let fmt = ArrayFormatter::try_new(col.as_ref(), &opts).expect("formatter");
                let val = super::truncate_utf8(fmt.value(row_idx).to_string(), 256);
                if !val.is_empty() {
                    let col_name = schema.field(col_idx).name().clone();
                    expected_row.push((
                        col_name.clone(),
                        val,
                        format!("rg=0:row={row_idx}"),
                        col_name,
                    ));
                }
            }
            if !expected_row.is_empty() {
                expected_batches.push(expected_row);
            }
        }

        assert_eq!(rec.batches.len(), expected_batches.len());
        for (actual_row, expected_row) in rec.batches.iter().zip(expected_batches.iter()) {
            let actual_tuples: Vec<_> = actual_row
                .iter()
                .map(|f| {
                    (
                        f.name.clone(),
                        f.value.clone(),
                        f.row_locator.clone(),
                        f.column.clone(),
                    )
                })
                .collect();
            assert_eq!(&actual_tuples, expected_row);
        }
    }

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

    #[test]
    #[ignore = "release throughput benchmark: cargo test --release -p ads-extractor-parquet -- --ignored --nocapture"]
    #[allow(clippy::cast_precision_loss)]
    fn bench_parquet_extract_200k_rows() {
        use arrow_array::{BooleanArray, Float64Array, LargeStringArray};
        use std::time::Instant;

        const BATCH_LEN: usize = 1_000;
        const NUM_BATCHES: usize = 200;
        const TOTAL_ROWS: usize = BATCH_LEN * NUM_BATCHES;

        let schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("email", DataType::Utf8, false),
            Field::new("department", DataType::LargeUtf8, true),
            Field::new("amount", DataType::Float64, false),
            Field::new("active", DataType::Boolean, false),
        ]));

        let ids: Vec<i64> = (0..i64::try_from(BATCH_LEN).unwrap()).collect();
        let emails: Vec<String> = (0..BATCH_LEN)
            .map(|i| format!("employee.{i:04}@corp.example.com"))
            .collect();
        let depts: Vec<Option<&str>> = (0..BATCH_LEN)
            .map(|i| (i % 10 != 0).then_some("engineering-platform-core"))
            .collect();
        let amounts: Vec<f64> = (0..BATCH_LEN).map(|i| (i as f64) * 1.25 + 10.5).collect();
        let actives: Vec<bool> = (0..BATCH_LEN).map(|i| i % 2 == 0).collect();

        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(Int64Array::from(ids)),
                Arc::new(StringArray::from(emails)),
                Arc::new(LargeStringArray::from(depts)),
                Arc::new(Float64Array::from(amounts)),
                Arc::new(BooleanArray::from(actives)),
            ],
        )
        .expect("record batch");

        let props = WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .build();
        let mut parquet_bytes = Vec::new();
        {
            let mut writer =
                ArrowWriter::try_new(&mut parquet_bytes, schema, Some(props)).expect("writer");
            for _ in 0..NUM_BATCHES {
                writer.write(&batch).expect("write");
            }
            writer.close().expect("close");
        }

        let host = HostContext::empty();
        let plugin = ParquetExtractor::init(&host, &[]).expect("init");
        let ctx = ExtractContext {
            file_name: Some("bench.parquet"),
            extension: Some("parquet"),
            mime_hint: None,
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        let mut samples_secs = Vec::with_capacity(3);
        for run in 0..4 {
            let mut mem = MemSource {
                data: parquet_bytes.clone(),
                pos: 0,
            };
            let mut source = ExtractorSource::new(&mut mem);
            let mut bench_sink = BenchSink::default();
            let mut sink = ExtractorSink::new(&mut bench_sink);

            let t0 = Instant::now();
            let out = plugin
                .extract_stream_v2(&host, &mut source, &ctx, &mut sink)
                .expect("extract");
            let elapsed = t0.elapsed();
            assert!(matches!(out, ExtractOutcome::Completed { .. }));
            assert_eq!(bench_sink.rows, TOTAL_ROWS);
            assert!(bench_sink.bytes > 0);
            if run > 0 {
                samples_secs.push(elapsed.as_secs_f64());
            }
        }
        samples_secs.sort_by(f64::total_cmp);
        let median_s = samples_secs[samples_secs.len() / 2];
        let rows_per_sec = (TOTAL_ROWS as f64) / median_s;
        println!(
            "[bench] ads-extractor-parquet: rows={TOTAL_ROWS}, median_ms={:.2}, rows_per_sec={rows_per_sec:.0}",
            median_s * 1_000.0
        );
    }
}
