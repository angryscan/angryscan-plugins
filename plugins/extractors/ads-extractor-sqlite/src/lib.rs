//! Out-of-process hardened read-only SQLite extractor plugin (`ADS_ABI_V1` v1.2).
//!
//! # Security & Hardening
//! - Reads directly over `ads_extractor_source_v1_t` (`read_at`/`total_len`) via custom read-only
//!   `sqlite3_vfs` (`"ads_ro_vfs"`) — zero temporary files and zero sidecar (`-wal`/`-shm`/`-journal`)
//!   files created on disk.
//! - Enables `SQLITE_DBCONFIG_DEFENSIVE = true`, `SQLITE_DBCONFIG_TRUSTED_SCHEMA = false`,
//!   and disables triggers, views, foreign keys, FTS3 tokenizers, and `load_extension`.
//! - Enforces `sqlite3_limit` bounds and `AntiBombLimits`.

mod vfs;

use std::borrow::Cow;
use std::fmt::Write as _;

use ads_plugin_sdk::{
    AntiBombLimits, ExtractContext, ExtractOutcome, ExtractorCapabilities, ExtractorPlugin,
    ExtractorSink, ExtractorSource, ExtractorTierScore, HostContext, LocatorSegment, NativePlugin,
    ProbeInfo, ProbeMatch, ReadPlan, RecordFieldV2, ResolvedLocatorText, SdkError, SdkResult,
};
use rusqlite::Connection;
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use serde::Deserialize;

use crate::vfs::RoSqliteConnection;

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const DEFAULT_MAX_TABLES: usize = 1_000;
const MAX_ALLOWED_TABLES: usize = 10_000;
const DEFAULT_MAX_ROWS_PER_TABLE: u64 = 10_000_000;
const MAX_ALLOWED_ROWS_PER_TABLE: u64 = 100_000_000;
const DEFAULT_MAX_CELL_BYTES: usize = 1024 * 1024;
const MAX_ALLOWED_CELL_BYTES: usize = 16 * 1024 * 1024;
const PROGRESS_INTERVAL_ROWS: u64 = 256;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_field_names)]
struct SqliteConfig {
    max_tables: usize,
    max_rows_per_table: u64,
    max_cell_bytes: usize,
}

impl Default for SqliteConfig {
    fn default() -> Self {
        Self {
            max_tables: DEFAULT_MAX_TABLES,
            max_rows_per_table: DEFAULT_MAX_ROWS_PER_TABLE,
            max_cell_bytes: DEFAULT_MAX_CELL_BYTES,
        }
    }
}

/// Native `ADS_ABI_V1` v1.2 hardened read-only SQLite extractor plugin.
#[derive(Debug)]
pub struct SqliteExtractor {
    config: SqliteConfig,
}

impl NativePlugin for SqliteExtractor {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config: SqliteConfig = if cfg_json.is_empty() {
            SqliteConfig::default()
        } else {
            serde_json::from_slice(cfg_json).map_err(|err| {
                SdkError::invalid_argument(format!("invalid sqlite plugin config JSON: {err}"))
            })?
        };
        if !(1..=MAX_ALLOWED_TABLES).contains(&config.max_tables)
            || !(1..=MAX_ALLOWED_ROWS_PER_TABLE).contains(&config.max_rows_per_table)
            || !(256..=MAX_ALLOWED_CELL_BYTES).contains(&config.max_cell_bytes)
        {
            return Err(SdkError::invalid_argument(
                "invalid sqlite config bounds (max_tables, max_rows_per_table, max_cell_bytes)",
            ));
        }
        Ok(Self { config })
    }
}

impl ExtractorPlugin for SqliteExtractor {
    fn probe(&self, info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        if info.head.len() >= SQLITE_MAGIC.len() && &info.head[..SQLITE_MAGIC.len()] == SQLITE_MAGIC
        {
            return Ok(ExtractorTierScore::supported(ProbeMatch::Magic, 98));
        }

        let ext_match = info.extension.is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "sqlite" | "sqlite3" | "db"
            )
        });
        let mime_match = info.mime_hint.is_some_and(|mime| {
            matches!(
                mime.to_ascii_lowercase().as_str(),
                "application/vnd.sqlite3" | "application/x-sqlite3"
            )
        });
        if ext_match || mime_match {
            return Ok(ExtractorTierScore::supported(ProbeMatch::ExtensionOnly, 60));
        }

        Ok(ExtractorTierScore::unsupported())
    }

    fn capabilities(&self) -> Option<ExtractorCapabilities> {
        Some(ExtractorCapabilities {
            format_name: String::from("sqlite"),
            supported_formats: vec![
                String::from("sqlite"),
                String::from("sqlite3"),
                String::from("db"),
            ],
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
            extension: Some("sqlite"),
            mime_hint: Some("application/vnd.sqlite3"),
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

        let ro_conn = RoSqliteConnection::open(source)?;
        harden_connection(&ro_conn, self.config.max_cell_bytes)?;

        let all_tables = list_user_tables(ro_conn.conn())?;
        let mut estimated = false;
        let tables_to_scan = if all_tables.len() > self.config.max_tables {
            estimated = true;
            &all_tables[..self.config.max_tables]
        } else {
            &all_tables[..]
        };

        let row_limit_per_table = match ctx.read_plan {
            ReadPlan::Full => self.config.max_rows_per_table,
            ReadPlan::FastScan { num_windows, .. } => {
                let sample_rows = num_windows.saturating_mul(64).clamp(64, 4096);
                sample_rows.min(self.config.max_rows_per_table)
            }
        };

        let max_expanded = if ctx.limits.max_expanded_bytes == 0 {
            u64::MAX
        } else {
            ctx.limits.max_expanded_bytes
        };

        let total_tables_u64 = u64::try_from(tables_to_scan.len()).unwrap_or(u64::MAX);
        sink.emit_progress(0, Some("tables"), 0, Some(total_tables_u64))?;

        let mut cumulative_bytes = 0u64;
        let mut emitted_any = false;
        let mut scratch_buf = ZeroizingScratch::with_capacity(256);
        let mut row_locator_buf = String::with_capacity(32);
        let mut cells_store: Vec<(usize, CellText<'static>)> = Vec::new();
        let mut segs_store: Vec<LocatorSegment<'static>> = Vec::new();
        let mut fields_store: Vec<RecordFieldV2<'static>> = Vec::new();

        for (table_idx, table_name) in tables_to_scan.iter().enumerate() {
            if sink.is_cancelled() {
                return Err(SdkError::io("extraction cancelled"));
            }

            let Ok(columns) = list_table_columns(ro_conn.conn(), table_name) else {
                // Skip unreadable/virtual tables whose module is disabled or unavailable
                // rather than failing the entire database scan.
                continue;
            };
            if columns.is_empty() {
                continue;
            }

            let rowid_alias = detect_rowid_alias(ro_conn.conn(), table_name, &columns);
            let quoted_table = quote_ident(table_name);
            let col_select: String = columns
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ");

            let query = match rowid_alias {
                Some(alias) => format!("SELECT {alias}, {col_select} FROM main.{quoted_table}"),
                None => format!("SELECT {col_select} FROM main.{quoted_table}"),
            };

            let Ok(mut stmt) = ro_conn.conn().prepare(&query) else {
                // Skip unreadable tables (e.g. virtual tables whose module is disabled) rather
                // than failing the whole database scan.
                continue;
            };
            let Ok(mut rows) = stmt.query([]) else {
                continue;
            };

            let col_offset = usize::from(rowid_alias.is_some());
            let mut row_index = 0u64;
            let mut pending_progress_bytes = 0u64;

            while let Some(row) = rows
                .next()
                .map_err(|err| SdkError::io(format!("SQLite row read error: {err}")))?
            {
                if sink.is_cancelled() {
                    return Err(SdkError::io("extraction cancelled"));
                }
                if row_index >= row_limit_per_table {
                    estimated = true;
                    break;
                }

                scratch_buf.clear();
                let mut cells: Vec<(usize, CellText<'_>)> = recycle_vec(cells_store);
                let mut row_bytes = 0u64;
                for i in 0..columns.len() {
                    let val_ref = row
                        .get_ref(i + col_offset)
                        .map_err(|err| SdkError::io(format!("SQLite cell read error: {err}")))?;
                    if let Some(cell_text) = append_sqlite_value(
                        val_ref,
                        self.config.max_cell_bytes,
                        scratch_buf.as_mut_string(),
                    ) {
                        let cell_len = u64::try_from(cell_text.len()).unwrap_or(u64::MAX);
                        row_bytes = row_bytes.saturating_add(cell_len);
                        cells.push((i, cell_text));
                    }
                }

                if !cells.is_empty() {
                    cumulative_bytes = cumulative_bytes.saturating_add(row_bytes);
                    if cumulative_bytes > max_expanded {
                        return Err(SdkError::resource_limit(
                            "extracted SQLite text exceeds AntiBombLimits::max_expanded_bytes",
                        ));
                    }

                    row_locator_buf.clear();
                    if rowid_alias.is_some()
                        && let Ok(ValueRef::Integer(id)) = row.get_ref(0)
                    {
                        let _ = write!(row_locator_buf, "rowid={id}");
                    } else {
                        let _ = write!(row_locator_buf, "row={row_index}");
                    }
                    let row_locator = row_locator_buf.as_str();
                    let scratch_str = scratch_buf.as_str();

                    // Strictly 1 logical row = 1 RecordBatch.
                    let mut segs: Vec<LocatorSegment<'_>> = recycle_vec(segs_store);
                    for (col_idx, cell_text) in &cells {
                        segs.push(LocatorSegment::DbRecord {
                            schema: Some("main"),
                            table: table_name.as_str(),
                            row_locator,
                            column: columns[*col_idx].as_str(),
                            byte_range: Some((
                                0,
                                u64::try_from(cell_text.len()).unwrap_or(u64::MAX),
                            )),
                        });
                    }

                    let mut fields: Vec<RecordFieldV2<'_>> = recycle_vec(fields_store);
                    for (idx, (col_idx, cell_text)) in cells.iter().enumerate() {
                        fields.push(RecordFieldV2 {
                            name: columns[*col_idx].as_str(),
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
                    pending_progress_bytes = pending_progress_bytes.saturating_add(row_bytes);
                }

                cells_store = recycle_vec(cells);
                row_index = row_index.saturating_add(1);
                if row_index % PROGRESS_INTERVAL_ROWS == 0 {
                    let done_tables = u64::try_from(table_idx).unwrap_or(u64::MAX);
                    sink.emit_progress(
                        pending_progress_bytes,
                        Some("tables"),
                        done_tables,
                        Some(total_tables_u64),
                    )?;
                    pending_progress_bytes = 0;
                }
            }

            let done_tables = u64::try_from(table_idx + 1).unwrap_or(u64::MAX);
            sink.emit_progress(
                pending_progress_bytes,
                Some("tables"),
                done_tables,
                Some(total_tables_u64),
            )?;
        }

        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: emitted_any.then(|| String::from("utf-8")),
            detected_format: Some(String::from("sqlite")),
        })
    }

    fn resolve_locator_text(
        &self,
        _host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        segments: &[LocatorSegment<'_>],
    ) -> SdkResult<Option<ResolvedLocatorText>> {
        let Some((schema, table, row_locator, column)) = extract_db_record_segment(segments) else {
            return Ok(None);
        };
        if let Some(s) = schema
            && s != "main"
        {
            return Ok(None);
        }

        let ro_conn = RoSqliteConnection::open(source)?;
        harden_connection(&ro_conn, self.config.max_cell_bytes)?;

        // Verify table and column exist in sqlite_master / PRAGMA table_info before querying.
        let tables = list_user_tables(ro_conn.conn())?;
        if !tables.iter().any(|t| t == table) {
            return Ok(None);
        }
        let columns = list_table_columns(ro_conn.conn(), table)?;
        if !columns.iter().any(|c| c == column) {
            return Ok(None);
        }

        let quoted_table = quote_ident(table);
        let quoted_col = quote_ident(column);

        let text_opt = if let Some(rowid_str) = row_locator.strip_prefix("rowid=") {
            let Ok(rowid) = rowid_str.parse::<i64>() else {
                return Ok(None);
            };
            let Some(alias) = detect_rowid_alias(ro_conn.conn(), table, &columns) else {
                return Ok(None);
            };
            let sql = format!("SELECT {quoted_col} FROM main.{quoted_table} WHERE {alias} = ?1");
            let mut stmt = ro_conn
                .conn()
                .prepare(&sql)
                .map_err(|err| SdkError::io(format!("SQLite reveal prepare error: {err}")))?;
            let mut rows = stmt
                .query([rowid])
                .map_err(|err| SdkError::io(format!("SQLite reveal query error: {err}")))?;
            if let Some(row) = rows
                .next()
                .map_err(|err| SdkError::io(format!("SQLite reveal row error: {err}")))?
            {
                let val_ref = row
                    .get_ref(0)
                    .map_err(|err| SdkError::io(format!("SQLite reveal cell error: {err}")))?;
                format_sqlite_value(val_ref, self.config.max_cell_bytes)
            } else {
                None
            }
        } else if let Some(row_idx_str) = row_locator.strip_prefix("row=") {
            let Ok(row_idx) = row_idx_str.parse::<i64>() else {
                return Ok(None);
            };
            if row_idx < 0 {
                return Ok(None);
            }
            let sql = format!("SELECT {quoted_col} FROM main.{quoted_table} LIMIT 1 OFFSET ?1");
            let mut stmt = ro_conn
                .conn()
                .prepare(&sql)
                .map_err(|err| SdkError::io(format!("SQLite reveal prepare error: {err}")))?;
            let mut rows = stmt
                .query([row_idx])
                .map_err(|err| SdkError::io(format!("SQLite reveal query error: {err}")))?;
            if let Some(row) = rows
                .next()
                .map_err(|err| SdkError::io(format!("SQLite reveal row error: {err}")))?
            {
                let val_ref = row
                    .get_ref(0)
                    .map_err(|err| SdkError::io(format!("SQLite reveal cell error: {err}")))?;
                format_sqlite_value(val_ref, self.config.max_cell_bytes)
            } else {
                None
            }
        } else {
            return Ok(None);
        };

        let Some(text) = text_opt else {
            return Ok(None);
        };

        Ok(Some(ResolvedLocatorText {
            text,
            format: Some(String::from("sqlite")),
            schema: Some(String::from("main")),
            table: Some(table.to_owned()),
            row_locator: Some(row_locator.to_owned()),
            column_name: Some(column.to_owned()),
            header_line: None,
        }))
    }
}

fn harden_connection(ro_conn: &RoSqliteConnection<'_>, max_cell_bytes: usize) -> SdkResult<()> {
    let conn = ro_conn.conn();
    let configs = [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, false),
    ];
    for (cfg, val) in configs {
        conn.set_db_config(cfg, val).map_err(|err| {
            SdkError::io(format!("failed to apply SQLite hardening config: {err}"))
        })?;
    }
    ro_conn.disable_load_extension()?;
    conn.execute_batch("PRAGMA temp_store = MEMORY;")
        .map_err(|err| SdkError::io(format!("failed to set SQLite temp_store=MEMORY: {err}")))?;

    let length_limit = i32::try_from(max_cell_bytes.max(1024 * 1024)).unwrap_or(16 * 1024 * 1024);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, length_limit);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_COLUMN, 512);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 64);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 16);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 64 * 1024);

    Ok(())
}

fn list_user_tables(conn: &Connection) -> SdkResult<Vec<String>> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM main.sqlite_master \
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )
        .map_err(|err| SdkError::io(format!("failed to query sqlite_master: {err}")))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| SdkError::io(format!("failed to iterate sqlite_master: {err}")))?;
    let mut tables = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|err| SdkError::io(format!("failed to read sqlite_master row: {err}")))?
    {
        if let Ok(name) = row.get::<_, String>(0) {
            tables.push(name);
        }
    }
    Ok(tables)
}

fn list_table_columns(conn: &Connection, table_name: &str) -> SdkResult<Vec<String>> {
    let quoted = quote_ident(table_name);
    let sql = format!("PRAGMA main.table_info({quoted})");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|err| SdkError::io(format!("failed to prepare PRAGMA table_info: {err}")))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| SdkError::io(format!("failed to execute PRAGMA table_info: {err}")))?;
    let mut cols = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|err| SdkError::io(format!("failed to read PRAGMA table_info row: {err}")))?
    {
        // Column 1 in PRAGMA table_info is `name`.
        if let Ok(col_name) = row.get::<_, String>(1) {
            cols.push(col_name);
        }
    }
    Ok(cols)
}

fn detect_rowid_alias(
    conn: &Connection,
    table_name: &str,
    columns: &[String],
) -> Option<&'static str> {
    let quoted = quote_ident(table_name);
    for alias in ["_rowid_", "rowid", "oid"] {
        if columns.iter().any(|c| c.eq_ignore_ascii_case(alias)) {
            continue;
        }
        let check_sql = format!("SELECT {alias} FROM main.{quoted} LIMIT 0");
        if conn.prepare(&check_sql).is_ok() {
            return Some(alias);
        }
    }
    None
}

fn quote_ident(ident: &str) -> String {
    let mut out = String::with_capacity(ident.len() + 2);
    out.push('"');
    for ch in ident.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
    out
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

#[inline]
fn recycle_vec<T, U>(mut v: Vec<T>) -> Vec<U> {
    v.clear();
    v.into_iter().map(|_| unreachable!()).collect()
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

fn append_sqlite_value<'a>(
    val: ValueRef<'a>,
    max_cell_bytes: usize,
    scratch: &mut String,
) -> Option<CellText<'a>> {
    match val {
        ValueRef::Null | ValueRef::Blob(_) => None,
        ValueRef::Text(bytes) => match String::from_utf8_lossy(bytes) {
            Cow::Borrowed(s) => {
                let truncated = truncate_utf8_str(s, max_cell_bytes);
                (!truncated.is_empty()).then_some(CellText::Borrowed(truncated))
            }
            Cow::Owned(lossy) => {
                let truncated = truncate_utf8_str(&lossy, max_cell_bytes);
                if truncated.is_empty() {
                    None
                } else {
                    let start = scratch.len();
                    scratch.push_str(truncated);
                    Some(CellText::Scratch {
                        start,
                        end: scratch.len(),
                    })
                }
            }
        },
        ValueRef::Integer(i) => {
            let start = scratch.len();
            let _ = write!(scratch, "{i}");
            truncate_scratch_utf8(scratch, start, max_cell_bytes);
            let end = scratch.len();
            (end > start).then_some(CellText::Scratch { start, end })
        }
        ValueRef::Real(f) => {
            let start = scratch.len();
            let _ = write!(scratch, "{f}");
            truncate_scratch_utf8(scratch, start, max_cell_bytes);
            let end = scratch.len();
            (end > start).then_some(CellText::Scratch { start, end })
        }
    }
}

fn format_sqlite_value(val: ValueRef<'_>, max_cell_bytes: usize) -> Option<String> {
    let mut raw = match val {
        ValueRef::Null | ValueRef::Blob(_) => return None,
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(f) => f.to_string(),
        ValueRef::Text(bytes) => String::from_utf8_lossy(bytes).into_owned(),
    };
    if raw.is_empty() {
        return None;
    }
    if raw.len() <= max_cell_bytes {
        return Some(raw);
    }
    let mut end = max_cell_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw.truncate(end);
    Some(raw)
}

fn extract_db_record_segment<'a>(
    segments: &'a [LocatorSegment<'a>],
) -> Option<(Option<&'a str>, &'a str, &'a str, &'a str)> {
    match segments {
        [
            LocatorSegment::DbRecord {
                schema,
                table,
                row_locator,
                column,
                ..
            },
        ]
        | [
            LocatorSegment::DbRecord {
                schema,
                table,
                row_locator,
                column,
                ..
            },
            LocatorSegment::FileByteRange { .. },
        ] => Some((*schema, *table, *row_locator, *column)),
        _ => None,
    }
}

ads_plugin_sdk::export_native_plugin!(
    kind: extractor,
    plugin: SqliteExtractor,
    id: "ads-extractor-sqlite",
    version: env!("CARGO_PKG_VERSION"),
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_2,
);

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use ads_plugin::manifest::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::traits::{ExtractorSinkOps, ExtractorSourceOps};
    use ads_plugin_sdk::{
        AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorPlugin,
        ExtractorSink, ExtractorSource, HostContext, LocatorSegment, NativePlugin, OffsetMap,
        ProbeInfo, ProbeMatch, ReadPlan, RecordField, RecordFieldV2, SdkError, SdkResult,
    };
    use rusqlite::Connection;
    use tempfile::TempDir;

    use super::SqliteExtractor;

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
        schema: Option<String>,
        table: String,
        row_locator: String,
        column: String,
    }

    #[derive(Default)]
    struct RecordingSink {
        batches: Vec<Vec<RecordedField>>,
        progress_count: usize,
        cancelled: bool,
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
                        schema,
                        table,
                        row_locator,
                        column,
                        ..
                    },
                ] = f.locator_segments
                {
                    row.push(RecordedField {
                        name: f.name.to_owned(),
                        value: f.value.to_owned(),
                        schema: schema.map(str::to_owned),
                        table: (*table).to_owned(),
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
            self.cancelled
        }
    }

    fn make_host() -> HostContext<'static> {
        HostContext::empty()
    }

    fn build_hostile_sqlite_db(dir: &Path) -> Vec<u8> {
        let db_path = dir.join("hostile.sqlite");
        let conn = Connection::open(&db_path).expect("create sqlite db");
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE parent (id INTEGER PRIMARY KEY);
             INSERT INTO parent (id) VALUES (1);
             CREATE TABLE customers (
                 id INTEGER PRIMARY KEY,
                 parent_id INTEGER REFERENCES parent(id),
                 email TEXT,
                 note TEXT
             );
             CREATE TABLE trigger_log (fired INTEGER);
             CREATE TRIGGER hostile_trig AFTER INSERT ON customers BEGIN
                 INSERT INTO trigger_log VALUES (1);
             END;
             CREATE VIEW hostile_view AS SELECT email FROM customers;
             CREATE TABLE kv_norowid (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
             INSERT INTO customers (id, parent_id, email, note) VALUES
                 (1, 1, 'alice@example.com', 'card 4532 0151 1283 0366'),
                 (2, 1, 'bob@example.com', 'safe note');
             INSERT INTO kv_norowid (k, v) VALUES ('secret_key', 'charlie@example.com');
             PRAGMA wal_checkpoint(FULL);",
        )
        .expect("populate hostile db");
        drop(conn);
        let bytes = fs::read(&db_path).expect("read sqlite bytes");
        assert_eq!(
            &bytes[18..20],
            &[2, 2],
            "hostile fixture must retain WAL format version bytes [2, 2] in SQLite header"
        );
        bytes
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_toml = fs::read_to_string(dir.join("manifest.toml")).expect("manifest");
        let manifest = PluginManifest::from_toml_unchecked_core(&manifest_toml).expect("valid");
        assert_eq!(manifest.id, "ads-extractor-sqlite");

        let schema_str = fs::read_to_string(dir.join("config.schema.json")).expect("schema");
        let _ = ConfigSchema::from_json_str(&schema_str).expect("valid schema");
        let _ = PluginLocales::from_dir(&dir.join("locales")).expect("valid locales");
    }

    #[test]
    fn probe_matches_magic_and_extension() {
        let host = make_host();
        let plugin = SqliteExtractor::init(&host, &[]).expect("init");

        let magic = plugin
            .probe(&ProbeInfo {
                head: b"SQLite format 3\0extra",
                tail: None,
                file_name: Some("data.bin"),
                extension: Some("bin"),
                mime_hint: None,
                total_len: Some(4096),
            })
            .expect("probe");
        assert!(magic.supported);
        assert_eq!(magic.probe_match, ProbeMatch::Magic);

        let ext = plugin
            .probe(&ProbeInfo {
                head: b"not-sqlite",
                tail: None,
                file_name: Some("app.sqlite3"),
                extension: Some("sqlite3"),
                mime_hint: None,
                total_len: Some(10),
            })
            .expect("probe");
        assert!(ext.supported);
        assert_eq!(ext.probe_match, ProbeMatch::ExtensionOnly);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn hostile_sqlite_extracts_one_row_per_batch_and_resolves_reveal_without_sidecars() {
        let tmp = TempDir::new().expect("tempdir");
        let db_bytes = build_hostile_sqlite_db(tmp.path());

        let host = make_host();
        let plugin = SqliteExtractor::init(&host, &[]).expect("init");

        let mut mem = MemSource::new(db_bytes.clone());
        let mut source = ExtractorSource::new(&mut mem);
        let mut rec = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut rec);
        let ctx = ExtractContext {
            file_name: Some("hostile.sqlite"),
            extension: Some("sqlite"),
            mime_hint: Some("application/vnd.sqlite3"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        let outcome = plugin
            .extract_stream_v2(&host, &mut source, &ctx, &mut sink)
            .expect("extract_stream_v2");
        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("sqlite")),
            }
        );
        assert!(rec.progress_count > 0);

        // Expect 1 row per batch for:
        // customers (2 rows), kv_norowid (1 row), parent (1 row), trigger_log (2 rows from setup INSERTs)
        let customer_rows: Vec<_> = rec
            .batches
            .iter()
            .filter(|b| b.first().is_some_and(|f| f.table == "customers"))
            .collect();
        assert_eq!(customer_rows.len(), 2);
        assert!(customer_rows[0].iter().any(|f| {
            f.name == "email"
                && f.schema.as_deref() == Some("main")
                && f.column == "email"
                && f.value == "alice@example.com"
                && f.row_locator == "rowid=1"
        }));

        let norowid_rows: Vec<_> = rec
            .batches
            .iter()
            .filter(|b| b.first().is_some_and(|f| f.table == "kv_norowid"))
            .collect();
        assert_eq!(norowid_rows.len(), 1);
        assert!(norowid_rows[0].iter().any(|f| f.column == "v"
            && f.value == "charlie@example.com"
            && f.row_locator == "row=0"));

        // Hostile view must NOT be scanned as a table, and trigger_log must have only the 2 setup rows.
        assert!(
            !rec.batches
                .iter()
                .any(|b| b.first().is_some_and(|f| f.table == "hostile_view"))
        );
        let trigger_rows_count = rec
            .batches
            .iter()
            .filter(|b| b.first().is_some_and(|f| f.table == "trigger_log"))
            .count();
        assert_eq!(
            trigger_rows_count, 2,
            "trigger_log must remain at 2 setup rows (0 new trigger firings)"
        );

        // Verify hardening directly on RoSqliteConnection: views disabled, DML rejected.
        {
            let mut mem_h = MemSource::new(db_bytes.clone());
            let mut src_h = ExtractorSource::new(&mut mem_h);
            let ro_conn = super::RoSqliteConnection::open(&mut src_h).expect("open ro_conn");
            super::harden_connection(&ro_conn, 1024 * 1024).expect("harden");
            assert!(
                ro_conn
                    .conn()
                    .prepare("SELECT * FROM main.hostile_view")
                    .is_err(),
                "hardened connection must block queries against views"
            );
            assert!(
                ro_conn
                    .conn()
                    .execute(
                        "INSERT INTO main.customers (id, parent_id, email, note) VALUES (99, 1, 'x@y.z', 'n')",
                        []
                    )
                    .is_err(),
                "hardened read-only VFS connection must reject INSERT"
            );
        }

        // Reveal via rowid=1 and WITHOUT ROWID row=0.
        let mut mem2 = MemSource::new(db_bytes.clone());
        let mut source2 = ExtractorSource::new(&mut mem2);
        let resolved = plugin
            .resolve_locator_text(
                &host,
                &mut source2,
                &[LocatorSegment::DbRecord {
                    schema: Some("main"),
                    table: "customers",
                    row_locator: "rowid=1",
                    column: "note",
                    byte_range: None,
                }],
            )
            .expect("resolve rowid=1")
            .expect("some resolved");
        assert_eq!(resolved.text, "card 4532 0151 1283 0366");
        assert_eq!(resolved.format.as_deref(), Some("sqlite"));
        assert_eq!(resolved.table.as_deref(), Some("customers"));
        assert_eq!(resolved.row_locator.as_deref(), Some("rowid=1"));
        assert_eq!(resolved.column_name.as_deref(), Some("note"));

        let mut mem3 = MemSource::new(db_bytes.clone());
        let mut source3 = ExtractorSource::new(&mut mem3);
        let resolved_nr = plugin
            .resolve_locator_text(
                &host,
                &mut source3,
                &[LocatorSegment::DbRecord {
                    schema: Some("main"),
                    table: "kv_norowid",
                    row_locator: "row=0",
                    column: "v",
                    byte_range: None,
                }],
            )
            .expect("resolve without rowid")
            .expect("some resolved");
        assert_eq!(resolved_nr.text, "charlie@example.com");

        // Passing rowid= to a WITHOUT ROWID table must return Ok(None), not Err.
        let mut mem4 = MemSource::new(db_bytes);
        let mut source4 = ExtractorSource::new(&mut mem4);
        let missing_rowid = plugin
            .resolve_locator_text(
                &host,
                &mut source4,
                &[LocatorSegment::DbRecord {
                    schema: Some("main"),
                    table: "kv_norowid",
                    row_locator: "rowid=1",
                    column: "v",
                    byte_range: None,
                }],
            )
            .expect("resolve rowid on without-rowid table");
        assert!(missing_rowid.is_none());
    }

    #[test]
    fn skips_virtual_table_with_unknown_module_and_scans_remaining_tables() {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("with_virtual.sqlite");
        let conn = Connection::open(&db_path).expect("create db");
        conn.execute_batch(
            "CREATE TABLE contacts (id INTEGER PRIMARY KEY, email TEXT);
             INSERT INTO contacts (id, email) VALUES (1, 'keep_scanning@example.com');
             PRAGMA writable_schema = ON;
             INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql) VALUES
                 ('table', 'aa_broken_vtab', 'aa_broken_vtab', 0, 'CREATE VIRTUAL TABLE aa_broken_vtab USING nonexistent_mod(x)');
             PRAGMA writable_schema = OFF;",
        )
        .expect("create virtual table entry");
        drop(conn);
        let db_bytes = fs::read(&db_path).expect("read db");

        let host = make_host();
        let plugin = SqliteExtractor::init(&host, &[]).expect("init");
        let mut mem = MemSource::new(db_bytes);
        let mut source = ExtractorSource::new(&mut mem);
        let mut rec = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut rec);
        let ctx = ExtractContext {
            file_name: Some("with_virtual.sqlite"),
            extension: Some("sqlite"),
            mime_hint: None,
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        let outcome = plugin
            .extract_stream_v2(&host, &mut source, &ctx, &mut sink)
            .expect("must skip unreadable virtual table and scan contacts");
        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("sqlite")),
            }
        );
        assert!(
            rec.batches.iter().any(|row| {
                row.iter()
                    .any(|f| f.table == "contacts" && f.value == "keep_scanning@example.com")
            }),
            "expected PII from contacts table after skipping broken virtual table"
        );
    }

    #[test]
    fn preserves_exact_sqlite_value_formatting_and_utf8_truncation() {
        use rusqlite::types::ValueRef;

        let emoji_tail = format!("x{}", "🌍".repeat(80)); // 1 + 320 B -> truncated at 256 B to 253 B
        let invalid_utf8 = [b'a', 0xFF, b'b'];
        let mut invalid_near_boundary = vec![b'z'; 255];
        invalid_near_boundary.push(0xFF); // replacement char U+FFFD is 3 bytes -> 258 B -> truncated to 255 B

        let samples: &[ValueRef<'_>] = &[
            ValueRef::Null,
            ValueRef::Blob(b"\x01\x02\x03"),
            ValueRef::Integer(i64::MIN),
            ValueRef::Integer(0),
            ValueRef::Integer(i64::MAX),
            ValueRef::Real(0.0),
            ValueRef::Real(-0.0),
            ValueRef::Real(1234.5678),
            ValueRef::Real(f64::INFINITY),
            ValueRef::Real(f64::NEG_INFINITY),
            ValueRef::Text(b""),
            ValueRef::Text(b"alice@example.com"),
            ValueRef::Text(emoji_tail.as_bytes()),
            ValueRef::Text(&invalid_utf8),
            ValueRef::Text(&invalid_near_boundary),
        ];

        let mut scratch = String::new();
        for &val in samples {
            scratch.clear();
            let expected = super::format_sqlite_value(val, 256);
            let actual =
                super::append_sqlite_value(val, 256, &mut scratch).map(|c| c.as_str(&scratch));
            assert_eq!(actual, expected.as_deref(), "mismatch for {val:?}");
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
    #[ignore = "release throughput benchmark: cargo test --release -p ads-extractor-sqlite -- --ignored --nocapture"]
    #[allow(clippy::cast_precision_loss)]
    fn bench_sqlite_extract_150k_rows() {
        use std::time::Instant;

        const TOTAL_ROWS: usize = 150_000;

        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("bench.sqlite");
        {
            let mut conn = Connection::open(&db_path).expect("open bench sqlite");
            conn.execute_batch(
                "PRAGMA synchronous = OFF;
                 PRAGMA journal_mode = MEMORY;
                 CREATE TABLE customers (
                     id INTEGER PRIMARY KEY,
                     email TEXT NOT NULL,
                     department TEXT,
                     amount REAL NOT NULL,
                     tier INTEGER NOT NULL
                 );",
            )
            .expect("create schema");
            let tx = conn.transaction().expect("begin tx");
            {
                let mut stmt = tx
                    .prepare(
                        "INSERT INTO customers (id, email, department, amount, tier) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                    )
                    .expect("prepare insert");
                for i in 0..TOTAL_ROWS {
                    let id = i64::try_from(i + 1).unwrap();
                    let email = format!("employee.{:04}@corp.example.com", i % 1_000);
                    let dept = (i % 10 != 0).then_some("engineering-platform-core");
                    let amount = ((i % 1_000) as f64) * 1.25 + 10.5;
                    let tier = i64::try_from(i % 5).unwrap();
                    stmt.execute(rusqlite::params![id, email, dept, amount, tier])
                        .expect("insert");
                }
            }
            tx.commit().expect("commit");
        }
        let db_bytes = fs::read(&db_path).expect("read bench sqlite");

        let host = make_host();
        let plugin = SqliteExtractor::init(&host, &[]).expect("init");
        let ctx = ExtractContext {
            file_name: Some("bench.sqlite"),
            extension: Some("sqlite"),
            mime_hint: Some("application/vnd.sqlite3"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        let mut samples_secs = Vec::with_capacity(3);
        for run in 0..4 {
            let mut mem = MemSource::new(db_bytes.clone());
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
            "[bench] ads-extractor-sqlite: rows={TOTAL_ROWS}, median_ms={:.2}, rows_per_sec={rows_per_sec:.0}",
            median_s * 1_000.0
        );
    }
}
