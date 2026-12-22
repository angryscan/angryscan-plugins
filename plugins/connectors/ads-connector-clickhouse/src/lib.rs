//! Read-only `ClickHouse` tabular connector plugin (`ADS_ABI_V1` v1.4).

pub mod client;
pub mod config;
pub mod sql_gen;

use std::fmt;
use std::sync::Arc;

use ads_connector_common::fast_scan::FastScanLimiter;
use ads_connector_common::filter::PathGlobFilter;
use ads_connector_common::row_locator::{TypedKeyValue, encode_row_locator};
use ads_connector_common::runtime::{DEFAULT_WORKER_THREADS, PluginTokioRuntime};
use ads_plugin::native_abi::ADS_READ_PLAN_FAST_SCAN;
use ads_plugin_sdk::traits::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpenMode,
    ConnectorOpenOptions, ConnectorPlugin, ConnectorRowBatchV2, ConnectorWriteReader,
    ConnectorWriteRequest, ConnectorWriteResult, DiscoverCallbacks, DiscoveredObject, MutableSlice,
    NativePlugin, OwnedLocatorSegment, OwnedRecordField, OwnedRecordRow,
};
use ads_plugin_sdk::{
    ADS_ABI_MINOR_V1_4, ADS_CONNECTOR_CAP_CURSOR_RESUME, ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN,
    ADS_CONNECTOR_CAP_RECORD_STREAM, ADS_CONNECTOR_CAP_TEST_CONNECTION, ConnectorCallCancel,
    ConnectorCancelToken, HostContext, SdkError, SdkResult,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::client::{ClickHouseClient, ColumnInfo, DiscoveredTable};
use crate::config::{ClickHouseConfig, ClickHouseTableKey};
use crate::sql_gen::{
    CH_CURSOR_VERSION, ChCursor, build_reveal_query, build_select_query, parse_reveal_segments,
};

/// Native `ClickHouse` tabular connector plugin.
pub struct ClickHouseConnector {
    config: ClickHouseConfig,
    client: ClickHouseClient,
    runtime: Arc<PluginTokioRuntime>,
}

impl fmt::Debug for ClickHouseConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClickHouseConnector")
            .field("config", &self.config)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

/// Active per-table read handle.
pub struct ClickHouseObjectHandle {
    database: String,
    table: String,
    columns: Vec<ColumnInfo>,
    cursor_columns: Vec<String>,
    cursor_indices: Vec<usize>,
    reveal_columns: Vec<String>,
    reveal_indices: Vec<usize>,
    state: HandleState,
    limiter: FastScanLimiter,
    cancel: ConnectorCancelToken,
    exhausted: bool,
}

enum HandleState {
    Keyset {
        last_values: Option<Vec<TypedKeyValue>>,
    },
    Streaming {
        rx: mpsc::Receiver<SdkResult<Vec<Option<String>>>>,
        cancel_token: CancellationToken,
    },
}

impl Drop for ClickHouseObjectHandle {
    fn drop(&mut self) {
        if let HandleState::Streaming { cancel_token, .. } = &self.state {
            cancel_token.cancel();
        }
    }
}

impl fmt::Debug for ClickHouseObjectHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClickHouseObjectHandle")
            .field("database", &self.database)
            .field("table", &self.table)
            .field("cursor_columns", &self.cursor_columns)
            .field("reveal_columns", &self.reveal_columns)
            .field("limiter", &self.limiter)
            .field("exhausted", &self.exhausted)
            .finish_non_exhaustive()
    }
}

impl NativePlugin for ClickHouseConnector {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = ClickHouseConfig::from_json(cfg_json)?;
        let client = ClickHouseClient::new(&config)?;
        let runtime = Arc::new(PluginTokioRuntime::new(
            "clickhouse",
            DEFAULT_WORKER_THREADS,
        )?);
        Ok(Self {
            config,
            client,
            runtime,
        })
    }
}

impl ConnectorPlugin for ClickHouseConnector {
    type ObjectHandle = ClickHouseObjectHandle;

    fn capabilities(&self) -> ConnectorCapabilities {
        ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM
                | ADS_CONNECTOR_CAP_CURSOR_RESUME
                | ADS_CONNECTOR_CAP_TEST_CONNECTION
                | ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN,
            max_concurrent_opens: 4,
            uri_schemes: vec![String::from("clickhouse"), String::from("ch")],
        }
    }

    fn test_connection(
        &self,
        _host: &HostContext<'_>,
        cancel: &ConnectorCallCancel<'_>,
        out_detail: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let detail = self.test_connection_detail(|| cancel.is_cancelled())?;
        out_detail.write_bytes(detail.as_bytes())
    }

    fn discover(&self, callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()> {
        self.emit_discovered_tables(None, None, callbacks)
    }

    fn discover_v2(
        &self,
        _host: &HostContext<'_>,
        ctx: &ConnectorDiscoverContext<'_>,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        self.emit_discovered_tables(ctx.include_globs_json, ctx.exclude_globs_json, callbacks)
    }

    fn open_object(
        &self,
        opaque_key: &str,
        mode: ConnectorOpenMode,
    ) -> SdkResult<Self::ObjectHandle> {
        let opts = ConnectorOpenOptions {
            mode,
            read_plan_kind: 0,
            fast_scan_max_rows: 0,
            fast_scan_max_bytes: 0,
            resume_cursor: None,
            cancel: ConnectorCancelToken::none(),
        };
        self.open_table_handle(opaque_key, &opts)
    }

    fn open_object_v2(
        &self,
        _host: &HostContext<'_>,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<Self::ObjectHandle> {
        self.open_table_handle(opaque_key, opts)
    }

    fn get_object_meta(&self, _handle: &Self::ObjectHandle) -> SdkResult<ConnectorObjectMeta> {
        Ok(ConnectorObjectMeta {
            total_len: None,
            mtime_ns: None,
            supports_random_access: false,
            etag_or_inode: None,
            content_type: Some(String::from("application/x-ads-db-table")),
        })
    }

    fn read_bytes(
        &self,
        _handle: &mut Self::ObjectHandle,
        _out_buf: &mut [u8],
    ) -> SdkResult<usize> {
        Err(SdkError::unsupported(
            "clickhouse tabular connector does not support raw byte reads",
        ))
    }

    fn read_bytes_at(
        &self,
        _handle: &Self::ObjectHandle,
        _offset: u64,
        _out_buf: &mut [u8],
    ) -> SdkResult<usize> {
        Err(SdkError::unsupported(
            "clickhouse tabular connector does not support random-access reads",
        ))
    }

    fn next_row_batch(
        &self,
        handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<Vec<OwnedRecordRow>>> {
        Ok(self.next_row_batch_v2(handle)?.map(|b| b.rows))
    }

    fn next_row_batch_v2(
        &self,
        handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<ConnectorRowBatchV2>> {
        if handle.exhausted || handle.limiter.is_exhausted() {
            return Ok(None);
        }
        if handle.cancel.is_cancelled() {
            return Err(SdkError::cancelled("clickhouse batch fetch cancelled"));
        }

        let batch_limit = effective_batch_limit(self.config.batch_size, &handle.limiter);
        if batch_limit == 0 {
            handle.exhausted = true;
            return Ok(None);
        }

        match handle.state {
            HandleState::Keyset { .. } => self.next_keyset_batch(handle, batch_limit),
            HandleState::Streaming { .. } => self.next_streaming_batch(handle, batch_limit),
        }
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        segments_json: &[u8],
        out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let bytes = self.reveal_bytes(segments_json)?;
        out_buf.write_bytes(&bytes)
    }

    fn write_object(
        &self,
        _host: &HostContext<'_>,
        _req: &ConnectorWriteRequest<'_>,
        _reader: &mut ConnectorWriteReader<'_>,
        _backup_uri: &mut MutableSlice<'_>,
    ) -> SdkResult<ConnectorWriteResult> {
        Err(SdkError::unsupported("tabular connector is read-only"))
    }

    fn resolve_uri_to_key(
        &self,
        uri: &str,
        out_opaque_key: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let key = self.config.parse_table_uri(uri)?;
        let encoded = key.to_opaque_key()?;
        out_opaque_key.write_bytes(encoded.as_bytes())
    }
}

impl ClickHouseConnector {
    fn reveal_bytes(&self, segments_json: &[u8]) -> SdkResult<Vec<u8>> {
        let target = parse_reveal_segments(segments_json)?;
        let configured_keys = self.config.reveal_keys_for(&target.database, &target.table);
        if configured_keys.is_empty() {
            return Err(SdkError::unsupported(
                "clickhouse reveal requires reveal_key_columns or cursor_key_columns",
            ));
        }
        let provided_cols: Vec<&str> = target.keys.iter().map(|(k, _)| k.as_str()).collect();
        let expected_cols: Vec<&str> = configured_keys.iter().map(String::as_str).collect();
        if provided_cols != expected_cols {
            return Err(SdkError::invalid_argument(format!(
                "clickhouse reveal key columns {provided_cols:?} do not match configured keys {expected_cols:?}"
            )));
        }

        let sql = build_reveal_query(
            &target.database,
            &target.table,
            &target.column,
            &target.keys,
        )?;
        let client = self.client.clone();
        let rows = self
            .runtime
            .block_on(client.query_compact_rows(&sql, 1, || false))?;
        let Some(mut row) = rows.into_iter().next() else {
            return Err(SdkError::not_found("target row not found for locator"));
        };
        let text = row.pop().flatten().unwrap_or_default();
        Ok(text.into_bytes())
    }

    fn test_connection_detail<C: Fn() -> bool>(&self, is_cancelled: C) -> SdkResult<String> {
        let client = self.client.clone();
        let version = self
            .runtime
            .block_on_cancellable(client.ping(&is_cancelled), &is_cancelled)?;
        Ok(format!(
            "connected (ClickHouse): {}",
            if version.is_empty() {
                "unknown"
            } else {
                &version
            }
        ))
    }

    fn discover_filtered_tables<C: Fn() -> bool>(
        &self,
        include_globs_json: Option<&str>,
        exclude_globs_json: Option<&str>,
        is_cancelled: C,
    ) -> SdkResult<Vec<DiscoveredTable>> {
        let mut includes = self.config.include_tables.clone();
        let mut excludes = self.config.exclude_tables.clone();
        if let Some(raw) = include_globs_json {
            let extra: Vec<String> = serde_json::from_str(raw).map_err(|err| {
                SdkError::invalid_argument(format!("invalid include_globs_json: {err}"))
            })?;
            includes.extend(extra);
        }
        if let Some(raw) = exclude_globs_json {
            let extra: Vec<String> = serde_json::from_str(raw).map_err(|err| {
                SdkError::invalid_argument(format!("invalid exclude_globs_json: {err}"))
            })?;
            excludes.extend(extra);
        }
        let filter = PathGlobFilter::compile(&includes, &excludes)?;
        let client = self.client.clone();
        let tables = self
            .runtime
            .block_on_cancellable(client.discover_tables(&is_cancelled), &is_cancelled)?;

        let mut filtered = Vec::with_capacity(tables.len());
        for table in tables {
            if is_cancelled() {
                return Err(SdkError::cancelled("clickhouse discovery cancelled"));
            }
            let qualified = format!("{}.{}", table.database, table.table);
            if filter.is_allowed(&qualified) {
                filtered.push(table);
            }
        }
        Ok(filtered)
    }

    fn emit_discovered_tables(
        &self,
        include_globs_json: Option<&str>,
        exclude_globs_json: Option<&str>,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        let tables =
            self.discover_filtered_tables(include_globs_json, exclude_globs_json, || {
                callbacks.is_cancelled()
            })?;

        for table in tables {
            if callbacks.is_cancelled() {
                return Err(SdkError::cancelled("clickhouse discovery cancelled"));
            }
            let qualified = format!("{}.{}", table.database, table.table);
            let uri = self.config.format_table_uri(&table.database, &table.table);
            let opaque_key = ClickHouseTableKey {
                database: table.database.clone(),
                table: table.table.clone(),
            }
            .to_opaque_key()?;
            callbacks.emit_object(&DiscoveredObject {
                uri: &uri,
                source_id: &qualified,
                total_bytes: table.total_bytes.unwrap_or(0),
                mtime_ns: None,
                file_name: Some(&table.table),
                extension: None,
                mime_hint: Some("application/x-ads-db-table"),
                opaque_key: &opaque_key,
                etag_or_inode: None,
                content_sha256: None,
            })?;
        }
        Ok(())
    }

    fn open_table_handle(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<ClickHouseObjectHandle> {
        if opts.mode != ConnectorOpenMode::RecordStream {
            return Err(SdkError::unsupported(
                "clickhouse tabular connector only supports RecordStream mode",
            ));
        }
        let table_key = ClickHouseTableKey::from_opaque_key(opaque_key)?;
        let client = self.client.clone();
        let cancel = opts.cancel.clone();

        let columns = self.runtime.block_on_cancellable(
            client.describe_columns(&table_key.database, &table_key.table, || {
                cancel.is_cancelled()
            }),
            || cancel.is_cancelled(),
        )?;

        let cursor_columns = self
            .config
            .cursor_keys_for(&table_key.database, &table_key.table)
            .to_vec();
        let cursor_indices = resolve_column_indices(&columns, &cursor_columns)?;

        let reveal_columns = self
            .config
            .reveal_keys_for(&table_key.database, &table_key.table)
            .to_vec();
        let reveal_indices = resolve_column_indices(&columns, &reveal_columns)?;

        let validated_cursor = if let Some(raw_cursor) = opts.resume_cursor {
            Some(ChCursor::decode_and_validate(
                raw_cursor,
                &table_key.database,
                &table_key.table,
                &cursor_columns,
            )?)
        } else {
            None
        };

        let limiter = if opts.read_plan_kind == ADS_READ_PLAN_FAST_SCAN {
            let max_rows = (opts.fast_scan_max_rows > 0).then_some(opts.fast_scan_max_rows);
            let max_bytes = (opts.fast_scan_max_bytes > 0).then_some(opts.fast_scan_max_bytes);
            FastScanLimiter::new(max_rows, max_bytes)
        } else {
            FastScanLimiter::new(None, None)
        };

        let state = if cursor_columns.is_empty() {
            let col_names: Vec<String> = columns.iter().map(|c| c.name.clone()).collect();
            let sql = build_select_query(
                &table_key.database,
                &table_key.table,
                &col_names,
                &[],
                None,
                limiter.max_rows,
            )?;
            let cancel_token = self.runtime.child_cancel();
            let rx = self.runtime.block_on(async {
                self.client.spawn_streaming_reader(
                    sql,
                    col_names.len(),
                    self.config.batch_size.min(1024),
                    cancel_token.clone(),
                )
            });
            HandleState::Streaming { rx, cancel_token }
        } else {
            HandleState::Keyset {
                last_values: validated_cursor.map(|c| c.values),
            }
        };

        Ok(ClickHouseObjectHandle {
            database: table_key.database,
            table: table_key.table,
            columns,
            cursor_columns,
            cursor_indices,
            reveal_columns,
            reveal_indices,
            state,
            limiter,
            cancel,
            exhausted: false,
        })
    }

    fn next_keyset_batch(
        &self,
        handle: &mut ClickHouseObjectHandle,
        batch_limit: u64,
    ) -> SdkResult<Option<ConnectorRowBatchV2>> {
        let HandleState::Keyset { last_values } = &mut handle.state else {
            unreachable!();
        };

        let col_names: Vec<String> = handle.columns.iter().map(|c| c.name.clone()).collect();
        let sql = build_select_query(
            &handle.database,
            &handle.table,
            &col_names,
            &handle.cursor_columns,
            last_values.as_deref(),
            Some(batch_limit),
        )?;

        let client = self.client.clone();
        let cancel = handle.cancel.clone();
        let raw_rows = self.runtime.block_on_cancellable(
            client.query_compact_rows(&sql, col_names.len(), || cancel.is_cancelled()),
            || cancel.is_cancelled(),
        )?;

        if raw_rows.is_empty() {
            handle.exhausted = true;
            return Ok(None);
        }

        let fetched_count = raw_rows.len();
        let mut rows = Vec::with_capacity(fetched_count);
        let mut newest_cursor_vals: Option<Vec<TypedKeyValue>> = None;

        for raw_row in raw_rows {
            let cursor_vals = extract_key_values(
                &raw_row,
                &handle.columns,
                &handle.cursor_columns,
                &handle.cursor_indices,
            )?;
            let row_locator = build_optional_row_locator(
                &raw_row,
                &handle.columns,
                &handle.reveal_columns,
                &handle.reveal_indices,
            )?;

            let Some(record_row) = build_record_row(
                &handle.database,
                &handle.table,
                &col_names,
                raw_row,
                row_locator.as_deref(),
                &mut handle.limiter,
            ) else {
                handle.exhausted = true;
                break;
            };
            rows.push(record_row);
            newest_cursor_vals = Some(cursor_vals);
        }

        if u64::try_from(fetched_count).unwrap_or(u64::MAX) < batch_limit {
            handle.exhausted = true;
        }
        if rows.is_empty() {
            return Ok(None);
        }

        let next_cursor = if let Some(vals) = newest_cursor_vals {
            *last_values = Some(vals.clone());
            let cursor = ChCursor {
                v: CH_CURSOR_VERSION,
                database: handle.database.clone(),
                table: handle.table.clone(),
                columns: handle.cursor_columns.clone(),
                values: vals,
            };
            Some(cursor.encode()?)
        } else {
            None
        };

        Ok(Some(ConnectorRowBatchV2 {
            rows,
            cursor: next_cursor,
        }))
    }

    fn next_streaming_batch(
        &self,
        handle: &mut ClickHouseObjectHandle,
        batch_limit: u64,
    ) -> SdkResult<Option<ConnectorRowBatchV2>> {
        let HandleState::Streaming { rx, cancel_token } = &mut handle.state else {
            unreachable!();
        };

        let col_names: Vec<String> = handle.columns.iter().map(|c| c.name.clone()).collect();
        let cancel = handle.cancel.clone();
        let target = usize::try_from(batch_limit).unwrap_or(self.config.batch_size);
        let mut rows = Vec::with_capacity(target.min(self.config.batch_size));

        while rows.len() < target {
            let maybe_row = self.runtime.block_on_cancellable_with_token(
                cancel_token.clone(),
                async { Ok(rx.recv().await) },
                || cancel.is_cancelled(),
            )?;
            match maybe_row {
                Some(Ok(raw_row)) => {
                    let row_locator = build_optional_row_locator(
                        &raw_row,
                        &handle.columns,
                        &handle.reveal_columns,
                        &handle.reveal_indices,
                    )?;
                    let Some(record_row) = build_record_row(
                        &handle.database,
                        &handle.table,
                        &col_names,
                        raw_row,
                        row_locator.as_deref(),
                        &mut handle.limiter,
                    ) else {
                        handle.exhausted = true;
                        cancel_token.cancel();
                        break;
                    };
                    rows.push(record_row);
                }
                Some(Err(err)) => {
                    handle.exhausted = true;
                    cancel_token.cancel();
                    return Err(err);
                }
                None => {
                    handle.exhausted = true;
                    break;
                }
            }
        }

        if rows.is_empty() {
            return Ok(None);
        }
        Ok(Some(ConnectorRowBatchV2 { rows, cursor: None }))
    }
}

fn resolve_column_indices(columns: &[ColumnInfo], requested: &[String]) -> SdkResult<Vec<usize>> {
    let mut indices = Vec::with_capacity(requested.len());
    for name in requested {
        let idx = columns
            .iter()
            .position(|c| &c.name == name)
            .ok_or_else(|| {
                SdkError::invalid_argument(format!(
                    "configured key column '{name}' does not exist in table"
                ))
            })?;
        indices.push(idx);
    }
    Ok(indices)
}

fn extract_key_values(
    raw_row: &[Option<String>],
    columns: &[ColumnInfo],
    key_names: &[String],
    key_indices: &[usize],
) -> SdkResult<Vec<TypedKeyValue>> {
    let mut vals = Vec::with_capacity(key_indices.len());
    for (&idx, name) in key_indices.iter().zip(key_names) {
        let raw_text = raw_row[idx]
            .as_deref()
            .ok_or_else(|| SdkError::io(format!("NULL key value in column '{name}'")))?;
        vals.push(columns[idx].key_kind.parse_text_value(raw_text)?);
    }
    Ok(vals)
}

fn build_optional_row_locator(
    raw_row: &[Option<String>],
    columns: &[ColumnInfo],
    reveal_names: &[String],
    reveal_indices: &[usize],
) -> SdkResult<Option<String>> {
    if reveal_names.is_empty() {
        return Ok(None);
    }
    let vals = extract_key_values(raw_row, columns, reveal_names, reveal_indices)?;
    let pairs: Vec<(String, TypedKeyValue)> = reveal_names.iter().cloned().zip(vals).collect();
    Ok(Some(encode_row_locator(&pairs)?))
}

fn effective_batch_limit(batch_size: usize, limiter: &FastScanLimiter) -> u64 {
    let base = u64::try_from(batch_size).unwrap_or(500);
    match limiter.max_rows {
        Some(max_rows) => base.min(max_rows.saturating_sub(limiter.rows)),
        None => base,
    }
}

fn build_record_row(
    database: &str,
    table: &str,
    col_names: &[String],
    values: Vec<Option<String>>,
    row_locator: Option<&str>,
    limiter: &mut FastScanLimiter,
) -> Option<OwnedRecordRow> {
    let estimated_bytes: u64 = values
        .iter()
        .filter_map(|v| {
            v.as_ref()
                .map(|s| u64::try_from(s.len()).unwrap_or(u64::MAX))
        })
        .fold(0_u64, u64::saturating_add);

    if !limiter.allow_row(estimated_bytes) {
        return None;
    }

    let mut fields = Vec::with_capacity(col_names.len());
    for (col_name, maybe_val) in col_names.iter().zip(values) {
        let Some(value) = maybe_val else {
            continue;
        };
        let locator_segments = match row_locator {
            Some(loc) => vec![OwnedLocatorSegment::DbRecord {
                schema: Some(database.to_owned()),
                table: table.to_owned(),
                row_locator: loc.to_owned(),
                column: col_name.clone(),
                byte_range: None,
            }],
            None => Vec::new(),
        };
        fields.push(OwnedRecordField {
            name: col_name.clone(),
            value,
            locator_segments,
        });
    }

    Some(OwnedRecordRow { fields })
}

ads_plugin_sdk::export_native_plugin!(
    kind: connector,
    plugin: ClickHouseConnector,
    id: "ads-connector-clickhouse",
    version: env!("CARGO_PKG_VERSION"),
    flags: ADS_ABI_MINOR_V1_4,
);

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use ads_plugin::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::{
        ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_RANDOM_ACCESS, ADS_CONNECTOR_CAP_WRITE_BACK,
    };
    use ads_types::LocatorSegment;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Debug, Clone)]
    struct RecordedHttpRequest {
        path_and_query: String,
        headers: String,
        body: String,
    }

    /// Spawns a minimal in-process HTTP/1.1 mock `ClickHouse` server on `127.0.0.1:0`.
    fn spawn_mock_ch_server<F>(
        rt: &PluginTokioRuntime,
        handler: F,
    ) -> (u16, Arc<Mutex<Vec<RecordedHttpRequest>>>)
    where
        F: Fn(&RecordedHttpRequest) -> (u16, String) + Send + Sync + 'static,
    {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&recorded);
        let handler = Arc::new(handler);

        let port = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback");
            let port = listener.local_addr().expect("local_addr").port();

            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let rec = Arc::clone(&recorded_clone);
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0_u8; 4096];
                        let header_end;
                        loop {
                            let n = match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = pos + 4;
                                break;
                            }
                        }
                        let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                        let content_length = header_str
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        while buf.len() < header_end + content_length {
                            let n = match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        let first_line = header_str.lines().next().unwrap_or("");
                        let path_and_query = first_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/")
                            .to_owned();
                        let body = String::from_utf8_lossy(
                            &buf[header_end..(header_end + content_length).min(buf.len())],
                        )
                        .into_owned();
                        let req = RecordedHttpRequest {
                            path_and_query,
                            headers: header_str,
                            body,
                        };
                        rec.lock().expect("lock").push(req.clone());
                        let (status, resp_body) = h(&req);
                        let status_text = if status == 200 { "OK" } else { "Error" };
                        let resp = format!(
                            "HTTP/1.1 {status} {status_text}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            });

            port
        });

        (port, recorded)
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_text =
            std::fs::read_to_string(crate_dir.join("manifest.toml")).expect("read manifest.toml");
        let manifest =
            PluginManifest::from_toml_unchecked_core(&manifest_text).expect("valid manifest.toml");
        assert_eq!(manifest.id, "ads-connector-clickhouse");

        let schema_text = std::fs::read_to_string(crate_dir.join("config.schema.json"))
            .expect("read config.schema.json");
        let schema = ConfigSchema::from_json_str(&schema_text).expect("valid json schema");
        let secrets = schema.secret_field_paths().expect("secret paths");
        assert!(secrets.contains("password"));

        let locales =
            PluginLocales::from_dir(&crate_dir.join("locales")).expect("valid fluent locales");
        assert_ne!(
            schema
                .ui_descriptors(Some(&locales), "en")
                .expect("en ui")
                .len(),
            0
        );
        assert_ne!(
            schema
                .ui_descriptors(Some(&locales), "ru")
                .expect("ru ui")
                .len(),
            0
        );
    }

    #[test]
    fn capabilities_are_strictly_read_only_tabular() {
        let cfg = ClickHouseConfig::from_json(br#"{"host":"127.0.0.1"}"#).expect("cfg");
        let client = ClickHouseClient::new(&cfg).expect("client");
        let runtime =
            Arc::new(PluginTokioRuntime::new("ch-cap-test", DEFAULT_WORKER_THREADS).expect("rt"));
        let plugin = ClickHouseConnector {
            config: cfg,
            client,
            runtime,
        };

        let caps = plugin.capabilities();
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_RECORD_STREAM, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_CURSOR_RESUME, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_TEST_CONNECTION, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_WRITE_BACK, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_BYTE_READ, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_RANDOM_ACCESS, 0);
        assert_eq!(caps.uri_schemes, vec!["clickhouse", "ch"]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_http_end_to_end_readonly_streaming_keyset_fast_scan_and_reveal() {
        let server_rt =
            PluginTokioRuntime::new("ch-mock-srv", DEFAULT_WORKER_THREADS).expect("server rt");
        let (port, recorded) = spawn_mock_ch_server(&server_rt, |req| {
            // Every single request MUST carry readonly=1.
            if !req.path_and_query.contains("readonly=1") {
                return (400, String::from("missing readonly=1"));
            }
            if req.body.contains("SELECT version()") {
                return (200, String::from("24.8.1.1\n"));
            }
            if req.body.contains("FROM system.tables") {
                return (
                    200,
                    String::from(
                        "[\"analytics\",\"users\",1024]\n[\"analytics\",\"audit_tmp\",512]\n",
                    ),
                );
            }
            if req.body.contains("FROM system.columns") {
                return (
                    200,
                    String::from("[\"id\",\"UInt64\"]\n[\"email\",\"Nullable(String)\"]\n"),
                );
            }
            if req.body.contains("SELECT toString(\"email\")") {
                if req.body.contains("WHERE \"id\" = 999") {
                    return (200, String::new());
                }
                if req.body.contains("WHERE \"id\" = 2") {
                    return (200, String::from("[null]\n"));
                }
                return (200, String::from("[\"alice@example.com\"]\n"));
            }
            if req.body.contains("WHERE \"id\" > 1") {
                return (200, String::from("[2,\"bob@example.com\"]\n"));
            }
            if req.body.contains("LIMIT 1 FORMAT JSONCompactEachRow") {
                return (200, String::from("[1,\"alice@example.com\"]\n"));
            }
            (200, String::from("[1,\"alice@example.com\"]\n[2,null]\n"))
        });

        // 1. Keyset + Reveal config
        let cfg_json = serde_json::json!({
            "host": "127.0.0.1",
            "port": port,
            "username": "ro_user",
            "password": "ch-secret-value",
            "exclude_tables": ["*.*_tmp"],
            "cursor_key_columns": ["id"],
            "batch_size": 1
        });
        let cfg = ClickHouseConfig::from_json(cfg_json.to_string().as_bytes()).expect("cfg");
        let client = ClickHouseClient::new(&cfg).expect("client");
        let plugin = ClickHouseConnector {
            config: cfg,
            client,
            runtime: Arc::new(
                PluginTokioRuntime::new("ch-client-test", DEFAULT_WORKER_THREADS).expect("rt"),
            ),
        };

        // test_connection via ClickHouseConnector helper used directly by ConnectorPlugin::test_connection
        let detail = plugin
            .test_connection_detail(|| false)
            .expect("test_connection_detail");
        assert_eq!(detail, "connected (ClickHouse): 24.8.1.1");

        // discover / discover_v2 filtering via ClickHouseConnector::discover_filtered_tables
        let discovered = plugin
            .discover_filtered_tables(None, None, || false)
            .expect("discover_filtered_tables");
        let names: Vec<String> = discovered
            .iter()
            .map(|t| format!("{}.{}", t.database, t.table))
            .collect();
        assert_eq!(names, vec![String::from("analytics.users")]);

        // discover_v2 extra exclude_globs_json filters out analytics.users as well
        let discovered_empty = plugin
            .discover_filtered_tables(Some(r#"["analytics.*"]"#), Some(r#"["*.users"]"#), || false)
            .expect("discover_filtered_tables v2");
        assert_eq!(discovered_empty.len(), 0);

        // Keyset open + batch 1 + cursor resume batch 2
        let opaque_key = ClickHouseTableKey {
            database: String::from("analytics"),
            table: String::from("users"),
        }
        .to_opaque_key()
        .expect("key");

        let mut handle = plugin
            .open_object(&opaque_key, ConnectorOpenMode::RecordStream)
            .expect("open");
        let batch1 = plugin
            .next_row_batch_v2(&mut handle)
            .expect("batch1")
            .expect("some batch1");
        assert_eq!(batch1.rows.len(), 1);
        assert_eq!(batch1.rows[0].fields[1].value, "alice@example.com");
        let cursor1 = batch1.cursor.expect("cursor1");

        // Resume from cursor1 in a new handle
        let opts = ConnectorOpenOptions {
            mode: ConnectorOpenMode::RecordStream,
            read_plan_kind: 0,
            fast_scan_max_rows: 0,
            fast_scan_max_bytes: 0,
            resume_cursor: Some(&cursor1),
            cancel: ConnectorCancelToken::none(),
        };
        let mut resumed = plugin
            .open_table_handle(&opaque_key, &opts)
            .expect("resumed open");
        let batch2 = plugin
            .next_row_batch_v2(&mut resumed)
            .expect("batch2")
            .expect("some batch2");
        assert_eq!(batch2.rows.len(), 1);
        assert_eq!(batch2.rows[0].fields[1].value, "bob@example.com");

        // Invalid cursor -> ADS_ERR_CURSOR_INVALID
        let bad_opts = ConnectorOpenOptions {
            mode: ConnectorOpenMode::RecordStream,
            read_plan_kind: 0,
            fast_scan_max_rows: 0,
            fast_scan_max_bytes: 0,
            resume_cursor: Some("not-a-valid-cursor"),
            cancel: ConnectorCancelToken::none(),
        };
        let err = plugin
            .open_table_handle(&opaque_key, &bad_opts)
            .expect_err("bad cursor");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        // FastScan LIMIT pushdown
        let fast_opts = ConnectorOpenOptions {
            mode: ConnectorOpenMode::RecordStream,
            read_plan_kind: ADS_READ_PLAN_FAST_SCAN,
            fast_scan_max_rows: 1,
            fast_scan_max_bytes: 0,
            resume_cursor: None,
            cancel: ConnectorCancelToken::none(),
        };
        let mut fast_handle = plugin
            .open_table_handle(&opaque_key, &fast_opts)
            .expect("fast open");
        let fast_batch = plugin
            .next_row_batch_v2(&mut fast_handle)
            .expect("fast batch")
            .expect("some fast");
        assert_eq!(fast_batch.rows.len(), 1);
        assert!(
            plugin
                .next_row_batch_v2(&mut fast_handle)
                .expect("eof")
                .is_none()
        );

        // Reveal WITH configured key: must return FULL UTF-8 cell text even when byte_range.start > 0
        let row_loc =
            encode_row_locator(&[(String::from("id"), TypedKeyValue::Uint(1))]).expect("loc");
        let segments = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("analytics")),
            table: String::from("users"),
            row_locator: row_loc,
            column: String::from("email"),
            byte_range: Some((6, 13)),
        }];
        let seg_json = serde_json::to_vec(&segments).expect("seg json");
        assert_eq!(
            plugin.reveal_bytes(&seg_json).expect("reveal bytes"),
            b"alice@example.com"
        );
        let mut out_bytes = [std::mem::MaybeUninit::uninit(); 64];
        let mut slice = MutableSlice::new(&mut out_bytes);
        plugin
            .fetch_locator_slice(
                "clickhouse://127.0.0.1/analytics/users",
                &seg_json,
                &mut slice,
            )
            .expect("reveal");
        assert_eq!(slice.written_len(), b"alice@example.com".len());

        // Reveal when 0 rows returned -> ADS_ERR_NOT_FOUND
        let missing_loc =
            encode_row_locator(&[(String::from("id"), TypedKeyValue::Uint(999))]).expect("loc");
        let missing_segs = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("analytics")),
            table: String::from("users"),
            row_locator: missing_loc,
            column: String::from("email"),
            byte_range: Some((0, 5)),
        }];
        let missing_json = serde_json::to_vec(&missing_segs).expect("missing json");
        let missing_err = plugin
            .reveal_bytes(&missing_json)
            .expect_err("0-row reveal must return not_found");
        assert_eq!(
            missing_err.status(),
            ads_plugin_sdk::error::ADS_ERR_NOT_FOUND
        );

        // Reveal when row exists with SQL NULL -> Ok(empty bytes)
        let null_loc =
            encode_row_locator(&[(String::from("id"), TypedKeyValue::Uint(2))]).expect("loc");
        let null_segs = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("analytics")),
            table: String::from("users"),
            row_locator: null_loc,
            column: String::from("email"),
            byte_range: None,
        }];
        let null_json = serde_json::to_vec(&null_segs).expect("null json");
        assert_eq!(plugin.reveal_bytes(&null_json).expect("null reveal"), b"");

        // Reveal with mismatched key column -> invalid_argument
        let wrong_loc = encode_row_locator(&[(String::from("other_col"), TypedKeyValue::Uint(1))])
            .expect("wrong loc");
        let wrong_segs = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("analytics")),
            table: String::from("users"),
            row_locator: wrong_loc,
            column: String::from("email"),
            byte_range: None,
        }];
        let wrong_json = serde_json::to_vec(&wrong_segs).expect("wrong json");
        let mismatch_err = plugin
            .reveal_bytes(&wrong_json)
            .expect_err("reveal key mismatch must fail");
        assert_eq!(
            mismatch_err.status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );

        // 2. Streaming + Reveal WITHOUT key -> UnsupportedLocator (ADS_ERR_UNSUPPORTED)
        let no_key_cfg = ClickHouseConfig::from_json(
            serde_json::json!({ "host": "127.0.0.1", "port": port })
                .to_string()
                .as_bytes(),
        )
        .expect("no key cfg");
        let no_key_plugin = ClickHouseConnector {
            client: ClickHouseClient::new(&no_key_cfg).expect("client"),
            config: no_key_cfg,
            runtime: Arc::clone(&plugin.runtime),
        };
        let mut stream_handle = no_key_plugin
            .open_object(&opaque_key, ConnectorOpenMode::RecordStream)
            .expect("stream open");
        let stream_batch = no_key_plugin
            .next_row_batch_v2(&mut stream_handle)
            .expect("stream batch")
            .expect("some stream");
        assert!(stream_batch.cursor.is_none());
        assert_eq!(stream_batch.rows.len(), 2);

        let mut out_bytes2 = [std::mem::MaybeUninit::uninit(); 64];
        let mut slice2 = MutableSlice::new(&mut out_bytes2);
        let reveal_err = no_key_plugin
            .fetch_locator_slice(
                "clickhouse://127.0.0.1/analytics/users",
                &seg_json,
                &mut slice2,
            )
            .expect_err("reveal without key must be unsupported");
        assert_eq!(
            reveal_err.status(),
            ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED
        );

        // Verify every single HTTP request had readonly=1 and password was never in the URL.
        let reqs = recorded.lock().expect("lock");
        assert!(!reqs.is_empty());
        for r in reqs.iter() {
            assert!(
                r.path_and_query.contains("readonly=1"),
                "missing readonly=1 in {}",
                r.path_and_query
            );
            assert!(
                !r.path_and_query.contains("ch-secret-value"),
                "password leaked into URL!"
            );
            assert!(
                !r.body.contains("ch-secret-value"),
                "password leaked into query body!"
            );
            assert!(
                r.headers
                    .to_ascii_lowercase()
                    .contains("x-clickhouse-user:"),
                "missing X-ClickHouse-User header"
            );
        }
        drop(reqs);
        drop(server_rt);
    }

    #[test]
    fn streaming_reader_preserves_multichunk_error_body_beyond_1kib() {
        let srv_rt =
            PluginTokioRuntime::new("ch-err-srv", DEFAULT_WORKER_THREADS).expect("server rt");
        let port = srv_rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback");
            let port = listener.local_addr().expect("addr").port();
            tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut req_buf = [0_u8; 4096];
                    let _ = stream.read(&mut req_buf).await;
                    // Send chunked 400 error response with 3 x 512-byte chunks + distinct tail marker (> 1 KiB).
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let chunk_a = "A".repeat(512);
                    let chunk_b = "B".repeat(512);
                    let chunk_c = format!("{}TAIL_MARKER_1536", "C".repeat(496));
                    for part in [chunk_a, chunk_b, chunk_c] {
                        let frame = format!("{:x}\r\n{part}\r\n", part.len());
                        let _ = stream.write_all(frame.as_bytes()).await;
                        let _ = stream.flush().await;
                    }
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                }
            });
            port
        });

        let cfg = ClickHouseConfig::from_json(
            serde_json::json!({ "host": "127.0.0.1", "port": port })
                .to_string()
                .as_bytes(),
        )
        .expect("cfg");
        let client = ClickHouseClient::new(&cfg).expect("client");
        let cli_rt = PluginTokioRuntime::new("ch-err-cli", DEFAULT_WORKER_THREADS).expect("rt");
        let err = cli_rt.block_on(async {
            let mut rx = client.spawn_streaming_reader(
                String::from("SELECT 1 FORMAT JSONCompactEachRow"),
                1,
                8,
                CancellationToken::new(),
            );
            rx.recv()
                .await
                .expect("expected error item")
                .expect_err("expected HTTP 400 error")
        });
        assert!(
            format!("{err:?}").contains("TAIL_MARKER_1536"),
            "error body truncated prematurely at 1 KiB: {err:?}"
        );
        drop(srv_rt);
    }

    #[test]
    #[ignore = "requires live ClickHouse instance (run with ADS_CONN_IT=1 in Task 2.4)"]
    fn integration_live_clickhouse_smoke() {
        if std::env::var("ADS_CONN_IT").as_deref() != Ok("1") {
            return;
        }
        let cfg_json = std::env::var("ADS_CH_TEST_CONFIG")
            .expect("ADS_CH_TEST_CONFIG must be set when ADS_CONN_IT=1");
        let cfg = ClickHouseConfig::from_json(cfg_json.as_bytes()).expect("valid test config");
        let client = ClickHouseClient::new(&cfg).expect("client");
        let rt = PluginTokioRuntime::new("ch-it", DEFAULT_WORKER_THREADS).expect("rt");
        let version = rt.block_on(client.ping(|| false)).expect("ping");
        assert_ne!(version, "");
    }
}
