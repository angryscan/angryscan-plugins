//! Read-only Apache `HiveServer2` tabular connector plugin (`ADS_ABI_V1` v1.5).

pub mod config;
pub mod sql_gen;
pub mod tcliservice;
pub mod thrift;

#[cfg(test)]
mod hierarchy_tests;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use ads_connector_common::fast_scan::{FastScanLimiter, build_record_row, effective_batch_limit};
use ads_connector_common::filter::{PathGlobFilter, compile_glob_filter};
use ads_connector_common::hierarchy::{
    paginate_entries_with_cancel, validate_keyset_cursor, validate_list_request,
};
use ads_connector_common::row_locator::{TypedKeyValue, encode_row_locator, parse_reveal_segments};
use ads_connector_common::runtime::{DEFAULT_WORKER_THREADS, PluginTokioRuntime};
use ads_plugin::native_abi::ADS_READ_PLAN_FAST_SCAN;
use ads_plugin_sdk::traits::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpenMode,
    ConnectorOpenOptions, ConnectorPlugin, ConnectorRowBatchV2, ConnectorWriteReader,
    ConnectorWriteRequest, ConnectorWriteResult, DiscoverCallbacks, DiscoveredObject, MutableSlice,
    NativePlugin, OwnedRecordRow,
};
use ads_plugin_sdk::{
    ADS_ABI_MINOR_V1_5, ADS_CONNECTOR_CAP_CURSOR_RESUME, ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN,
    ADS_CONNECTOR_CAP_LIST_CHILDREN, ADS_CONNECTOR_CAP_MULTI_ROOT, ADS_CONNECTOR_CAP_RECORD_STREAM,
    ADS_CONNECTOR_CAP_TEST_CONNECTION, ConnectorCallCancel, ConnectorCancelToken,
    ConnectorChildEntry, ConnectorChildKind, ConnectorHasChildrenHint, ConnectorListPage,
    ConnectorListRequest, HostContext, SdkError, SdkResult,
};

use crate::config::{HiveConfig, HiveRootSelection, HiveTableKey};
use crate::sql_gen::{HIVE_CURSOR_VERSION, HiveCursor, build_reveal_query, build_select_query};
use crate::tcliservice::{DiscoveredHiveTable, HandleId, HiveClient, HiveColumnInfo, HiveKeyKind};

/// Native Apache `HiveServer2` tabular connector plugin.
pub struct HiveConnector {
    config: HiveConfig,
    runtime: Arc<PluginTokioRuntime>,
}

impl fmt::Debug for HiveConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HiveConnector")
            .field("config", &self.config)
            .field("runtime", &self.runtime)
            .finish()
    }
}

/// Active per-table read handle.
pub struct HiveObjectHandle {
    database: String,
    table: String,
    columns: Vec<HiveColumnInfo>,
    cursor_column: Option<String>,
    cursor_index: Option<usize>,
    reveal_columns: Vec<String>,
    reveal_indices: Vec<usize>,
    client: HiveClient,
    state: HandleState,
    limiter: FastScanLimiter,
    cancel: ConnectorCancelToken,
    exhausted: bool,
}

enum HandleState {
    Keyset { last_value: Option<TypedKeyValue> },
    Streaming { operation: Option<HandleId> },
}

impl fmt::Debug for HiveObjectHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HiveObjectHandle")
            .field("database", &self.database)
            .field("table", &self.table)
            .field("cursor_column", &self.cursor_column)
            .field("limiter", &self.limiter)
            .field("exhausted", &self.exhausted)
            .finish_non_exhaustive()
    }
}

impl NativePlugin for HiveConnector {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = HiveConfig::from_json(cfg_json)?;
        let runtime = Arc::new(PluginTokioRuntime::new("hive", DEFAULT_WORKER_THREADS)?);
        Ok(Self { config, runtime })
    }
}

impl ConnectorPlugin for HiveConnector {
    type ObjectHandle = HiveObjectHandle;

    fn capabilities(&self) -> ConnectorCapabilities {
        ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM
                | ADS_CONNECTOR_CAP_CURSOR_RESUME
                | ADS_CONNECTOR_CAP_TEST_CONNECTION
                | ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN
                | ADS_CONNECTOR_CAP_LIST_CHILDREN
                | ADS_CONNECTOR_CAP_MULTI_ROOT,
            max_concurrent_opens: 4,
            uri_schemes: vec![String::from("hive"), String::from("hive2")],
        }
    }

    fn test_connection(
        &self,
        _host: &HostContext<'_>,
        cancel: &ConnectorCallCancel<'_>,
        out_detail: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let cfg = self.config.clone();
        let proto = self.runtime.block_on_cancellable(
            async move {
                let (mut client, proto) = HiveClient::connect_and_open_session(&cfg).await?;
                let _ = client.close_session().await;
                Ok(proto)
            },
            || cancel.is_cancelled(),
        )?;
        let detail = format!("connected (HiveServer2 protocol v{proto})");
        out_detail.write_bytes(detail.as_bytes())
    }

    fn discover(&self, callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()> {
        if callbacks.is_cancelled() {
            return Err(SdkError::cancelled("hive discovery cancelled"));
        }
        let filter =
            PathGlobFilter::compile(&self.config.include_tables, &self.config.exclude_tables)?;
        self.discover_with_filter(&filter, None, callbacks)
    }

    fn discover_v2(
        &self,
        _host: &HostContext<'_>,
        ctx: &ConnectorDiscoverContext<'_>,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        let (filter, selection) = self.prepare_discover_v2(ctx, || callbacks.is_cancelled())?;
        self.discover_with_filter(&filter, selection.as_ref(), callbacks)
    }

    fn list_children(
        &self,
        _host: &HostContext<'_>,
        req: &ConnectorListRequest<'_>,
        cancel: &ConnectorCallCancel<'_>,
    ) -> SdkResult<ConnectorListPage> {
        self.list_children_with_cancel(req, || cancel.is_cancelled())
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
            "hive tabular connector does not support raw byte reads",
        ))
    }

    fn read_bytes_at(
        &self,
        _handle: &Self::ObjectHandle,
        _offset: u64,
        _out_buf: &mut [u8],
    ) -> SdkResult<usize> {
        Err(SdkError::unsupported(
            "hive tabular connector does not support random-access reads",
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
            return Err(SdkError::cancelled("hive batch fetch cancelled"));
        }

        let batch_limit = effective_batch_limit(self.config.batch_size, &handle.limiter);
        if batch_limit == 0 {
            handle.exhausted = true;
            let _ = self.runtime.block_on(handle.client.close_session());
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

impl HiveConnector {
    fn reveal_bytes(&self, segments_json: &[u8]) -> SdkResult<Vec<u8>> {
        let target = parse_reveal_segments(segments_json, Some("Hive"))?;
        let database = target.schema.as_deref().unwrap_or_default();
        self.config.validate_database_access(database, "database")?;
        let configured_keys = self.config.effective_reveal_columns();
        if configured_keys.is_empty() {
            return Err(SdkError::unsupported(
                "hive reveal requires cursor_column or reveal_key_columns",
            ));
        }
        let provided_cols: Vec<&str> = target.keys.iter().map(|(k, _)| k.as_str()).collect();
        let expected_cols: Vec<&str> = configured_keys.iter().map(String::as_str).collect();
        if provided_cols != expected_cols {
            return Err(SdkError::invalid_argument(format!(
                "hive reveal key columns {provided_cols:?} do not match configured keys {expected_cols:?}"
            )));
        }

        let sql = build_reveal_query(database, &target.table, &target.column, &target.keys)?;
        let cfg = self.config.clone();
        let value = self.runtime.block_on(async move {
            let (mut client, _) = HiveClient::connect_and_open_session(&cfg).await?;
            let result = async {
                let op = client.execute_statement(&sql).await?;
                let fetch_res = client.fetch_results(&op, 1).await;
                let _ = client.close_operation(&op).await;
                let (rows, _) = fetch_res?;
                let Some(mut row) = rows.into_iter().next() else {
                    return Err(SdkError::not_found("target row not found for locator"));
                };
                Ok::<Option<String>, SdkError>(row.pop().flatten())
            }
            .await;
            let _ = client.close_session().await;
            result
        })?;

        let text = value.unwrap_or_default();
        Ok(text.into_bytes())
    }

    fn prepare_discover_v2(
        &self,
        ctx: &ConnectorDiscoverContext<'_>,
        is_cancelled: impl Fn() -> bool,
    ) -> SdkResult<(PathGlobFilter, Option<HiveRootSelection>)> {
        if is_cancelled() {
            return Err(SdkError::cancelled("hive discovery cancelled"));
        }
        let filter = compile_glob_filter(
            &self.config.include_tables,
            &self.config.exclude_tables,
            ctx.include_globs_json,
            ctx.exclude_globs_json,
        )?;
        let selection = if ctx.selected_roots.is_empty() {
            None
        } else {
            Some(self.config.parse_selected_roots(&ctx.selected_roots)?)
        };
        Ok((filter, selection))
    }

    fn list_children_with_cancel(
        &self,
        req: &ConnectorListRequest<'_>,
        is_cancelled: impl Fn() -> bool,
    ) -> SdkResult<ConnectorListPage> {
        if is_cancelled() {
            return Err(SdkError::cancelled("hive list_children cancelled"));
        }
        let validated = validate_list_request(req)?;
        let _ = validate_keyset_cursor(&validated)?;
        self.config.parse_parent_key(validated.parent_key)?;
        let filter =
            PathGlobFilter::compile(&self.config.include_tables, &self.config.exclude_tables)?;

        let cfg = self.config.clone();
        let tables = self.runtime.block_on_cancellable(
            async move {
                let (mut client, _) = HiveClient::connect_and_open_session(&cfg).await?;
                let tables_res = client.get_tables(&cfg.database).await;
                let _ = client.close_session().await;
                tables_res
            },
            &is_cancelled,
        )?;
        let entries = build_table_child_entries(&self.config, tables, &filter)?;
        paginate_entries_with_cancel(entries, req, is_cancelled, false)
    }

    fn discover_with_filter(
        &self,
        filter: &PathGlobFilter,
        selection: Option<&HiveRootSelection>,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        let cfg = self.config.clone();
        let tables = self.runtime.block_on_cancellable(
            async move {
                let (mut client, _) = HiveClient::connect_and_open_session(&cfg).await?;
                let tables_res = client.get_tables(&cfg.database).await;
                let _ = client.close_session().await;
                tables_res
            },
            || callbacks.is_cancelled(),
        )?;

        let filtered = filter_discovered_tables(&self.config, tables, filter, selection);
        for table in filtered {
            if callbacks.is_cancelled() {
                return Err(SdkError::cancelled("hive discovery cancelled"));
            }
            let qualified = format!("{}.{}", table.database, table.table);
            let uri = self.config.format_table_uri(&table.database, &table.table);
            let opaque_key = HiveTableKey {
                database: table.database.clone(),
                table: table.table.clone(),
            }
            .to_opaque_key()?;
            callbacks.emit_object(&DiscoveredObject {
                uri: &uri,
                source_id: &qualified,
                total_bytes: 0,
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
    ) -> SdkResult<HiveObjectHandle> {
        if opts.mode != ConnectorOpenMode::RecordStream {
            return Err(SdkError::unsupported(
                "hive tabular connector only supports RecordStream mode",
            ));
        }
        let table_key = HiveTableKey::from_opaque_key(opaque_key)?;
        self.config
            .validate_database_access(&table_key.database, "opaque_key")?;
        let validated_cursor = if let Some(raw_cursor) = opts.resume_cursor {
            Some(HiveCursor::decode_and_validate(
                raw_cursor,
                &table_key.database,
                &table_key.table,
                self.config.cursor_column.as_deref(),
            )?)
        } else {
            None
        };

        let cfg = self.config.clone();
        let cancel = opts.cancel.clone();
        let db = table_key.database.clone();
        let tbl = table_key.table.clone();

        let (mut client, columns) = self.runtime.block_on_cancellable(
            async move {
                let (mut client, _) = HiveClient::connect_and_open_session(&cfg).await?;
                match client.get_columns(&db, &tbl).await {
                    Ok(cols) => Ok((client, cols)),
                    Err(err) => {
                        let _ = client.close_session().await;
                        Err(err)
                    }
                }
            },
            || cancel.is_cancelled(),
        )?;

        let cursor_index = if let Some(ref cur_col) = self.config.cursor_column {
            if let Some(idx) = columns.iter().position(|c| &c.name == cur_col) {
                Some(idx)
            } else {
                let _ = self.runtime.block_on(client.close_session());
                return Err(SdkError::invalid_argument(format!(
                    "configured cursor_column '{cur_col}' does not exist in table"
                )));
            }
        } else {
            None
        };

        let reveal_columns = self.config.effective_reveal_columns();
        let mut reveal_indices = Vec::with_capacity(reveal_columns.len());
        for col in &reveal_columns {
            if let Some(idx) = columns.iter().position(|c| &c.name == col) {
                reveal_indices.push(idx);
            } else {
                let _ = self.runtime.block_on(client.close_session());
                return Err(SdkError::invalid_argument(format!(
                    "configured reveal key column '{col}' does not exist in table"
                )));
            }
        }

        let limiter = if opts.read_plan_kind == ADS_READ_PLAN_FAST_SCAN {
            let max_rows = (opts.fast_scan_max_rows > 0).then_some(opts.fast_scan_max_rows);
            let max_bytes = (opts.fast_scan_max_bytes > 0).then_some(opts.fast_scan_max_bytes);
            FastScanLimiter::new(max_rows, max_bytes)
        } else {
            FastScanLimiter::new(None, None)
        };

        let state = if self.config.cursor_column.is_some() {
            HandleState::Keyset {
                last_value: validated_cursor.map(|c| c.value),
            }
        } else {
            HandleState::Streaming { operation: None }
        };

        Ok(HiveObjectHandle {
            database: table_key.database,
            table: table_key.table,
            columns,
            cursor_column: self.config.cursor_column.clone(),
            cursor_index,
            reveal_columns,
            reveal_indices,
            client,
            state,
            limiter,
            cancel,
            exhausted: false,
        })
    }

    fn next_keyset_batch(
        &self,
        handle: &mut HiveObjectHandle,
        batch_limit: u64,
    ) -> SdkResult<Option<ConnectorRowBatchV2>> {
        let HandleState::Keyset { last_value } = &mut handle.state else {
            unreachable!();
        };
        let col_names: Vec<String> = handle.columns.iter().map(|c| c.name.clone()).collect();
        let cur_col = handle.cursor_column.as_deref();
        let cur_idx = handle.cursor_index.expect("cursor_index present in Keyset");
        let sql = build_select_query(
            &handle.database,
            &handle.table,
            &col_names,
            cur_col,
            last_value.as_ref(),
            Some(batch_limit),
        )?;

        let cancel = handle.cancel.clone();
        let target_usize = usize::try_from(batch_limit).unwrap_or(usize::MAX);
        let raw_rows = match self.runtime.block_on_cancellable(
            fetch_keyset_raw_rows(&mut handle.client, &sql, target_usize),
            || cancel.is_cancelled(),
        ) {
            Ok(rows) => rows,
            Err(err) => {
                handle.exhausted = true;
                let _ = self.runtime.block_on(handle.client.close_session());
                return Err(err);
            }
        };

        if raw_rows.is_empty() {
            handle.exhausted = true;
            let _ = self.runtime.block_on(handle.client.close_session());
            return Ok(None);
        }

        let fetched_count = raw_rows.len();
        let mut rows = Vec::with_capacity(fetched_count);
        let mut newest_val: Option<TypedKeyValue> = None;

        for raw_row in raw_rows {
            let cur_raw = raw_row
                .get(cur_idx)
                .and_then(Option::as_deref)
                .ok_or_else(|| SdkError::io("NULL cursor column value in Hive row"))?;
            let cur_typed = parse_hive_key_value(&handle.columns[cur_idx].type_name, cur_raw)?;

            let row_locator = build_optional_row_locator(
                &raw_row,
                &handle.columns,
                &handle.reveal_columns,
                &handle.reveal_indices,
            )?;

            let Some(record_row) = build_record_row(
                Some(&handle.database),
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
            newest_val = Some(cur_typed);
        }

        if u64::try_from(fetched_count).unwrap_or(u64::MAX) < batch_limit || handle.exhausted {
            handle.exhausted = true;
            let _ = self.runtime.block_on(handle.client.close_session());
        }
        if rows.is_empty() {
            return Ok(None);
        }

        let next_cursor = if let (Some(col), Some(val)) = (&handle.cursor_column, newest_val) {
            *last_value = Some(val.clone());
            let cursor = HiveCursor {
                v: HIVE_CURSOR_VERSION,
                database: handle.database.clone(),
                table: handle.table.clone(),
                column: col.clone(),
                value: val,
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
        handle: &mut HiveObjectHandle,
        batch_limit: u64,
    ) -> SdkResult<Option<ConnectorRowBatchV2>> {
        let HandleState::Streaming { operation } = &mut handle.state else {
            unreachable!();
        };
        let col_names: Vec<String> = handle.columns.iter().map(|c| c.name.clone()).collect();
        let cancel = handle.cancel.clone();
        let limit_i64 = i64::try_from(batch_limit).unwrap_or(i64::MAX);

        if operation.is_none() {
            let sql = build_select_query(
                &handle.database,
                &handle.table,
                &col_names,
                None,
                None,
                handle.limiter.max_rows,
            )?;
            let op = match self
                .runtime
                .block_on_cancellable(handle.client.execute_statement(&sql), || {
                    cancel.is_cancelled()
                }) {
                Ok(op) => op,
                Err(err) => {
                    handle.exhausted = true;
                    let _ = self.runtime.block_on(handle.client.close_session());
                    return Err(err);
                }
            };
            *operation = Some(op);
        }

        let op_id = operation.clone().expect("operation initialized");
        // Canonical HiveServer2 EOF is an empty row batch (`hasMoreRows` is unreliable per HIVE-12282).
        let (raw_rows, _has_more) = match self
            .runtime
            .block_on_cancellable(handle.client.fetch_results(&op_id, limit_i64), || {
                cancel.is_cancelled()
            }) {
            Ok(res) => res,
            Err(err) => {
                handle.exhausted = true;
                self.runtime.block_on(async {
                    let _ = handle.client.close_operation(&op_id).await;
                    let _ = handle.client.close_session().await;
                });
                return Err(err);
            }
        };

        if raw_rows.is_empty() {
            handle.exhausted = true;
            self.runtime.block_on(async {
                let _ = handle.client.close_operation(&op_id).await;
                let _ = handle.client.close_session().await;
            });
            return Ok(None);
        }

        let mut rows = Vec::with_capacity(raw_rows.len());
        for raw_row in raw_rows {
            let row_locator = build_optional_row_locator(
                &raw_row,
                &handle.columns,
                &handle.reveal_columns,
                &handle.reveal_indices,
            )?;
            let Some(record_row) = build_record_row(
                Some(&handle.database),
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
        }

        if handle.exhausted {
            self.runtime.block_on(async {
                let _ = handle.client.close_operation(&op_id).await;
                let _ = handle.client.close_session().await;
            });
        }

        if rows.is_empty() {
            return Ok(None);
        }
        Ok(Some(ConnectorRowBatchV2 { rows, cursor: None }))
    }
}

async fn fetch_keyset_raw_rows(
    client: &mut HiveClient,
    sql: &str,
    target_usize: usize,
) -> SdkResult<Vec<Vec<Option<String>>>> {
    let op = client.execute_statement(sql).await?;
    let mut collected = Vec::new();
    let fetch_res = async {
        while collected.len() < target_usize {
            let remaining = target_usize.saturating_sub(collected.len());
            let req_rows = i64::try_from(remaining).unwrap_or(i64::MAX);
            let (chunk, _has_more) = client.fetch_results(&op, req_rows).await?;
            if chunk.is_empty() {
                break;
            }
            collected.extend(chunk);
        }
        Ok::<Vec<Vec<Option<String>>>, SdkError>(collected)
    }
    .await;
    let _ = client.close_operation(&op).await;
    fetch_res
}

fn parse_hive_key_value(type_name: &str, raw: &str) -> SdkResult<TypedKeyValue> {
    match HiveKeyKind::from_hive_type(type_name) {
        HiveKeyKind::Int => raw
            .parse::<i64>()
            .map(TypedKeyValue::Int)
            .map_err(|err| SdkError::io(format!("invalid Hive integer key '{raw}': {err}"))),
        HiveKeyKind::String => Ok(TypedKeyValue::String(raw.to_owned())),
    }
}

fn build_optional_row_locator(
    raw_row: &[Option<String>],
    columns: &[HiveColumnInfo],
    reveal_names: &[String],
    reveal_indices: &[usize],
) -> SdkResult<Option<String>> {
    if reveal_names.is_empty() {
        return Ok(None);
    }
    let mut pairs = Vec::with_capacity(reveal_indices.len());
    for (&idx, name) in reveal_indices.iter().zip(reveal_names) {
        let raw_text = raw_row
            .get(idx)
            .and_then(Option::as_deref)
            .ok_or_else(|| SdkError::io(format!("NULL reveal key in column '{name}'")))?;
        let typed = parse_hive_key_value(&columns[idx].type_name, raw_text)?;
        pairs.push((name.clone(), typed));
    }
    Ok(Some(encode_row_locator(&pairs)?))
}

/// Builds table-level [`ConnectorChildEntry`] items for Hive `list_children`.
pub fn build_table_child_entries(
    config: &HiveConfig,
    tables: Vec<DiscoveredHiveTable>,
    filter: &PathGlobFilter,
) -> SdkResult<Vec<ConnectorChildEntry>> {
    let mut entries = Vec::with_capacity(tables.len());
    for table in tables {
        if config
            .validate_database_access(&table.database, "database")
            .is_err()
        {
            continue;
        }
        let qualified = format!("{}.{}", table.database, table.table);
        if !filter.is_allowed(&qualified) {
            continue;
        }
        let opaque_key = HiveTableKey {
            database: table.database,
            table: table.table.clone(),
        }
        .to_opaque_key()?;
        entries.push(ConnectorChildEntry {
            kind: ConnectorChildKind::Table,
            has_children_hint: ConnectorHasChildrenHint::False,
            item_count_hint: None,
            size_bytes: None,
            opaque_key,
            display_name: table.table,
        });
    }
    Ok(entries)
}

/// Filters and deduplicates discovered Hive tables against config scope, glob `filter`, and `selection`.
#[must_use]
pub fn filter_discovered_tables(
    config: &HiveConfig,
    tables: Vec<DiscoveredHiveTable>,
    filter: &PathGlobFilter,
    selection: Option<&HiveRootSelection>,
) -> Vec<DiscoveredHiveTable> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(tables.len());
    for table in tables {
        if config
            .validate_database_access(&table.database, "database")
            .is_err()
        {
            continue;
        }
        if let Some(sel) = selection
            && !sel.matches(&table.table)
        {
            continue;
        }
        let qualified = format!("{}.{}", table.database, table.table);
        if !filter.is_allowed(&qualified) {
            continue;
        }
        if seen.insert((table.database.clone(), table.table.clone())) {
            out.push(table);
        }
    }
    out
}

const PLUGIN_ABI_FLAGS: u32 = ADS_ABI_MINOR_V1_5;

ads_plugin_sdk::export_native_plugin!(
    kind: connector,
    plugin: HiveConnector,
    id: "ads-connector-hive",
    version: env!("CARGO_PKG_VERSION"),
    flags: PLUGIN_ABI_FLAGS,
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
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::thrift::{
        MSG_TYPE_REPLY, SASL_STATUS_COMPLETE, T_BOOL, T_I32, T_I64, T_LIST, T_STRING, T_STRUCT,
        ThriftReader, ThriftWriter, encode_sasl_frame, encode_thrift_frame,
    };

    use super::*;

    #[derive(Default)]
    struct MockRpcState {
        last_op: String,
        fetch_call: usize,
    }

    fn write_ok_status(w: &mut ThriftWriter) {
        w.write_field_begin(T_STRUCT, 1);
        w.write_field_begin(T_I32, 1);
        w.write_i32(0); // SUCCESS
        w.write_field_stop();
    }

    fn write_string_col(w: &mut ThriftWriter, vals: &[&str], nulls: &[u8]) {
        w.write_field_begin(T_STRUCT, 7); // stringVal
        w.write_field_begin(T_LIST, 1);
        w.write_list_begin(T_STRING, i32::try_from(vals.len()).unwrap_or(0));
        for v in vals {
            w.write_string(v);
        }
        w.write_field_begin(T_STRING, 2);
        w.write_bytes(nulls);
        w.write_field_stop();
        w.write_field_stop();
    }

    fn write_i64_col(w: &mut ThriftWriter, vals: &[i64], nulls: &[u8]) {
        w.write_field_begin(T_STRUCT, 5); // i64Val
        w.write_field_begin(T_LIST, 1);
        w.write_list_begin(T_I64, i32::try_from(vals.len()).unwrap_or(0));
        for &v in vals {
            w.write_i64(v);
        }
        w.write_field_begin(T_STRING, 2);
        w.write_bytes(nulls);
        w.write_field_stop();
        w.write_field_stop();
    }

    #[allow(clippy::too_many_lines)]
    fn handle_mock_thrift_rpc(req_bytes: &[u8], state: &mut MockRpcState) -> Vec<u8> {
        let mut r = ThriftReader::new(req_bytes);
        let (method, _mtype, seq) = r.read_message_begin().expect("read msg");
        let mut w = ThriftWriter::new();
        w.write_message_begin(&method, MSG_TYPE_REPLY, seq);
        w.write_field_begin(T_STRUCT, 0); // success
        write_ok_status(&mut w);

        match method.as_str() {
            "OpenSession" => {
                w.write_field_begin(T_I32, 2);
                w.write_i32(7);
                w.write_field_begin(T_STRUCT, 3);
                w.write_field_begin(T_STRUCT, 1);
                w.write_field_begin(T_STRING, 1);
                w.write_bytes(b"sess-guid-000001");
                w.write_field_begin(T_STRING, 2);
                w.write_bytes(b"sess-secr-000001");
                w.write_field_stop();
                w.write_field_stop();
            }
            "GetTables" | "GetColumns" | "ExecuteStatement" => {
                state.last_op = method.clone();
                state.fetch_call = 0;
                if method == "ExecuteStatement"
                    && let Ok(Some((T_STRUCT, 1))) = r.read_field_begin()
                {
                    while let Ok(Some((ft, fid))) = r.read_field_begin() {
                        if fid == 2 && ft == T_STRING {
                            if let Ok(sql) = r.read_string()
                                && sql.contains("CAST(")
                            {
                                if sql.contains("= 999") {
                                    state.last_op = String::from("RevealEmpty");
                                } else {
                                    state.last_op = String::from("Reveal");
                                }
                            }
                        } else {
                            let _ = r.skip(ft, 0);
                        }
                    }
                }
                w.write_field_begin(T_STRUCT, 2);
                w.write_field_begin(T_STRUCT, 1);
                w.write_field_begin(T_STRING, 1);
                w.write_bytes(b"oper-guid-000001");
                w.write_field_begin(T_STRING, 2);
                w.write_bytes(b"oper-secr-000001");
                w.write_field_stop();
                w.write_field_stop();
            }
            "GetOperationStatus" => {
                w.write_field_begin(T_I32, 2);
                w.write_i32(2); // FINISHED
            }
            "FetchResults" => {
                // Intentionally always return hasMoreRows=false (HIVE-12282) to verify empty-batch EOF.
                w.write_field_begin(T_BOOL, 2);
                w.write_bool(false);
                w.write_field_begin(T_STRUCT, 3); // TRowSet
                w.write_field_begin(T_LIST, 3); // columns
                let call = state.fetch_call;
                state.fetch_call += 1;
                match state.last_op.as_str() {
                    "GetTables" => {
                        if call == 0 {
                            w.write_list_begin(T_STRUCT, 4);
                            write_string_col(&mut w, &[""], &[0]);
                            write_string_col(&mut w, &["dw"], &[0]);
                            write_string_col(&mut w, &["users"], &[0]);
                            write_string_col(&mut w, &["TABLE"], &[0]);
                        } else {
                            w.write_list_begin(T_STRUCT, 0);
                        }
                    }
                    "GetColumns" => {
                        if call == 0 {
                            w.write_list_begin(T_STRUCT, 6);
                            write_string_col(&mut w, &["", ""], &[0]);
                            write_string_col(&mut w, &["dw", "dw"], &[0]);
                            write_string_col(&mut w, &["users", "users"], &[0]);
                            write_string_col(&mut w, &["id", "email"], &[0]);
                            write_string_col(&mut w, &["4", "12"], &[0]);
                            write_string_col(&mut w, &["BIGINT", "STRING"], &[0]);
                        } else {
                            w.write_list_begin(T_STRUCT, 0);
                        }
                    }
                    "Reveal" => {
                        if call == 0 {
                            w.write_list_begin(T_STRUCT, 1);
                            write_string_col(&mut w, &["alice@example.com"], &[0]);
                        } else {
                            w.write_list_begin(T_STRUCT, 0);
                        }
                    }
                    "RevealEmpty" => {
                        w.write_list_begin(T_STRUCT, 0);
                    }
                    _ => {
                        // Return 2 rows across 2 FetchResults calls (1 row each) with hasMoreRows=false!
                        if call == 0 {
                            w.write_list_begin(T_STRUCT, 2);
                            write_i64_col(&mut w, &[1], &[0]);
                            write_string_col(&mut w, &["alice@example.com"], &[0]);
                        } else if call == 1 {
                            w.write_list_begin(T_STRUCT, 2);
                            write_i64_col(&mut w, &[2], &[0]);
                            // Second row email is NULL (bit 0 set -> 1)
                            write_string_col(&mut w, &[""], &[1]);
                        } else {
                            w.write_list_begin(T_STRUCT, 0);
                        }
                    }
                }
                w.write_field_stop(); // TRowSet
            }
            _ => {}
        }
        w.write_field_stop(); // success
        w.write_field_stop(); // reply
        w.into_bytes()
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_text =
            std::fs::read_to_string(crate_dir.join("manifest.toml")).expect("read manifest.toml");
        let manifest =
            PluginManifest::from_toml_unchecked_core(&manifest_text).expect("valid manifest.toml");
        assert_eq!(manifest.id, "ads-connector-hive");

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
        let cfg = HiveConfig::from_json(br#"{"host":"127.0.0.1"}"#).expect("cfg");
        let runtime =
            Arc::new(PluginTokioRuntime::new("hive-cap-test", DEFAULT_WORKER_THREADS).expect("rt"));
        let plugin = HiveConnector {
            config: cfg,
            runtime,
        };

        let caps = plugin.capabilities();
        assert_eq!(PLUGIN_ABI_FLAGS, ADS_ABI_MINOR_V1_5);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_RECORD_STREAM, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_CURSOR_RESUME, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_TEST_CONNECTION, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_LIST_CHILDREN, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_MULTI_ROOT, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_WRITE_BACK, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_BYTE_READ, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_RANDOM_ACCESS, 0);
        assert_eq!(caps.uri_schemes, vec!["hive", "hive2"]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_tcp_sasl_plain_full_lifecycle_and_reveal() {
        type SaslLog = Arc<Mutex<Vec<(u8, Vec<u8>)>>>;
        let srv_rt = PluginTokioRuntime::new("hive-tcp-srv", DEFAULT_WORKER_THREADS).expect("rt");
        let sasl_frames: SaslLog = Arc::new(Mutex::new(Vec::new()));
        let server_log = Arc::clone(&sasl_frames);

        let port = srv_rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("addr").port();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let conn_log = Arc::clone(&server_log);
                    tokio::spawn(async move {
                        // 1. Read SASL START + SASL OK (PLAIN) and record payloads
                        for _ in 0..2 {
                            let mut hdr = [0_u8; 5];
                            if stream.read_exact(&mut hdr).await.is_err() {
                                return;
                            }
                            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                            let mut payload = vec![0_u8; len];
                            if stream.read_exact(&mut payload).await.is_err() {
                                return;
                            }
                            conn_log.lock().expect("lock").push((hdr[0], payload));
                        }
                        let complete = encode_sasl_frame(SASL_STATUS_COMPLETE, &[]);
                        if stream.write_all(&complete).await.is_err() {
                            return;
                        }
                        let mut state = MockRpcState::default();
                        // 2. Serve length-prefixed Thrift RPCs
                        loop {
                            let mut len_buf = [0_u8; 4];
                            if stream.read_exact(&mut len_buf).await.is_err() {
                                break;
                            }
                            let len = u32::from_be_bytes(len_buf) as usize;
                            let mut req = vec![0_u8; len];
                            if stream.read_exact(&mut req).await.is_err() {
                                break;
                            }
                            let resp = handle_mock_thrift_rpc(&req, &mut state);
                            let framed = encode_thrift_frame(&resp).expect("frame");
                            if stream.write_all(&framed).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            port
        });

        let cfg = HiveConfig::from_json(
            serde_json::json!({
                "host": "127.0.0.1",
                "port": port,
                "database": "dw",
                "transport_mode": "binary",
                "auth_mode": "plain",
                "username": "ro",
                "password": "hive-secret-password",
                "cursor_column": "id"
            })
            .to_string()
            .as_bytes(),
        )
        .expect("cfg");
        let plugin = HiveConnector {
            config: cfg.clone(),
            runtime: Arc::new(
                PluginTokioRuntime::new("hive-tcp-cli", DEFAULT_WORKER_THREADS).expect("rt"),
            ),
        };

        // Discover tables via HiveClient
        let tables = plugin
            .runtime
            .block_on(async {
                let (mut client, proto) = HiveClient::connect_and_open_session(&cfg).await?;
                assert_eq!(proto, 7);
                let tbls = client.get_tables("dw").await?;
                client.close_session().await?;
                Ok::<_, SdkError>(tbls)
            })
            .expect("discover");
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].table, "users");

        // Verify SASL PLAIN frames actually sent "\0ro\0hive-secret-password"
        {
            let frames = sasl_frames.lock().expect("lock");
            assert!(frames.len() >= 2);
            assert_eq!(frames[0], (1, b"PLAIN".to_vec()));
            assert_eq!(frames[1], (2, b"\0ro\0hive-secret-password".to_vec()));
        }

        // Open + FetchResults with keyset cursor (server returns 1 row per FetchResults with hasMoreRows=false!)
        let key = HiveTableKey {
            database: String::from("dw"),
            table: String::from("users"),
        }
        .to_opaque_key()
        .expect("key");
        let mut handle = plugin
            .open_object(&key, ConnectorOpenMode::RecordStream)
            .expect("open");
        let batch = plugin
            .next_row_batch_v2(&mut handle)
            .expect("batch")
            .expect("some batch");
        // Both rows collected across 2 FetchResults calls despite hasMoreRows=false!
        assert_eq!(batch.rows.len(), 2);
        assert_eq!(batch.rows[0].fields.len(), 2);
        assert_eq!(batch.rows[0].fields[1].value, "alice@example.com");
        // Second row had NULL email bit set -> skipped
        assert_eq!(batch.rows[1].fields.len(), 1);
        assert!(batch.cursor.is_some());

        // Reveal WITH cursor_column: must return FULL UTF-8 cell text even when byte_range.start > 0
        let row_loc =
            encode_row_locator(&[(String::from("id"), TypedKeyValue::Int(1))]).expect("loc");
        let segs = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("dw")),
            table: String::from("users"),
            row_locator: row_loc,
            column: String::from("email"),
            byte_range: Some((6, 13)),
        }];
        let seg_json = serde_json::to_vec(&segs).expect("json");
        assert_eq!(
            plugin.reveal_bytes(&seg_json).expect("reveal"),
            b"alice@example.com"
        );

        // Reveal when 0 rows returned -> ADS_ERR_NOT_FOUND
        let missing_loc =
            encode_row_locator(&[(String::from("id"), TypedKeyValue::Int(999))]).expect("loc");
        let missing_segs = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("dw")),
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

        // Reveal with mismatched key column -> invalid_argument
        let bad_loc =
            encode_row_locator(&[(String::from("other"), TypedKeyValue::Int(1))]).expect("loc");
        let bad_segs = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("dw")),
            table: String::from("users"),
            row_locator: bad_loc,
            column: String::from("email"),
            byte_range: None,
        }];
        let bad_json = serde_json::to_vec(&bad_segs).expect("json");
        let mismatch_err = plugin
            .reveal_bytes(&bad_json)
            .expect_err("reveal key mismatch must fail");
        assert_eq!(
            mismatch_err.status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );

        // Streaming mode (no cursor_column) must read BOTH batches even when hasMoreRows=false
        let no_key_cfg = HiveConfig::from_json(
            serde_json::json!({
                "host": "127.0.0.1",
                "port": port,
                "database": "dw",
                "username": "ro",
                "password": "hive-secret-password"
            })
            .to_string()
            .as_bytes(),
        )
        .expect("no key cfg");
        let no_key_plugin = HiveConnector {
            config: no_key_cfg,
            runtime: Arc::clone(&plugin.runtime),
        };
        let mut stream_handle = no_key_plugin
            .open_object(&key, ConnectorOpenMode::RecordStream)
            .expect("stream open");
        let b1 = no_key_plugin
            .next_row_batch_v2(&mut stream_handle)
            .expect("b1")
            .expect("some b1");
        let b2 = no_key_plugin
            .next_row_batch_v2(&mut stream_handle)
            .expect("b2")
            .expect("some b2");
        assert_eq!(b1.rows.len(), 1);
        assert_eq!(b2.rows.len(), 1);
        assert!(
            no_key_plugin
                .next_row_batch_v2(&mut stream_handle)
                .expect("eof")
                .is_none()
        );

        // Reveal WITHOUT cursor_column/reveal_key_columns -> ADS_ERR_UNSUPPORTED
        let err = no_key_plugin
            .reveal_bytes(&seg_json)
            .expect_err("reveal without key unsupported");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED);

        drop(srv_rt);
    }

    #[test]
    fn mock_tcp_nosasl_roundtrip() {
        let srv_rt =
            PluginTokioRuntime::new("hive-nosasl-srv", DEFAULT_WORKER_THREADS).expect("rt");
        let port = srv_rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("addr").port();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut state = MockRpcState::default();
                        let mut buf = [0_u8; 4096];
                        loop {
                            let n = match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            let resp = handle_mock_thrift_rpc(&buf[..n], &mut state);
                            if stream.write_all(&resp).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            port
        });

        let cfg = HiveConfig::from_json(
            serde_json::json!({
                "host": "127.0.0.1",
                "port": port,
                "database": "dw",
                "transport_mode": "binary",
                "auth_mode": "nosasl"
            })
            .to_string()
            .as_bytes(),
        )
        .expect("cfg");
        let rt = PluginTokioRuntime::new("hive-nosasl-cli", DEFAULT_WORKER_THREADS).expect("rt");
        let tables = rt
            .block_on(async {
                let (mut client, proto) = HiveClient::connect_and_open_session(&cfg).await?;
                assert_eq!(proto, 7);
                let tbls = client.get_tables("dw").await?;
                client.close_session().await?;
                Ok::<_, SdkError>(tbls)
            })
            .expect("nosasl tables");
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].table, "users");
        drop(srv_rt);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_http_basic_transport_roundtrip() {
        let srv_rt = PluginTokioRuntime::new("hive-http-srv", DEFAULT_WORKER_THREADS).expect("rt");
        let expected_auth = format!(
            "authorization: basic {}",
            STANDARD
                .encode("ro_http:http-secret-password")
                .to_ascii_lowercase()
        );
        let shared_state = Arc::new(Mutex::new(MockRpcState::default()));
        let state_ref = Arc::clone(&shared_state);

        let port = srv_rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("addr").port();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let expected = expected_auth.clone();
                    let st = Arc::clone(&state_ref);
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
                        let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                        let content_len = headers
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        while buf.len() < header_end + content_len {
                            let n = match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        let has_exact_basic = headers
                            .lines()
                            .any(|l| l.trim().to_ascii_lowercase() == expected);
                        if !has_exact_basic {
                            let _ = stream
                                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                                .await;
                            return;
                        }
                        let body = &buf[header_end..(header_end + content_len).min(buf.len())];
                        let resp_bytes = {
                            let mut guard = st.lock().expect("lock");
                            handle_mock_thrift_rpc(body, &mut guard)
                        };
                        let resp_hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-thrift\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_bytes.len()
                        );
                        let _ = stream.write_all(resp_hdr.as_bytes()).await;
                        let _ = stream.write_all(&resp_bytes).await;
                    });
                }
            });
            port
        });

        let cfg = HiveConfig::from_json(
            serde_json::json!({
                "host": "127.0.0.1",
                "port": port,
                "database": "dw",
                "transport_mode": "http",
                "http_path": "cliservice",
                "username": "ro_http",
                "password": "http-secret-password",
                "cursor_column": "id"
            })
            .to_string()
            .as_bytes(),
        )
        .expect("cfg");
        let plugin = HiveConnector {
            config: cfg.clone(),
            runtime: Arc::new(
                PluginTokioRuntime::new("hive-http-cli", DEFAULT_WORKER_THREADS).expect("rt"),
            ),
        };
        let tables = plugin
            .runtime
            .block_on(async {
                let (mut client, proto) = HiveClient::connect_and_open_session(&cfg).await?;
                assert_eq!(proto, 7);
                let tbls = client.get_tables("dw").await?;
                client.close_session().await?;
                Ok::<_, SdkError>(tbls)
            })
            .expect("http get_tables");
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].table, "users");

        let row_loc =
            encode_row_locator(&[(String::from("id"), TypedKeyValue::Int(1))]).expect("loc");
        let segs = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("dw")),
            table: String::from("users"),
            row_locator: row_loc,
            column: String::from("email"),
            byte_range: None,
        }];
        let seg_json = serde_json::to_vec(&segs).expect("json");
        assert_eq!(
            plugin.reveal_bytes(&seg_json).expect("http reveal"),
            b"alice@example.com"
        );
        drop(srv_rt);
    }

    #[test]
    #[ignore = "requires live HiveServer2 instance (run with ADS_CONN_IT=1 in Task 2.4)"]
    fn integration_live_hive_smoke() {
        if std::env::var("ADS_CONN_IT").as_deref() != Ok("1") {
            return;
        }
        let cfg_json = std::env::var("ADS_HIVE_TEST_CONFIG")
            .expect("ADS_HIVE_TEST_CONFIG must be set when ADS_CONN_IT=1");
        let cfg = HiveConfig::from_json(cfg_json.as_bytes()).expect("valid test config");
        let rt = PluginTokioRuntime::new("hive-it", DEFAULT_WORKER_THREADS).expect("rt");
        let proto = rt
            .block_on(async {
                let (mut client, proto) = HiveClient::connect_and_open_session(&cfg).await?;
                client.close_session().await?;
                Ok::<_, SdkError>(proto)
            })
            .expect("hive connect");
        assert!(proto >= 6);
    }
}
