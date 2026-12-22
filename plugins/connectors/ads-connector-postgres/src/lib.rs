//! Read-only PostgreSQL and Amazon Redshift tabular connector plugin (`ADS_ABI_V1` v1.4).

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
use tokio_postgres::Client;
use tokio_util::sync::CancellationToken;

use crate::client::{
    TableMetadata, connect_read_only, discover_tables, fetch_ctid_batch, fetch_pk_batch,
    fetch_reveal_value, inspect_table, spawn_streaming_reader,
};
use crate::config::{PgConfig, PgTableKey};
use crate::sql_gen::{
    PG_CURSOR_VERSION, PaginationMode, PgCursor, PgCursorMode, parse_reveal_segments,
    select_pagination_mode, slice_utf8_bytes,
};

/// Native PostgreSQL / Amazon Redshift tabular connector plugin.
pub struct PostgresConnector {
    config: PgConfig,
    runtime: Arc<PluginTokioRuntime>,
}

impl fmt::Debug for PostgresConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresConnector")
            .field("config", &self.config)
            .field("runtime", &self.runtime)
            .finish()
    }
}

/// Active per-table read handle.
pub struct PostgresObjectHandle {
    schema: String,
    table: String,
    meta: TableMetadata,
    mode: PaginationMode,
    state: HandleState,
    limiter: FastScanLimiter,
    cancel: ConnectorCancelToken,
    exhausted: bool,
}

enum HandleState {
    Pk {
        client: Client,
        cursor_values: Option<Vec<TypedKeyValue>>,
    },
    Ctid {
        client: Client,
        last_ctid: Option<String>,
    },
    Streaming {
        rx: mpsc::Receiver<SdkResult<Vec<Option<String>>>>,
        cancel_token: CancellationToken,
    },
}

impl fmt::Debug for PostgresObjectHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresObjectHandle")
            .field("schema", &self.schema)
            .field("table", &self.table)
            .field("mode", &self.mode)
            .field("limiter", &self.limiter)
            .field("exhausted", &self.exhausted)
            .finish_non_exhaustive()
    }
}

impl NativePlugin for PostgresConnector {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = PgConfig::from_json(cfg_json)?;
        let runtime = Arc::new(PluginTokioRuntime::new("postgres", DEFAULT_WORKER_THREADS)?);
        Ok(Self { config, runtime })
    }
}

impl ConnectorPlugin for PostgresConnector {
    type ObjectHandle = PostgresObjectHandle;

    fn capabilities(&self) -> ConnectorCapabilities {
        ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM
                | ADS_CONNECTOR_CAP_CURSOR_RESUME
                | ADS_CONNECTOR_CAP_TEST_CONNECTION
                | ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN,
            max_concurrent_opens: 4,
            uri_schemes: vec![
                String::from("postgres"),
                String::from("postgresql"),
                String::from("redshift"),
            ],
        }
    }

    fn test_connection(
        &self,
        _host: &HostContext<'_>,
        cancel: &ConnectorCallCancel<'_>,
        out_detail: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let cfg = self.config.clone();
        let (_client, dialect, version) = self
            .runtime
            .block_on_cancellable(connect_read_only(&cfg, true), || cancel.is_cancelled())?;
        let detail = format!(
            "connected ({dialect:?}): {}",
            version.as_deref().unwrap_or("unknown")
        );
        out_detail.write_bytes(detail.as_bytes())
    }

    fn discover(&self, callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()> {
        let filter =
            PathGlobFilter::compile(&self.config.include_tables, &self.config.exclude_tables)?;
        self.discover_with_filter(&filter, callbacks)
    }

    fn discover_v2(
        &self,
        _host: &HostContext<'_>,
        ctx: &ConnectorDiscoverContext<'_>,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        let mut includes = self.config.include_tables.clone();
        let mut excludes = self.config.exclude_tables.clone();
        if let Some(raw) = ctx.include_globs_json {
            let extra: Vec<String> = serde_json::from_str(raw).map_err(|err| {
                SdkError::invalid_argument(format!("invalid include_globs_json: {err}"))
            })?;
            includes.extend(extra);
        }
        if let Some(raw) = ctx.exclude_globs_json {
            let extra: Vec<String> = serde_json::from_str(raw).map_err(|err| {
                SdkError::invalid_argument(format!("invalid exclude_globs_json: {err}"))
            })?;
            excludes.extend(extra);
        }
        let filter = PathGlobFilter::compile(&includes, &excludes)?;
        self.discover_with_filter(&filter, callbacks)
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
            "postgres tabular connector does not support raw byte reads",
        ))
    }

    fn read_bytes_at(
        &self,
        _handle: &Self::ObjectHandle,
        _offset: u64,
        _out_buf: &mut [u8],
    ) -> SdkResult<usize> {
        Err(SdkError::unsupported(
            "postgres tabular connector does not support random-access reads",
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
            return Err(SdkError::cancelled("postgres batch fetch cancelled"));
        }

        let batch_limit = effective_batch_limit(self.config.batch_size, &handle.limiter);
        if batch_limit == 0 {
            handle.exhausted = true;
            return Ok(None);
        }

        let col_names: Vec<String> = handle.meta.columns.iter().map(|c| c.name.clone()).collect();
        match handle.state {
            HandleState::Pk { .. } => self.next_pk_batch(handle, &col_names, batch_limit),
            HandleState::Ctid { .. } => self.next_ctid_batch(handle, &col_names, batch_limit),
            HandleState::Streaming { .. } => {
                self.next_streaming_batch(handle, &col_names, batch_limit)
            }
        }
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        segments_json: &[u8],
        out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let target = parse_reveal_segments(segments_json)?;
        let cfg = self.config.clone();
        let value = self.runtime.block_on(fetch_reveal_value(
            &cfg,
            target.schema.as_deref(),
            &target.table,
            &target.column,
            &target.keys,
        ))?;

        let text = value.unwrap_or_default();
        let slice = slice_utf8_bytes(&text, target.byte_range)?;
        out_buf.write_bytes(slice)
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

impl PostgresConnector {
    fn next_pk_batch(
        &self,
        handle: &mut PostgresObjectHandle,
        col_names: &[String],
        batch_limit: u64,
    ) -> SdkResult<Option<ConnectorRowBatchV2>> {
        let HandleState::Pk {
            client,
            cursor_values,
        } = &mut handle.state
        else {
            unreachable!();
        };
        let cfg = self.config.clone();
        let table_key = PgTableKey {
            schema: handle.schema.clone(),
            table: handle.table.clone(),
        };
        let pk_cols = handle.meta.pk_columns.clone();
        let cur_vals = cursor_values.clone();
        let cancel = handle.cancel.clone();

        let raw_rows = self.runtime.block_on_cancellable(
            fetch_pk_batch(
                client,
                &cfg,
                &table_key,
                col_names,
                &pk_cols,
                cur_vals.as_deref(),
                batch_limit,
            ),
            || cancel.is_cancelled(),
        )?;

        if raw_rows.is_empty() {
            handle.exhausted = true;
            return Ok(None);
        }

        let fetched_count = raw_rows.len();
        let mut rows = Vec::with_capacity(fetched_count);
        let mut last_pk_vals: Option<Vec<TypedKeyValue>> = None;

        for raw_row in raw_rows {
            let mut pk_pairs = Vec::with_capacity(handle.meta.pk_column_indices.len());
            let mut pk_vals = Vec::with_capacity(handle.meta.pk_column_indices.len());
            for (&col_idx, pk_name) in handle
                .meta
                .pk_column_indices
                .iter()
                .zip(&handle.meta.pk_columns)
            {
                let raw_text = raw_row[col_idx].as_deref().ok_or_else(|| {
                    SdkError::io(format!("NULL primary key value in column '{pk_name}'"))
                })?;
                let typed = handle.meta.columns[col_idx]
                    .key_kind
                    .parse_text_value(raw_text)?;
                pk_pairs.push((pk_name.clone(), typed.clone()));
                pk_vals.push(typed);
            }

            let row_locator = encode_row_locator(&pk_pairs)?;
            let Some(record_row) = build_record_row(
                &handle.schema,
                &handle.table,
                col_names,
                raw_row,
                Some(&row_locator),
                &mut handle.limiter,
            ) else {
                handle.exhausted = true;
                break;
            };
            rows.push(record_row);
            last_pk_vals = Some(pk_vals);
        }

        if u64::try_from(fetched_count).unwrap_or(u64::MAX) < batch_limit {
            handle.exhausted = true;
        }
        if rows.is_empty() {
            return Ok(None);
        }

        let next_cursor = if let Some(vals) = last_pk_vals {
            *cursor_values = Some(vals.clone());
            let cursor = PgCursor {
                v: PG_CURSOR_VERSION,
                database: self.config.database.clone(),
                schema: handle.schema.clone(),
                table: handle.table.clone(),
                mode: PgCursorMode::PrimaryKey,
                columns: handle.meta.pk_columns.clone(),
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

    fn next_ctid_batch(
        &self,
        handle: &mut PostgresObjectHandle,
        col_names: &[String],
        batch_limit: u64,
    ) -> SdkResult<Option<ConnectorRowBatchV2>> {
        let HandleState::Ctid { client, last_ctid } = &mut handle.state else {
            unreachable!();
        };
        let cfg = self.config.clone();
        let schema = handle.schema.clone();
        let table = handle.table.clone();
        let prev_ctid = last_ctid.clone();
        let cancel = handle.cancel.clone();

        let raw_rows = self.runtime.block_on_cancellable(
            fetch_ctid_batch(
                client,
                &cfg,
                &schema,
                &table,
                col_names,
                prev_ctid.as_deref(),
                batch_limit,
            ),
            || cancel.is_cancelled(),
        )?;

        if raw_rows.is_empty() {
            handle.exhausted = true;
            return Ok(None);
        }

        let fetched_count = raw_rows.len();
        let mut rows = Vec::with_capacity(fetched_count);
        let mut newest_ctid: Option<String> = None;

        for (ctid, raw_row) in raw_rows {
            let row_locator =
                encode_row_locator(&[(String::from("ctid"), TypedKeyValue::Ctid(ctid.clone()))])?;
            let Some(record_row) = build_record_row(
                &handle.schema,
                &handle.table,
                col_names,
                raw_row,
                Some(&row_locator),
                &mut handle.limiter,
            ) else {
                handle.exhausted = true;
                break;
            };
            rows.push(record_row);
            newest_ctid = Some(ctid);
        }

        if u64::try_from(fetched_count).unwrap_or(u64::MAX) < batch_limit {
            handle.exhausted = true;
        }
        if rows.is_empty() {
            return Ok(None);
        }

        let next_cursor = if let Some(ctid) = newest_ctid {
            *last_ctid = Some(ctid.clone());
            let cursor = PgCursor {
                v: PG_CURSOR_VERSION,
                database: self.config.database.clone(),
                schema: handle.schema.clone(),
                table: handle.table.clone(),
                mode: PgCursorMode::Ctid,
                columns: vec![String::from("ctid")],
                values: vec![TypedKeyValue::Ctid(ctid)],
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
        handle: &mut PostgresObjectHandle,
        col_names: &[String],
        batch_limit: u64,
    ) -> SdkResult<Option<ConnectorRowBatchV2>> {
        let HandleState::Streaming { rx, cancel_token } = &mut handle.state else {
            unreachable!();
        };
        let cancel = handle.cancel.clone();
        let target_count = usize::try_from(batch_limit).unwrap_or(self.config.batch_size);
        let mut rows = Vec::with_capacity(target_count.min(self.config.batch_size));

        while rows.len() < target_count {
            let maybe_row = self.runtime.block_on_cancellable_with_token(
                cancel_token.clone(),
                async { Ok(rx.recv().await) },
                || cancel.is_cancelled(),
            )?;
            match maybe_row {
                Some(Ok(raw_row)) => {
                    let Some(record_row) = build_record_row(
                        &handle.schema,
                        &handle.table,
                        col_names,
                        raw_row,
                        None,
                        &mut handle.limiter,
                    ) else {
                        handle.exhausted = true;
                        break;
                    };
                    rows.push(record_row);
                }
                Some(Err(err)) => return Err(err),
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

    fn discover_with_filter(
        &self,
        filter: &PathGlobFilter,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        let cfg = self.config.clone();
        let tables = self
            .runtime
            .block_on_cancellable(discover_tables(&cfg), || callbacks.is_cancelled())?;

        for table in tables {
            if callbacks.is_cancelled() {
                return Err(SdkError::cancelled("postgres discovery cancelled"));
            }
            if !self.config.schemas.is_empty()
                && !self.config.schemas.iter().any(|s| s == &table.schema)
            {
                continue;
            }
            let qualified = format!("{}.{}", table.schema, table.table);
            if !filter.is_allowed(&qualified) {
                continue;
            }
            let uri = self.config.format_table_uri(&table.schema, &table.table);
            let opaque_key = PgTableKey {
                schema: table.schema.clone(),
                table: table.table.clone(),
            }
            .to_opaque_key()?;
            callbacks.emit_object(&DiscoveredObject {
                uri: &uri,
                source_id: &qualified,
                total_bytes: table.estimated_bytes,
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
    ) -> SdkResult<PostgresObjectHandle> {
        if opts.mode != ConnectorOpenMode::RecordStream {
            return Err(SdkError::unsupported(
                "postgres tabular connector only supports RecordStream mode",
            ));
        }
        let table_key = PgTableKey::from_opaque_key(opaque_key)?;
        let cfg = self.config.clone();
        let cancel = opts.cancel.clone();

        let (client, meta) = self.runtime.block_on_cancellable(
            async {
                let (client, dialect, _version) = connect_read_only(&cfg, false).await?;
                let meta =
                    inspect_table(&client, &cfg, dialect, &table_key.schema, &table_key.table)
                        .await?;
                Ok((client, meta))
            },
            || cancel.is_cancelled(),
        )?;

        let pk_kinds: Vec<_> = meta
            .pk_column_indices
            .iter()
            .map(|&idx| meta.columns[idx].key_kind)
            .collect();
        let mode = select_pagination_mode(meta.dialect, meta.kind, &meta.pk_columns, &pk_kinds);
        let validated_cursor = if let Some(raw_cursor) = opts.resume_cursor {
            Some(PgCursor::decode_and_validate(
                raw_cursor,
                &self.config.database,
                &table_key.schema,
                &table_key.table,
                &mode,
                &pk_kinds,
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

        let state = match &mode {
            PaginationMode::PrimaryKey(_) => HandleState::Pk {
                client,
                cursor_values: validated_cursor.map(|c| c.values),
            },
            PaginationMode::Ctid => {
                let last_ctid = validated_cursor.and_then(|c| {
                    c.values.into_iter().next().and_then(|v| match v {
                        TypedKeyValue::Ctid(s) => Some(s),
                        _ => None,
                    })
                });
                HandleState::Ctid { client, last_ctid }
            }
            PaginationMode::Streaming => {
                let col_names: Vec<String> = meta.columns.iter().map(|c| c.name.clone()).collect();
                let cancel_token = self.runtime.child_cancel();
                let rx = self.runtime.block_on(async {
                    spawn_streaming_reader(
                        client,
                        self.config.clone(),
                        &table_key.schema,
                        &table_key.table,
                        &col_names,
                        limiter.max_rows,
                        self.config.batch_size.min(1024),
                        cancel_token.clone(),
                    )
                })?;
                HandleState::Streaming { rx, cancel_token }
            }
        };

        Ok(PostgresObjectHandle {
            schema: table_key.schema,
            table: table_key.table,
            meta,
            mode,
            state,
            limiter,
            cancel,
            exhausted: false,
        })
    }
}

fn effective_batch_limit(batch_size: usize, limiter: &FastScanLimiter) -> u64 {
    let base = u64::try_from(batch_size).unwrap_or(500);
    match limiter.max_rows {
        Some(max_rows) => base.min(max_rows.saturating_sub(limiter.rows)),
        None => base,
    }
}

fn build_record_row(
    schema: &str,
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
                schema: Some(schema.to_owned()),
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
    plugin: PostgresConnector,
    id: "ads-connector-postgres",
    version: env!("CARGO_PKG_VERSION"),
    flags: ADS_ABI_MINOR_V1_4,
);

#[cfg(test)]
mod tests {
    use std::path::Path;

    use ads_plugin::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::{
        ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_RANDOM_ACCESS, ADS_CONNECTOR_CAP_WRITE_BACK,
    };

    use super::*;

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_text =
            std::fs::read_to_string(crate_dir.join("manifest.toml")).expect("read manifest.toml");
        let manifest =
            PluginManifest::from_toml_unchecked_core(&manifest_text).expect("valid manifest.toml");
        assert_eq!(manifest.id, "ads-connector-postgres");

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
        let cfg = PgConfig::from_json(br#"{"host":"127.0.0.1","database":"db","username":"ro"}"#)
            .expect("cfg");
        let runtime =
            Arc::new(PluginTokioRuntime::new("pg-test", DEFAULT_WORKER_THREADS).expect("rt"));
        let plugin = PostgresConnector {
            config: cfg,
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
        assert_eq!(caps.uri_schemes, vec!["postgres", "postgresql", "redshift"]);

        // Rejects non-RecordStream open modes as unsupported.
        let key = PgTableKey {
            schema: String::from("public"),
            table: String::from("users"),
        }
        .to_opaque_key()
        .expect("key");
        assert_eq!(
            plugin
                .open_object(&key, ConnectorOpenMode::Read)
                .expect_err("read unsupported")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED
        );
        assert_eq!(
            plugin
                .open_object(&key, ConnectorOpenMode::RandomAccess)
                .expect_err("random access unsupported")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED
        );

        // Rejects raw byte and random-access reads on an open tabular handle.
        let (_tx, rx) = mpsc::channel(1);
        let mut handle = PostgresObjectHandle {
            schema: String::from("public"),
            table: String::from("users"),
            meta: TableMetadata {
                dialect: crate::sql_gen::ResolvedDialect::Postgres,
                kind: crate::sql_gen::TableKind::BaseTable,
                columns: Vec::new(),
                pk_columns: Vec::new(),
                pk_column_indices: Vec::new(),
            },
            mode: PaginationMode::Streaming,
            state: HandleState::Streaming {
                rx,
                cancel_token: plugin.runtime.child_cancel(),
            },
            limiter: FastScanLimiter::new(None, None),
            cancel: ConnectorCancelToken::none(),
            exhausted: false,
        };
        let mut buf = [0_u8; 16];
        assert_eq!(
            plugin
                .read_bytes(&mut handle, &mut buf)
                .expect_err("read_bytes unsupported")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED
        );
        assert_eq!(
            plugin
                .read_bytes_at(&handle, 0, &mut buf)
                .expect_err("read_bytes_at unsupported")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED
        );
        let meta = plugin.get_object_meta(&handle).expect("meta");
        assert!(!meta.supports_random_access);
    }

    #[test]
    fn fast_scan_limiter_and_build_record_row_skip_nulls_and_enforce_limits() {
        let mut limiter = FastScanLimiter::new(Some(2), Some(15));
        assert_eq!(effective_batch_limit(500, &limiter), 2);

        let cols = vec![
            String::from("id"),
            String::from("email"),
            String::from("bio"),
        ];
        let row1 = build_record_row(
            "public",
            "users",
            &cols,
            vec![Some(String::from("1")), None, Some(String::from("alice"))],
            Some("loc1"),
            &mut limiter,
        )
        .expect("row1 allowed");
        assert_eq!(row1.fields.len(), 2);
        assert_eq!(row1.fields[0].name, "id");
        assert_eq!(row1.fields[1].name, "bio");
        assert_eq!(effective_batch_limit(500, &limiter), 1);

        // Exceeding byte budget rejects the row.
        assert!(
            build_record_row(
                "public",
                "users",
                &cols,
                vec![
                    Some(String::from("2")),
                    Some(String::from("0123456789abcdef")),
                    None
                ],
                Some("loc2"),
                &mut limiter,
            )
            .is_none()
        );
    }

    #[test]
    #[ignore = "requires live PostgreSQL instance (run with ADS_CONN_IT=1 in Task 2.4)"]
    fn integration_live_postgres_smoke() {
        if std::env::var("ADS_CONN_IT").as_deref() != Ok("1") {
            return;
        }
        let cfg_json = std::env::var("ADS_PG_TEST_CONFIG")
            .expect("ADS_PG_TEST_CONFIG must be set when ADS_CONN_IT=1");
        let cfg = PgConfig::from_json(cfg_json.as_bytes()).expect("valid test config");
        let rt = PluginTokioRuntime::new("pg-it", DEFAULT_WORKER_THREADS).expect("rt");
        let (_client, _dialect, version) = rt
            .block_on(connect_read_only(&cfg, true))
            .expect("connect_read_only");
        assert_ne!(version.as_deref().unwrap_or(""), "");
    }
}
