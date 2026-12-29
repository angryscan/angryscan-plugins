//! Read-only `MongoDB` tabular connector plugin (`ADS_ABI_V1` v1.5).

pub mod bson_util;
pub mod client;
pub mod config;

#[cfg(test)]
mod hierarchy_tests;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use ads_connector_common::fast_scan::{FastScanLimiter, effective_batch_limit};
use ads_connector_common::filter::{PathGlobFilter, compile_glob_filter};
use ads_connector_common::hierarchy::{
    paginate_entries_with_cancel, validate_keyset_cursor, validate_list_request,
};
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
    ADS_ABI_MINOR_V1_5, ADS_CONNECTOR_CAP_CURSOR_RESUME, ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN,
    ADS_CONNECTOR_CAP_LIST_CHILDREN, ADS_CONNECTOR_CAP_MULTI_ROOT, ADS_CONNECTOR_CAP_RECORD_STREAM,
    ADS_CONNECTOR_CAP_TEST_CONNECTION, ConnectorCallCancel, ConnectorCancelToken,
    ConnectorChildEntry, ConnectorChildKind, ConnectorHasChildrenHint, ConnectorListPage,
    ConnectorListRequest, HostContext, SdkError, SdkResult,
};
use mongodb::Client;
use mongodb::bson::{Bson, Document};
use tokio::sync::OnceCell;

use crate::bson_util::{
    MONGO_CURSOR_VERSION, MongoCursor, bson_id_to_extjson, build_projection_for_dot_path,
    extract_flattened_field, flatten_document, parse_reveal_segments,
};
use crate::client::{
    build_client, discover_collections, discover_collections_for_databases, fetch_keyset_batch,
    fetch_reveal_doc, list_collections_in_database, list_databases, ping_server,
};
use crate::config::{
    MongoCollectionKey, MongoConfig, MongoDatabaseKey, MongoRootSelection, is_system_collection,
};

/// Native `MongoDB` tabular connector plugin.
pub struct MongoConnector {
    config: MongoConfig,
    client: Arc<OnceCell<Client>>,
    runtime: Arc<PluginTokioRuntime>,
}

impl fmt::Debug for MongoConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MongoConnector")
            .field("config", &self.config)
            .field("client_initialized", &self.client.initialized())
            .field("runtime", &self.runtime)
            .finish()
    }
}

/// Active per-collection read handle.
pub struct MongoObjectHandle {
    database: String,
    collection: String,
    client: Client,
    last_id: Option<Bson>,
    limiter: FastScanLimiter,
    cancel: ConnectorCancelToken,
    exhausted: bool,
}

impl fmt::Debug for MongoObjectHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MongoObjectHandle")
            .field("database", &self.database)
            .field("collection", &self.collection)
            .field("limiter", &self.limiter)
            .field("exhausted", &self.exhausted)
            .finish_non_exhaustive()
    }
}

impl NativePlugin for MongoConnector {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = MongoConfig::from_json(cfg_json)?;
        let runtime = Arc::new(PluginTokioRuntime::new("mongodb", DEFAULT_WORKER_THREADS)?);
        Ok(Self {
            config,
            client: Arc::new(OnceCell::new()),
            runtime,
        })
    }
}

impl ConnectorPlugin for MongoConnector {
    type ObjectHandle = MongoObjectHandle;

    fn capabilities(&self) -> ConnectorCapabilities {
        ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM
                | ADS_CONNECTOR_CAP_CURSOR_RESUME
                | ADS_CONNECTOR_CAP_TEST_CONNECTION
                | ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN
                | ADS_CONNECTOR_CAP_LIST_CHILDREN
                | ADS_CONNECTOR_CAP_MULTI_ROOT,
            max_concurrent_opens: 4,
            uri_schemes: vec![String::from("mongodb"), String::from("mongodb+srv")],
        }
    }

    fn test_connection(
        &self,
        _host: &HostContext<'_>,
        cancel: &ConnectorCallCancel<'_>,
        out_detail: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let cfg = self.config.clone();
        let cell = Arc::clone(&self.client);
        let detail = self.runtime.block_on_cancellable(
            async move {
                let client = get_or_init_client(&cell, &cfg).await?;
                ping_server(&client, &cfg).await
            },
            || cancel.is_cancelled(),
        )?;
        out_detail.write_bytes(detail.as_bytes())
    }

    fn discover(&self, callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()> {
        if callbacks.is_cancelled() {
            return Err(SdkError::cancelled("mongodb discovery cancelled"));
        }
        let filter = PathGlobFilter::compile(
            &self.config.include_collections,
            &self.config.exclude_collections,
        )?;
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
        self.open_collection_handle(opaque_key, &opts)
    }

    fn open_object_v2(
        &self,
        _host: &HostContext<'_>,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<Self::ObjectHandle> {
        self.open_collection_handle(opaque_key, opts)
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
            "mongodb tabular connector does not support raw byte reads",
        ))
    }

    fn read_bytes_at(
        &self,
        _handle: &Self::ObjectHandle,
        _offset: u64,
        _out_buf: &mut [u8],
    ) -> SdkResult<usize> {
        Err(SdkError::unsupported(
            "mongodb tabular connector does not support random-access reads",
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
            return Err(SdkError::cancelled("mongodb batch fetch cancelled"));
        }

        let batch_limit = effective_batch_limit(self.config.batch_size, &handle.limiter);
        if batch_limit == 0 {
            handle.exhausted = true;
            return Ok(None);
        }
        let limit_i64 = i64::try_from(batch_limit).unwrap_or(i64::MAX);

        let client = handle.client.clone();
        let cfg = self.config.clone();
        let db = handle.database.clone();
        let coll = handle.collection.clone();
        let prev_id = handle.last_id.clone();
        let cancel = handle.cancel.clone();

        let docs = self.runtime.block_on_cancellable(
            fetch_keyset_batch(&client, &cfg, &db, &coll, prev_id.as_ref(), limit_i64),
            || cancel.is_cancelled(),
        )?;

        if docs.is_empty() {
            handle.exhausted = true;
            return Ok(None);
        }

        let fetched_count = docs.len();
        let mut rows = Vec::with_capacity(fetched_count);
        let mut newest_id: Option<Bson> = None;

        for doc in docs {
            let doc_id = doc.get("_id").cloned();
            let row_locator = if let Some(ref id_val) = doc_id {
                let ext = bson_id_to_extjson(id_val)?;
                Some(encode_row_locator(&[(
                    String::from("_id"),
                    TypedKeyValue::ExtendedJson(ext),
                )])?)
            } else {
                None
            };

            let Some(record_row) = build_record_row(
                &handle.database,
                &handle.collection,
                &doc,
                row_locator.as_deref(),
                &mut handle.limiter,
            ) else {
                handle.exhausted = true;
                break;
            };
            rows.push(record_row);
            if let Some(id_val) = doc_id {
                newest_id = Some(id_val);
            }
        }

        if u64::try_from(fetched_count).unwrap_or(u64::MAX) < batch_limit {
            handle.exhausted = true;
        }
        if rows.is_empty() {
            return Ok(None);
        }

        let next_cursor = if let Some(id_val) = newest_id {
            let ext = bson_id_to_extjson(&id_val)?;
            handle.last_id = Some(id_val);
            let cursor = MongoCursor {
                v: MONGO_CURSOR_VERSION,
                database: handle.database.clone(),
                collection: handle.collection.clone(),
                last_id_extjson: ext,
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

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        segments_json: &[u8],
        out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let target = parse_reveal_segments(segments_json)?;
        self.config
            .validate_collection_access(&target.database, &target.collection, "locator")?;
        let projection = build_projection_for_dot_path(&target.field_path)?;
        let cfg = self.config.clone();
        let cell = Arc::clone(&self.client);

        let doc = self.runtime.block_on(async move {
            let client = get_or_init_client(&cell, &cfg).await?;
            fetch_reveal_doc(
                &client,
                &cfg,
                &target.database,
                &target.collection,
                &target.document_id,
                projection,
            )
            .await
        })?;

        let value = extract_reveal_value(doc.as_ref(), &target.field_path)?;
        out_buf.write_bytes(value.as_bytes())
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
        let key = self.config.parse_collection_uri(uri)?;
        let encoded = key.to_opaque_key()?;
        out_opaque_key.write_bytes(encoded.as_bytes())
    }
}

impl MongoConnector {
    fn prepare_discover_v2(
        &self,
        ctx: &ConnectorDiscoverContext<'_>,
        is_cancelled: impl Fn() -> bool,
    ) -> SdkResult<(PathGlobFilter, Option<MongoRootSelection>)> {
        if is_cancelled() {
            return Err(SdkError::cancelled("mongodb discovery cancelled"));
        }
        let filter = compile_glob_filter(
            &self.config.include_collections,
            &self.config.exclude_collections,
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
            return Err(SdkError::cancelled("mongodb list_children cancelled"));
        }
        let validated = validate_list_request(req)?;
        let _ = validate_keyset_cursor(&validated)?;
        let target_db = self.config.parse_parent_key(validated.parent_key)?;

        let entries = match target_db {
            None => {
                let dbs = if self.config.databases.is_empty() {
                    let cfg = self.config.clone();
                    let cell = Arc::clone(&self.client);
                    self.runtime.block_on_cancellable(
                        async move {
                            let client = get_or_init_client(&cell, &cfg).await?;
                            list_databases(&client, &cfg).await
                        },
                        &is_cancelled,
                    )?
                } else {
                    self.config.databases.clone()
                };
                build_database_child_entries(&self.config, dbs)?
            }
            Some(db) => {
                let filter = PathGlobFilter::compile(
                    &self.config.include_collections,
                    &self.config.exclude_collections,
                )?;
                let cfg = self.config.clone();
                let cell = Arc::clone(&self.client);
                let db_for_query = db.clone();
                let collections = self.runtime.block_on_cancellable(
                    async move {
                        let client = get_or_init_client(&cell, &cfg).await?;
                        list_collections_in_database(&client, &cfg, &db_for_query).await
                    },
                    &is_cancelled,
                )?;
                build_collection_child_entries(&db, collections, &filter)?
            }
        };

        paginate_entries_with_cancel(entries, req, is_cancelled, false)
    }

    fn discover_with_filter(
        &self,
        filter: &PathGlobFilter,
        selection: Option<&MongoRootSelection>,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        let cfg = self.config.clone();
        let cell = Arc::clone(&self.client);
        let selected_dbs = selection.map(MongoRootSelection::target_databases);
        let collections = self.runtime.block_on_cancellable(
            async move {
                let client = get_or_init_client(&cell, &cfg).await?;
                match selected_dbs {
                    Some(dbs) => discover_collections_for_databases(&client, &cfg, &dbs).await,
                    None => discover_collections(&client, &cfg).await,
                }
            },
            || callbacks.is_cancelled(),
        )?;

        let filtered = filter_discovered_collections(&self.config, collections, filter, selection);
        for (database, collection) in filtered {
            if callbacks.is_cancelled() {
                return Err(SdkError::cancelled("mongodb discovery cancelled"));
            }
            let qualified = format!("{database}.{collection}");
            let uri = self.config.format_collection_uri(&database, &collection);
            let opaque_key = MongoCollectionKey {
                database: database.clone(),
                collection: collection.clone(),
            }
            .to_opaque_key()?;
            callbacks.emit_object(&DiscoveredObject {
                uri: &uri,
                source_id: &qualified,
                total_bytes: 0,
                mtime_ns: None,
                file_name: Some(&collection),
                extension: None,
                mime_hint: Some("application/x-ads-db-table"),
                opaque_key: &opaque_key,
                etag_or_inode: None,
                content_sha256: None,
            })?;
        }
        Ok(())
    }

    fn open_collection_handle(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<MongoObjectHandle> {
        if opts.mode != ConnectorOpenMode::RecordStream {
            return Err(SdkError::unsupported(
                "mongodb tabular connector only supports RecordStream mode",
            ));
        }
        let key = MongoCollectionKey::from_opaque_key(opaque_key)?;
        self.config
            .validate_collection_access(&key.database, &key.collection, "opaque_key")?;
        let last_id = if let Some(raw_cursor) = opts.resume_cursor {
            Some(MongoCursor::decode_and_validate(
                raw_cursor,
                &key.database,
                &key.collection,
            )?)
        } else {
            None
        };

        let cfg = self.config.clone();
        let cell = Arc::clone(&self.client);
        let cancel = opts.cancel.clone();
        let client = self
            .runtime
            .block_on_cancellable(async move { get_or_init_client(&cell, &cfg).await }, || {
                cancel.is_cancelled()
            })?;

        let limiter = if opts.read_plan_kind == ADS_READ_PLAN_FAST_SCAN {
            let max_rows = (opts.fast_scan_max_rows > 0).then_some(opts.fast_scan_max_rows);
            let max_bytes = (opts.fast_scan_max_bytes > 0).then_some(opts.fast_scan_max_bytes);
            FastScanLimiter::new(max_rows, max_bytes)
        } else {
            FastScanLimiter::new(None, None)
        };

        Ok(MongoObjectHandle {
            database: key.database,
            collection: key.collection,
            client,
            last_id,
            limiter,
            cancel,
            exhausted: false,
        })
    }
}

async fn get_or_init_client(cell: &OnceCell<Client>, cfg: &MongoConfig) -> SdkResult<Client> {
    let client_ref = cell.get_or_try_init(|| build_client(cfg)).await?;
    Ok(client_ref.clone())
}

fn extract_reveal_value(doc: Option<&Document>, field_path: &str) -> SdkResult<String> {
    let Some(doc) = doc else {
        return Err(SdkError::not_found("target document not found for locator"));
    };
    Ok(extract_flattened_field(doc, field_path).unwrap_or_default())
}

fn build_record_row(
    database: &str,
    collection: &str,
    doc: &Document,
    row_locator: Option<&str>,
    limiter: &mut FastScanLimiter,
) -> Option<OwnedRecordRow> {
    let flat_fields = flatten_document(doc);
    let estimated_bytes: u64 = flat_fields
        .iter()
        .map(|(_, v)| u64::try_from(v.len()).unwrap_or(u64::MAX))
        .fold(0_u64, u64::saturating_add);

    if !limiter.allow_row(estimated_bytes) {
        return None;
    }

    let mut fields = Vec::with_capacity(flat_fields.len());
    for (field_path, value) in flat_fields {
        let locator_segments = match row_locator {
            Some(loc) => vec![OwnedLocatorSegment::DbRecord {
                schema: Some(database.to_owned()),
                table: collection.to_owned(),
                row_locator: loc.to_owned(),
                column: field_path.clone(),
                byte_range: None,
            }],
            None => Vec::new(),
        };
        fields.push(OwnedRecordField {
            name: field_path,
            value,
            locator_segments,
        });
    }

    Some(OwnedRecordRow { fields })
}

/// Builds database-level [`ConnectorChildEntry`] items for `MongoDB` `list_children`.
pub fn build_database_child_entries(
    config: &MongoConfig,
    databases: Vec<String>,
) -> SdkResult<Vec<ConnectorChildEntry>> {
    let mut entries = Vec::with_capacity(databases.len());
    for db in databases {
        if config.validate_database_access(&db, "database").is_err() {
            continue;
        }
        let opaque_key = MongoDatabaseKey {
            database: db.clone(),
        }
        .to_opaque_key()?;
        entries.push(ConnectorChildEntry {
            kind: ConnectorChildKind::Database,
            has_children_hint: ConnectorHasChildrenHint::True,
            item_count_hint: None,
            size_bytes: None,
            opaque_key,
            display_name: db,
        });
    }
    Ok(entries)
}

/// Builds collection-level [`ConnectorChildEntry`] items for `MongoDB` `list_children`.
pub fn build_collection_child_entries(
    database: &str,
    collections: Vec<String>,
    filter: &PathGlobFilter,
) -> SdkResult<Vec<ConnectorChildEntry>> {
    let mut entries = Vec::with_capacity(collections.len());
    for coll in collections {
        if is_system_collection(&coll) {
            continue;
        }
        let qualified = format!("{database}.{coll}");
        if !filter.is_allowed(&qualified) {
            continue;
        }
        let opaque_key = MongoCollectionKey {
            database: database.to_owned(),
            collection: coll.clone(),
        }
        .to_opaque_key()?;
        entries.push(ConnectorChildEntry {
            kind: ConnectorChildKind::Collection,
            has_children_hint: ConnectorHasChildrenHint::False,
            item_count_hint: None,
            size_bytes: None,
            opaque_key,
            display_name: coll,
        });
    }
    Ok(entries)
}

/// Filters and deduplicates discovered `MongoDB` `(database, collection)` pairs against config
/// scope, glob `filter`, and `selection`.
#[must_use]
pub fn filter_discovered_collections(
    config: &MongoConfig,
    collections: Vec<(String, String)>,
    filter: &PathGlobFilter,
    selection: Option<&MongoRootSelection>,
) -> Vec<(String, String)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(collections.len());
    for (db, coll) in collections {
        if config
            .validate_collection_access(&db, &coll, "collection")
            .is_err()
        {
            continue;
        }
        if let Some(sel) = selection
            && !sel.matches(&db, &coll)
        {
            continue;
        }
        let qualified = format!("{db}.{coll}");
        if !filter.is_allowed(&qualified) {
            continue;
        }
        if seen.insert((db.clone(), coll.clone())) {
            out.push((db, coll));
        }
    }
    out
}

const PLUGIN_ABI_FLAGS: u32 = ADS_ABI_MINOR_V1_5;

ads_plugin_sdk::export_native_plugin!(
    kind: connector,
    plugin: MongoConnector,
    id: "ads-connector-mongodb",
    version: env!("CARGO_PKG_VERSION"),
    flags: PLUGIN_ABI_FLAGS,
);

#[cfg(test)]
mod tests {
    use std::path::Path;

    use ads_plugin::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::{
        ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_RANDOM_ACCESS, ADS_CONNECTOR_CAP_WRITE_BACK,
    };
    use ads_types::LocatorSegment;
    use mongodb::bson::{doc, oid::ObjectId};

    use super::*;

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_text =
            std::fs::read_to_string(crate_dir.join("manifest.toml")).expect("read manifest.toml");
        let manifest =
            PluginManifest::from_toml_unchecked_core(&manifest_text).expect("valid manifest.toml");
        assert_eq!(manifest.id, "ads-connector-mongodb");

        let schema_text = std::fs::read_to_string(crate_dir.join("config.schema.json"))
            .expect("read config.schema.json");
        let schema = ConfigSchema::from_json_str(&schema_text).expect("valid json schema");
        let secrets = schema.secret_field_paths().expect("secret paths");
        assert!(secrets.contains("password"));
        assert!(secrets.contains("connection_uri"));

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
        let cfg = MongoConfig::from_json(br#"{"connection_uri":"mongodb://127.0.0.1:27017/"}"#)
            .expect("cfg");
        let runtime = Arc::new(
            PluginTokioRuntime::new("mongo-cap-test", DEFAULT_WORKER_THREADS).expect("rt"),
        );
        let plugin = MongoConnector {
            config: cfg,
            client: Arc::new(OnceCell::new()),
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
        assert_eq!(caps.uri_schemes, vec!["mongodb", "mongodb+srv"]);
    }

    #[test]
    fn build_record_row_and_reveal_segments_roundtrip() {
        let oid = ObjectId::parse_str("507f1f77bcf86cd799439011").expect("oid");
        let doc = doc! {
            "_id": oid,
            "profile": { "email": "alice@example.com" }
        };
        let ext = bson_id_to_extjson(&Bson::ObjectId(oid)).expect("ext");
        let row_loc =
            encode_row_locator(&[(String::from("_id"), TypedKeyValue::ExtendedJson(ext))])
                .expect("loc");
        let mut limiter = FastScanLimiter::new(Some(2), None);
        let row = build_record_row("app", "users", &doc, Some(&row_loc), &mut limiter)
            .expect("row allowed");
        assert!(
            row.fields
                .iter()
                .any(|f| f.name == "profile.email" && f.value == "alice@example.com")
        );

        let segs = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("app")),
            table: String::from("users"),
            row_locator: row_loc,
            column: String::from("profile.email"),
            byte_range: Some((6, 13)),
        }];
        let seg_json = serde_json::to_vec(&segs).expect("json");
        let target = parse_reveal_segments(&seg_json).expect("parse reveal");
        assert_eq!(target.database, "app");
        assert_eq!(target.collection, "users");
        assert_eq!(target.field_path, "profile.email");
        assert_eq!(target.document_id, Bson::ObjectId(oid));
        assert_eq!(target.byte_range, Some((6, 13)));
        // Reveal must return full UTF-8 cell value (not pre-sliced to byte_range).
        let revealed = extract_reveal_value(Some(&doc), &target.field_path).expect("revealed");
        assert_eq!(revealed.as_bytes(), b"alice@example.com");
        // Missing field in existing document -> empty cell bytes.
        let empty = extract_reveal_value(Some(&doc), "profile.missing").expect("missing field");
        assert_eq!(empty.as_bytes(), b"");
        // Missing document (find_one returned None) -> ADS_ERR_NOT_FOUND.
        let err = extract_reveal_value(None, &target.field_path)
            .expect_err("missing document must return not_found");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_NOT_FOUND);
    }

    #[test]
    #[ignore = "requires live MongoDB instance (run with ADS_CONN_IT=1 in Task 2.4)"]
    fn integration_live_mongodb_smoke() {
        if std::env::var("ADS_CONN_IT").as_deref() != Ok("1") {
            return;
        }
        let cfg_json = std::env::var("ADS_MONGO_TEST_CONFIG")
            .expect("ADS_MONGO_TEST_CONFIG must be set when ADS_CONN_IT=1");
        let cfg = MongoConfig::from_json(cfg_json.as_bytes()).expect("valid test config");
        let rt = PluginTokioRuntime::new("mongo-it", DEFAULT_WORKER_THREADS).expect("rt");
        let summary = rt
            .block_on(async {
                let client = build_client(&cfg).await?;
                ping_server(&client, &cfg).await
            })
            .expect("ping_server");
        assert!(summary.contains("MongoDB"));
    }
}
