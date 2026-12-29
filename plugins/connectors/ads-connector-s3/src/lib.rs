//! S3 and S3-compatible object storage connector plugin (`ADS_ABI_V1` v1.5).

pub mod client;
pub mod config;
pub mod xml;

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_connector_common::filter::compile_glob_filter;
use ads_connector_common::hierarchy::{
    decode_list_cursor, encode_list_cursor, is_within_path_prefix, normalize_relative_path,
    subsume_scoped_path_roots, validate_list_request, validate_scoped_path_key,
};
use ads_connector_common::runtime::{DEFAULT_WORKER_THREADS, PluginTokioRuntime};
use ads_connector_common::uri::{extract_extension, extract_file_name};
use ads_plugin_sdk::traits::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpenMode,
    ConnectorOpenOptions, ConnectorPlugin, ConnectorWriteReader, ConnectorWriteRequest,
    ConnectorWriteResult, DiscoverCallbacks, DiscoveredObject, MutableSlice, NativePlugin,
    OwnedRecordRow,
};
use ads_plugin_sdk::{
    ADS_ABI_MINOR_V1_5, ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_LIST_CHILDREN,
    ADS_CONNECTOR_CAP_MULTI_ROOT, ADS_CONNECTOR_CAP_RANDOM_ACCESS,
    ADS_CONNECTOR_CAP_TEST_CONNECTION, ADS_CONNECTOR_CAP_WRITE_BACK, ConnectorCallCancel,
    ConnectorCancelToken, ConnectorChildEntry, ConnectorChildKind, ConnectorHasChildrenHint,
    ConnectorListPage, ConnectorListRequest, HostContext, SdkError, SdkResult,
};
use reqwest::Response;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::client::{OpenedObjectMeta, S3Client, parse_http_or_rfc3339_ns};
use crate::config::S3Config;

/// Maximum buffered write payload size (256 MiB) to prevent unbounded memory growth.
pub const MAX_WRITE_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// Default backup object suffix when `backup_ext` is omitted.
const DEFAULT_BACKUP_EXT: &str = ".bak";
/// Maximum number of `ListObjectsV2` pages walked in a single `discover` call.
const MAX_DISCOVER_PAGES: usize = 10_000;
/// Chunk size for reading `ConnectorWriteReader`.
const WRITE_READ_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct S3ListCursorState {
    continuation_token: String,
}

/// Native S3 / S3-compatible object storage connector plugin.
pub struct S3Connector {
    config: S3Config,
    client: S3Client,
    runtime: Arc<PluginTokioRuntime>,
}

impl fmt::Debug for S3Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Connector")
            .field("config", &self.config)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

struct ReadStreamState {
    response: Option<Response>,
    pending: Vec<u8>,
    pending_pos: usize,
    eof: bool,
}

trait DiscoverSink {
    fn is_cancelled(&self) -> bool;
    fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()>;
}

impl DiscoverSink for DiscoverCallbacks<'_> {
    fn is_cancelled(&self) -> bool {
        DiscoverCallbacks::is_cancelled(self)
    }

    fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()> {
        DiscoverCallbacks::emit_object(self, obj)
    }
}

trait PayloadReader {
    fn read_chunk(&mut self, buf: &mut [u8]) -> SdkResult<usize>;
    fn is_cancelled(&self) -> bool;
}

impl PayloadReader for ConnectorWriteReader<'_> {
    fn read_chunk(&mut self, buf: &mut [u8]) -> SdkResult<usize> {
        ConnectorWriteReader::read_chunk(self, buf)
    }

    fn is_cancelled(&self) -> bool {
        ConnectorWriteReader::is_cancelled(self)
    }
}

/// Active S3 object handle supporting atomic metadata, sequential reads, and concurrent `read_bytes_at`.
pub struct S3ObjectHandle {
    key: String,
    mode: ConnectorOpenMode,
    meta: OpenedObjectMeta,
    stream: Mutex<ReadStreamState>,
    random_cursor: AtomicU64,
    cancel: ConnectorCancelToken,
}

impl fmt::Debug for S3ObjectHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3ObjectHandle")
            .field("key", &self.key)
            .field("mode", &self.mode)
            .field("meta", &self.meta)
            .finish_non_exhaustive()
    }
}

impl NativePlugin for S3Connector {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = S3Config::from_json(cfg_json)?;
        let client = S3Client::new(&config)?;
        let runtime = Arc::new(PluginTokioRuntime::new("s3", DEFAULT_WORKER_THREADS)?);
        Ok(Self {
            config,
            client,
            runtime,
        })
    }
}

impl ConnectorPlugin for S3Connector {
    type ObjectHandle = S3ObjectHandle;

    fn capabilities(&self) -> ConnectorCapabilities {
        ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_BYTE_READ
                | ADS_CONNECTOR_CAP_RANDOM_ACCESS
                | ADS_CONNECTOR_CAP_WRITE_BACK
                | ADS_CONNECTOR_CAP_TEST_CONNECTION
                | ADS_CONNECTOR_CAP_LIST_CHILDREN
                | ADS_CONNECTOR_CAP_MULTI_ROOT,
            max_concurrent_opens: 8,
            uri_schemes: vec![String::from("s3"), String::from("s3a")],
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
        self.discover_objects_with_roots_sink(0, None, None, &[], callbacks)
    }

    fn discover_v2(
        &self,
        _host: &HostContext<'_>,
        ctx: &ConnectorDiscoverContext<'_>,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        self.discover_objects_with_roots_sink(
            ctx.max_file_size_bytes,
            ctx.include_globs_json,
            ctx.exclude_globs_json,
            &ctx.selected_roots,
            callbacks,
        )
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
        self.open_s3_handle(opaque_key, &opts)
    }

    fn open_object_v2(
        &self,
        _host: &HostContext<'_>,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<Self::ObjectHandle> {
        self.open_s3_handle(opaque_key, opts)
    }

    fn get_object_meta(&self, handle: &Self::ObjectHandle) -> SdkResult<ConnectorObjectMeta> {
        Ok(ConnectorObjectMeta {
            total_len: handle.meta.total_len,
            mtime_ns: handle.meta.mtime_ns,
            supports_random_access: handle.meta.supports_random_access,
            etag_or_inode: handle.meta.etag.clone(),
            content_type: handle.meta.content_type.clone(),
        })
    }

    fn read_bytes(&self, handle: &mut Self::ObjectHandle, out_buf: &mut [u8]) -> SdkResult<usize> {
        if out_buf.is_empty() {
            return Ok(0);
        }
        if handle.cancel.is_cancelled() {
            return Err(SdkError::cancelled("S3 read cancelled"));
        }
        if handle.mode == ConnectorOpenMode::RandomAccess {
            let offset = handle.random_cursor.load(Ordering::SeqCst);
            let n = self.read_bytes_at(handle, offset, out_buf)?;
            handle
                .random_cursor
                .fetch_add(u64::try_from(n).unwrap_or(0), Ordering::SeqCst);
            return Ok(n);
        }

        let cancel = handle.cancel.clone();
        self.runtime.block_on_cancellable(
            async {
                let mut state = handle.stream.lock().await;
                if state.pending_pos < state.pending.len() {
                    let avail = state.pending.len() - state.pending_pos;
                    let take = avail.min(out_buf.len());
                    out_buf[..take].copy_from_slice(
                        &state.pending[state.pending_pos..state.pending_pos + take],
                    );
                    state.pending_pos += take;
                    if state.pending_pos >= state.pending.len() {
                        state.pending.clear();
                        state.pending_pos = 0;
                    }
                    return Ok(take);
                }
                if state.eof {
                    return Ok(0);
                }
                let Some(resp) = state.response.as_mut() else {
                    state.eof = true;
                    return Ok(0);
                };
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        let take = chunk.len().min(out_buf.len());
                        out_buf[..take].copy_from_slice(&chunk[..take]);
                        if take < chunk.len() {
                            state.pending.clear();
                            state.pending.extend_from_slice(&chunk[take..]);
                            state.pending_pos = 0;
                        }
                        Ok(take)
                    }
                    Ok(None) => {
                        state.eof = true;
                        state.response = None;
                        Ok(0)
                    }
                    Err(err) => Err(SdkError::io(
                        self.config
                            .sanitize_error(&format!("S3 stream read failed: {err}")),
                    )),
                }
            },
            || cancel.is_cancelled(),
        )
    }

    fn read_bytes_at(
        &self,
        handle: &Self::ObjectHandle,
        offset: u64,
        out_buf: &mut [u8],
    ) -> SdkResult<usize> {
        if out_buf.is_empty() {
            return Ok(0);
        }
        if handle.cancel.is_cancelled() {
            return Err(SdkError::cancelled("S3 range read cancelled"));
        }
        let client = self.client.clone();
        let key = handle.key.clone();
        let total_len = handle.meta.total_len;
        let max_len = out_buf.len();
        let cancel = handle.cancel.clone();

        let bytes = self.runtime.block_on_cancellable(
            async move { client.read_range(&key, offset, total_len, max_len).await },
            || cancel.is_cancelled(),
        )?;
        let n = bytes.len().min(out_buf.len());
        out_buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn next_row_batch(
        &self,
        _handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<Vec<OwnedRecordRow>>> {
        Err(SdkError::unsupported(
            "S3 file_object connector does not support tabular record streams",
        ))
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        _segments_json: &[u8],
        _out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        Err(SdkError::unsupported(
            "S3 file_object connector uses byte reads rather than DB locator slices",
        ))
    }

    fn write_object(
        &self,
        _host: &HostContext<'_>,
        req: &ConnectorWriteRequest<'_>,
        reader: &mut ConnectorWriteReader<'_>,
        backup_uri: &mut MutableSlice<'_>,
    ) -> SdkResult<ConnectorWriteResult> {
        self.write_object_with_reader(req, reader, backup_uri)
    }

    fn resolve_uri_to_key(
        &self,
        uri: &str,
        out_opaque_key: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let key = self.config.resolve_uri_to_key(uri)?;
        out_opaque_key.write_bytes(key.as_bytes())
    }
}

impl S3Connector {
    fn test_connection_detail<C: Fn() -> bool>(&self, is_cancelled: C) -> SdkResult<String> {
        let client = self.client.clone();
        let prefix = self.config.normalized_query_prefix();
        let _page = self.runtime.block_on_cancellable(
            client.list_objects_v2(Some(&prefix), None, Some(1), &is_cancelled),
            &is_cancelled,
        )?;
        Ok(format!(
            "connected (S3): bucket={} region={}",
            self.config.bucket, self.config.region
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn list_children_with_cancel<C: Fn() -> bool>(
        &self,
        req: &ConnectorListRequest<'_>,
        is_cancelled: C,
    ) -> SdkResult<ConnectorListPage> {
        if is_cancelled() {
            return Err(SdkError::cancelled("S3 list_children cancelled"));
        }
        let validated = validate_list_request(req)?;
        let norm_cfg_prefix = normalize_relative_path(&self.config.prefix);
        let cfg_prefix_opt = (!norm_cfg_prefix.is_empty()).then_some(norm_cfg_prefix.as_str());

        let dir_prefix = match validated.parent_key {
            Some(pk) => {
                let norm_parent =
                    validate_scoped_path_key(cfg_prefix_opt, pk, false, "parent_key")?;
                if norm_parent.is_empty() {
                    String::new()
                } else {
                    format!("{norm_parent}/")
                }
            }
            None => {
                if norm_cfg_prefix.is_empty() {
                    String::new()
                } else {
                    format!("{norm_cfg_prefix}/")
                }
            }
        };

        let query_prefix = match validated.prefix_filter {
            Some(pf) => format!("{dir_prefix}{pf}"),
            None => dir_prefix.clone(),
        };

        let mut continuation_token: Option<String> = validated
            .cursor
            .map(|c| {
                decode_list_cursor::<S3ListCursorState>(
                    c,
                    validated.parent_key,
                    validated.prefix_filter,
                )
                .map(|s| s.continuation_token)
            })
            .transpose()?;

        if validated.prefix_filter.is_some_and(|pf| pf.contains('/')) {
            return Ok(ConnectorListPage {
                entries: Vec::new(),
                next_cursor: None,
                truncated: false,
            });
        }

        let max_keys = u32::try_from(validated.page_size).unwrap_or(1000);
        let mut seen_tokens: HashSet<String> = HashSet::new();
        if let Some(tok) = continuation_token.as_ref() {
            seen_tokens.insert(tok.clone());
        }

        for _ in 0..MAX_DISCOVER_PAGES {
            if is_cancelled() {
                return Err(SdkError::cancelled("S3 list_children cancelled"));
            }
            let client = self.client.clone();
            let cur_tok = continuation_token.clone();
            let page = self.runtime.block_on_cancellable(
                client.list_objects_v2_delimited(
                    Some(&query_prefix),
                    Some("/"),
                    cur_tok.as_deref(),
                    Some(max_keys),
                    &is_cancelled,
                ),
                &is_cancelled,
            )?;

            let mut entries = Vec::with_capacity(page.common_prefixes.len() + page.contents.len());

            for cp in page.common_prefixes {
                if is_cancelled() {
                    return Err(SdkError::cancelled("S3 list_children cancelled"));
                }
                if cp == dir_prefix {
                    continue;
                }
                let Some(suffix) = cp.strip_prefix(&dir_prefix) else {
                    continue;
                };
                let display_name = suffix.trim_end_matches('/').to_owned();
                if display_name.is_empty() || display_name.contains('/') {
                    continue;
                }
                entries.push(ConnectorChildEntry {
                    kind: ConnectorChildKind::Prefix,
                    has_children_hint: ConnectorHasChildrenHint::True,
                    item_count_hint: None,
                    size_bytes: None,
                    opaque_key: cp,
                    display_name,
                });
            }

            for entry in page.contents {
                if is_cancelled() {
                    return Err(SdkError::cancelled("S3 list_children cancelled"));
                }
                if entry.key == dir_prefix || (entry.key.ends_with('/') && entry.size == 0) {
                    continue;
                }
                let Some(suffix) = entry.key.strip_prefix(&dir_prefix) else {
                    continue;
                };
                if suffix.is_empty() || suffix.contains('/') {
                    continue;
                }
                let display_name = suffix.to_owned();
                entries.push(ConnectorChildEntry {
                    kind: ConnectorChildKind::File,
                    has_children_hint: ConnectorHasChildrenHint::False,
                    item_count_hint: None,
                    size_bytes: Some(entry.size),
                    opaque_key: entry.key,
                    display_name,
                });
            }

            if entries.len() > validated.page_size {
                return Err(SdkError::io(format!(
                    "S3 ListObjectsV2 ignored max-keys and returned {} entries (> page_size {})",
                    entries.len(),
                    validated.page_size
                )));
            }

            if entries.is_empty() && page.is_truncated {
                let Some(next) = page.next_continuation_token else {
                    return Ok(ConnectorListPage {
                        entries,
                        next_cursor: None,
                        truncated: false,
                    });
                };
                if !seen_tokens.insert(next.clone()) {
                    return Err(SdkError::io(
                        "S3 ListObjectsV2 returned duplicate NextContinuationToken (pagination loop)",
                    ));
                }
                continuation_token = Some(next);
                continue;
            }

            let (next_cursor, truncated) = if page.is_truncated {
                if let Some(next_tok) = page.next_continuation_token {
                    if !seen_tokens.insert(next_tok.clone()) {
                        return Err(SdkError::io(
                            "S3 ListObjectsV2 returned duplicate NextContinuationToken (pagination loop)",
                        ));
                    }
                    let encoded = encode_list_cursor(
                        validated.parent_key,
                        validated.prefix_filter,
                        &S3ListCursorState {
                            continuation_token: next_tok,
                        },
                    )?;
                    (Some(encoded), true)
                } else {
                    (None, false)
                }
            } else {
                (None, false)
            };

            return Ok(ConnectorListPage {
                entries,
                next_cursor,
                truncated,
            });
        }

        Err(SdkError::resource_limit(format!(
            "S3 list_children exceeded MAX_DISCOVER_PAGES ({MAX_DISCOVER_PAGES}) while skipping placeholder pages"
        )))
    }

    #[cfg(test)]
    fn discover_objects_with_sink<S: DiscoverSink>(
        &self,
        ctx_max_file_size: u64,
        include_globs_json: Option<&str>,
        exclude_globs_json: Option<&str>,
        sink: &mut S,
    ) -> SdkResult<()> {
        self.discover_objects_with_roots_sink(
            ctx_max_file_size,
            include_globs_json,
            exclude_globs_json,
            &[],
            sink,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn discover_objects_with_roots_sink<S: DiscoverSink>(
        &self,
        ctx_max_file_size: u64,
        include_globs_json: Option<&str>,
        exclude_globs_json: Option<&str>,
        selected_roots: &[String],
        sink: &mut S,
    ) -> SdkResult<()> {
        let filter = compile_glob_filter(
            &self.config.include_globs,
            &self.config.exclude_globs,
            include_globs_json,
            exclude_globs_json,
        )?;
        let max_size = effective_max_size(self.config.max_file_size_bytes, ctx_max_file_size);

        let norm_cfg_prefix = normalize_relative_path(&self.config.prefix);
        let cfg_query_prefix = self.config.normalized_query_prefix();
        let root_plans: Vec<(String, String)> = if selected_roots.is_empty() {
            vec![(String::new(), cfg_query_prefix.clone())]
        } else {
            let cfg_prefix_opt = (!norm_cfg_prefix.is_empty()).then_some(norm_cfg_prefix.as_str());
            let subsumed = subsume_scoped_path_roots(cfg_prefix_opt, selected_roots, false)?;
            let mut has_with_slash: HashSet<String> = HashSet::new();
            let mut has_without_slash: HashSet<String> = HashSet::new();
            for raw in selected_roots {
                let norm = normalize_relative_path(raw);
                if raw.ends_with('/') {
                    has_with_slash.insert(norm);
                } else {
                    has_without_slash.insert(norm);
                }
            }
            subsumed
                .into_iter()
                .map(|root_norm| {
                    let query_prefix = if root_norm.is_empty() {
                        cfg_query_prefix.clone()
                    } else if (has_with_slash.contains(&root_norm)
                        && !has_without_slash.contains(&root_norm))
                        || (root_norm == norm_cfg_prefix && self.config.prefix.ends_with('/'))
                    {
                        format!("{root_norm}/")
                    } else {
                        root_norm.clone()
                    };
                    (root_norm, query_prefix)
                })
                .collect()
        };

        let mut seen_keys: HashSet<String> = HashSet::new();

        for (root_norm, query_prefix) in root_plans {
            let mut token: Option<String> = None;
            let mut seen_tokens: HashSet<String> = HashSet::new();
            let mut completed_root = false;

            for _ in 0..MAX_DISCOVER_PAGES {
                if sink.is_cancelled() {
                    return Err(SdkError::cancelled("S3 discovery cancelled"));
                }
                let client = self.client.clone();
                let cur_tok = token.clone();
                let page = self.runtime.block_on_cancellable(
                    client.list_objects_v2(Some(&query_prefix), cur_tok.as_deref(), None, || {
                        sink.is_cancelled()
                    }),
                    || sink.is_cancelled(),
                )?;

                for entry in page.contents {
                    if sink.is_cancelled() {
                        return Err(SdkError::cancelled("S3 discovery cancelled"));
                    }
                    // Skip S3 directory placeholder objects.
                    if entry.key.ends_with('/') && entry.size == 0 {
                        continue;
                    }
                    if !root_norm.is_empty()
                        && !is_within_path_prefix(&root_norm, &entry.key, false)
                    {
                        continue;
                    }
                    if !norm_cfg_prefix.is_empty() {
                        if entry.key.starts_with('/') {
                            continue;
                        }
                        let norm_entry_key = normalize_relative_path(&entry.key);
                        if !is_within_path_prefix(&norm_cfg_prefix, &norm_entry_key, false) {
                            continue;
                        }
                        if self.config.prefix.ends_with('/') && norm_entry_key == norm_cfg_prefix {
                            continue;
                        }
                    }
                    if !seen_keys.insert(entry.key.clone()) {
                        continue;
                    }
                    if max_size > 0 && entry.size > max_size {
                        continue;
                    }
                    if !filter.is_allowed(&entry.key) {
                        continue;
                    }
                    let uri = self.config.format_object_uri(&entry.key);
                    let source_id = format!("{}/{}", self.config.bucket, entry.key);
                    let file_name = extract_file_name(&entry.key);
                    let extension = file_name.and_then(extract_extension);
                    let mtime_ns = entry
                        .last_modified
                        .as_deref()
                        .and_then(parse_http_or_rfc3339_ns);

                    sink.emit_object(&DiscoveredObject {
                        uri: &uri,
                        source_id: &source_id,
                        total_bytes: entry.size,
                        mtime_ns,
                        file_name,
                        extension: extension.as_deref(),
                        mime_hint: None,
                        opaque_key: &entry.key,
                        etag_or_inode: entry.etag.as_deref(),
                        content_sha256: None,
                    })?;
                }

                if !page.is_truncated {
                    completed_root = true;
                    break;
                }
                let Some(next) = page.next_continuation_token else {
                    completed_root = true;
                    break;
                };
                if !seen_tokens.insert(next.clone()) {
                    return Err(SdkError::io(
                        "S3 ListObjectsV2 returned duplicate NextContinuationToken (pagination loop)",
                    ));
                }
                token = Some(next);
            }

            if !completed_root {
                return Err(SdkError::resource_limit(format!(
                    "S3 ListObjectsV2 exceeded MAX_DISCOVER_PAGES ({MAX_DISCOVER_PAGES}) while still truncated"
                )));
            }
        }

        Ok(())
    }

    fn open_s3_handle(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<S3ObjectHandle> {
        self.config.validate_key_within_prefix(opaque_key)?;
        if opts.mode == ConnectorOpenMode::RecordStream {
            return Err(SdkError::unsupported(
                "S3 file_object connector does not support RecordStream mode",
            ));
        }

        let client = self.client.clone();
        let key = opaque_key.to_owned();
        let cancel = opts.cancel.clone();

        match opts.mode {
            ConnectorOpenMode::Read => {
                let (meta, response) = self.runtime.block_on_cancellable(
                    async move { client.open_get_stream(&key).await },
                    || cancel.is_cancelled(),
                )?;
                Ok(S3ObjectHandle {
                    key: opaque_key.to_owned(),
                    mode: ConnectorOpenMode::Read,
                    meta,
                    stream: Mutex::new(ReadStreamState {
                        response: Some(response),
                        pending: Vec::new(),
                        pending_pos: 0,
                        eof: false,
                    }),
                    random_cursor: AtomicU64::new(0),
                    cancel,
                })
            }
            ConnectorOpenMode::RandomAccess => {
                let meta = self.runtime.block_on_cancellable(
                    async move { client.open_random_access_meta(&key).await },
                    || cancel.is_cancelled(),
                )?;
                Ok(S3ObjectHandle {
                    key: opaque_key.to_owned(),
                    mode: ConnectorOpenMode::RandomAccess,
                    meta,
                    stream: Mutex::new(ReadStreamState {
                        response: None,
                        pending: Vec::new(),
                        pending_pos: 0,
                        eof: true,
                    }),
                    random_cursor: AtomicU64::new(0),
                    cancel,
                })
            }
            ConnectorOpenMode::RecordStream => unreachable!(),
        }
    }

    fn write_object_with_reader<R: PayloadReader>(
        &self,
        req: &ConnectorWriteRequest<'_>,
        reader: &mut R,
        backup_uri: &mut MutableSlice<'_>,
    ) -> SdkResult<ConnectorWriteResult> {
        if reader.is_cancelled() {
            return Err(SdkError::cancelled("S3 write cancelled before start"));
        }
        self.config.validate_key_within_prefix(req.opaque_key)?;

        // Validate backup_uri capacity STRICTLY BEFORE any remote mutation (CopyObject / PutObject).
        let backup_plan = if req.create_backup_copy {
            let ext = req.backup_ext.unwrap_or(DEFAULT_BACKUP_EXT);
            if ext.is_empty() || ext.chars().any(char::is_control) {
                return Err(SdkError::invalid_argument(
                    "backup_ext must be non-empty and contain no control characters",
                ));
            }
            let backup_key = format!("{}{ext}", req.opaque_key);
            self.config.validate_key_within_prefix(&backup_key)?;
            let backup_uri_str = self.config.format_object_uri(&backup_key);
            if backup_uri.capacity() < backup_uri_str.len() {
                return Err(backup_uri.report_required_len(backup_uri_str.len()));
            }
            Some((backup_key, backup_uri_str))
        } else {
            None
        };

        // Read payload from host reader while checking cooperative cancellation and computing SHA-256.
        let (payload, digest) = read_and_hash_payload(reader, req.total_bytes, req.content_sha256)?;
        let sha256_hex = hex::encode(digest);

        // Step 1: Optional backup via signed CopyObject + If-None-Match: *.
        if let Some((backup_key, backup_uri_str)) = backup_plan {
            let client = self.client.clone();
            let src_key = req.opaque_key.to_owned();
            self.runtime.block_on_cancellable(
                async move {
                    client
                        .copy_object_if_not_exists(&src_key, &backup_key)
                        .await
                },
                || reader.is_cancelled(),
            )?;
            backup_uri.write_bytes(backup_uri_str.as_bytes())?;
        }

        // Step 2: Signed PutObject with fail-closed If-Match.
        let client = self.client.clone();
        let target_key = req.opaque_key.to_owned();
        let content_type = req.content_type.map(str::to_owned);
        let expected_etag = req.expected_etag.map(str::to_owned);
        let put_out = self.runtime.block_on_cancellable(
            async move {
                client
                    .put_object(
                        &target_key,
                        payload,
                        &sha256_hex,
                        content_type.as_deref(),
                        expected_etag.as_deref(),
                    )
                    .await
            },
            || reader.is_cancelled(),
        )?;

        // Post-mutation invariant: NEVER return ADS_ERR_BUFFER_TOO_SMALL after PutObject succeeded.
        // The ABI trampoline in `export_native_plugin!` truncates `new_etag` on a valid UTF-8
        // character boundary and sets `new_etag_truncated = 1` if it exceeds the host buffer.
        Ok(ConnectorWriteResult {
            new_size_bytes: req.total_bytes,
            new_mtime_ns: put_out.mtime_ns,
            new_etag: put_out.etag,
            new_content_sha256: Some(digest),
        })
    }
}

fn read_and_hash_payload<R: PayloadReader>(
    reader: &mut R,
    total_bytes: u64,
    expected_sha256: Option<[u8; 32]>,
) -> SdkResult<(Vec<u8>, [u8; 32])> {
    if total_bytes > MAX_WRITE_PAYLOAD_BYTES {
        return Err(SdkError::resource_limit(format!(
            "write payload size {total_bytes} exceeds MAX_WRITE_PAYLOAD_BYTES ({MAX_WRITE_PAYLOAD_BYTES})"
        )));
    }
    let mut payload =
        Vec::with_capacity(usize::try_from(total_bytes).unwrap_or(0).min(1024 * 1024));
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; WRITE_READ_CHUNK_BYTES];
    loop {
        if reader.is_cancelled() {
            return Err(SdkError::cancelled(
                "S3 write cancelled while reading payload",
            ));
        }
        let n = reader.read_chunk(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        payload.extend_from_slice(&buf[..n]);
        if u64::try_from(payload.len()).unwrap_or(u64::MAX) > total_bytes {
            return Err(SdkError::invalid_argument(format!(
                "write payload exceeded declared total_bytes ({total_bytes})"
            )));
        }
    }
    if u64::try_from(payload.len()).unwrap_or(u64::MAX) != total_bytes {
        return Err(SdkError::invalid_argument(format!(
            "write payload size {} does not match declared total_bytes {total_bytes}",
            payload.len()
        )));
    }
    let digest: [u8; 32] = hasher.finalize().into();
    if let Some(expected) = expected_sha256
        && expected != digest
    {
        return Err(SdkError::invalid_argument(
            "write payload SHA-256 does not match req.content_sha256",
        ));
    }
    Ok((payload, digest))
}

const fn effective_max_size(cfg_max: u64, ctx_max: u64) -> u64 {
    match (cfg_max, ctx_max) {
        (0, c) => c,
        (a, 0) => a,
        (a, c) => {
            if a < c {
                a
            } else {
                c
            }
        }
    }
}

const PLUGIN_ABI_FLAGS: u32 = ADS_ABI_MINOR_V1_5;

ads_plugin_sdk::export_native_plugin!(
    kind: connector,
    plugin: S3Connector,
    id: "ads-connector-s3",
    version: env!("CARGO_PKG_VERSION"),
    flags: PLUGIN_ABI_FLAGS,
);

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use ads_plugin::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::{ADS_CONNECTOR_CAP_CURSOR_RESUME, ADS_CONNECTOR_CAP_RECORD_STREAM};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Debug, Clone)]
    struct RecordedReq {
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl RecordedReq {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    #[derive(Debug, Clone)]
    struct MockResp {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockResp {
        fn text(status: u16, body: impl Into<String>) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: body.into().into_bytes(),
            }
        }

        fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
            self.headers.push((k.into(), v.into()));
            self
        }
    }

    fn spawn_mock_s3<F>(rt: &PluginTokioRuntime, handler: F) -> (u16, Arc<Mutex<Vec<RecordedReq>>>)
    where
        F: Fn(&RecordedReq) -> MockResp + Send + Sync + 'static,
    {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded);
        let handler = Arc::new(handler);

        let port = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback");
            let port = listener.local_addr().expect("local_addr").port();

            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let rec = Arc::clone(&rec_clone);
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
                        let mut lines = header_str.lines();
                        let first_line = lines.next().unwrap_or("");
                        let mut parts = first_line.split_whitespace();
                        let method = parts.next().unwrap_or("").to_owned();
                        let target = parts.next().unwrap_or("/").to_owned();
                        let mut headers = Vec::new();
                        let mut content_length = 0usize;
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                let k_trim = k.trim().to_owned();
                                let v_trim = v.trim().to_owned();
                                if k_trim.eq_ignore_ascii_case("content-length") {
                                    content_length = v_trim.parse::<usize>().unwrap_or(0);
                                }
                                headers.push((k_trim, v_trim));
                            }
                        }
                        while buf.len() < header_end + content_length {
                            let n = match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        let body =
                            buf[header_end..(header_end + content_length).min(buf.len())].to_vec();
                        let req = RecordedReq {
                            method,
                            target,
                            headers,
                            body,
                        };
                        rec.lock().expect("lock").push(req.clone());
                        let resp = h(&req);
                        let mut raw = format!(
                            "HTTP/1.1 {} Status\r\nContent-Length: {}\r\nConnection: close\r\n",
                            resp.status,
                            resp.body.len()
                        );
                        for (k, v) in resp.headers {
                            use std::fmt::Write as _;
                            let _ = write!(raw, "{k}: {v}\r\n");
                        }
                        raw.push_str("\r\n");
                        let _ = stream.write_all(raw.as_bytes()).await;
                        let _ = stream.write_all(&resp.body).await;
                    });
                }
            });
            port
        });

        (port, recorded)
    }

    struct SliceReader<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl PayloadReader for SliceReader<'_> {
        fn read_chunk(&mut self, buf: &mut [u8]) -> SdkResult<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let take = (self.data.len() - self.pos).min(buf.len());
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }

        fn is_cancelled(&self) -> bool {
            false
        }
    }

    #[derive(Debug)]
    struct EmittedItem {
        uri: String,
        source_id: String,
        opaque_key: String,
        total_bytes: u64,
        mtime_ns: Option<i64>,
        file_name: Option<String>,
        extension: Option<String>,
        etag: Option<String>,
    }

    #[derive(Default)]
    struct VecSink {
        items: Vec<EmittedItem>,
    }

    impl DiscoverSink for VecSink {
        fn is_cancelled(&self) -> bool {
            false
        }

        fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()> {
            self.items.push(EmittedItem {
                uri: obj.uri.to_owned(),
                source_id: obj.source_id.to_owned(),
                opaque_key: obj.opaque_key.to_owned(),
                total_bytes: obj.total_bytes,
                mtime_ns: obj.mtime_ns,
                file_name: obj.file_name.map(str::to_owned),
                extension: obj.extension.map(str::to_owned),
                etag: obj.etag_or_inode.map(str::to_owned),
            });
            Ok(())
        }
    }

    fn mk_reader(data: &[u8]) -> SliceReader<'_> {
        SliceReader { data, pos: 0 }
    }

    fn make_plugin(cfg_json: &serde_json::Value) -> S3Connector {
        let cfg = S3Config::from_json(cfg_json.to_string().as_bytes()).expect("cfg");
        let client = S3Client::new(&cfg).expect("client");
        let runtime =
            Arc::new(PluginTokioRuntime::new("s3-test", DEFAULT_WORKER_THREADS).expect("rt"));
        S3Connector {
            config: cfg,
            client,
            runtime,
        }
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_text =
            std::fs::read_to_string(crate_dir.join("manifest.toml")).expect("read manifest.toml");
        let manifest =
            PluginManifest::from_toml_unchecked_core(&manifest_text).expect("valid manifest.toml");
        assert_eq!(manifest.id, "ads-connector-s3");

        let schema_text = std::fs::read_to_string(crate_dir.join("config.schema.json"))
            .expect("read config.schema.json");
        let schema = ConfigSchema::from_json_str(&schema_text).expect("valid json schema");
        let secrets = schema.secret_field_paths().expect("secret paths");
        assert!(secrets.contains("secret_access_key"));
        assert!(secrets.contains("session_token"));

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
    fn capabilities_match_file_object_write_back_contract() {
        let plugin = make_plugin(&serde_json::json!({
            "bucket": "test-bucket",
            "access_key_id": "ak",
            "secret_access_key": "sk"
        }));
        let caps = plugin.capabilities();
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_BYTE_READ, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_RANDOM_ACCESS, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_WRITE_BACK, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_TEST_CONNECTION, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_LIST_CHILDREN, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_MULTI_ROOT, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_RECORD_STREAM, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_CURSOR_RESUME, 0);
        assert_eq!(caps.uri_schemes, vec!["s3", "s3a"]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_s3_sigv4_sts_pagination_globs_and_concurrent_range_reads() {
        let srv_rt = PluginTokioRuntime::new("s3-mock-1", DEFAULT_WORKER_THREADS).expect("rt");
        let file_bytes = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_vec();
        let file_bytes_clone = file_bytes.clone();

        let (port, recorded) = spawn_mock_s3(&srv_rt, move |req| {
            // Verify SigV4 headers + STS token on every request.
            let auth = req.header("authorization").unwrap_or("");
            if !auth.starts_with("AWS4-HMAC-SHA256 ") {
                return MockResp::text(403, "missing sigv4");
            }
            if req.header("x-amz-security-token") != Some("sts-tok-123") {
                return MockResp::text(403, "missing sts token");
            }

            if req.method == "GET" && req.target.contains("list-type=2") {
                if req.target.contains("continuation-token=page2") {
                    return MockResp::text(
                        200,
                        r#"<ListBucketResult><IsTruncated>false</IsTruncated>
                        <Contents><Key>docs/skip.tmp</Key><Size>10</Size><ETag>"e2"</ETag></Contents>
                        <Contents><Key>docs/ignore.txt</Key><Size>12</Size><ETag>"eign"</ETag></Contents>
                        <Contents><Key>docs/report.txt</Key><Size>36</Size><ETag>"e3"</ETag><LastModified>2025-03-01T00:00:00Z</LastModified></Contents>
                        </ListBucketResult>"#,
                    );
                }
                return MockResp::text(
                    200,
                    r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>page2</NextContinuationToken>
                    <Contents><Key>docs/</Key><Size>0</Size></Contents>
                    <Contents><Key>other/outside.txt</Key><Size>10</Size><ETag>"e0"</ETag></Contents>
                    <Contents><Key>docs/huge.txt</Key><Size>200</Size><ETag>"ehuge"</ETag></Contents>
                    <Contents><Key>docs/a.txt</Key><Size>36</Size><ETag>"e1"</ETag><LastModified>2025-03-01T00:00:00Z</LastModified></Contents>
                    </ListBucketResult>"#,
                );
            }

            if req.method == "GET" && req.target.ends_with("/docs/report.txt") {
                if let Some(range) = req.header("range")
                    && let Some(spec) = range.strip_prefix("bytes=")
                    && let Some((s, e)) = spec.split_once('-')
                {
                    let start: usize = s.parse().unwrap_or(0);
                    let end: usize = e.parse().unwrap_or(0);
                    if start >= file_bytes_clone.len() {
                        return MockResp::text(416, "").with_header(
                            "Content-Range",
                            format!("bytes */{}", file_bytes_clone.len()),
                        );
                    }
                    let clamped_end = end.min(file_bytes_clone.len() - 1);
                    let slice = file_bytes_clone[start..=clamped_end].to_vec();
                    return MockResp {
                        status: 206,
                        headers: vec![
                            (
                                String::from("Content-Range"),
                                format!("bytes {start}-{clamped_end}/{}", file_bytes_clone.len()),
                            ),
                            (String::from("ETag"), String::from("\"etag-report\"")),
                            (String::from("Content-Type"), String::from("text/plain")),
                            (
                                String::from("Last-Modified"),
                                String::from("Sat, 01 Mar 2025 00:00:00 GMT"),
                            ),
                        ],
                        body: slice,
                    };
                }
                return MockResp {
                    status: 200,
                    headers: vec![
                        (String::from("ETag"), String::from("\"etag-report\"")),
                        (String::from("Content-Type"), String::from("text/plain")),
                    ],
                    body: file_bytes_clone.clone(),
                };
            }

            MockResp::text(404, "<Error><Code>NoSuchKey</Code></Error>")
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "corp-bucket",
            "region": "us-east-1",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "AKIA_TEST",
            "secret_access_key": "SECRET_VAL",
            "session_token": "sts-tok-123",
            "addressing_style": "path",
            "exclude_globs": ["**/*.tmp"]
        }));

        // test_connection
        let detail = plugin.test_connection_detail(|| false).expect("test_conn");
        assert!(detail.contains("corp-bucket"));

        // discover_v2 full path: pagination, max_file_size_bytes (drops docs/huge.txt),
        // include_globs_json (drops other/outside.txt), exclude_globs_json (drops docs/ignore.txt),
        // config exclude_globs (drops docs/skip.tmp), directory placeholder skip (drops docs/)
        let mut sink = VecSink::default();
        plugin
            .discover_objects_with_sink(
                100,
                Some(r#"["docs/**"]"#),
                Some(r#"["**/ignore.txt"]"#),
                &mut sink,
            )
            .expect("discover_v2");
        assert_eq!(sink.items.len(), 2);
        assert_eq!(sink.items[0].uri, "s3://corp-bucket/docs/a.txt");
        assert_eq!(sink.items[0].source_id, "corp-bucket/docs/a.txt");
        assert_eq!(sink.items[0].opaque_key, "docs/a.txt");
        assert_eq!(sink.items[0].file_name.as_deref(), Some("a.txt"));
        assert_eq!(sink.items[0].extension.as_deref(), Some("txt"));
        assert!(sink.items[0].mtime_ns.is_some());

        assert_eq!(sink.items[1].uri, "s3://corp-bucket/docs/report.txt");
        assert_eq!(sink.items[1].source_id, "corp-bucket/docs/report.txt");
        assert_eq!(sink.items[1].opaque_key, "docs/report.txt");
        assert_eq!(sink.items[1].total_bytes, 36);
        assert_eq!(sink.items[1].file_name.as_deref(), Some("report.txt"));
        assert_eq!(sink.items[1].extension.as_deref(), Some("txt"));
        assert_eq!(sink.items[1].etag.as_deref(), Some("\"e3\""));
        assert!(sink.items[1].mtime_ns.is_some());

        // Mode::Read + read_bytes with small buffer (exercises pending / pending_pos / EOF)
        let mut read_handle = plugin
            .open_object("docs/report.txt", ConnectorOpenMode::Read)
            .expect("open read");
        let read_meta = plugin.get_object_meta(&read_handle).expect("read meta");
        assert_eq!(read_meta.total_len, Some(36));
        assert_eq!(read_meta.etag_or_inode.as_deref(), Some("\"etag-report\""));
        let mut collected = Vec::new();
        let mut small = [0_u8; 7];
        loop {
            let n = plugin
                .read_bytes(&mut read_handle, &mut small)
                .expect("read_bytes");
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&small[..n]);
        }
        assert_eq!(collected, file_bytes);

        // open RandomAccess -> atomic meta from GET Range: bytes=0-0 (NO HEAD request!)
        let handle = Arc::new(
            plugin
                .open_object("docs/report.txt", ConnectorOpenMode::RandomAccess)
                .expect("open ra"),
        );
        let meta = plugin.get_object_meta(&handle).expect("meta");
        assert_eq!(meta.total_len, Some(36));
        assert_eq!(meta.etag_or_inode.as_deref(), Some("\"etag-report\""));
        assert_eq!(meta.content_type.as_deref(), Some("text/plain"));
        assert!(meta.supports_random_access);
        assert!(meta.mtime_ns.is_some());

        // Concurrent read_bytes_at from two threads sharing &S3Connector and &S3ObjectHandle
        let plugin = Arc::new(plugin);
        let p1 = Arc::clone(&plugin);
        let h1 = Arc::clone(&handle);
        let t1 = std::thread::spawn(move || {
            let mut b = [0_u8; 6];
            let n = p1.read_bytes_at(&h1, 0, &mut b).expect("r1");
            assert_eq!(&b[..n], b"012345");
        });
        let p2 = Arc::clone(&plugin);
        let h2 = Arc::clone(&handle);
        let t2 = std::thread::spawn(move || {
            let mut b = [0_u8; 6];
            let n = p2.read_bytes_at(&h2, 10, &mut b).expect("r2");
            assert_eq!(&b[..n], b"ABCDEF");
        });
        t1.join().expect("t1");
        t2.join().expect("t2");

        // Offset past EOF -> Ok(0)
        let mut eof_buf = [0_u8; 8];
        assert_eq!(
            plugin
                .read_bytes_at(&handle, 100, &mut eof_buf)
                .expect("eof"),
            0
        );

        // Ensure no HEAD requests were issued.
        let reqs = recorded.lock().expect("lock");
        assert!(reqs.iter().all(|r| r.method != "HEAD"));
        drop(reqs);
        drop(srv_rt);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_s3_write_back_if_match_copy_fail_closed_and_etag_truncation() {
        let srv_rt = PluginTokioRuntime::new("s3-mock-wb", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_s3(&srv_rt, |req| {
            // CopyObject backup checks
            if req.method == "PUT" && req.header("x-amz-copy-source").is_some() {
                assert_eq!(req.header("if-none-match"), Some("*"));
                if req.target.ends_with("/exists.txt.bak") {
                    return MockResp::text(412, "<Error><Code>PreconditionFailed</Code></Error>");
                }
                if req.target.ends_with("/copy200err.txt.bak") {
                    return MockResp::text(
                        200,
                        "<Error><Code>InternalError</Code><Message>copy failed mid-stream</Message></Error>",
                    );
                }
                if req.target.ends_with("/copy200oversize.txt.bak") {
                    let padded = format!(
                        "{}<Error><Code>InternalError</Code></Error>",
                        " ".repeat(crate::xml::MAX_ERROR_XML_BYTES + 128)
                    );
                    return MockResp::text(200, padded);
                }
                return MockResp::text(200, "<CopyObjectResult/>");
            }
            // PutObject checks
            if req.method == "PUT" {
                if req.target.ends_with("/fail501.txt") {
                    return MockResp::text(501, "<Error><Code>NotImplemented</Code></Error>");
                }
                if req.target.ends_with("/mismatch412.txt") {
                    return MockResp::text(412, "<Error><Code>PreconditionFailed</Code></Error>");
                }
                if req.target.ends_with("/denied403.txt") {
                    return MockResp::text(403, "<Error><Code>AccessDenied</Code></Error>");
                }
                if req.target.ends_with("/huge-etag.txt") {
                    // > 4096 bytes with multi-byte UTF-8 characters.
                    let huge = "é".repeat(2500); // 5000 bytes
                    return MockResp::text(200, "").with_header("ETag", huge);
                }
                if req.header("if-match") != Some("\"orig-etag\"") {
                    return MockResp::text(412, "<Error><Code>PreconditionFailed</Code></Error>");
                }
                return MockResp::text(200, "").with_header("ETag", "\"new-etag-1\"");
            }
            MockResp::text(404, "")
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "wb-bucket",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk"
        }));

        // 1. backup_uri too small -> BUFFER_TOO_SMALL strictly BEFORE any remote mutation!
        let payload = b"masked-data";
        let sha = Sha256::digest(payload).into();
        let req_small = ConnectorWriteRequest {
            opaque_key: "docs/file.txt",
            total_bytes: payload.len() as u64,
            expected_size_bytes: None,
            expected_mtime_ns: None,
            expected_etag: Some("\"orig-etag\""),
            content_sha256: Some(sha),
            content_type: Some("text/plain"),
            create_backup_copy: true,
            backup_ext: Some(".bak"),
        };
        let mut tiny_buf = [std::mem::MaybeUninit::uninit(); 4];
        let mut tiny_slice = MutableSlice::new(&mut tiny_buf);
        let err = plugin
            .write_object_with_reader(&req_small, &mut mk_reader(payload), &mut tiny_slice)
            .expect_err("must fail with BUFFER_TOO_SMALL");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_BUFFER_TOO_SMALL
        );
        assert_eq!(
            recorded.lock().expect("lock").len(),
            0,
            "ZERO remote mutations permitted when backup_uri is too small!"
        );

        // 2. Successful backup CopyObject + PutObject If-Match
        let mut backup_buf = [std::mem::MaybeUninit::uninit(); 256];
        let mut backup_slice = MutableSlice::new(&mut backup_buf);
        let res = plugin
            .write_object_with_reader(&req_small, &mut mk_reader(payload), &mut backup_slice)
            .expect("write ok");
        assert_eq!(res.new_size_bytes, payload.len() as u64);
        assert_eq!(res.new_etag.as_deref(), Some("\"new-etag-1\""));
        assert_eq!(res.new_content_sha256, Some(sha));
        assert_eq!(
            backup_slice.written_len(),
            "s3://wb-bucket/docs/file.txt.bak".len()
        );
        // Verify PUT body and x-amz-content-sha256 header were actually transmitted.
        {
            let recorded_reqs = recorded.lock().expect("lock");
            let put_req = recorded_reqs
                .iter()
                .find(|r| r.method == "PUT" && r.target.ends_with("/docs/file.txt"))
                .expect("put req recorded");
            assert_eq!(put_req.body, payload);
            assert_eq!(
                put_req.header("x-amz-content-sha256"),
                Some(hex::encode(sha).as_str())
            );
        }

        // 2b. CopyObject 200 OK with XML <Error> must fail and MUST NOT invoke PutObject!
        let before_200err = recorded.lock().expect("lock").len();
        let req_200err = ConnectorWriteRequest {
            opaque_key: "copy200err.txt",
            ..req_small
        };
        let mut bbuf_err = [std::mem::MaybeUninit::uninit(); 256];
        let mut bslice_err = MutableSlice::new(&mut bbuf_err);
        let err_200 = plugin
            .write_object_with_reader(&req_200err, &mut mk_reader(payload), &mut bslice_err)
            .expect_err("CopyObject 200 XML <Error> must fail");
        assert_eq!(err_200.status(), ads_plugin_sdk::error::ADS_ERR_IO);
        assert_eq!(
            recorded.lock().expect("lock").len(),
            before_200err + 1,
            "PutObject must NOT run after CopyObject 200 <Error>!"
        );

        // 2b-bis. CopyObject 200 OK body exceeding MAX_ERROR_XML_BYTES must fail-closed!
        let before_oversize = recorded.lock().expect("lock").len();
        let req_200oversize = ConnectorWriteRequest {
            opaque_key: "copy200oversize.txt",
            ..req_small
        };
        let err_oversize = plugin
            .write_object_with_reader(&req_200oversize, &mut mk_reader(payload), &mut bslice_err)
            .expect_err("oversized CopyObject 200 body must fail-closed");
        assert_eq!(
            err_oversize.status(),
            ads_plugin_sdk::error::ADS_ERR_RESOURCE_LIMIT
        );
        assert_eq!(
            recorded.lock().expect("lock").len(),
            before_oversize + 1,
            "PutObject must NOT run after oversized CopyObject 200 response!"
        );

        // 2c. Oversized payload rejected before reading/allocating
        let req_huge_payload = ConnectorWriteRequest {
            total_bytes: MAX_WRITE_PAYLOAD_BYTES + 1,
            create_backup_copy: false,
            ..req_small
        };
        assert_eq!(
            plugin
                .write_object_with_reader(
                    &req_huge_payload,
                    &mut mk_reader(payload),
                    &mut bslice_err
                )
                .expect_err("oversized payload")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_RESOURCE_LIMIT
        );

        // 3. CopyObject If-None-Match: * returns 412 -> already_exists
        let req_exists = ConnectorWriteRequest {
            opaque_key: "exists.txt",
            ..req_small
        };
        let mut backup_buf2 = [std::mem::MaybeUninit::uninit(); 256];
        let mut backup_slice2 = MutableSlice::new(&mut backup_buf2);
        let err = plugin
            .write_object_with_reader(&req_exists, &mut mk_reader(payload), &mut backup_slice2)
            .expect_err("backup exists");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_ALREADY_EXISTS);

        // 4. PutObject 501 fail-closed -> unsupported, NEVER retries without If-Match!
        let before_501 = recorded.lock().expect("lock").len();
        let req_501 = ConnectorWriteRequest {
            opaque_key: "fail501.txt",
            create_backup_copy: false,
            ..req_small
        };
        let err = plugin
            .write_object_with_reader(&req_501, &mut mk_reader(payload), &mut backup_slice2)
            .expect_err("501 fail-closed");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED);
        assert_eq!(
            recorded.lock().expect("lock").len(),
            before_501 + 1,
            "must NOT retry PutObject without If-Match after 501!"
        );

        // 5. PutObject 412 -> precondition_failed; 403 -> permission_denied
        let req_412 = ConnectorWriteRequest {
            opaque_key: "mismatch412.txt",
            create_backup_copy: false,
            ..req_small
        };
        assert_eq!(
            plugin
                .write_object_with_reader(&req_412, &mut mk_reader(payload), &mut backup_slice2)
                .expect_err("412")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PRECONDITION_FAILED
        );

        let req_403 = ConnectorWriteRequest {
            opaque_key: "denied403.txt",
            create_backup_copy: false,
            ..req_small
        };
        assert_eq!(
            plugin
                .write_object_with_reader(&req_403, &mut mk_reader(payload), &mut backup_slice2)
                .expect_err("403")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );

        // 6. Huge > 4 KiB UTF-8 ETag after mutation -> Ok (never BUFFER_TOO_SMALL);
        // the SDK C-ABI trampoline handles UTF-8 boundary truncation + new_etag_truncated = 1.
        let req_huge = ConnectorWriteRequest {
            opaque_key: "huge-etag.txt",
            create_backup_copy: false,
            ..req_small
        };
        let huge_res = plugin
            .write_object_with_reader(&req_huge, &mut mk_reader(payload), &mut backup_slice2)
            .expect("huge etag must succeed");
        let raw_etag = huge_res.new_etag.expect("etag present");
        assert!(raw_etag.len() > 4096);

        drop(srv_rt);
    }

    #[test]
    #[allow(unsafe_code, clippy::too_many_lines)]
    fn c_abi_write_object_truncates_huge_utf8_etag_and_checks_backup_buf_before_mutation() {
        use std::ffi::{c_char, c_void};
        use std::ptr;

        use ads_plugin::native_abi::{
            ADS_ABI_V1, ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE,
            ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE, ADS_HOST_API_V1_2_STRUCT_SIZE, ADS_OK,
            AdsConnectorOpsV1, AdsConnectorWriteReqV1_4, AdsConnectorWriteResultV1_4, AdsHostApiV1,
            AdsMutableSliceV1, AdsPluginDescriptorV1,
        };

        struct CReaderCtx<'a> {
            data: &'a [u8],
            pos: usize,
        }

        unsafe extern "C" fn c_read(
            ctx: *mut c_void,
            out_buf: *mut u8,
            max_bytes: usize,
            out_read: *mut usize,
        ) -> i32 {
            // SAFETY: ctx points to CReaderCtx live for the duration of write_object;
            // out_buf is valid for max_bytes and out_read is valid for 1 usize.
            unsafe {
                let state = &mut *ctx.cast::<CReaderCtx<'_>>();
                let avail = state.data.len().saturating_sub(state.pos);
                let take = avail.min(max_bytes);
                if take > 0 {
                    ptr::copy_nonoverlapping(state.data.as_ptr().add(state.pos), out_buf, take);
                    state.pos += take;
                }
                *out_read = take;
                ADS_OK
            }
        }

        unsafe extern "C" fn c_not_cancelled(_ctx: *mut c_void) -> u8 {
            0
        }

        let srv_rt = PluginTokioRuntime::new("s3-cabi-wb", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_s3(&srv_rt, |req| {
            if req.method == "PUT" {
                // 6000 bytes of 3-byte UTF-8 char '€' -> 4096 falls mid-character!
                let huge = "€".repeat(2000);
                return MockResp::text(200, "").with_header("ETag", huge);
            }
            MockResp::text(404, "")
        });

        let cfg_bytes = serde_json::json!({
            "bucket": "cabi-bucket",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk"
        })
        .to_string()
        .into_bytes();

        let host_api = AdsHostApiV1 {
            abi_version: ADS_ABI_V1,
            struct_size: ADS_HOST_API_V1_2_STRUCT_SIZE,
            host_ctx: ptr::null_mut(),
            alloc: None,
            free: None,
            log: None,
            module_dir_utf8: ptr::null(),
            module_dir_len: 0,
        };

        let mut desc = AdsPluginDescriptorV1 {
            abi_version: ADS_ABI_V1,
            struct_size: u32::try_from(size_of::<AdsPluginDescriptorV1>()).expect("desc size"),
            kind: 0,
            flags: 0,
            id_utf8: ptr::null(),
            version_utf8: ptr::null(),
            init: None,
            shutdown: None,
            ops: ptr::null(),
        };

        // SAFETY: invoking our own exported native plugin entry point and vtable with valid buffers.
        unsafe {
            assert_eq!(
                ads_plugin_entry_v1(&raw const host_api, &raw mut desc),
                ADS_OK
            );
            let mut state: *mut c_void = ptr::null_mut();
            let init_rc = (desc.init.expect("init"))(
                &raw const host_api,
                cfg_bytes.as_ptr(),
                cfg_bytes.len(),
                &raw mut state,
            );
            assert_eq!(init_rc, ADS_OK);
            let ops = &*desc.ops.cast::<AdsConnectorOpsV1>();
            let write_fn = ops.write_object.expect("write_object");

            let payload = b"c-abi-masked";
            let sha: [u8; 32] = Sha256::digest(payload).into();
            let key = b"docs/cabi.txt";
            let ext = b".bak";
            let ct = b"text/plain";

            // 1. backup_uri_buf too small -> ADS_ERR_BUFFER_TOO_SMALL strictly BEFORE remote mutation
            let mut rctx1 = CReaderCtx {
                data: payload,
                pos: 0,
            };
            let req_backup = AdsConnectorWriteReqV1_4 {
                struct_size: ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE,
                has_expected_mtime_ns: 0,
                has_expected_size_bytes: 0,
                has_expected_etag: 0,
                has_content_sha256: 1,
                create_backup_copy: 1,
                reserved: [0; 7],
                total_bytes: payload.len() as u64,
                expected_size_bytes: 0,
                expected_mtime_ns: 0,
                content_sha256: sha,
                opaque_key_utf8: key.as_ptr().cast::<c_char>(),
                opaque_key_len: key.len(),
                expected_etag_utf8: ptr::null(),
                expected_etag_len: 0,
                content_type_utf8: ct.as_ptr().cast::<c_char>(),
                content_type_len: ct.len(),
                backup_ext_utf8: ext.as_ptr().cast::<c_char>(),
                backup_ext_len: ext.len(),
                reader_ctx: (&raw mut rctx1).cast::<c_void>(),
                read: Some(c_read),
                check_cancelled: Some(c_not_cancelled),
            };
            let mut etag_buf = vec![0_u8; 4096];
            let mut tiny_backup = [0_u8; 4];
            let mut res1 = AdsConnectorWriteResultV1_4 {
                struct_size: ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE,
                has_new_mtime_ns: 0,
                has_new_sha256: 0,
                new_etag_truncated: 0,
                reserved: 0,
                new_size_bytes: 0,
                new_mtime_ns: 0,
                new_etag_buf: AdsMutableSliceV1 {
                    ptr: etag_buf.as_mut_ptr(),
                    cap: etag_buf.len(),
                    len: 0,
                },
                backup_uri_buf: AdsMutableSliceV1 {
                    ptr: tiny_backup.as_mut_ptr(),
                    cap: tiny_backup.len(),
                    len: 0,
                },
                new_content_sha256: [0; 32],
            };
            let rc1 = write_fn(
                state,
                &raw const host_api,
                &raw const req_backup,
                &raw mut res1,
            );
            assert_eq!(rc1, ads_plugin_sdk::error::ADS_ERR_BUFFER_TOO_SMALL);
            assert_eq!(
                res1.backup_uri_buf.len,
                "s3://cabi-bucket/docs/cabi.txt.bak".len()
            );
            assert_eq!(recorded.lock().expect("lock").len(), 0);

            // 2. Post-mutation >4 KiB multi-byte UTF-8 ETag -> ADS_OK + UTF-8 boundary + new_etag_truncated == 1
            let mut rctx2 = CReaderCtx {
                data: payload,
                pos: 0,
            };
            let req_put = AdsConnectorWriteReqV1_4 {
                create_backup_copy: 0,
                reader_ctx: (&raw mut rctx2).cast::<c_void>(),
                ..req_backup
            };
            let mut backup_buf = [0_u8; 256];
            let mut res2 = AdsConnectorWriteResultV1_4 {
                struct_size: ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE,
                has_new_mtime_ns: 0,
                has_new_sha256: 0,
                new_etag_truncated: 0,
                reserved: 0,
                new_size_bytes: 0,
                new_mtime_ns: 0,
                new_etag_buf: AdsMutableSliceV1 {
                    ptr: etag_buf.as_mut_ptr(),
                    cap: etag_buf.len(),
                    len: 0,
                },
                backup_uri_buf: AdsMutableSliceV1 {
                    ptr: backup_buf.as_mut_ptr(),
                    cap: backup_buf.len(),
                    len: 0,
                },
                new_content_sha256: [0; 32],
            };
            let rc2 = write_fn(
                state,
                &raw const host_api,
                &raw const req_put,
                &raw mut res2,
            );
            assert_eq!(
                rc2, ADS_OK,
                "must never return BUFFER_TOO_SMALL after mutation"
            );
            assert_eq!(res2.new_etag_truncated, 1);
            assert_eq!(res2.new_etag_buf.len, 4095); // 4096 / 3 * 3 = 4095 (valid UTF-8 boundary)
            let truncated_str = std::str::from_utf8(&etag_buf[..res2.new_etag_buf.len])
                .expect("truncated ETag must be valid UTF-8");
            assert!(truncated_str.chars().all(|c| c == '€'));

            (desc.shutdown.expect("shutdown"))(state);
        }
        drop(srv_rt);
    }

    #[test]
    fn mock_s3_virtual_hosted_style_and_duplicate_token_loop_guard() {
        let srv_rt = PluginTokioRuntime::new("s3-mock-vh", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_s3(&srv_rt, |req| {
            let auth = req.header("authorization").unwrap_or("");
            assert!(auth.starts_with("AWS4-HMAC-SHA256 "));
            assert!(
                req.header("host")
                    .is_some_and(|h| h.starts_with("corp.localhost:")),
                "expected virtual-hosted Host header, got {:?}",
                req.header("host")
            );
            assert!(!req.target.starts_with("/corp/"));
            MockResp::text(
                200,
                r"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>loop-tok</NextContinuationToken></ListBucketResult>",
            )
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "corp",
            "region": "us-east-1",
            "endpoint": format!("http://localhost:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk",
            "addressing_style": "virtual_hosted"
        }));

        let mut sink = VecSink::default();
        let err = plugin
            .discover_objects_with_sink(0, None, None, &mut sink)
            .expect_err("duplicate continuation token must fail");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_IO);
        assert_eq!(recorded.lock().expect("lock").len(), 2);
        drop(srv_rt);
    }

    #[test]
    fn mock_s3_reports_supports_random_access_from_server_response() {
        let srv_rt = PluginTokioRuntime::new("s3-mock-ra", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, _recorded) = spawn_mock_s3(&srv_rt, |req| match req.target.as_str() {
            "/ra-bucket/no-range.bin" => MockResp::text(200, "0123456789"),
            "/ra-bucket/partial.bin" => {
                MockResp::text(206, "0").with_header("Content-Range", "bytes 0-0/10")
            }
            "/ra-bucket/accept-ranges.bin" => {
                MockResp::text(200, "0123456789").with_header("Accept-Ranges", "bytes")
            }
            "/ra-bucket/empty.bin" => {
                MockResp::text(416, "").with_header("Content-Range", "bytes */0")
            }
            _ => MockResp::text(404, ""),
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "ra-bucket",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk"
        }));

        let no_range_handle = plugin
            .open_object("no-range.bin", ConnectorOpenMode::RandomAccess)
            .expect("open no-range");
        assert!(
            !plugin
                .get_object_meta(&no_range_handle)
                .expect("meta")
                .supports_random_access
        );

        let partial_handle = plugin
            .open_object("partial.bin", ConnectorOpenMode::RandomAccess)
            .expect("open partial");
        assert!(
            plugin
                .get_object_meta(&partial_handle)
                .expect("meta")
                .supports_random_access
        );

        let accept_handle = plugin
            .open_object("accept-ranges.bin", ConnectorOpenMode::RandomAccess)
            .expect("open accept-ranges");
        assert!(
            plugin
                .get_object_meta(&accept_handle)
                .expect("meta")
                .supports_random_access
        );

        let empty_handle = plugin
            .open_object("empty.bin", ConnectorOpenMode::RandomAccess)
            .expect("open empty");
        assert!(
            plugin
                .get_object_meta(&empty_handle)
                .expect("meta")
                .supports_random_access
        );

        drop(srv_rt);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_s3_list_children_delimited_pagination_prefix_filter_and_validation() {
        let srv_rt = PluginTokioRuntime::new("s3-mock-lc", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_s3(&srv_rt, |req| {
            assert!(
                req.target.contains("delimiter=%2F"),
                "expected delimiter=/ in {}",
                req.target
            );
            if req.target.contains("prefix=corp%2Fhr%2Frep") {
                return MockResp::text(
                    200,
                    r"<ListBucketResult>
                      <Prefix>corp/hr/rep</Prefix>
                      <IsTruncated>false</IsTruncated>
                      <Contents><Key>corp/hr/report.csv</Key><Size>42</Size></Contents>
                    </ListBucketResult>",
                );
            }
            if req.target.contains("continuation-token=tok-2") {
                return MockResp::text(
                    200,
                    r"<ListBucketResult>
                      <Prefix>corp/hr/</Prefix>
                      <IsTruncated>false</IsTruncated>
                      <Contents><Key>corp/hr/readme.txt</Key><Size>15</Size></Contents>
                    </ListBucketResult>",
                );
            }
            // Page 1: includes 0-byte directory placeholder (must be skipped) + CommonPrefix
            MockResp::text(
                200,
                r"<ListBucketResult>
                  <Prefix>corp/hr/</Prefix>
                  <IsTruncated>true</IsTruncated>
                  <NextContinuationToken>tok-2</NextContinuationToken>
                  <Contents><Key>corp/hr/</Key><Size>0</Size></Contents>
                  <CommonPrefixes><Prefix>corp/hr/2026/</Prefix></CommonPrefixes>
                </ListBucketResult>",
            )
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "corp-data",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk",
            "prefix": "corp/hr"
        }));

        // Page 1
        let p1 = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: None,
                    page_size: 2,
                },
                || false,
            )
            .expect("page 1");
        assert!(p1.truncated);
        assert!(p1.next_cursor.is_some());
        assert_eq!(p1.entries.len(), 1);
        assert_eq!(p1.entries[0].kind, ConnectorChildKind::Prefix);
        assert_eq!(
            p1.entries[0].has_children_hint,
            ConnectorHasChildrenHint::True
        );
        assert_eq!(p1.entries[0].opaque_key, "corp/hr/2026/");
        assert_eq!(p1.entries[0].display_name, "2026");

        // Page 2 via cursor
        let p2 = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: p1.next_cursor.as_deref(),
                    page_size: 2,
                },
                || false,
            )
            .expect("page 2");
        assert!(!p2.truncated);
        assert!(p2.next_cursor.is_none());
        assert_eq!(p2.entries.len(), 1);
        assert_eq!(p2.entries[0].kind, ConnectorChildKind::File);
        assert_eq!(p2.entries[0].opaque_key, "corp/hr/readme.txt");
        assert_eq!(p2.entries[0].display_name, "readme.txt");
        assert_eq!(p2.entries[0].size_bytes, Some(15));

        // Cursor bound to different parent_key or prefix_filter -> CURSOR_INVALID
        assert_eq!(
            plugin
                .list_children_with_cancel(
                    &ConnectorListRequest {
                        parent_key: Some("corp/hr/2026/"),
                        prefix_filter: None,
                        cursor: p1.next_cursor.as_deref(),
                        page_size: 2,
                    },
                    || false,
                )
                .expect_err("wrong parent_key cursor")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID
        );
        assert_eq!(
            plugin
                .list_children_with_cancel(
                    &ConnectorListRequest {
                        parent_key: None,
                        prefix_filter: Some("rep"),
                        cursor: p1.next_cursor.as_deref(),
                        page_size: 2,
                    },
                    || false,
                )
                .expect_err("wrong prefix_filter cursor")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID
        );

        // prefix_filter
        let filtered = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: Some("rep"),
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect("prefix_filter");
        assert_eq!(filtered.entries.len(), 1);
        assert_eq!(filtered.entries[0].opaque_key, "corp/hr/report.csv");

        // page_size > 1000 -> INVALID_ARGUMENT
        assert_eq!(
            plugin
                .list_children_with_cancel(
                    &ConnectorListRequest {
                        parent_key: None,
                        prefix_filter: None,
                        cursor: None,
                        page_size: 1001,
                    },
                    || false,
                )
                .expect_err("page_size > 1000")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );

        // Cancellation
        assert_eq!(
            plugin
                .list_children_with_cancel(
                    &ConnectorListRequest {
                        parent_key: None,
                        prefix_filter: None,
                        cursor: None,
                        page_size: 10,
                    },
                    || true,
                )
                .expect_err("cancelled")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_CANCELLED
        );

        assert_eq!(recorded.lock().expect("lock").len(), 3);
        drop(srv_rt);
    }

    #[test]
    fn mock_s3_rejects_traversal_and_escape_before_network() {
        let srv_rt = PluginTokioRuntime::new("s3-mock-sec", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_s3(&srv_rt, |_req| {
            MockResp::text(500, "network must not be called")
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "corp-data",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk",
            "prefix": "corp/hr"
        }));

        for bad in [
            "../finance",
            "%2e%2e/x",
            "corp/hr2",
            "corp/hr2/secret.txt",
            "https://evil.host/x",
            "s3://other-bucket/x",
            r"corp\hr",
        ] {
            assert_eq!(
                plugin
                    .list_children_with_cancel(
                        &ConnectorListRequest {
                            parent_key: Some(bad),
                            prefix_filter: None,
                            cursor: None,
                            page_size: 10,
                        },
                        || false,
                    )
                    .expect_err(&format!("must reject list_children({bad:?})"))
                    .status(),
                ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
            );
            let mut sink = VecSink::default();
            assert_eq!(
                plugin
                    .discover_objects_with_roots_sink(0, None, None, &[bad.to_owned()], &mut sink)
                    .expect_err(&format!("must reject selected_roots({bad:?})"))
                    .status(),
                ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
            );
        }

        assert!(
            recorded.lock().expect("lock").is_empty(),
            "0 HTTP requests must be made for invalid keys"
        );
        drop(srv_rt);
    }

    #[test]
    fn mock_s3_discover_v2_selected_roots_subsumes_and_enforces_segment_boundary() {
        let srv_rt = PluginTokioRuntime::new("s3-mock-roots", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_s3(&srv_rt, |req| {
            if req.target.contains("prefix=corp%2Fhr%2F") {
                return MockResp::text(
                    200,
                    r"<ListBucketResult>
                      <IsTruncated>false</IsTruncated>
                      <Contents><Key>corp/hr/a.txt</Key><Size>5</Size></Contents>
                      <Contents><Key>corp/hr/2026/b.txt</Key><Size>6</Size></Contents>
                    </ListBucketResult>",
                );
            }
            if req.target.contains("prefix=corp%2Flegal") {
                // Server returns a sibling prefix key "corp/legal2/secret.txt" because S3 prefix
                // matching is byte-prefix, not segment-boundary! Connector MUST filter it out.
                return MockResp::text(
                    200,
                    r"<ListBucketResult>
                      <IsTruncated>false</IsTruncated>
                      <Contents><Key>corp/legal/doc.txt</Key><Size>7</Size></Contents>
                      <Contents><Key>corp/legal2/secret.txt</Key><Size>8</Size></Contents>
                    </ListBucketResult>",
                );
            }
            MockResp::text(
                200,
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            )
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "corp-data",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk",
            "prefix": "corp"
        }));

        let mut sink = VecSink::default();
        let roots = vec![
            String::from("corp/hr/"),
            String::from("corp/hr/2026/"),
            String::from("corp/legal"),
        ];
        plugin
            .discover_objects_with_roots_sink(0, None, None, &roots, &mut sink)
            .expect("discover selected_roots");

        let mut keys: Vec<String> = sink.items.into_iter().map(|i| i.opaque_key).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec!["corp/hr/2026/b.txt", "corp/hr/a.txt", "corp/legal/doc.txt"]
        );

        let reqs = recorded.lock().expect("lock");
        // Only 2 HTTP requests: "corp/hr/" (subsuming "corp/hr/2026/") and "corp/legal".
        assert_eq!(reqs.len(), 2);
        assert!(
            reqs.iter()
                .any(|r| r.target.contains("prefix=corp%2Fhr%2F"))
        );
        assert!(
            reqs.iter()
                .any(|r| r.target.contains("prefix=corp%2Flegal"))
        );
        assert!(!reqs.iter().any(|r| r.target.contains("2026")));
        drop(reqs);
        drop(srv_rt);
    }

    #[test]
    fn mock_s3_list_children_skips_placeholder_only_page_out_of_prefix_and_guards_token_loop() {
        let srv_rt = PluginTokioRuntime::new("s3-mock-lc2", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_s3(&srv_rt, |req| {
            if req.target.contains("continuation-token=tok-loop") {
                // Loops back to the same input cursor token on an empty placeholder page.
                return MockResp::text(
                    200,
                    r"<ListBucketResult>
                      <IsTruncated>true</IsTruncated>
                      <NextContinuationToken>tok-loop</NextContinuationToken>
                      <Contents><Key>corp/hr/</Key><Size>0</Size></Contents>
                    </ListBucketResult>",
                );
            }
            if req.target.contains("continuation-token=tok-after-empty") {
                return MockResp::text(
                    200,
                    r"<ListBucketResult>
                      <IsTruncated>false</IsTruncated>
                      <Contents><Key>corp/hr2/leak.txt</Key><Size>9</Size></Contents>
                      <Contents><Key>corp/hr/nested/deep.txt</Key><Size>8</Size></Contents>
                      <CommonPrefixes><Prefix>corp/hr2/sub/</Prefix></CommonPrefixes>
                      <CommonPrefixes><Prefix>corp/hr/nested/sub/</Prefix></CommonPrefixes>
                      <Contents><Key>corp/hr/valid.txt</Key><Size>11</Size></Contents>
                    </ListBucketResult>",
                );
            }
            // Page 1 contains ONLY a 0-byte placeholder and is truncated -> must auto-advance!
            MockResp::text(
                200,
                r"<ListBucketResult>
                  <IsTruncated>true</IsTruncated>
                  <NextContinuationToken>tok-after-empty</NextContinuationToken>
                  <Contents><Key>corp/hr/</Key><Size>0</Size></Contents>
                </ListBucketResult>",
            )
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "corp-data",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk",
            "prefix": "corp/hr/"
        }));

        let page = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect("auto-advance past placeholder-only page");
        assert!(!page.truncated);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].opaque_key, "corp/hr/valid.txt");
        assert_eq!(page.entries[0].display_name, "valid.txt");
        assert_eq!(recorded.lock().expect("lock").len(), 2);

        // Initial cursor token pre-inserted into seen_tokens -> detects loop in 1 request!
        let loop_cursor = encode_list_cursor(
            None,
            None,
            &S3ListCursorState {
                continuation_token: String::from("tok-loop"),
            },
        )
        .expect("cursor");
        let before = recorded.lock().expect("lock").len();
        let err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: Some(&loop_cursor),
                    page_size: 10,
                },
                || false,
            )
            .expect_err("duplicate continuation token loop");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_IO);
        assert_eq!(recorded.lock().expect("lock").len() - before, 1);
        drop(srv_rt);
    }

    #[test]
    fn mock_s3_discover_v2_single_file_root_and_trailing_slash_config_prefix() {
        let srv_rt = PluginTokioRuntime::new("s3-mock-file", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, _) = spawn_mock_s3(&srv_rt, |req| {
            if req.target.contains("prefix=corp%2Fhr%2Fonly.txt") {
                return MockResp::text(
                    200,
                    r"<ListBucketResult>
                      <IsTruncated>false</IsTruncated>
                      <Contents><Key>corp/hr/only.txt</Key><Size>12</Size></Contents>
                      <Contents><Key>corp/hr/only.txt.bak</Key><Size>12</Size></Contents>
                    </ListBucketResult>",
                );
            }
            if req.target.contains("prefix=corp%2Fhr") {
                return MockResp::text(
                    200,
                    r"<ListBucketResult>
                      <IsTruncated>false</IsTruncated>
                      <Contents><Key>corp/hr</Key><Size>4</Size></Contents>
                      <Contents><Key>corp/hr/inside.txt</Key><Size>5</Size></Contents>
                    </ListBucketResult>",
                );
            }
            MockResp::text(
                200,
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            )
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "corp-data",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk",
            "prefix": "corp/hr/"
        }));

        // 1. Selecting a single file emits only that file, not sibling `only.txt.bak`.
        let mut sink_file = VecSink::default();
        plugin
            .discover_objects_with_roots_sink(
                0,
                None,
                None,
                &[String::from("corp/hr/only.txt")],
                &mut sink_file,
            )
            .expect("single file root");
        let file_keys: Vec<String> = sink_file.items.into_iter().map(|i| i.opaque_key).collect();
        assert_eq!(file_keys, vec!["corp/hr/only.txt"]);

        // 2. When config.prefix = "corp/hr/" (with trailing `/`), literal key "corp/hr" is excluded.
        let mut sink_dir = VecSink::default();
        plugin
            .discover_objects_with_roots_sink(
                0,
                None,
                None,
                &[String::from("corp/hr")],
                &mut sink_dir,
            )
            .expect("dir root");
        let dir_keys: Vec<String> = sink_dir.items.into_iter().map(|i| i.opaque_key).collect();
        assert_eq!(dir_keys, vec!["corp/hr/inside.txt"]);

        // 3. When config.prefix has a leading '/' (e.g. "/corp/hr/"), objects under corp/hr/ are still emitted
        //    while literal key "corp/hr" is excluded.
        let leading_slash_plugin = make_plugin(&serde_json::json!({
            "bucket": "corp-data",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk",
            "prefix": "/corp/hr/"
        }));
        let mut sink_lead = VecSink::default();
        leading_slash_plugin
            .discover_objects_with_roots_sink(
                0,
                None,
                None,
                &[String::from("corp/hr")],
                &mut sink_lead,
            )
            .expect("leading slash prefix root");
        let lead_keys: Vec<String> = sink_lead.items.into_iter().map(|i| i.opaque_key).collect();
        assert_eq!(lead_keys, vec!["corp/hr/inside.txt"]);

        // 4. Empty selected_roots with leading '/' prefix also sends normalized query prefix.
        let mut sink_empty = VecSink::default();
        leading_slash_plugin
            .discover_objects_with_roots_sink(0, None, None, &[], &mut sink_empty)
            .expect("empty selected_roots with leading slash prefix");
        let empty_keys: Vec<String> = sink_empty.items.into_iter().map(|i| i.opaque_key).collect();
        assert_eq!(empty_keys, vec!["corp/hr/inside.txt"]);
        drop(srv_rt);
    }

    #[test]
    fn direct_access_enforces_prefix_traversal_and_backup_ext() {
        let srv_rt = PluginTokioRuntime::new("s3-mock-da", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, _) = spawn_mock_s3(&srv_rt, |req| {
            if req.method == "GET" && req.target.ends_with("/corp/hr/inside.txt") {
                return MockResp::text(200, "ok").with_header("ETag", "\"e-ok\"");
            }
            MockResp::text(404, "<Error><Code>NoSuchKey</Code></Error>")
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "corp-data",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk",
            "prefix": "/corp/hr/"
        }));

        // Valid key inside prefix succeeds
        let handle = plugin
            .open_object("corp/hr/inside.txt", ConnectorOpenMode::Read)
            .expect("open inside prefix should succeed");
        assert_eq!(
            plugin
                .get_object_meta(&handle)
                .expect("meta")
                .etag_or_inode
                .as_deref(),
            Some("\"e-ok\"")
        );

        // Out-of-prefix and bare trailing-slash prefix keys -> PERMISSION_DENIED
        for denied in ["corp/hr2/secret.txt", "corp/hr"] {
            assert_eq!(
                plugin
                    .open_object(denied, ConnectorOpenMode::Read)
                    .expect_err(&format!("open {denied} must be rejected"))
                    .status(),
                ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
            );
        }

        // '..' traversal -> INVALID_ARGUMENT
        assert_eq!(
            plugin
                .open_object("corp/hr/../secret.txt", ConnectorOpenMode::Read)
                .expect_err("open traversal must be rejected")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );

        let payload = b"blocked";
        let req_out = ConnectorWriteRequest {
            opaque_key: "corp/hr2/secret.txt",
            total_bytes: payload.len() as u64,
            expected_size_bytes: None,
            expected_mtime_ns: None,
            expected_etag: None,
            content_sha256: None,
            content_type: None,
            create_backup_copy: false,
            backup_ext: None,
        };
        let mut bbuf = [std::mem::MaybeUninit::uninit(); 64];
        let mut bslice = MutableSlice::new(&mut bbuf);
        assert_eq!(
            plugin
                .write_object_with_reader(&req_out, &mut mk_reader(payload), &mut bslice)
                .expect_err("write outside prefix must be rejected")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );

        // backup_ext containing '..' traversal -> INVALID_ARGUMENT
        let req_bad_bak = ConnectorWriteRequest {
            opaque_key: "corp/hr/inside.txt",
            create_backup_copy: true,
            backup_ext: Some("/../../evil.bak"),
            ..req_out
        };
        assert_eq!(
            plugin
                .write_object_with_reader(&req_bad_bak, &mut mk_reader(payload), &mut bslice)
                .expect_err("backup_ext traversal must be rejected")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );
        drop(srv_rt);
    }

    #[test]
    fn exported_abi_flags_advertise_v1_5() {
        assert_eq!(PLUGIN_ABI_FLAGS, ADS_ABI_MINOR_V1_5);
        let entry: unsafe extern "C" fn(
            *const ads_plugin_sdk::AdsHostApiV1,
            *mut ads_plugin_sdk::AdsPluginDescriptorV1,
        ) -> i32 = ads_plugin_entry_v1;
        assert_ne!(entry as usize, 0);
    }

    #[test]
    fn mock_s3_list_children_handles_slash_prefix_filter_nonempty_token_loop_and_max_keys_overflow()
    {
        let srv_rt = PluginTokioRuntime::new("s3-mock-edge", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_s3(&srv_rt, |req| {
            if req
                .target
                .contains("continuation-token=tok-repeat-nonempty")
            {
                return MockResp::text(
                    200,
                    r"<ListBucketResult>
                      <IsTruncated>true</IsTruncated>
                      <NextContinuationToken>tok-repeat-nonempty</NextContinuationToken>
                      <Contents><Key>corp/hr/a.txt</Key><Size>5</Size></Contents>
                    </ListBucketResult>",
                );
            }
            // Server ignores max-keys=1 and returns 2 entries
            MockResp::text(
                200,
                r"<ListBucketResult>
                  <IsTruncated>true</IsTruncated>
                  <NextContinuationToken>tok-next</NextContinuationToken>
                  <Contents><Key>corp/hr/a.txt</Key><Size>5</Size></Contents>
                  <Contents><Key>corp/hr/b.txt</Key><Size>6</Size></Contents>
                </ListBucketResult>",
            )
        });

        let plugin = make_plugin(&serde_json::json!({
            "bucket": "corp-data",
            "endpoint": format!("http://127.0.0.1:{port}"),
            "access_key_id": "ak",
            "secret_access_key": "sk",
            "prefix": "corp/hr/"
        }));

        // 1. prefix_filter containing '/' returns empty page immediately with 0 HTTP requests
        let empty = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: Some("sub/file"),
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect("prefix_filter with slash returns empty page");
        assert_eq!(empty.entries.len(), 0);
        assert!(empty.next_cursor.is_none());
        assert!(!empty.truncated);
        assert!(
            recorded.lock().expect("lock").is_empty(),
            "prefix_filter containing '/' must not issue any HTTP requests"
        );

        // Still validates invalid cursor before returning empty page for slash prefix_filter
        assert_eq!(
            plugin
                .list_children_with_cancel(
                    &ConnectorListRequest {
                        parent_key: None,
                        prefix_filter: Some("sub/file"),
                        cursor: Some("corrupted-cursor"),
                        page_size: 10,
                    },
                    || false,
                )
                .expect_err("invalid cursor must still fail")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID
        );
        assert!(recorded.lock().expect("lock").is_empty());

        // 2. Non-empty truncated page returning duplicate NextContinuationToken -> ADS_ERR_IO
        let repeat_cursor = encode_list_cursor(
            None,
            None,
            &S3ListCursorState {
                continuation_token: String::from("tok-repeat-nonempty"),
            },
        )
        .expect("cursor");
        let loop_err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: Some(&repeat_cursor),
                    page_size: 10,
                },
                || false,
            )
            .expect_err("non-empty duplicate token must fail");
        assert_eq!(loop_err.status(), ads_plugin_sdk::error::ADS_ERR_IO);

        // 3. Server ignores max-keys=1 and returns 2 entries -> ADS_ERR_IO
        let overflow_err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: None,
                    page_size: 1,
                },
                || false,
            )
            .expect_err("max-keys overflow must fail");
        assert_eq!(overflow_err.status(), ads_plugin_sdk::error::ADS_ERR_IO);

        drop(srv_rt);
    }

    #[test]
    #[ignore = "requires live MinIO/S3 instance (run with ADS_CONN_IT=1 in Task 2.4)"]
    fn integration_live_s3_smoke() {
        if std::env::var("ADS_CONN_IT").as_deref() != Ok("1") {
            return;
        }
        let cfg_json = std::env::var("ADS_S3_TEST_CONFIG")
            .expect("ADS_S3_TEST_CONFIG must be set when ADS_CONN_IT=1");
        let cfg = S3Config::from_json(cfg_json.as_bytes()).expect("valid S3 test config");
        let client = S3Client::new(&cfg).expect("client");
        let rt = PluginTokioRuntime::new("s3-it", DEFAULT_WORKER_THREADS).expect("rt");
        let _page = rt
            .block_on(client.list_objects_v2(None, None, Some(1), || false))
            .expect("list objects");
    }
}
