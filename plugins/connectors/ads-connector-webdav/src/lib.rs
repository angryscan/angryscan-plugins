//! `WebDAV` file/object connector plugin (`ADS_ABI_V1` v1.5).

pub mod client;
pub mod config;
pub mod xml;

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_connector_common::filter::compile_glob_filter;
use ads_connector_common::hierarchy::{
    is_within_path_prefix, paginate_entries_with_cancel, subsume_normalized_path_roots,
    subsume_scoped_path_roots, validate_keyset_cursor, validate_list_request,
    validate_scoped_path_key,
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
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::client::{OpenedWebDavMeta, WebDavClient, parse_http_or_rfc3339_ns};
use crate::config::{WebDavConfig, normalize_relative_path};

/// Maximum buffered write payload size (256 MiB) to prevent unbounded memory growth.
pub const MAX_WRITE_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// Default backup file suffix when `backup_ext` is omitted.
const DEFAULT_BACKUP_EXT: &str = ".bak";
/// Maximum total directories visited in a single discovery run (cycle/bomb defense).
const MAX_VISITED_DIRS: usize = 10_000;
/// Chunk size for reading `ConnectorWriteReader`.
const WRITE_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Native `WebDAV` file/object connector plugin.
pub struct WebDavConnector {
    config: WebDavConfig,
    client: WebDavClient,
    runtime: Arc<PluginTokioRuntime>,
}

impl fmt::Debug for WebDavConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavConnector")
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

/// Active `WebDAV` object handle supporting atomic metadata, sequential reads, and concurrent `read_bytes_at`.
pub struct WebDavObjectHandle {
    rel_path: String,
    mode: ConnectorOpenMode,
    meta: OpenedWebDavMeta,
    stream: Mutex<ReadStreamState>,
    random_cursor: AtomicU64,
    cancel: ConnectorCancelToken,
}

impl fmt::Debug for WebDavObjectHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavObjectHandle")
            .field("rel_path", &self.rel_path)
            .field("mode", &self.mode)
            .field("meta", &self.meta)
            .finish_non_exhaustive()
    }
}

impl NativePlugin for WebDavConnector {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = WebDavConfig::from_json(cfg_json)?;
        let client = WebDavClient::new(&config)?;
        let runtime = Arc::new(PluginTokioRuntime::new("webdav", DEFAULT_WORKER_THREADS)?);
        Ok(Self {
            config,
            client,
            runtime,
        })
    }
}

impl ConnectorPlugin for WebDavConnector {
    type ObjectHandle = WebDavObjectHandle;

    fn capabilities(&self) -> ConnectorCapabilities {
        ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_BYTE_READ
                | ADS_CONNECTOR_CAP_RANDOM_ACCESS
                | ADS_CONNECTOR_CAP_WRITE_BACK
                | ADS_CONNECTOR_CAP_TEST_CONNECTION
                | ADS_CONNECTOR_CAP_LIST_CHILDREN
                | ADS_CONNECTOR_CAP_MULTI_ROOT,
            max_concurrent_opens: 8,
            uri_schemes: vec![String::from("webdav"), String::from("webdavs")],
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
        self.open_webdav_handle(opaque_key, &opts)
    }

    fn open_object_v2(
        &self,
        _host: &HostContext<'_>,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<Self::ObjectHandle> {
        self.open_webdav_handle(opaque_key, opts)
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
            return Err(SdkError::cancelled("WebDAV read cancelled"));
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
                            .sanitize_error(&format!("WebDAV stream read failed: {err}")),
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
            return Err(SdkError::cancelled("WebDAV range read cancelled"));
        }
        let client = self.client.clone();
        let rel_path = handle.rel_path.clone();
        let total_len = handle.meta.total_len;
        let max_len = out_buf.len();
        let cancel = handle.cancel.clone();

        let bytes = self.runtime.block_on_cancellable(
            async move {
                client
                    .read_range(&rel_path, offset, total_len, max_len)
                    .await
            },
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
            "WebDAV file_object connector does not support tabular record streams",
        ))
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        _segments_json: &[u8],
        _out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        Err(SdkError::unsupported(
            "WebDAV file_object connector uses byte reads rather than DB locator slices",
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
        let rel = self.config.resolve_uri_to_key(uri)?;
        out_opaque_key.write_bytes(rel.as_bytes())
    }
}

impl WebDavConnector {
    fn test_connection_detail<C: Fn() -> bool>(&self, is_cancelled: C) -> SdkResult<String> {
        let root_url = self
            .config
            .build_resource_url(&self.config.root_path, true)?;
        let client = self.client.clone();
        let _entries = self.runtime.block_on_cancellable(
            client.propfind(&root_url, "0", &is_cancelled),
            &is_cancelled,
        )?;
        Ok(format!(
            "connected (WebDAV): {}",
            self.config.format_object_uri(&self.config.root_path)
        ))
    }

    fn emit_webdav_object<S: DiscoverSink>(
        &self,
        rel_path: &str,
        entry: &crate::xml::PropfindEntry,
        size: u64,
        sink: &mut S,
    ) -> SdkResult<()> {
        let uri = self.config.format_object_uri(rel_path);
        let file_name = extract_file_name(rel_path);
        let extension = file_name.and_then(extract_extension);
        let mtime_ns = entry
            .last_modified
            .as_deref()
            .and_then(parse_http_or_rfc3339_ns);

        sink.emit_object(&DiscoveredObject {
            uri: &uri,
            source_id: rel_path,
            total_bytes: size,
            mtime_ns,
            file_name,
            extension: extension.as_deref(),
            mime_hint: entry.content_type.as_deref(),
            opaque_key: rel_path,
            etag_or_inode: entry.etag.as_deref(),
            content_sha256: None,
        })
    }

    fn list_children_with_cancel<C: Fn() -> bool>(
        &self,
        req: &ConnectorListRequest<'_>,
        is_cancelled: C,
    ) -> SdkResult<ConnectorListPage> {
        if is_cancelled() {
            return Err(SdkError::cancelled("WebDAV list_children cancelled"));
        }
        let validated = validate_list_request(req)?;
        let root_opt =
            (!self.config.root_path.is_empty()).then_some(self.config.root_path.as_str());

        let dir_rel = match validated.parent_key {
            Some(pk) => {
                let norm = validate_scoped_path_key(root_opt, pk, false, "parent_key")?;
                let collapsed = normalize_relative_path(&norm)?;
                if !collapsed.is_empty()
                    && !is_within_path_prefix(&self.config.root_path, &collapsed, false)
                {
                    return Err(SdkError::invalid_argument(
                        "parent_key escapes configured root_path",
                    ));
                }
                if collapsed.is_empty() {
                    self.config.root_path.clone()
                } else {
                    collapsed
                }
            }
            None => self.config.root_path.clone(),
        };

        // Pre-validate keyset cursor strictly before any WebDAV network call.
        let _ = validate_keyset_cursor(&validated)?;

        let dir_url = self.config.build_resource_url(&dir_rel, true)?;
        let client = self.client.clone();
        let raw_entries = self
            .runtime
            .block_on_cancellable(client.propfind(&dir_url, "1", &is_cancelled), &is_cancelled)?;

        let mut children = Vec::with_capacity(raw_entries.len());
        for entry in raw_entries {
            if is_cancelled() {
                return Err(SdkError::cancelled("WebDAV list_children cancelled"));
            }
            let Some((_resolved_url, rel_path)) =
                self.config.resolve_same_origin_href(&dir_url, &entry.href)
            else {
                continue;
            };
            if rel_path == dir_rel {
                if validated.parent_key.is_some() && !entry.is_collection {
                    return Err(SdkError::invalid_argument(
                        "WebDAV parent_key is not a collection",
                    ));
                }
                continue;
            }
            if rel_path.is_empty() {
                continue;
            }
            if !is_within_path_prefix(&dir_rel, &rel_path, false) {
                continue;
            }
            let remainder = if dir_rel.is_empty() {
                rel_path.as_str()
            } else {
                let Some(rest) = rel_path
                    .strip_prefix(dir_rel.as_str())
                    .and_then(|r| r.strip_prefix('/'))
                else {
                    continue;
                };
                rest
            };
            // Only include direct children of `dir_rel`.
            if remainder.is_empty() || remainder.contains('/') {
                continue;
            }

            let display_name = extract_file_name(&rel_path).unwrap_or(&rel_path).to_owned();
            if entry.is_collection {
                children.push(ConnectorChildEntry {
                    kind: ConnectorChildKind::Dir,
                    has_children_hint: ConnectorHasChildrenHint::Unknown,
                    item_count_hint: None,
                    size_bytes: None,
                    opaque_key: rel_path,
                    display_name,
                });
            } else {
                children.push(ConnectorChildEntry {
                    kind: ConnectorChildKind::File,
                    has_children_hint: ConnectorHasChildrenHint::False,
                    item_count_hint: None,
                    size_bytes: entry.content_length,
                    opaque_key: rel_path,
                    display_name,
                });
            }
        }

        paginate_entries_with_cancel(children, req, is_cancelled, false)
    }

    fn propfind_root_depth0<C: Fn() -> bool>(
        &self,
        root: &str,
        prefer_dir: bool,
        is_cancelled: &C,
    ) -> SdkResult<(url::Url, Vec<crate::xml::PropfindEntry>)> {
        let primary_url = self.config.build_resource_url(root, prefer_dir)?;
        let client = self.client.clone();
        match self.runtime.block_on_cancellable(
            client.propfind(&primary_url, "0", is_cancelled),
            is_cancelled,
        ) {
            Ok(entries) => Ok((primary_url, entries)),
            Err(err)
                if matches!(
                    err.status(),
                    ads_plugin_sdk::error::ADS_ERR_NOT_FOUND
                        | ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
                ) =>
            {
                let fallback_url = self.config.build_resource_url(root, !prefer_dir)?;
                let client = self.client.clone();
                let entries = self.runtime.block_on_cancellable(
                    client.propfind(&fallback_url, "0", is_cancelled),
                    is_cancelled,
                )?;
                Ok((fallback_url, entries))
            }
            Err(err) => Err(err),
        }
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

        let mut visited_dirs: HashSet<String> = HashSet::new();
        let mut seen_files: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();

        if selected_roots.is_empty() {
            let start_dir = self.config.root_path.clone();
            visited_dirs.insert(start_dir.clone());
            queue.push_back((start_dir, 0));
        } else {
            let root_opt =
                (!self.config.root_path.is_empty()).then_some(self.config.root_path.as_str());
            let subsumed = subsume_scoped_path_roots(root_opt, selected_roots, false)?;
            let mut trailing_slash_roots: HashSet<String> = HashSet::new();
            for raw in selected_roots {
                if raw.ends_with('/')
                    && let Ok(norm) = normalize_relative_path(raw)
                {
                    trailing_slash_roots.insert(norm);
                }
            }

            let mut collapsed: Vec<String> = Vec::with_capacity(subsumed.len());
            for root in subsumed {
                let norm = normalize_relative_path(&root)?;
                if !norm.is_empty() && !is_within_path_prefix(&self.config.root_path, &norm, false)
                {
                    return Err(SdkError::invalid_argument(
                        "selected_roots escapes configured root_path",
                    ));
                }
                collapsed.push(norm);
            }
            let effective_roots = subsume_normalized_path_roots(collapsed, false);

            for root in effective_roots {
                if sink.is_cancelled() {
                    return Err(SdkError::cancelled("WebDAV discovery cancelled"));
                }
                if root.is_empty() {
                    let start_dir = self.config.root_path.clone();
                    if visited_dirs.insert(start_dir.clone()) {
                        queue.push_back((start_dir, 0));
                    }
                    continue;
                }

                let prefer_dir = trailing_slash_roots.contains(&root);
                let (probe_url, entries) =
                    self.propfind_root_depth0(&root, prefer_dir, &|| sink.is_cancelled())?;

                let matched = entries
                    .into_iter()
                    .filter_map(|e| {
                        let (_, rel) = self.config.resolve_same_origin_href(&probe_url, &e.href)?;
                        Some((rel, e))
                    })
                    .find(|(rel, _)| rel == &root);

                let Some((rel_path, entry)) = matched else {
                    continue;
                };

                if entry.is_collection {
                    if visited_dirs.len() < MAX_VISITED_DIRS
                        && visited_dirs.insert(rel_path.clone())
                    {
                        queue.push_back((rel_path, 0));
                    }
                } else {
                    if rel_path.is_empty() || !seen_files.insert(rel_path.clone()) {
                        continue;
                    }
                    let size = entry.content_length.unwrap_or(0);
                    if max_size > 0 && size > max_size {
                        continue;
                    }
                    if !filter.is_allowed(&rel_path) {
                        continue;
                    }
                    self.emit_webdav_object(&rel_path, &entry, size, sink)?;
                }
            }
        }

        while let Some((dir_rel, depth)) = queue.pop_front() {
            if sink.is_cancelled() {
                return Err(SdkError::cancelled("WebDAV discovery cancelled"));
            }
            let dir_url = self.config.build_resource_url(&dir_rel, true)?;
            let client = self.client.clone();
            let entries = self.runtime.block_on_cancellable(
                client.propfind(&dir_url, "1", || sink.is_cancelled()),
                || sink.is_cancelled(),
            )?;

            for entry in entries {
                if sink.is_cancelled() {
                    return Err(SdkError::cancelled("WebDAV discovery cancelled"));
                }
                // Enforce same-origin href filter, base_path containment, and root_path containment.
                let Some((_resolved_url, rel_path)) =
                    self.config.resolve_same_origin_href(&dir_url, &entry.href)
                else {
                    continue;
                };

                // Skip the directory itself returned in Depth: 1, and enforce strict containment
                // within `dir_rel` so a malicious/misconfigured server cannot escape `selected_roots`.
                if rel_path == dir_rel || !is_within_path_prefix(&dir_rel, &rel_path, false) {
                    continue;
                }

                if entry.is_collection {
                    if depth < self.config.max_depth
                        && visited_dirs.len() < MAX_VISITED_DIRS
                        && visited_dirs.insert(rel_path.clone())
                    {
                        queue.push_back((rel_path, depth + 1));
                    }
                    continue;
                }

                if rel_path.is_empty() || !seen_files.insert(rel_path.clone()) {
                    continue;
                }

                let size = entry.content_length.unwrap_or(0);
                if max_size > 0 && size > max_size {
                    continue;
                }
                if !filter.is_allowed(&rel_path) {
                    continue;
                }

                self.emit_webdav_object(&rel_path, &entry, size, sink)?;
            }
        }

        Ok(())
    }

    fn open_webdav_handle(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<WebDavObjectHandle> {
        let rel_path = normalize_relative_path(opaque_key)?;
        if rel_path.is_empty() {
            return Err(SdkError::invalid_argument(
                "WebDAV opaque_key must not be empty",
            ));
        }
        if !self.config.is_within_root_path(&rel_path) {
            return Err(SdkError::permission_denied(
                "WebDAV opaque_key is outside configured root_path",
            ));
        }
        if opts.mode == ConnectorOpenMode::RecordStream {
            return Err(SdkError::unsupported(
                "WebDAV file_object connector does not support RecordStream mode",
            ));
        }

        let client = self.client.clone();
        let path_for_async = rel_path.clone();
        let cancel = opts.cancel.clone();

        match opts.mode {
            ConnectorOpenMode::Read => {
                let (meta, response) = self.runtime.block_on_cancellable(
                    async move { client.open_get_stream(&path_for_async).await },
                    || cancel.is_cancelled(),
                )?;
                Ok(WebDavObjectHandle {
                    rel_path,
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
                    async move { client.open_random_access_meta(&path_for_async).await },
                    || cancel.is_cancelled(),
                )?;
                Ok(WebDavObjectHandle {
                    rel_path,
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
            return Err(SdkError::cancelled("WebDAV write cancelled before start"));
        }
        let rel_path = normalize_relative_path(req.opaque_key)?;
        if rel_path.is_empty() {
            return Err(SdkError::invalid_argument(
                "WebDAV write opaque_key must not be empty",
            ));
        }
        if !self.config.is_within_root_path(&rel_path) {
            return Err(SdkError::permission_denied(
                "WebDAV write opaque_key is outside configured root_path",
            ));
        }

        // Validate backup_uri capacity and root_path boundaries STRICTLY BEFORE any remote mutation (COPY / PUT).
        let backup_plan = if req.create_backup_copy {
            let ext = req.backup_ext.unwrap_or(DEFAULT_BACKUP_EXT);
            if ext.is_empty() || ext.chars().any(char::is_control) || ext.contains(['/', '\\', ':'])
            {
                return Err(SdkError::invalid_argument(
                    "backup_ext must be non-empty and contain no path separators, ':', or control characters",
                ));
            }
            let backup_rel = normalize_relative_path(&format!("{rel_path}{ext}"))?;
            if !self.config.is_within_root_path(&backup_rel) {
                return Err(SdkError::permission_denied(
                    "WebDAV backup path is outside configured root_path",
                ));
            }
            let backup_uri_str = self.config.format_object_uri(&backup_rel);
            if backup_uri.capacity() < backup_uri_str.len() {
                return Err(backup_uri.report_required_len(backup_uri_str.len()));
            }
            Some((backup_rel, backup_uri_str))
        } else {
            None
        };

        // Read payload from host reader while checking cancellation and computing SHA-256.
        let (payload, digest) = read_and_hash_payload(reader, req.total_bytes, req.content_sha256)?;

        // Step 1: Optional backup via WebDAV COPY with Overwrite: F.
        if let Some((backup_rel, backup_uri_str)) = backup_plan {
            let client = self.client.clone();
            let src_rel = rel_path.clone();
            self.runtime.block_on_cancellable(
                async move { client.copy_no_overwrite(&src_rel, &backup_rel).await },
                || reader.is_cancelled(),
            )?;
            backup_uri.write_bytes(backup_uri_str.as_bytes())?;
        }

        // Step 2: Conditional PUT with If-Match (fail-closed on 501 / 412 / 423 / 403 / 405).
        let client = self.client.clone();
        let content_type = req.content_type.map(str::to_owned);
        let expected_etag = req.expected_etag.map(str::to_owned);
        let put_out = self.runtime.block_on_cancellable(
            async move {
                client
                    .put_object(
                        &rel_path,
                        payload,
                        content_type.as_deref(),
                        expected_etag.as_deref(),
                    )
                    .await
            },
            || reader.is_cancelled(),
        )?;

        // Post-mutation invariant: NEVER return ADS_ERR_BUFFER_TOO_SMALL after PUT succeeded.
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
                "WebDAV write cancelled while reading payload",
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
    plugin: WebDavConnector,
    id: "ads-connector-webdav",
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

    fn spawn_mock_webdav<F>(
        rt: &PluginTokioRuntime,
        handler: F,
    ) -> (u16, Arc<Mutex<Vec<RecordedReq>>>)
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

    fn make_plugin(cfg_json: &serde_json::Value) -> WebDavConnector {
        let cfg = WebDavConfig::from_json(cfg_json.to_string().as_bytes()).expect("cfg");
        let client = WebDavClient::new(&cfg).expect("client");
        let runtime =
            Arc::new(PluginTokioRuntime::new("webdav-test", DEFAULT_WORKER_THREADS).expect("rt"));
        WebDavConnector {
            config: cfg,
            client,
            runtime,
        }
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

    #[derive(Default)]
    struct PathSink {
        paths: Vec<String>,
    }

    impl DiscoverSink for PathSink {
        fn is_cancelled(&self) -> bool {
            false
        }

        fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()> {
            self.paths.push(obj.opaque_key.to_owned());
            Ok(())
        }
    }

    fn slice_reader(data: &[u8]) -> SliceReader<'_> {
        SliceReader { data, pos: 0 }
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_text =
            std::fs::read_to_string(crate_dir.join("manifest.toml")).expect("read manifest.toml");
        let manifest =
            PluginManifest::from_toml_unchecked_core(&manifest_text).expect("valid manifest.toml");
        assert_eq!(manifest.id, "ads-connector-webdav");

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
    fn capabilities_match_file_object_write_back_contract() {
        let plugin = make_plugin(&serde_json::json!({
            "base_url": "http://127.0.0.1:8080/dav"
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
        assert_eq!(caps.uri_schemes, vec!["webdav", "webdavs"]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_webdav_propfind_cycle_guard_same_origin_and_range_reads() {
        let srv_rt = PluginTokioRuntime::new("dav-mock-1", DEFAULT_WORKER_THREADS).expect("rt");
        let content = b"0123456789abcdef".to_vec();
        let content_clone = content.clone();

        let (port, recorded) = spawn_mock_webdav(&srv_rt, move |req| {
            // Basic auth must be sent.
            assert!(
                req.header("authorization")
                    .unwrap_or("")
                    .starts_with("Basic ")
            );

            if req.method == "PROPFIND" {
                if req.target == "/dav/" {
                    return MockResp::text(
                        207,
                        r#"<D:multistatus xmlns:D="DAV:">
                          <D:response><D:href>/dav/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                          <D:response><D:href>/dav/sub/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                          <D:response><D:href>http://evil.example/dav/stolen.txt</D:href><D:propstat><D:prop><D:getcontentlength>10</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                          <D:response><D:href>/dav/root.txt</D:href><D:propstat><D:prop><D:getcontentlength>16</D:getcontentlength><D:getetag>"e1"</D:getetag></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                        </D:multistatus>"#,
                    );
                }
                if req.target == "/dav/sub/" {
                    // Contains a cycle pointing back to /dav/!
                    return MockResp::text(
                        207,
                        r#"<D:multistatus xmlns:D="DAV:">
                          <D:response><D:href>/dav/sub/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                          <D:response><D:href>/dav/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                          <D:response><D:href>/dav/sub/nested.txt</D:href><D:propstat><D:prop><D:getcontentlength>16</D:getcontentlength><D:getetag>"e2"</D:getetag></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                        </D:multistatus>"#,
                    );
                }
            }

            if req.method == "GET" && req.target == "/dav/root.txt" {
                if let Some(range) = req.header("range")
                    && let Some(spec) = range.strip_prefix("bytes=")
                    && let Some((s, e)) = spec.split_once('-')
                {
                    let start: usize = s.parse().unwrap_or(0);
                    let end: usize = e.parse().unwrap_or(0).min(content_clone.len() - 1);
                    return MockResp {
                        status: 206,
                        headers: vec![
                            (
                                String::from("Content-Range"),
                                format!("bytes {start}-{end}/{}", content_clone.len()),
                            ),
                            (String::from("ETag"), String::from("\"e1\"")),
                            (String::from("Content-Type"), String::from("text/plain")),
                        ],
                        body: content_clone[start..=end].to_vec(),
                    };
                }
                return MockResp {
                    status: 200,
                    headers: vec![(String::from("ETag"), String::from("\"e1\""))],
                    body: content_clone.clone(),
                };
            }

            MockResp::text(404, "not found")
        });

        let plugin = make_plugin(&serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav"),
            "username": "davuser",
            "password": "dav-secret-password"
        }));

        // test_connection (does not leak password)
        let detail = plugin.test_connection_detail(|| false).expect("test_conn");
        assert!(!detail.contains("dav-secret-password"));
        assert!(detail.contains("webdav://"));

        // Recursive PROPFIND Depth: 1 terminates (cycle guard) and drops cross-origin href!
        let mut sink = PathSink::default();
        plugin
            .discover_objects_with_sink(0, None, None, &mut sink)
            .expect("discover");
        assert_eq!(sink.paths, vec!["root.txt", "sub/nested.txt"]);

        // Mode::Read + read_bytes with small buffer (exercises pending / pending_pos / EOF)
        let mut read_handle = plugin
            .open_object("root.txt", ConnectorOpenMode::Read)
            .expect("open read");
        let mut collected = Vec::new();
        let mut small = [0_u8; 5];
        loop {
            let n = plugin
                .read_bytes(&mut read_handle, &mut small)
                .expect("read_bytes");
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&small[..n]);
        }
        assert_eq!(collected, content);

        // Atomic meta + Range read_bytes_at (no HEAD!)
        let handle = plugin
            .open_object("root.txt", ConnectorOpenMode::RandomAccess)
            .expect("open");
        let meta = plugin.get_object_meta(&handle).expect("meta");
        assert_eq!(meta.total_len, Some(16));
        assert_eq!(meta.etag_or_inode.as_deref(), Some("\"e1\""));

        let mut buf = [0_u8; 6];
        let n = plugin.read_bytes_at(&handle, 10, &mut buf).expect("range");
        assert_eq!(&buf[..n], b"abcdef");

        let reqs = recorded.lock().expect("lock");
        assert!(reqs.iter().all(|r| r.method != "HEAD"));
        drop(reqs);
        drop(srv_rt);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_webdav_write_back_copy_put_errors_and_etag_truncation() {
        let srv_rt = PluginTokioRuntime::new("dav-mock-wb", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_webdav(&srv_rt, |req| {
            if req.method == "COPY" {
                assert_eq!(req.header("overwrite"), Some("F"));
                if req.target.ends_with("/exists.txt") {
                    return MockResp::text(412, "backup already exists");
                }
                return MockResp::text(201, "");
            }
            if req.method == "PUT" {
                if req.target.ends_with("/locked423.txt") {
                    return MockResp::text(423, "resource locked");
                }
                if req.target.ends_with("/forbidden403.txt") {
                    return MockResp::text(403, "forbidden");
                }
                if req.target.ends_with("/method405.txt") {
                    return MockResp::text(405, "method not allowed");
                }
                if req.target.ends_with("/fail501.txt") {
                    return MockResp::text(501, "not implemented");
                }
                if req.target.ends_with("/mismatch412.txt") {
                    return MockResp::text(412, "etag mismatch");
                }
                if req.target.ends_with("/huge-etag.txt") {
                    let huge = "ж".repeat(2500); // 5000 UTF-8 bytes
                    return MockResp::text(200, "").with_header("ETag", huge);
                }
                if req.header("if-match") != Some("\"orig\"") {
                    return MockResp::text(412, "missing if-match");
                }
                return MockResp::text(204, "").with_header("ETag", "\"new-dav-etag\"");
            }
            MockResp::text(404, "")
        });

        let plugin = make_plugin(&serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav"),
            "username": "u",
            "password": "secret"
        }));

        let payload = b"masked-webdav";
        let sha = Sha256::digest(payload).into();
        let req_base = ConnectorWriteRequest {
            opaque_key: "docs/a.txt",
            total_bytes: payload.len() as u64,
            expected_size_bytes: None,
            expected_mtime_ns: None,
            expected_etag: Some("\"orig\""),
            content_sha256: Some(sha),
            content_type: Some("text/plain"),
            create_backup_copy: true,
            backup_ext: Some(".bak"),
        };

        // 1. backup_uri too small -> BUFFER_TOO_SMALL strictly BEFORE COPY/PUT!
        let mut tiny = [std::mem::MaybeUninit::uninit(); 4];
        let mut tiny_slice = MutableSlice::new(&mut tiny);
        let err = plugin
            .write_object_with_reader(&req_base, &mut slice_reader(payload), &mut tiny_slice)
            .expect_err("must fail BUFFER_TOO_SMALL");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_BUFFER_TOO_SMALL
        );
        assert_eq!(recorded.lock().expect("lock").len(), 0);

        // 2. Success COPY Overwrite: F + PUT If-Match
        let mut bbuf = [std::mem::MaybeUninit::uninit(); 256];
        let mut bslice = MutableSlice::new(&mut bbuf);
        let res = plugin
            .write_object_with_reader(&req_base, &mut slice_reader(payload), &mut bslice)
            .expect("write ok");
        assert_eq!(res.new_etag.as_deref(), Some("\"new-dav-etag\""));
        assert_eq!(res.new_size_bytes, payload.len() as u64);
        // Verify PUT body was transmitted intact.
        {
            let recorded_reqs = recorded.lock().expect("lock");
            let put_req = recorded_reqs
                .iter()
                .find(|r| r.method == "PUT" && r.target.ends_with("/docs/a.txt"))
                .expect("put req recorded");
            assert_eq!(put_req.body, payload);
        }

        // 2b. Oversized payload rejected with RESOURCE_LIMIT
        let req_over = ConnectorWriteRequest {
            total_bytes: MAX_WRITE_PAYLOAD_BYTES + 1,
            create_backup_copy: false,
            ..req_base
        };
        assert_eq!(
            plugin
                .write_object_with_reader(&req_over, &mut slice_reader(payload), &mut bslice)
                .expect_err("oversized payload")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_RESOURCE_LIMIT
        );

        // 3. COPY 412 -> already_exists
        let req_exists = ConnectorWriteRequest {
            opaque_key: "exists.txt",
            ..req_base
        };
        let mut bbuf2 = [std::mem::MaybeUninit::uninit(); 256];
        let mut bslice2 = MutableSlice::new(&mut bbuf2);
        assert_eq!(
            plugin
                .write_object_with_reader(&req_exists, &mut slice_reader(payload), &mut bslice2)
                .expect_err("412 copy")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_ALREADY_EXISTS
        );

        // 4. PUT status mappings: 412, 423, 403, 405, 501 (fail-closed)
        for (key, expected_code) in [
            (
                "mismatch412.txt",
                ads_plugin_sdk::error::ADS_ERR_PRECONDITION_FAILED,
            ),
            ("locked423.txt", ads_plugin_sdk::error::ADS_ERR_LOCKED),
            (
                "forbidden403.txt",
                ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED,
            ),
            (
                "method405.txt",
                ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED,
            ),
            ("fail501.txt", ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED),
        ] {
            let r = ConnectorWriteRequest {
                opaque_key: key,
                create_backup_copy: false,
                ..req_base
            };
            let err = plugin
                .write_object_with_reader(&r, &mut slice_reader(payload), &mut bslice2)
                .expect_err("expected error");
            assert_eq!(err.status(), expected_code, "wrong status for {key}");
        }

        // 5. Huge UTF-8 ETag > 4 KiB -> Ok (no BUFFER_TOO_SMALL after mutation);
        // the SDK C-ABI trampoline handles UTF-8 boundary truncation + new_etag_truncated = 1.
        let req_huge = ConnectorWriteRequest {
            opaque_key: "huge-etag.txt",
            create_backup_copy: false,
            ..req_base
        };
        let huge_res = plugin
            .write_object_with_reader(&req_huge, &mut slice_reader(payload), &mut bslice2)
            .expect("huge etag must succeed");
        let raw_etag = huge_res.new_etag.expect("etag");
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

        let srv_rt = PluginTokioRuntime::new("dav-cabi-wb", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_webdav(&srv_rt, |req| {
            if req.method == "PUT" {
                // 6000 bytes of 3-byte UTF-8 char '€' -> 4096 falls mid-character!
                let huge = "€".repeat(2000);
                return MockResp::text(200, "").with_header("ETag", huge);
            }
            MockResp::text(404, "")
        });

        let cfg_bytes = serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav"),
            "username": "u",
            "password": "secret"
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

            let payload = b"c-abi-webdav";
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
                format!("webdav://127.0.0.1:{port}/dav/docs/cabi.txt.bak").len()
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
    fn mock_webdav_enforces_root_path_containment() {
        let srv_rt = PluginTokioRuntime::new("dav-mock-root", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_webdav(&srv_rt, |req| {
            if req.method == "PROPFIND" && req.target == "/dav/allowed/" {
                return MockResp::text(
                    207,
                    r#"<D:multistatus xmlns:D="DAV:">
                      <D:response><D:href>/dav/allowed/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/allowed/ok.txt</D:href><D:propstat><D:prop><D:getcontentlength>4</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/other/secret.txt</D:href><D:propstat><D:prop><D:getcontentlength>4</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/other_dir/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                    </D:multistatus>"#,
                );
            }
            MockResp::text(404, "unexpected path")
        });

        let plugin = make_plugin(&serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav"),
            "root_path": "allowed"
        }));

        let mut sink = PathSink::default();
        plugin
            .discover_objects_with_sink(0, None, None, &mut sink)
            .expect("discover");
        assert_eq!(sink.paths, vec!["allowed/ok.txt"]);
        // Verify /dav/other_dir/ was NEVER probed!
        let reqs = recorded.lock().expect("lock");
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].target, "/dav/allowed/");
        drop(reqs);
        drop(srv_rt);
    }

    #[test]
    fn mock_webdav_reports_supports_random_access_from_server_response() {
        let srv_rt = PluginTokioRuntime::new("dav-mock-ra", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, _recorded) = spawn_mock_webdav(&srv_rt, |req| match req.target.as_str() {
            "/dav/no-range.bin" => MockResp::text(200, "0123456789"),
            "/dav/partial.bin" => {
                MockResp::text(206, "0").with_header("Content-Range", "bytes 0-0/10")
            }
            "/dav/accept-ranges.bin" => {
                MockResp::text(200, "0123456789").with_header("Accept-Ranges", "bytes")
            }
            "/dav/empty.bin" => MockResp::text(416, "").with_header("Content-Range", "bytes */0"),
            _ => MockResp::text(404, ""),
        });

        let plugin = make_plugin(&serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav")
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
    fn mock_webdav_list_children_same_origin_pagination_filter_and_validation() {
        let srv_rt = PluginTokioRuntime::new("dav-mock-lc", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, _recorded) = spawn_mock_webdav(&srv_rt, |req| {
            assert_eq!(req.method, "PROPFIND");
            assert_eq!(req.header("depth"), Some("1"));
            match req.target.as_str() {
                "/dav/corp/hr/" => MockResp::text(
                    207,
                    r#"<D:multistatus xmlns:D="DAV:">
                      <D:response><D:href>/dav/corp/hr/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/corp/hr/2026/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/corp/hr/2026/deep.txt</D:href><D:propstat><D:prop><D:getcontentlength>5</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/corp/hr/alpha.txt</D:href><D:propstat><D:prop><D:getcontentlength>10</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/corp/hr/beta.txt</D:href><D:propstat><D:prop><D:getcontentlength>20</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>http://evil.host/dav/corp/hr/stolen.txt</D:href><D:propstat><D:prop><D:getcontentlength>99</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                    </D:multistatus>"#,
                ),
                "/dav/corp/hr/2026/" => MockResp::text(
                    207,
                    r#"<D:multistatus xmlns:D="DAV:">
                      <D:response><D:href>/dav/corp/hr/2026/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/corp/hr/2026/deep.txt</D:href><D:propstat><D:prop><D:getcontentlength>5</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                    </D:multistatus>"#,
                ),
                _ => MockResp::text(404, "not found"),
            }
        });

        let plugin = make_plugin(&serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav"),
            "root_path": "corp/hr"
        }));

        // Page 1 (page_size = 2): excludes self, deep grandchild, and cross-origin href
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
        assert_eq!(p1.entries.len(), 2);
        assert_eq!(p1.entries[0].opaque_key, "corp/hr/2026");
        assert_eq!(p1.entries[0].kind, ConnectorChildKind::Dir);
        assert_eq!(p1.entries[0].display_name, "2026");
        assert_eq!(p1.entries[1].opaque_key, "corp/hr/alpha.txt");
        assert_eq!(p1.entries[1].kind, ConnectorChildKind::File);
        assert_eq!(p1.entries[1].size_bytes, Some(10));

        // Page 2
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
        assert_eq!(p2.entries[0].opaque_key, "corp/hr/beta.txt");

        // Subdirectory via parent_key
        let sub = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("corp/hr/2026"),
                    prefix_filter: None,
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect("sub");
        assert_eq!(sub.entries.len(), 1);
        assert_eq!(sub.entries[0].opaque_key, "corp/hr/2026/deep.txt");

        // prefix_filter
        let filtered = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: Some("alp"),
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect("filtered");
        assert_eq!(filtered.entries.len(), 1);
        assert_eq!(filtered.entries[0].display_name, "alpha.txt");

        // Cursor bound to different parent_key -> CURSOR_INVALID
        assert_eq!(
            plugin
                .list_children_with_cancel(
                    &ConnectorListRequest {
                        parent_key: Some("corp/hr/2026"),
                        prefix_filter: None,
                        cursor: p1.next_cursor.as_deref(),
                        page_size: 2,
                    },
                    || false,
                )
                .expect_err("cursor mismatch")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID
        );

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

        drop(srv_rt);
    }

    #[test]
    fn mock_webdav_rejects_ssrf_traversal_and_escape_before_network() {
        let srv_rt = PluginTokioRuntime::new("dav-mock-sec", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_webdav(&srv_rt, |_req| {
            MockResp::text(500, "network must not be called")
        });

        let plugin = make_plugin(&serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav"),
            "root_path": "corp/hr"
        }));

        for bad in [
            "https://evil.host/x",
            "http://169.254.169.254/latest",
            "../finance",
            "%2e%2e/x",
            "corp/hr2",
            "corp/hr2/secret.txt",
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
            let mut sink = PathSink::default();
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
    fn mock_webdav_discover_v2_selected_roots_prunes_unselected_branches() {
        let srv_rt = PluginTokioRuntime::new("dav-mock-roots", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_webdav(&srv_rt, |req| {
            assert_eq!(req.method, "PROPFIND");
            match (req.header("depth"), req.target.as_str()) {
                (Some("0"), "/dav/hr" | "/dav/hr/") => MockResp::text(
                    207,
                    r#"<D:multistatus xmlns:D="DAV:">
                      <D:response><D:href>/dav/hr/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                    </D:multistatus>"#,
                ),
                (Some("1"), "/dav/hr/") => MockResp::text(
                    207,
                    r#"<D:multistatus xmlns:D="DAV:">
                      <D:response><D:href>/dav/hr/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/hr/doc.txt</D:href><D:propstat><D:prop><D:getcontentlength>12</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                    </D:multistatus>"#,
                ),
                (Some("0"), "/dav/finance/single.txt") => MockResp::text(
                    207,
                    r#"<D:multistatus xmlns:D="DAV:">
                      <D:response><D:href>/dav/finance/single.txt</D:href><D:propstat><D:prop><D:getcontentlength>8</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                    </D:multistatus>"#,
                ),
                _ => MockResp::text(404, "unexpected PROPFIND"),
            }
        });

        let plugin = make_plugin(&serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav")
        }));

        let mut sink = PathSink::default();
        let roots = vec![
            String::from("hr"),
            String::from("hr/sub"),
            String::from("finance/single.txt"),
        ];
        plugin
            .discover_objects_with_roots_sink(0, None, None, &roots, &mut sink)
            .expect("discover selected_roots");

        let mut paths = sink.paths;
        paths.sort();
        assert_eq!(paths, vec!["finance/single.txt", "hr/doc.txt"]);

        let reqs = recorded.lock().expect("lock");
        // Unselected root "/" and unselected branch "/dav/finance/" must NEVER be probed via PROPFIND.
        assert!(
            !reqs
                .iter()
                .any(|r| r.target == "/dav/" || r.target == "/dav/finance/")
        );
        assert!(!reqs.iter().any(|r| r.target.contains("/hr/sub")));
        drop(reqs);
        drop(srv_rt);
    }

    #[test]
    fn mock_webdav_blocks_out_of_root_href_handles_301_trailing_slash_and_collapses_dots() {
        let srv_rt = PluginTokioRuntime::new("dav-mock-f2", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_webdav(&srv_rt, |req| {
            assert_eq!(req.method, "PROPFIND");
            match (req.header("depth"), req.target.as_str()) {
                // Simulate server returning 301 when collection is probed without trailing `/`.
                (Some("0"), "/dav/hr") => {
                    MockResp::text(301, "Moved Permanently").with_header("Location", "/dav/hr/")
                }
                (Some("0"), "/dav/hr/") => MockResp::text(
                    207,
                    r#"<D:multistatus xmlns:D="DAV:">
                      <D:response><D:href>/dav/hr/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                    </D:multistatus>"#,
                ),
                // Depth: 1 maliciously includes out-of-root sibling `/dav/finance/secret.txt` and `/dav/hr2/`.
                (Some("1"), "/dav/hr/") => MockResp::text(
                    207,
                    r#"<D:multistatus xmlns:D="DAV:">
                      <D:response><D:href>/dav/hr/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/hr/ok.txt</D:href><D:propstat><D:prop><D:getcontentlength>10</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/finance/secret.txt</D:href><D:propstat><D:prop><D:getcontentlength>99</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/hr2/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                    </D:multistatus>"#,
                ),
                _ => MockResp::text(404, "unexpected PROPFIND"),
            }
        });

        let plugin = make_plugin(&serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav")
        }));

        // 1. list_children collapses `.` segments in parent_key
        let page = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("./hr"),
                    prefix_filter: None,
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect("list_children with dot segment");
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].opaque_key, "hr/ok.txt");

        // 2. discover_v2 recovers from 301 trailing-slash on Depth:0, collapses `.`, and
        //    strictly drops out-of-root hrefs `/dav/finance/secret.txt` and `/dav/hr2/`.
        recorded.lock().expect("lock").clear();
        let mut sink = PathSink::default();
        plugin
            .discover_objects_with_roots_sink(
                0,
                None,
                None,
                &[String::from("hr"), String::from("./hr")],
                &mut sink,
            )
            .expect("discover");
        assert_eq!(sink.paths, vec!["hr/ok.txt"]);
        let reqs = recorded.lock().expect("lock");
        assert!(!reqs.iter().any(|r| r.target.contains("hr2")));
        assert!(!reqs.iter().any(|r| r.target.contains("finance")));
        // 301 on /dav/hr -> fallback 207 on /dav/hr/ -> Depth:1 on /dav/hr/ (3 requests total, no duplicate for `./hr`)
        assert_eq!(reqs.len(), 3);
        drop(reqs);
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
    fn mock_webdav_list_children_rejects_file_parent_key_and_invalid_cursor_before_network() {
        let srv_rt =
            PluginTokioRuntime::new("dav-mock-f6-f12", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_webdav(&srv_rt, |req| {
            assert_eq!(req.method, "PROPFIND");
            match req.target.as_str() {
                "/dav/corp/hr/doc.txt/" | "/dav/corp/hr/doc.txt" => MockResp::text(
                    207,
                    r#"<D:multistatus xmlns:D="DAV:">
                      <D:response>
                        <D:href>/dav/corp/hr/doc.txt</D:href>
                        <D:propstat>
                          <D:prop><D:getcontentlength>42</D:getcontentlength></D:prop>
                          <D:status>HTTP/1.1 200 OK</D:status>
                        </D:propstat>
                      </D:response>
                    </D:multistatus>"#,
                ),
                "/dav/corp/hr/" => MockResp::text(
                    207,
                    r#"<D:multistatus xmlns:D="DAV:">
                      <D:response><D:href>/dav/corp/hr/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/corp/hr/a.txt</D:href><D:propstat><D:prop><D:getcontentlength>1</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                      <D:response><D:href>/dav/corp/hr/b.txt</D:href><D:propstat><D:prop><D:getcontentlength>2</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                    </D:multistatus>"#,
                ),
                _ => MockResp::text(404, "unexpected"),
            }
        });

        let plugin = make_plugin(&serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav"),
            "root_path": "corp/hr"
        }));

        // 1. File parent_key -> ADS_ERR_INVALID_ARGUMENT
        let file_err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("corp/hr/doc.txt"),
                    prefix_filter: None,
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect_err("file parent_key must be rejected");
        assert_eq!(
            file_err.status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );

        // Fetch a valid cursor for parent_key = None
        let p1 = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: None,
                    page_size: 1,
                },
                || false,
            )
            .expect("page 1");
        let valid_cursor = p1.next_cursor.expect("cursor");

        // Clear recorded requests to verify 0 network calls on invalid/mismatched cursors
        recorded.lock().expect("lock").clear();

        // 2. Corrupted cursor -> ADS_ERR_CURSOR_INVALID with 0 HTTP requests
        let bad_cursor_err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: Some("not-a-valid-cursor!!!"),
                    page_size: 10,
                },
                || false,
            )
            .expect_err("corrupted cursor must fail");
        assert_eq!(
            bad_cursor_err.status(),
            ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID
        );

        // 3. Mismatched parent_key cursor -> ADS_ERR_CURSOR_INVALID with 0 HTTP requests
        let foreign_cursor_err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("corp/hr/sub"),
                    prefix_filter: None,
                    cursor: Some(&valid_cursor),
                    page_size: 10,
                },
                || false,
            )
            .expect_err("mismatched parent_key cursor must fail");
        assert_eq!(
            foreign_cursor_err.status(),
            ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID
        );

        assert!(
            recorded.lock().expect("lock").is_empty(),
            "0 HTTP requests must be made for invalid or mismatched cursors"
        );
        drop(srv_rt);
    }

    #[test]
    fn direct_access_rejects_keys_outside_configured_root_path() {
        let plugin = make_plugin(&serde_json::json!({
            "base_url": "http://127.0.0.1:9/dav",
            "root_path": "corp/hr"
        }));

        assert_eq!(
            plugin
                .open_object("corp/hr2/secret.txt", ConnectorOpenMode::Read)
                .expect_err("open outside root_path must be rejected")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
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
                .write_object_with_reader(&req_out, &mut slice_reader(payload), &mut bslice)
                .expect_err("write outside root_path must be rejected")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
    }

    #[test]
    fn write_object_rejects_bad_backup_ext_and_backup_path_escape_before_network() {
        let srv_rt =
            PluginTokioRuntime::new("dav-mock-backup-guard", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_webdav(&srv_rt, |_req| {
            MockResp::text(500, "unexpected network call")
        });

        let plugin = make_plugin(&serde_json::json!({
            "base_url": format!("http://127.0.0.1:{port}/dav"),
            "root_path": "corp/hr"
        }));

        let payload = b"blocked";
        let mut bbuf = [std::mem::MaybeUninit::uninit(); 128];
        let mut bslice = MutableSlice::new(&mut bbuf);

        // 1. backup_ext containing '/', '\\', or ':' -> INVALID_ARGUMENT with 0 HTTP requests
        for bad_ext in ["/evil.bak", "\\evil.bak", ":evil.bak", "/../escape.bak"] {
            let req = ConnectorWriteRequest {
                opaque_key: "corp/hr/doc.txt",
                total_bytes: payload.len() as u64,
                expected_size_bytes: None,
                expected_mtime_ns: None,
                expected_etag: None,
                content_sha256: None,
                content_type: None,
                create_backup_copy: true,
                backup_ext: Some(bad_ext),
            };
            let err = plugin
                .write_object_with_reader(&req, &mut slice_reader(payload), &mut bslice)
                .expect_err("bad backup_ext must be rejected");
            assert_eq!(
                err.status(),
                ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT,
                "expected InvalidArgument for backup_ext={bad_ext:?}"
            );
        }

        // 2. backup_rel escaping root_path (root_path = "corp/hr", opaque_key = "corp/hr",
        //    backup_ext = ".ads.bak" -> "corp/hr.ads.bak") -> PERMISSION_DENIED with 0 HTTP requests
        let req_escape = ConnectorWriteRequest {
            opaque_key: "corp/hr",
            total_bytes: payload.len() as u64,
            expected_size_bytes: None,
            expected_mtime_ns: None,
            expected_etag: None,
            content_sha256: None,
            content_type: None,
            create_backup_copy: true,
            backup_ext: Some(".ads.bak"),
        };
        let err = plugin
            .write_object_with_reader(&req_escape, &mut slice_reader(payload), &mut bslice)
            .expect_err("backup_rel outside root_path must be rejected");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );

        assert!(
            recorded.lock().expect("lock").is_empty(),
            "0 HTTP requests must be made for rejected backup_ext or backup_rel"
        );
        drop(srv_rt);
    }

    #[test]
    #[ignore = "requires live WebDAV instance (run with ADS_CONN_IT=1 in Task 2.4)"]
    fn integration_live_webdav_smoke() {
        if std::env::var("ADS_CONN_IT").as_deref() != Ok("1") {
            return;
        }
        let cfg_json = std::env::var("ADS_WEBDAV_TEST_CONFIG")
            .expect("ADS_WEBDAV_TEST_CONFIG must be set when ADS_CONN_IT=1");
        let cfg = WebDavConfig::from_json(cfg_json.as_bytes()).expect("valid WebDAV test config");
        let client = WebDavClient::new(&cfg).expect("client");
        let rt = PluginTokioRuntime::new("webdav-it", DEFAULT_WORKER_THREADS).expect("rt");
        let url = cfg.build_resource_url(&cfg.root_path, true).expect("url");
        let _entries = rt
            .block_on(client.propfind(&url, "0", || false))
            .expect("propfind");
    }
}
