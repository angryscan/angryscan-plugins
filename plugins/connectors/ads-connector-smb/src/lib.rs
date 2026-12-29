//! Pure-Rust SMB2/SMB3 file/object connector plugin (`ADS_ABI_V1` v1.5).

pub mod client;
pub mod config;
pub mod ntstatus;

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_connector_common::filter::compile_glob_filter;
use ads_connector_common::hierarchy::{
    paginate_entries_with_cancel, subsume_normalized_path_roots, subsume_scoped_path_roots,
    validate_keyset_cursor, validate_list_request, validate_scoped_path_key,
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
use sha2::{Digest, Sha256};

use crate::client::{
    OpenedSmbMeta, RealSmbBackend, SmbBackend, SmbEntryStat, SmbOpenFile, format_smb_etag,
};
use crate::config::{SmbConfig, normalize_share_rel_path};

/// Maximum buffered write payload size (256 MiB) to prevent unbounded memory growth.
pub const MAX_WRITE_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// Default backup file suffix when `backup_ext` is omitted.
const DEFAULT_BACKUP_EXT: &str = ".bak";
/// Maximum total directories visited in a single discovery run (cycle/bomb defense).
const MAX_VISITED_DIRS: usize = 10_000;
/// Maximum directory recursion depth.
const MAX_DISCOVER_DEPTH: usize = 64;
/// Chunk size for reading `ConnectorWriteReader`.
const WRITE_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Native pure-Rust SMB2/SMB3 file/object connector plugin.
pub struct SmbConnector {
    config: SmbConfig,
    backend: Arc<dyn SmbBackend>,
    runtime: Arc<PluginTokioRuntime>,
}

impl Drop for SmbConnector {
    fn drop(&mut self) {
        // Evict cached SMB client inside `self.runtime` BEFORE `PluginTokioRuntime::drop`
        // runs `shutdown_timeout(5s)` so all spawned SMB close tasks drain before `dlclose`.
        self.backend.shutdown();
    }
}

impl fmt::Debug for SmbConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmbConnector")
            .field("config", &self.config)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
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

/// Active SMB object handle supporting atomic metadata, sequential reads, and concurrent `read_bytes_at`.
pub struct SmbObjectHandle {
    rel_path: String,
    meta: OpenedSmbMeta,
    file: Arc<dyn SmbOpenFile>,
    cursor: AtomicU64,
    cancel: ConnectorCancelToken,
}

impl fmt::Debug for SmbObjectHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmbObjectHandle")
            .field("rel_path", &self.rel_path)
            .field("meta", &self.meta)
            .finish_non_exhaustive()
    }
}

impl NativePlugin for SmbConnector {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = SmbConfig::from_json(cfg_json)?;
        let runtime = Arc::new(PluginTokioRuntime::new("smb", DEFAULT_WORKER_THREADS)?);
        let backend: Arc<dyn SmbBackend> =
            Arc::new(RealSmbBackend::new(config.clone(), Arc::clone(&runtime)));
        Ok(Self {
            config,
            backend,
            runtime,
        })
    }
}

impl ConnectorPlugin for SmbConnector {
    type ObjectHandle = SmbObjectHandle;

    fn capabilities(&self) -> ConnectorCapabilities {
        ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_BYTE_READ
                | ADS_CONNECTOR_CAP_RANDOM_ACCESS
                | ADS_CONNECTOR_CAP_WRITE_BACK
                | ADS_CONNECTOR_CAP_TEST_CONNECTION
                | ADS_CONNECTOR_CAP_LIST_CHILDREN
                | ADS_CONNECTOR_CAP_MULTI_ROOT,
            max_concurrent_opens: 8,
            uri_schemes: vec![String::from("smb")],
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
        self.open_smb_handle(opaque_key, &opts)
    }

    fn open_object_v2(
        &self,
        _host: &HostContext<'_>,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<Self::ObjectHandle> {
        self.open_smb_handle(opaque_key, opts)
    }

    fn get_object_meta(&self, handle: &Self::ObjectHandle) -> SdkResult<ConnectorObjectMeta> {
        Ok(ConnectorObjectMeta {
            total_len: handle.meta.total_len,
            mtime_ns: handle.meta.mtime_ns,
            supports_random_access: true,
            etag_or_inode: handle.meta.etag_or_inode.clone(),
            content_type: None,
        })
    }

    fn read_bytes(&self, handle: &mut Self::ObjectHandle, out_buf: &mut [u8]) -> SdkResult<usize> {
        if out_buf.is_empty() {
            return Ok(0);
        }
        let offset = handle.cursor.load(Ordering::SeqCst);
        let n = self.read_bytes_at(handle, offset, out_buf)?;
        handle
            .cursor
            .fetch_add(u64::try_from(n).unwrap_or(0), Ordering::SeqCst);
        Ok(n)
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
            return Err(SdkError::cancelled("SMB read cancelled"));
        }
        if let Some(total) = handle.meta.total_len
            && offset >= total
        {
            return Ok(0);
        }
        let file = Arc::clone(&handle.file);
        let cancel = handle.cancel.clone();
        let max_len = out_buf.len();
        let bytes = self
            .runtime
            .block_on_cancellable(async move { file.read_at(offset, max_len).await }, || {
                cancel.is_cancelled()
            })?;
        let n = bytes.len().min(out_buf.len());
        out_buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn next_row_batch(
        &self,
        _handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<Vec<OwnedRecordRow>>> {
        Err(SdkError::unsupported(
            "SMB file_object connector does not support tabular record streams",
        ))
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        _segments_json: &[u8],
        _out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        Err(SdkError::unsupported(
            "SMB file_object connector uses byte reads rather than DB locator slices",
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

impl SmbConnector {
    fn test_connection_detail<C: Fn() -> bool>(&self, is_cancelled: C) -> SdkResult<String> {
        let backend = Arc::clone(&self.backend);
        self.runtime
            .block_on_cancellable(async move { backend.test_connection().await }, is_cancelled)?;
        Ok(format!(
            "connected (SMB): {}",
            self.config.format_object_uri(&self.config.base_path)
        ))
    }

    /// Stats `target_rel` and every intermediate ancestor strictly below `self.config.base_path`.
    ///
    /// Per MS-SMB2/NTFS semantics, `FILE_OPEN_REPARSE_POINT` only inhibits reparse traversal on
    /// the final path component; checking each intermediate ancestor prevents escaping `base_path`
    /// through an intermediate symlink, junction, or DFS link.
    fn stat_entry_no_reparse_ancestors<C: Fn() -> bool>(
        &self,
        target_rel: &str,
        is_cancelled: &C,
    ) -> SdkResult<SmbEntryStat> {
        let base_segments = if self.config.base_path.is_empty() {
            0
        } else {
            self.config.base_path.split('/').count()
        };
        let parts: Vec<&str> = target_rel.split('/').collect();
        for len in (base_segments + 1)..parts.len() {
            if is_cancelled() {
                return Err(SdkError::cancelled("SMB stat_entry cancelled"));
            }
            let ancestor = parts[..len].join("/");
            let backend = Arc::clone(&self.backend);
            let ancestor_stat = self.runtime.block_on_cancellable(
                async move { backend.stat_entry(&ancestor).await },
                is_cancelled,
            )?;
            if ancestor_stat.is_reparse_point {
                return Ok(SmbEntryStat {
                    is_reparse_point: true,
                    ..ancestor_stat
                });
            }
            if !ancestor_stat.is_dir {
                return Err(SdkError::invalid_argument(
                    "SMB ancestor path segment is not a directory",
                ));
            }
        }
        let backend = Arc::clone(&self.backend);
        let target = target_rel.to_owned();
        self.runtime.block_on_cancellable(
            async move { backend.stat_entry(&target).await },
            is_cancelled,
        )
    }

    fn emit_smb_object<S: DiscoverSink>(
        &self,
        rel_path: &str,
        size_bytes: u64,
        mtime_ns: Option<i64>,
        etag: &str,
        sink: &mut S,
    ) -> SdkResult<()> {
        let uri = self.config.format_object_uri(rel_path);
        let file_name = extract_file_name(rel_path);
        let extension = file_name.and_then(extract_extension);
        sink.emit_object(&DiscoveredObject {
            uri: &uri,
            source_id: rel_path,
            total_bytes: size_bytes,
            mtime_ns,
            file_name,
            extension: extension.as_deref(),
            mime_hint: None,
            opaque_key: rel_path,
            etag_or_inode: Some(etag),
            content_sha256: None,
        })
    }

    fn list_children_with_cancel<C: Fn() -> bool>(
        &self,
        req: &ConnectorListRequest<'_>,
        is_cancelled: C,
    ) -> SdkResult<ConnectorListPage> {
        if is_cancelled() {
            return Err(SdkError::cancelled("SMB list_children cancelled"));
        }
        let validated = validate_list_request(req)?;
        let base_opt =
            (!self.config.base_path.is_empty()).then_some(self.config.base_path.as_str());

        let target_dir = match validated.parent_key {
            Some(pk) => {
                let norm = validate_scoped_path_key(base_opt, pk, true, "parent_key")?;
                let collapsed = if norm.is_empty() {
                    String::new()
                } else {
                    normalize_share_rel_path(&norm)?
                };
                if !collapsed.is_empty() && !self.config.is_within_base_path(&collapsed) {
                    return Err(SdkError::invalid_argument(
                        "parent_key escapes configured base_path",
                    ));
                }
                if collapsed.is_empty() {
                    self.config.base_path.clone()
                } else {
                    collapsed
                }
            }
            None => self.config.base_path.clone(),
        };

        // Pre-validate keyset cursor strictly before any SMB backend call.
        let _ = validate_keyset_cursor(&validated)?;

        // Guard against symlink / junction / DFS escape (including intermediate ancestors)
        // when parent_key is explicitly supplied.
        if validated.parent_key.is_some() && !target_dir.is_empty() {
            let stat = self.stat_entry_no_reparse_ancestors(&target_dir, &is_cancelled)?;
            if stat.is_reparse_point {
                return Err(SdkError::permission_denied(
                    "SMB parent_key traverses or points to a reparse point (symlink/junction/DFS)",
                ));
            }
            if !stat.is_dir {
                return Err(SdkError::invalid_argument(
                    "SMB parent_key is not a directory",
                ));
            }
        }

        let backend = Arc::clone(&self.backend);
        let dir_for_async = target_dir.clone();
        let raw_entries = self.runtime.block_on_cancellable(
            async move { backend.list_dir(&dir_for_async).await },
            &is_cancelled,
        )?;

        let mut children = Vec::with_capacity(raw_entries.len());
        for entry in raw_entries {
            if is_cancelled() {
                return Err(SdkError::cancelled("SMB list_children cancelled"));
            }
            if entry.is_reparse_point {
                continue;
            }
            let joined_raw = if target_dir.is_empty() {
                entry.name.clone()
            } else {
                format!("{target_dir}/{}", entry.name)
            };
            let Ok(child_rel) = normalize_share_rel_path(&joined_raw) else {
                continue;
            };
            if child_rel.is_empty()
                || child_rel.to_lowercase() == target_dir.to_lowercase()
                || !self.config.is_within_base_path(&child_rel)
            {
                continue;
            }
            if entry.is_dir {
                children.push(ConnectorChildEntry {
                    kind: ConnectorChildKind::Dir,
                    has_children_hint: ConnectorHasChildrenHint::Unknown,
                    item_count_hint: None,
                    size_bytes: None,
                    opaque_key: child_rel,
                    display_name: entry.name,
                });
            } else {
                children.push(ConnectorChildEntry {
                    kind: ConnectorChildKind::File,
                    has_children_hint: ConnectorHasChildrenHint::False,
                    item_count_hint: None,
                    size_bytes: Some(entry.size_bytes),
                    opaque_key: child_rel,
                    display_name: entry.name,
                });
            }
        }

        paginate_entries_with_cancel(children, req, is_cancelled, true)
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
        let mut visited_dir_ids: HashSet<u64> = HashSet::new();
        let mut seen_files: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();

        if selected_roots.is_empty() {
            let start_dir = self.config.base_path.clone();
            visited_dirs.insert(start_dir.to_lowercase());
            queue.push_back((start_dir, 0));
        } else {
            let base_opt =
                (!self.config.base_path.is_empty()).then_some(self.config.base_path.as_str());
            let subsumed = subsume_scoped_path_roots(base_opt, selected_roots, true)?;
            let mut collapsed: Vec<String> = Vec::with_capacity(subsumed.len());
            for root in subsumed {
                let norm = if root.is_empty() {
                    String::new()
                } else {
                    normalize_share_rel_path(&root)?
                };
                if !norm.is_empty() && !self.config.is_within_base_path(&norm) {
                    return Err(SdkError::invalid_argument(
                        "selected_roots escapes configured base_path",
                    ));
                }
                collapsed.push(norm);
            }
            let effective_roots = subsume_normalized_path_roots(collapsed, true);

            for root in effective_roots {
                if sink.is_cancelled() {
                    return Err(SdkError::cancelled("SMB discovery cancelled"));
                }
                if root.is_empty() {
                    let start_dir = self.config.base_path.clone();
                    if visited_dirs.insert(start_dir.to_lowercase()) {
                        queue.push_back((start_dir, 0));
                    }
                    continue;
                }

                let stat = self.stat_entry_no_reparse_ancestors(&root, &|| sink.is_cancelled())?;
                if stat.is_reparse_point {
                    continue;
                }
                if stat.is_dir {
                    let id_ok = stat.file_id == 0 || visited_dir_ids.insert(stat.file_id);
                    if visited_dirs.len() < MAX_VISITED_DIRS
                        && id_ok
                        && visited_dirs.insert(root.to_lowercase())
                    {
                        queue.push_back((root, 0));
                    }
                } else {
                    if !seen_files.insert(root.to_lowercase()) {
                        continue;
                    }
                    if max_size > 0 && stat.size_bytes > max_size {
                        continue;
                    }
                    if !filter.is_allowed(&root) {
                        continue;
                    }
                    let etag = stat.etag_or_inode.unwrap_or_else(|| {
                        format_smb_etag(
                            (stat.file_id != 0).then_some(stat.file_id),
                            stat.size_bytes,
                            stat.mtime_ns,
                        )
                    });
                    self.emit_smb_object(&root, stat.size_bytes, stat.mtime_ns, &etag, sink)?;
                }
            }
        }

        while let Some((dir_rel, depth)) = queue.pop_front() {
            if sink.is_cancelled() {
                return Err(SdkError::cancelled("SMB discovery cancelled"));
            }
            let backend = Arc::clone(&self.backend);
            let dir_for_async = dir_rel.clone();
            let entries = self.runtime.block_on_cancellable(
                async move { backend.list_dir(&dir_for_async).await },
                || sink.is_cancelled(),
            )?;

            for entry in entries {
                if sink.is_cancelled() {
                    return Err(SdkError::cancelled("SMB discovery cancelled"));
                }
                // Strictly skip symlinks / junctions / reparse points!
                if entry.is_reparse_point {
                    continue;
                }
                let joined_raw = if dir_rel.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{dir_rel}/{}", entry.name)
                };
                let Ok(child_rel) = normalize_share_rel_path(&joined_raw) else {
                    continue;
                };
                if child_rel.is_empty() || !self.config.is_within_base_path(&child_rel) {
                    continue;
                }

                if entry.is_dir {
                    let id_ok = entry.file_id == 0 || visited_dir_ids.insert(entry.file_id);
                    if depth < MAX_DISCOVER_DEPTH
                        && visited_dirs.len() < MAX_VISITED_DIRS
                        && id_ok
                        && visited_dirs.insert(child_rel.to_lowercase())
                    {
                        queue.push_back((child_rel, depth + 1));
                    }
                    continue;
                }

                if !seen_files.insert(child_rel.to_lowercase()) {
                    continue;
                }
                if max_size > 0 && entry.size_bytes > max_size {
                    continue;
                }
                if !filter.is_allowed(&child_rel) {
                    continue;
                }

                let etag = format_smb_etag(
                    (entry.file_id != 0).then_some(entry.file_id),
                    entry.size_bytes,
                    entry.mtime_ns,
                );
                self.emit_smb_object(&child_rel, entry.size_bytes, entry.mtime_ns, &etag, sink)?;
            }
        }

        Ok(())
    }

    fn open_smb_handle(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<SmbObjectHandle> {
        let rel_path = normalize_share_rel_path(opaque_key)?;
        if rel_path.is_empty() {
            return Err(SdkError::invalid_argument(
                "SMB opaque_key must not be empty",
            ));
        }
        if !self.config.is_within_base_path(&rel_path) {
            return Err(SdkError::permission_denied(
                "SMB opaque_key is outside configured base_path",
            ));
        }
        if opts.mode == ConnectorOpenMode::RecordStream {
            return Err(SdkError::unsupported(
                "SMB file_object connector does not support RecordStream mode",
            ));
        }
        let stat =
            self.stat_entry_no_reparse_ancestors(&rel_path, &|| opts.cancel.is_cancelled())?;
        if stat.is_reparse_point {
            return Err(SdkError::permission_denied(
                "SMB opaque_key traverses or points to a reparse point (symlink/junction/DFS)",
            ));
        }
        if stat.is_dir {
            return Err(SdkError::invalid_argument(
                "SMB target path is not a regular file",
            ));
        }
        let backend = Arc::clone(&self.backend);
        let path_for_async = rel_path.clone();
        let cancel = opts.cancel.clone();

        let (meta, file) = self.runtime.block_on_cancellable(
            async move { backend.open_read(&path_for_async).await },
            || cancel.is_cancelled(),
        )?;

        Ok(SmbObjectHandle {
            rel_path,
            meta,
            file,
            cursor: AtomicU64::new(0),
            cancel,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn write_object_with_reader<R: PayloadReader>(
        &self,
        req: &ConnectorWriteRequest<'_>,
        reader: &mut R,
        backup_uri: &mut MutableSlice<'_>,
    ) -> SdkResult<ConnectorWriteResult> {
        if reader.is_cancelled() {
            return Err(SdkError::cancelled("SMB write cancelled before start"));
        }
        let rel_path = normalize_share_rel_path(req.opaque_key)?;
        if rel_path.is_empty() {
            return Err(SdkError::invalid_argument(
                "SMB write opaque_key must not be empty",
            ));
        }
        if !self.config.is_within_base_path(&rel_path) {
            return Err(SdkError::permission_denied(
                "SMB write opaque_key is outside configured base_path",
            ));
        }

        // Step 1: Validate backup_uri capacity and base_path boundaries STRICTLY BEFORE any remote mutation!
        let backup_plan = if req.create_backup_copy {
            let ext = req.backup_ext.unwrap_or(DEFAULT_BACKUP_EXT);
            if ext.is_empty() || ext.chars().any(char::is_control) || ext.contains(['/', '\\', ':'])
            {
                return Err(SdkError::invalid_argument(
                    "backup_ext must be non-empty and contain no path separators, ':', or control characters",
                ));
            }
            let backup_rel = normalize_share_rel_path(&format!("{rel_path}{ext}"))?;
            if !self.config.is_within_base_path(&backup_rel) {
                return Err(SdkError::permission_denied(
                    "SMB write backup path is outside configured base_path",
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

        let temp_rel = build_temp_sibling_path(&rel_path)?;
        if !self.config.is_within_base_path(&temp_rel) {
            return Err(SdkError::permission_denied(
                "SMB write temp path is outside configured base_path",
            ));
        }

        // Guard against reparse points (target or intermediate ancestors) and directory targets
        // strictly before any stat / temp / backup / rename operations.
        let target_stat =
            self.stat_entry_no_reparse_ancestors(&rel_path, &|| reader.is_cancelled())?;
        if target_stat.is_reparse_point {
            return Err(SdkError::permission_denied(
                "SMB write opaque_key traverses or points to a reparse point (symlink/junction/DFS)",
            ));
        }
        if target_stat.is_dir {
            return Err(SdkError::invalid_argument(
                "SMB write target path is not a regular file",
            ));
        }

        // Step 2: Check source file preconditions (expected_mtime_ns / expected_size_bytes / expected_etag).
        if req.expected_mtime_ns.is_some()
            || req.expected_size_bytes.is_some()
            || req.expected_etag.is_some()
        {
            let backend = Arc::clone(&self.backend);
            let target_rel = rel_path.clone();
            let current = self
                .runtime
                .block_on_cancellable(async move { backend.stat(&target_rel).await }, || {
                    reader.is_cancelled()
                })?;
            verify_write_preconditions(&current, req)?;
        }

        // Step 3: Read payload from host reader while checking cancellation and computing SHA-256.
        let (payload, digest) = read_and_hash_payload(reader, req.total_bytes, req.content_sha256)?;

        // Write payload into sibling temp file (<dir>/.ads-tmp-<rand>).
        let write_temp_res = {
            let backend = Arc::clone(&self.backend);
            let tmp = temp_rel.clone();
            self.runtime.block_on_cancellable(
                async { backend.write_new_file(&tmp, &payload).await },
                || reader.is_cancelled(),
            )
        };
        if let Err(err) = write_temp_res {
            self.cleanup_file_best_effort(&temp_rel);
            return Err(err);
        }

        // Re-check TOCTOU preconditions strictly BEFORE creating backup or renaming!
        if req.expected_mtime_ns.is_some()
            || req.expected_size_bytes.is_some()
            || req.expected_etag.is_some()
        {
            let stat_res = {
                let backend = Arc::clone(&self.backend);
                let target_rel = rel_path.clone();
                self.runtime
                    .block_on_cancellable(async move { backend.stat(&target_rel).await }, || {
                        reader.is_cancelled()
                    })
            };
            match stat_res {
                Ok(current) => {
                    if let Err(err) = verify_write_preconditions(&current, req) {
                        self.cleanup_file_best_effort(&temp_rel);
                        return Err(err);
                    }
                }
                Err(err) => {
                    self.cleanup_file_best_effort(&temp_rel);
                    return Err(err);
                }
            }
        }

        // Step 4: Optional backup strictly via CREATE_NEW (FILE_CREATE).
        let mut created_backup: Option<(String, String)> = None;
        if let Some((backup_rel, backup_uri_str)) = backup_plan {
            let backup_res = {
                let backend = Arc::clone(&self.backend);
                let src = rel_path.clone();
                let bak = backup_rel.clone();
                self.runtime.block_on_cancellable(
                    async move { backend.create_backup_new(&src, &bak).await },
                    || reader.is_cancelled(),
                )
            };
            if let Err(err) = backup_res {
                self.cleanup_file_best_effort(&temp_rel);
                return Err(err);
            }
            created_backup = Some((backup_rel, backup_uri_str));
        }

        // Step 5: Atomic replace via FileRenameInformation(ReplaceIfExists=true).
        let rename_res = {
            let backend = Arc::clone(&self.backend);
            let tmp = temp_rel.clone();
            let dst = rel_path.clone();
            self.runtime.block_on_cancellable(
                async move { backend.rename_replace(&tmp, &dst).await },
                || reader.is_cancelled(),
            )
        };
        let new_meta = match rename_res {
            Ok(m) => m,
            Err(err) => {
                self.cleanup_file_best_effort(&temp_rel);
                // Only remove the newly created backup on deterministic pre-commit rejections;
                // never delete the backup on cancellation or ambiguous I/O/timeout errors where
                // the server may have already committed the rename.
                let deterministic_pre_commit = matches!(
                    err.status(),
                    ads_plugin_sdk::error::ADS_ERR_LOCKED
                        | ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
                        | ads_plugin_sdk::error::ADS_ERR_NOT_FOUND
                        | ads_plugin_sdk::error::ADS_ERR_ALREADY_EXISTS
                        | ads_plugin_sdk::error::ADS_ERR_PRECONDITION_FAILED
                );
                if deterministic_pre_commit && let Some((backup_rel, _)) = created_backup.as_ref() {
                    self.cleanup_file_best_effort(backup_rel);
                }
                return Err(err);
            }
        };

        if let Some((_, backup_uri_str)) = created_backup {
            // Capacity was validated strictly before any remote mutation.
            backup_uri.write_bytes(backup_uri_str.as_bytes())?;
        }

        // Post-mutation invariant: NEVER return ADS_ERR_BUFFER_TOO_SMALL after rename commit.
        // The SDK C-ABI trampoline truncates new_etag > 4 KiB on a UTF-8 boundary and sets new_etag_truncated = 1.
        Ok(ConnectorWriteResult {
            new_size_bytes: new_meta.total_len.unwrap_or(req.total_bytes),
            new_mtime_ns: new_meta.mtime_ns,
            new_etag: new_meta.etag_or_inode,
            new_content_sha256: Some(digest),
        })
    }

    fn cleanup_file_best_effort(&self, rel: &str) {
        let backend = Arc::clone(&self.backend);
        let path = rel.to_owned();
        self.runtime
            .block_on(async move { backend.delete_file(&path).await });
    }
}

/// Verifies TOCTOU preconditions (`expected_size_bytes`, `expected_mtime_ns`, `expected_etag`).
pub fn verify_write_preconditions(
    current: &OpenedSmbMeta,
    req: &ConnectorWriteRequest<'_>,
) -> SdkResult<()> {
    if let Some(expected_size) = req.expected_size_bytes
        && current.total_len != Some(expected_size)
    {
        return Err(SdkError::precondition_failed(format!(
            "SMB file size changed (expected {expected_size}, actual {:?})",
            current.total_len
        )));
    }
    if let Some(expected_mtime) = req.expected_mtime_ns
        && current.mtime_ns != Some(expected_mtime)
    {
        return Err(SdkError::precondition_failed(format!(
            "SMB file mtime changed (expected {expected_mtime}, actual {:?})",
            current.mtime_ns
        )));
    }
    if let Some(expected_etag) = req.expected_etag
        && !expected_etag.is_empty()
        && current.etag_or_inode.as_deref() != Some(expected_etag)
    {
        return Err(SdkError::precondition_failed(
            "SMB file etag/inode precondition mismatch",
        ));
    }
    Ok(())
}

fn build_temp_sibling_path(rel_path: &str) -> SdkResult<String> {
    let mut rnd = [0_u8; 8];
    getrandom::fill(&mut rnd)
        .map_err(|err| SdkError::io(format!("failed to generate random temp suffix: {err}")))?;
    let suffix = hex::encode(rnd);
    let temp_name = format!(".ads-tmp-{suffix}");
    let joined = match rel_path.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => format!("{dir}/{temp_name}"),
        _ => temp_name,
    };
    normalize_share_rel_path(&joined)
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
                "SMB write cancelled while reading payload",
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
    plugin: SmbConnector,
    id: "ads-connector-smb",
    version: env!("CARGO_PKG_VERSION"),
    flags: PLUGIN_ABI_FLAGS,
);

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    use ads_plugin::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::{ADS_CONNECTOR_CAP_CURSOR_RESUME, ADS_CONNECTOR_CAP_RECORD_STREAM};

    use super::*;
    use crate::client::SmbDirEntry;
    use crate::ntstatus::{STATUS_OBJECT_NAME_COLLISION, map_ntstatus_to_sdk_error};

    #[derive(Debug, Clone)]
    struct MockFile {
        data: Vec<u8>,
        mtime_ns: i64,
        file_id: u64,
        custom_etag: Option<String>,
    }

    #[derive(Debug, Default)]
    struct MockState {
        files: BTreeMap<String, MockFile>,
        dirs: BTreeMap<String, Vec<SmbDirEntry>>,
        reparse_paths: HashSet<String>,
        list_dir_calls: Vec<String>,
        stat_entry_calls: Vec<String>,
        mutations: Vec<String>,
        fail_rename: bool,
        huge_etag_on_rename: bool,
    }

    #[derive(Debug)]
    struct MockOpenFile(Arc<Vec<u8>>);

    impl SmbOpenFile for MockOpenFile {
        fn read_at(
            &self,
            offset: u64,
            max_len: usize,
        ) -> crate::client::BoxFuture<'_, SdkResult<Vec<u8>>> {
            Box::pin(async move {
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                if start >= self.0.len() {
                    return Ok(Vec::new());
                }
                let end = start.saturating_add(max_len).min(self.0.len());
                Ok(self.0[start..end].to_vec())
            })
        }
    }

    #[derive(Debug)]
    struct MockSmbBackend {
        state: Arc<Mutex<MockState>>,
    }

    impl SmbBackend for MockSmbBackend {
        fn test_connection(&self) -> crate::client::BoxFuture<'_, SdkResult<()>> {
            Box::pin(async { Ok(()) })
        }

        fn list_dir<'a>(
            &'a self,
            rel_dir: &'a str,
        ) -> crate::client::BoxFuture<'a, SdkResult<Vec<SmbDirEntry>>> {
            Box::pin(async move {
                let mut st = self.state.lock().expect("lock");
                st.list_dir_calls.push(rel_dir.to_owned());
                if let Some(entries) = st.dirs.get(rel_dir) {
                    return Ok(entries.clone());
                }
                let lower = rel_dir.to_lowercase();
                if let Some((_, entries)) = st.dirs.iter().find(|(k, _)| k.to_lowercase() == lower)
                {
                    return Ok(entries.clone());
                }
                Ok(Vec::new())
            })
        }

        fn open_read<'a>(
            &'a self,
            rel_path: &'a str,
        ) -> crate::client::BoxFuture<'a, SdkResult<(OpenedSmbMeta, Arc<dyn SmbOpenFile>)>>
        {
            Box::pin(async move {
                let st = self.state.lock().expect("lock");
                let f = st
                    .files
                    .get(rel_path)
                    .or_else(|| {
                        let lower = rel_path.to_lowercase();
                        st.files
                            .iter()
                            .find(|(k, _)| k.to_lowercase() == lower)
                            .map(|(_, v)| v)
                    })
                    .ok_or_else(|| SdkError::not_found(format!("not found: {rel_path}")))?;
                let meta = OpenedSmbMeta {
                    total_len: Some(f.data.len() as u64),
                    mtime_ns: Some(f.mtime_ns),
                    etag_or_inode: Some(f.custom_etag.clone().unwrap_or_else(|| {
                        format_smb_etag(Some(f.file_id), f.data.len() as u64, Some(f.mtime_ns))
                    })),
                };
                let open: Arc<dyn SmbOpenFile> = Arc::new(MockOpenFile(Arc::new(f.data.clone())));
                Ok((meta, open))
            })
        }

        fn stat<'a>(
            &'a self,
            rel_path: &'a str,
        ) -> Pin<Box<dyn std::future::Future<Output = SdkResult<OpenedSmbMeta>> + Send + 'a>>
        {
            Box::pin(async move {
                let st = self.state.lock().expect("lock");
                let f = st
                    .files
                    .get(rel_path)
                    .or_else(|| {
                        let lower = rel_path.to_lowercase();
                        st.files
                            .iter()
                            .find(|(k, _)| k.to_lowercase() == lower)
                            .map(|(_, v)| v)
                    })
                    .ok_or_else(|| SdkError::not_found(format!("not found: {rel_path}")))?;
                Ok(OpenedSmbMeta {
                    total_len: Some(f.data.len() as u64),
                    mtime_ns: Some(f.mtime_ns),
                    etag_or_inode: Some(f.custom_etag.clone().unwrap_or_else(|| {
                        format_smb_etag(Some(f.file_id), f.data.len() as u64, Some(f.mtime_ns))
                    })),
                })
            })
        }

        fn stat_entry<'a>(
            &'a self,
            rel_path: &'a str,
        ) -> crate::client::BoxFuture<'a, SdkResult<SmbEntryStat>> {
            Box::pin(async move {
                let mut st = self.state.lock().expect("lock");
                st.stat_entry_calls.push(rel_path.to_owned());
                let lower = rel_path.to_lowercase();
                if st.reparse_paths.iter().any(|p| p.to_lowercase() == lower) {
                    return Ok(SmbEntryStat {
                        size_bytes: 0,
                        mtime_ns: None,
                        file_id: 0,
                        is_dir: true,
                        is_reparse_point: true,
                        etag_or_inode: None,
                    });
                }
                if st.dirs.keys().any(|k| k.to_lowercase() == lower)
                    || st
                        .files
                        .keys()
                        .any(|k| k.to_lowercase().starts_with(&format!("{lower}/")))
                {
                    return Ok(SmbEntryStat {
                        size_bytes: 0,
                        mtime_ns: None,
                        file_id: 0,
                        is_dir: true,
                        is_reparse_point: false,
                        etag_or_inode: None,
                    });
                }
                if let Some((_, f)) = st.files.iter().find(|(k, _)| k.to_lowercase() == lower) {
                    return Ok(SmbEntryStat {
                        size_bytes: f.data.len() as u64,
                        mtime_ns: Some(f.mtime_ns),
                        file_id: f.file_id,
                        is_dir: false,
                        is_reparse_point: false,
                        etag_or_inode: Some(f.custom_etag.clone().unwrap_or_else(|| {
                            format_smb_etag(Some(f.file_id), f.data.len() as u64, Some(f.mtime_ns))
                        })),
                    });
                }
                Err(SdkError::not_found(format!("not found: {rel_path}")))
            })
        }

        fn write_new_file<'a>(
            &'a self,
            rel_path: &'a str,
            payload: &'a [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = SdkResult<()>> + Send + 'a>> {
            Box::pin(async move {
                let mut st = self.state.lock().expect("lock");
                st.mutations.push(format!("write_new:{rel_path}"));
                if st.files.contains_key(rel_path) {
                    return Err(map_ntstatus_to_sdk_error(
                        STATUS_OBJECT_NAME_COLLISION,
                        "temp exists",
                    ));
                }
                st.files.insert(
                    rel_path.to_owned(),
                    MockFile {
                        data: payload.to_vec(),
                        mtime_ns: 2_000_000_000,
                        file_id: 999,
                        custom_etag: None,
                    },
                );
                Ok(())
            })
        }

        fn create_backup_new<'a>(
            &'a self,
            src_rel_path: &'a str,
            backup_rel_path: &'a str,
        ) -> Pin<Box<dyn std::future::Future<Output = SdkResult<()>> + Send + 'a>> {
            Box::pin(async move {
                let mut st = self.state.lock().expect("lock");
                st.mutations.push(format!("backup_new:{backup_rel_path}"));
                if st.files.contains_key(backup_rel_path) {
                    return Err(map_ntstatus_to_sdk_error(
                        STATUS_OBJECT_NAME_COLLISION,
                        "backup already exists",
                    ));
                }
                let src = st
                    .files
                    .get(src_rel_path)
                    .cloned()
                    .ok_or_else(|| SdkError::not_found("backup source not found"))?;
                st.files.insert(backup_rel_path.to_owned(), src);
                Ok(())
            })
        }

        fn rename_replace<'a>(
            &'a self,
            temp_rel_path: &'a str,
            target_rel_path: &'a str,
        ) -> Pin<Box<dyn std::future::Future<Output = SdkResult<OpenedSmbMeta>> + Send + 'a>>
        {
            Box::pin(async move {
                let mut st = self.state.lock().expect("lock");
                st.mutations
                    .push(format!("rename:{temp_rel_path}->{target_rel_path}"));
                if st.fail_rename {
                    return Err(SdkError::locked("simulated STATUS_SHARING_VIOLATION"));
                }
                let tmp = st
                    .files
                    .remove(temp_rel_path)
                    .ok_or_else(|| SdkError::not_found("temp missing"))?;
                let etag = if st.huge_etag_on_rename {
                    "€".repeat(2000) // 6000 bytes (3-byte UTF-8)
                } else {
                    format_smb_etag(Some(tmp.file_id), tmp.data.len() as u64, Some(tmp.mtime_ns))
                };
                let meta = OpenedSmbMeta {
                    total_len: Some(tmp.data.len() as u64),
                    mtime_ns: Some(tmp.mtime_ns),
                    etag_or_inode: Some(etag),
                };
                st.files.insert(target_rel_path.to_owned(), tmp);
                Ok(meta)
            })
        }

        fn delete_file<'a>(&'a self, rel_path: &'a str) -> crate::client::BoxFuture<'a, ()> {
            Box::pin(async move {
                let mut st = self.state.lock().expect("lock");
                st.mutations.push(format!("delete:{rel_path}"));
                st.files.remove(rel_path);
            })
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

    fn make_mock_plugin(state: Arc<Mutex<MockState>>) -> SmbConnector {
        let config = SmbConfig::from_json(
            br#"{
                "host": "files.corp.local",
                "port": 445,
                "share": "docs",
                "username": "scanner",
                "password": "smb-secret-password"
            }"#,
        )
        .expect("cfg");
        let runtime =
            Arc::new(PluginTokioRuntime::new("smb-test", DEFAULT_WORKER_THREADS).expect("rt"));
        SmbConnector {
            config,
            backend: Arc::new(MockSmbBackend { state }),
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
        assert_eq!(manifest.id, "ads-connector-smb");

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
    fn capabilities_match_smb_file_object_contract() {
        let plugin = make_mock_plugin(Arc::new(Mutex::new(MockState::default())));
        let caps = plugin.capabilities();
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_BYTE_READ, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_RANDOM_ACCESS, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_WRITE_BACK, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_TEST_CONNECTION, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_LIST_CHILDREN, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_MULTI_ROOT, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_RECORD_STREAM, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_CURSOR_RESUME, 0);
        assert_eq!(caps.uri_schemes, vec!["smb"]);
    }

    #[test]
    fn discover_skips_reparse_points_and_reads_randomly() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().expect("lock");
            st.dirs.insert(
                String::new(),
                vec![
                    SmbDirEntry {
                        name: String::from("ok.txt"),
                        size_bytes: 16,
                        mtime_ns: Some(1_000_000_000),
                        file_id: 1,
                        is_dir: false,
                        is_reparse_point: false,
                    },
                    SmbDirEntry {
                        name: String::from("symlink.txt"),
                        size_bytes: 16,
                        mtime_ns: Some(1_000_000_000),
                        file_id: 2,
                        is_dir: false,
                        is_reparse_point: true,
                    },
                    SmbDirEntry {
                        name: String::from("junction_dir"),
                        size_bytes: 0,
                        mtime_ns: None,
                        file_id: 3,
                        is_dir: true,
                        is_reparse_point: true,
                    },
                    SmbDirEntry {
                        name: String::from("sub"),
                        size_bytes: 0,
                        mtime_ns: None,
                        file_id: 4,
                        is_dir: true,
                        is_reparse_point: false,
                    },
                ],
            );
            st.dirs.insert(
                String::from("sub"),
                vec![SmbDirEntry {
                    name: String::from("nested.txt"),
                    size_bytes: 5,
                    mtime_ns: Some(1_000_000_000),
                    file_id: 5,
                    is_dir: false,
                    is_reparse_point: false,
                }],
            );
            st.files.insert(
                String::from("ok.txt"),
                MockFile {
                    data: b"0123456789abcdef".to_vec(),
                    mtime_ns: 1_000_000_000,
                    file_id: 1,
                    custom_etag: None,
                },
            );
        }

        let plugin = make_mock_plugin(Arc::clone(&state));
        let detail = plugin.test_connection_detail(|| false).expect("test_conn");
        assert!(!detail.contains("smb-secret-password"));
        assert!(detail.contains("smb://files.corp.local/docs"));

        let mut sink = PathSink::default();
        plugin
            .discover_objects_with_sink(0, None, None, &mut sink)
            .expect("discover");
        assert_eq!(sink.paths, vec!["ok.txt", "sub/nested.txt"]);

        let handle = plugin
            .open_object("ok.txt", ConnectorOpenMode::RandomAccess)
            .expect("open");
        let meta = plugin.get_object_meta(&handle).expect("meta");
        assert_eq!(meta.total_len, Some(16));
        assert_eq!(meta.mtime_ns, Some(1_000_000_000));
        assert!(meta.supports_random_access);

        let mut buf = [0_u8; 6];
        let n = plugin
            .read_bytes_at(&handle, 10, &mut buf)
            .expect("read_at");
        assert_eq!(&buf[..n], b"abcdef");
        // EOF returns Ok(0)
        assert_eq!(plugin.read_bytes_at(&handle, 16, &mut buf).expect("eof"), 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn write_object_validates_backup_before_mutation_enforces_toctou_and_cleans_temp() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().expect("lock");
            st.files.insert(
                String::from("dir/a.txt"),
                MockFile {
                    data: b"original".to_vec(),
                    mtime_ns: 1_000_000_000,
                    file_id: 42,
                    custom_etag: None,
                },
            );
        }
        let plugin = make_mock_plugin(Arc::clone(&state));
        let payload = b"masked-smb-data";
        let sha: [u8; 32] = Sha256::digest(payload).into();

        let req_base = ConnectorWriteRequest {
            opaque_key: "dir/a.txt",
            total_bytes: payload.len() as u64,
            expected_size_bytes: Some(8),
            expected_mtime_ns: Some(1_000_000_000),
            expected_etag: None,
            content_sha256: Some(sha),
            content_type: Some("text/plain"),
            create_backup_copy: true,
            backup_ext: Some(".bak"),
        };

        // 1. backup_uri too small -> BUFFER_TOO_SMALL strictly BEFORE any mutation!
        let mut tiny = [std::mem::MaybeUninit::uninit(); 4];
        let mut tiny_slice = MutableSlice::new(&mut tiny);
        let err = plugin
            .write_object_with_reader(
                &req_base,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut tiny_slice,
            )
            .expect_err("must fail BUFFER_TOO_SMALL");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_BUFFER_TOO_SMALL
        );
        assert_eq!(state.lock().expect("lock").mutations, Vec::<String>::new());

        // 2. TOCTOU mtime mismatch -> PRECONDITION_FAILED strictly before write!
        let req_bad_mtime = ConnectorWriteRequest {
            expected_mtime_ns: Some(999),
            ..req_base
        };
        let mut bbuf = [std::mem::MaybeUninit::uninit(); 256];
        let mut bslice = MutableSlice::new(&mut bbuf);
        let err = plugin
            .write_object_with_reader(
                &req_bad_mtime,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut bslice,
            )
            .expect_err("must fail precondition");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_PRECONDITION_FAILED
        );
        assert_eq!(state.lock().expect("lock").mutations, Vec::<String>::new());

        // 3. Success: temp write + CREATE_NEW backup + atomic rename replace
        let res = plugin
            .write_object_with_reader(
                &req_base,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut bslice,
            )
            .expect("write ok");
        assert_eq!(res.new_size_bytes, payload.len() as u64);
        assert_eq!(res.new_content_sha256, Some(sha));
        {
            let st = state.lock().expect("lock");
            assert_eq!(st.files.get("dir/a.txt").expect("target").data, payload);
            assert_eq!(
                st.files.get("dir/a.txt.bak").expect("backup").data,
                b"original"
            );
            assert!(
                !st.files.keys().any(|k| k.contains(".ads-tmp-")),
                "no leftover temp files"
            );
        }

        // 4. Second write with create_backup_copy=true -> CREATE_NEW collision => ALREADY_EXISTS + temp cleaned!
        let req_second = ConnectorWriteRequest {
            expected_size_bytes: Some(payload.len() as u64),
            expected_mtime_ns: Some(2_000_000_000),
            ..req_base
        };
        let mut bbuf2 = [std::mem::MaybeUninit::uninit(); 256];
        let mut bslice2 = MutableSlice::new(&mut bbuf2);
        let err = plugin
            .write_object_with_reader(
                &req_second,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut bslice2,
            )
            .expect_err("backup collision");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_ALREADY_EXISTS);
        assert!(
            !state
                .lock()
                .expect("lock")
                .files
                .keys()
                .any(|k| k.contains(".ads-tmp-")),
            "temp file must be deleted on backup collision"
        );

        // 5. Rename failure -> error + temp cleaned!
        state.lock().expect("lock").fail_rename = true;
        let req_no_bak = ConnectorWriteRequest {
            create_backup_copy: false,
            ..req_second
        };
        let err = plugin
            .write_object_with_reader(
                &req_no_bak,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut bslice2,
            )
            .expect_err("rename fail");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_LOCKED);
        assert!(
            !state
                .lock()
                .expect("lock")
                .files
                .keys()
                .any(|k| k.contains(".ads-tmp-")),
            "temp file must be deleted on rename failure"
        );
    }

    #[test]
    fn write_object_huge_utf8_etag_succeeds_after_commit() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().expect("lock");
            st.huge_etag_on_rename = true;
            st.files.insert(
                String::from("huge.txt"),
                MockFile {
                    data: b"old".to_vec(),
                    mtime_ns: 1_000_000_000,
                    file_id: 7,
                    custom_etag: None,
                },
            );
        }
        let plugin = make_mock_plugin(state);
        let payload = b"new-body";
        let sha: [u8; 32] = Sha256::digest(payload).into();
        let req = ConnectorWriteRequest {
            opaque_key: "huge.txt",
            total_bytes: payload.len() as u64,
            expected_size_bytes: None,
            expected_mtime_ns: None,
            expected_etag: None,
            content_sha256: Some(sha),
            content_type: None,
            create_backup_copy: false,
            backup_ext: None,
        };
        let mut bbuf = [std::mem::MaybeUninit::uninit(); 64];
        let mut bslice = MutableSlice::new(&mut bbuf);
        let res = plugin
            .write_object_with_reader(
                &req,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut bslice,
            )
            .expect("must not return BUFFER_TOO_SMALL after rename");
        let etag = res.new_etag.expect("etag");
        assert!(etag.len() > 4096);
        // Verify UTF-8 floor boundary truncation invariant at 4096 bytes.
        let mut end = 4096;
        while !etag.is_char_boundary(end) {
            end -= 1;
        }
        assert_eq!(end, 4095);
        assert!(std::str::from_utf8(&etag.as_bytes()[..end]).is_ok());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sequential_read_bytes_toctou_size_etag_cancel_backup_cleanup_and_base_path() {
        struct CancelledReader;
        impl PayloadReader for CancelledReader {
            fn read_chunk(&mut self, _buf: &mut [u8]) -> SdkResult<usize> {
                Ok(0)
            }
            fn is_cancelled(&self) -> bool {
                true
            }
        }

        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().expect("lock");
            st.files.insert(
                String::from("allowed/file.txt"),
                MockFile {
                    data: b"abcdefghij".to_vec(),
                    mtime_ns: 1_000_000_000,
                    file_id: 11,
                    custom_etag: Some(String::from("etag-11")),
                },
            );
            st.files.insert(
                String::from("outside/secret.txt"),
                MockFile {
                    data: b"nope".to_vec(),
                    mtime_ns: 1_000_000_000,
                    file_id: 12,
                    custom_etag: None,
                },
            );
        }

        let config = SmbConfig::from_json(
            br#"{
                "host": "files.corp.local",
                "share": "docs",
                "base_path": "allowed"
            }"#,
        )
        .expect("cfg");
        let runtime =
            Arc::new(PluginTokioRuntime::new("smb-test-edge", DEFAULT_WORKER_THREADS).expect("rt"));
        let plugin = SmbConnector {
            config,
            backend: Arc::new(MockSmbBackend {
                state: Arc::clone(&state),
            }),
            runtime,
        };

        // 1. base_path isolation enforced on resolve_uri_to_key, open_object, write_object
        assert!(
            plugin
                .config
                .resolve_uri_to_key("smb://files.corp.local/docs/outside/secret.txt")
                .is_err()
        );
        assert_eq!(
            plugin
                .open_object("outside/secret.txt", ConnectorOpenMode::Read)
                .expect_err("outside base_path")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
        {
            let outside_payload = b"blocked";
            let outside_req = ConnectorWriteRequest {
                opaque_key: "outside/secret.txt",
                total_bytes: outside_payload.len() as u64,
                expected_size_bytes: None,
                expected_mtime_ns: None,
                expected_etag: None,
                content_sha256: None,
                content_type: None,
                create_backup_copy: false,
                backup_ext: None,
            };
            let mut bbuf_out = [std::mem::MaybeUninit::uninit(); 64];
            let mut bslice_out = MutableSlice::new(&mut bbuf_out);
            assert_eq!(
                plugin
                    .write_object_with_reader(
                        &outside_req,
                        &mut SliceReader {
                            data: outside_payload,
                            pos: 0,
                        },
                        &mut bslice_out,
                    )
                    .expect_err("write outside base_path")
                    .status(),
                ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
            );
        }

        // 2. Sequential read_bytes in small chunks
        let mut handle = plugin
            .open_object("allowed/file.txt", ConnectorOpenMode::Read)
            .expect("open allowed");
        let mut out = Vec::new();
        let mut chunk = [0_u8; 4];
        loop {
            let n = plugin.read_bytes(&mut handle, &mut chunk).expect("read");
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(out, b"abcdefghij");

        // 3. expected_size_bytes & expected_etag mismatch -> PRECONDITION_FAILED
        let payload = b"updated";
        let sha: [u8; 32] = Sha256::digest(payload).into();
        let mut bbuf = [std::mem::MaybeUninit::uninit(); 256];
        let mut bslice = MutableSlice::new(&mut bbuf);

        let req_bad_size = ConnectorWriteRequest {
            opaque_key: "allowed/file.txt",
            total_bytes: payload.len() as u64,
            expected_size_bytes: Some(999),
            expected_mtime_ns: None,
            expected_etag: None,
            content_sha256: Some(sha),
            content_type: None,
            create_backup_copy: false,
            backup_ext: None,
        };
        assert_eq!(
            plugin
                .write_object_with_reader(
                    &req_bad_size,
                    &mut SliceReader {
                        data: payload,
                        pos: 0,
                    },
                    &mut bslice,
                )
                .expect_err("bad size")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PRECONDITION_FAILED
        );

        let req_bad_etag = ConnectorWriteRequest {
            expected_size_bytes: None,
            expected_etag: Some("wrong-etag"),
            ..req_bad_size
        };
        assert_eq!(
            plugin
                .write_object_with_reader(
                    &req_bad_etag,
                    &mut SliceReader {
                        data: payload,
                        pos: 0,
                    },
                    &mut bslice,
                )
                .expect_err("bad etag")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PRECONDITION_FAILED
        );

        // 4. Cancellation during payload read
        assert_eq!(
            read_and_hash_payload(&mut CancelledReader, 10, None)
                .expect_err("cancelled")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_CANCELLED
        );

        // 5. Rename failure cleans up BOTH temp file AND newly created backup!
        state.lock().expect("lock").fail_rename = true;
        let req_with_bak = ConnectorWriteRequest {
            expected_size_bytes: Some(10),
            expected_etag: Some("etag-11"),
            create_backup_copy: true,
            backup_ext: Some(".bak"),
            ..req_bad_size
        };
        assert_eq!(
            plugin
                .write_object_with_reader(
                    &req_with_bak,
                    &mut SliceReader {
                        data: payload,
                        pos: 0,
                    },
                    &mut bslice,
                )
                .expect_err("rename fail")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_LOCKED
        );
        {
            let st = state.lock().expect("lock");
            assert!(
                !st.files.contains_key("allowed/file.txt.bak"),
                "backup created before failed rename must be cleaned up"
            );
            assert!(!st.files.keys().any(|k| k.contains(".ads-tmp-")));
        }
    }

    fn make_mock_plugin_with_base(state: Arc<Mutex<MockState>>, base_path: &str) -> SmbConnector {
        let cfg_json = serde_json::json!({
            "host": "files.corp.local",
            "port": 445,
            "share": "docs",
            "base_path": base_path,
            "username": "scanner",
            "password": "smb-secret-password"
        });
        let config = SmbConfig::from_json(cfg_json.to_string().as_bytes()).expect("cfg");
        let runtime =
            Arc::new(PluginTokioRuntime::new("smb-test", DEFAULT_WORKER_THREADS).expect("rt"));
        SmbConnector {
            config,
            backend: Arc::new(MockSmbBackend { state }),
            runtime,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn list_children_pagination_filtering_reparse_and_cancellation() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().expect("lock");
            st.dirs.insert(
                String::from("corp/hr"),
                vec![
                    SmbDirEntry {
                        name: String::from("2026"),
                        size_bytes: 0,
                        mtime_ns: None,
                        file_id: 10,
                        is_dir: true,
                        is_reparse_point: false,
                    },
                    SmbDirEntry {
                        name: String::from("Alpha.txt"),
                        size_bytes: 12,
                        mtime_ns: Some(100),
                        file_id: 11,
                        is_dir: false,
                        is_reparse_point: false,
                    },
                    SmbDirEntry {
                        name: String::from("beta.txt"),
                        size_bytes: 34,
                        mtime_ns: Some(200),
                        file_id: 12,
                        is_dir: false,
                        is_reparse_point: false,
                    },
                    SmbDirEntry {
                        name: String::from("dfs_escape"),
                        size_bytes: 0,
                        mtime_ns: None,
                        file_id: 13,
                        is_dir: true,
                        is_reparse_point: true,
                    },
                ],
            );
            st.dirs.insert(
                String::from("corp/hr/2026"),
                vec![SmbDirEntry {
                    name: String::from("payroll.csv"),
                    size_bytes: 99,
                    mtime_ns: Some(300),
                    file_id: 14,
                    is_dir: false,
                    is_reparse_point: false,
                }],
            );
            st.reparse_paths.insert(String::from("corp/hr/dfs_escape"));
        }

        let plugin = make_mock_plugin_with_base(Arc::clone(&state), "corp/hr");

        // Page 1 (page_size = 2) at root (parent_key = None) -> skips reparse point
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
        assert_eq!(
            p1.entries[0].has_children_hint,
            ConnectorHasChildrenHint::Unknown
        );
        assert_eq!(p1.entries[0].size_bytes, None);
        assert_eq!(p1.entries[1].opaque_key, "corp/hr/Alpha.txt");
        assert_eq!(p1.entries[1].kind, ConnectorChildKind::File);
        assert_eq!(p1.entries[1].size_bytes, Some(12));

        // Page 2 using cursor from Page 1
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

        // Cursor bound to different parent_key -> ADS_ERR_CURSOR_INVALID
        let bad_cursor_err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("corp/hr/2026"),
                    prefix_filter: None,
                    cursor: p1.next_cursor.as_deref(),
                    page_size: 2,
                },
                || false,
            )
            .expect_err("cursor mismatch");
        assert_eq!(
            bad_cursor_err.status(),
            ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID
        );

        // Case-insensitive prefix_filter
        let filtered = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: Some("alpha"),
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect("filtered");
        assert_eq!(filtered.entries.len(), 1);
        assert_eq!(filtered.entries[0].display_name, "Alpha.txt");

        // Subdirectory listing via parent_key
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
        assert_eq!(sub.entries[0].opaque_key, "corp/hr/2026/payroll.csv");

        // Direct parent_key pointing to a reparse point -> PERMISSION_DENIED
        let rp_err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("corp/hr/dfs_escape"),
                    prefix_filter: None,
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect_err("reparse point parent_key must be rejected");
        assert_eq!(
            rp_err.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );

        // page_size > 1000 -> INVALID_ARGUMENT
        let big_page_err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: None,
                    page_size: 1001,
                },
                || false,
            )
            .expect_err("page_size > 1000");
        assert_eq!(
            big_page_err.status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );

        // Cancellation
        let cancel_err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: None,
                    page_size: 10,
                },
                || true,
            )
            .expect_err("cancelled");
        assert_eq!(
            cancel_err.status(),
            ads_plugin_sdk::error::ADS_ERR_CANCELLED
        );
    }

    #[test]
    fn rejects_traversal_escape_and_injection_before_backend_access() {
        let state = Arc::new(Mutex::new(MockState::default()));
        let plugin = make_mock_plugin_with_base(Arc::clone(&state), "corp/hr");

        let bad_keys = [
            "../finance",
            r"..\finance",
            "%2e%2e/x",
            "corp/hr2",
            "corp/hr2/secret.txt",
            "smb://evil/share",
            "//evil/share",
            "C:/Windows/System32",
            "corp/hr/file\0.txt",
            "corp/hr/file\r\n.txt",
        ];

        for bad in bad_keys {
            let err = plugin
                .list_children_with_cancel(
                    &ConnectorListRequest {
                        parent_key: Some(bad),
                        prefix_filter: None,
                        cursor: None,
                        page_size: 10,
                    },
                    || false,
                )
                .expect_err(&format!("list_children must reject {bad:?}"));
            assert_eq!(
                err.status(),
                ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT,
                "unexpected status for list_children({bad:?})"
            );

            let mut sink = PathSink::default();
            let err = plugin
                .discover_objects_with_roots_sink(0, None, None, &[bad.to_owned()], &mut sink)
                .expect_err(&format!("discover_v2 must reject {bad:?}"));
            assert_eq!(
                err.status(),
                ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT,
                "unexpected status for selected_roots({bad:?})"
            );
        }

        let st = state.lock().expect("lock");
        assert!(
            st.list_dir_calls.is_empty() && st.stat_entry_calls.is_empty(),
            "malicious keys must be rejected strictly before any SMB backend call"
        );
    }

    #[test]
    fn discover_v2_selected_roots_prunes_unselected_branches_and_subsumes_case_insensitively() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().expect("lock");
            st.dirs.insert(
                String::new(),
                vec![
                    SmbDirEntry {
                        name: String::from("hr"),
                        size_bytes: 0,
                        mtime_ns: None,
                        file_id: 1,
                        is_dir: true,
                        is_reparse_point: false,
                    },
                    SmbDirEntry {
                        name: String::from("finance"),
                        size_bytes: 0,
                        mtime_ns: None,
                        file_id: 2,
                        is_dir: true,
                        is_reparse_point: false,
                    },
                ],
            );
            st.dirs.insert(
                String::from("hr"),
                vec![
                    SmbDirEntry {
                        name: String::from("sub"),
                        size_bytes: 0,
                        mtime_ns: None,
                        file_id: 3,
                        is_dir: true,
                        is_reparse_point: false,
                    },
                    SmbDirEntry {
                        name: String::from("root_hr.txt"),
                        size_bytes: 10,
                        mtime_ns: Some(100),
                        file_id: 4,
                        is_dir: false,
                        is_reparse_point: false,
                    },
                ],
            );
            st.dirs.insert(
                String::from("hr/sub"),
                vec![SmbDirEntry {
                    name: String::from("nested.txt"),
                    size_bytes: 20,
                    mtime_ns: Some(200),
                    file_id: 5,
                    is_dir: false,
                    is_reparse_point: false,
                }],
            );
            st.dirs.insert(
                String::from("finance"),
                vec![SmbDirEntry {
                    name: String::from("secret.xlsx"),
                    size_bytes: 30,
                    mtime_ns: Some(300),
                    file_id: 6,
                    is_dir: false,
                    is_reparse_point: false,
                }],
            );
            st.files.insert(
                String::from("finance/single.txt"),
                MockFile {
                    data: b"hello".to_vec(),
                    mtime_ns: 400,
                    file_id: 7,
                    custom_etag: None,
                },
            );
        }

        let plugin = make_mock_plugin(Arc::clone(&state));
        let mut sink = PathSink::default();
        let roots = vec![
            String::from("HR/sub"),
            String::from("hr"),
            String::from("finance/single.txt"),
        ];
        plugin
            .discover_objects_with_roots_sink(0, None, None, &roots, &mut sink)
            .expect("discover selected_roots");

        let mut paths = sink.paths;
        paths.sort();
        assert_eq!(
            paths,
            vec!["finance/single.txt", "hr/root_hr.txt", "hr/sub/nested.txt"]
        );

        let st = state.lock().expect("lock");
        // Only "hr" and "hr/sub" should be listed; neither "" nor "finance" may be traversed!
        assert_eq!(st.list_dir_calls, vec!["hr", "hr/sub"]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rejects_intermediate_reparse_ancestors_file_parent_key_and_collapses_dot_segments() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().expect("lock");
            st.dirs.insert(
                String::from("corp/hr/sub"),
                vec![SmbDirEntry {
                    name: String::from("ok.txt"),
                    size_bytes: 7,
                    mtime_ns: Some(100),
                    file_id: 1,
                    is_dir: false,
                    is_reparse_point: false,
                }],
            );
            // `corp/hr/link` is a reparse point; `corp/hr/link/sub` and `corp/hr/link/secret.txt`
            // are regular resources behind the link.
            st.reparse_paths.insert(String::from("corp/hr/link"));
            st.dirs.insert(
                String::from("corp/hr/link/sub"),
                vec![SmbDirEntry {
                    name: String::from("escaped.txt"),
                    size_bytes: 9,
                    mtime_ns: Some(200),
                    file_id: 2,
                    is_dir: false,
                    is_reparse_point: false,
                }],
            );
            st.files.insert(
                String::from("corp/hr/link/secret.txt"),
                MockFile {
                    data: b"secret".to_vec(),
                    mtime_ns: 300,
                    file_id: 3,
                    custom_etag: None,
                },
            );
            st.files.insert(
                String::from("corp/hr/regular.txt"),
                MockFile {
                    data: b"regular".to_vec(),
                    mtime_ns: 400,
                    file_id: 4,
                    custom_etag: None,
                },
            );
        }

        let plugin = make_mock_plugin_with_base(Arc::clone(&state), "corp/hr");

        // Intermediate reparse point in parent_key -> PERMISSION_DENIED
        let err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("corp/hr/link/sub"),
                    prefix_filter: None,
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect_err("intermediate reparse point must be rejected");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );

        // Direct open_object through intermediate reparse ancestor -> PERMISSION_DENIED
        let open_rp_err = plugin
            .open_object("corp/hr/link/secret.txt", ConnectorOpenMode::Read)
            .expect_err("open_object through intermediate reparse point must be rejected");
        assert_eq!(
            open_rp_err.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );

        // File parent_key -> INVALID_ARGUMENT
        let file_err = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("corp/hr/regular.txt"),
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

        // Dot segment in parent_key collapses cleanly
        let page = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("corp/hr/./sub"),
                    prefix_filter: None,
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect("dot segment in parent_key");
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].opaque_key, "corp/hr/sub/ok.txt");

        // discover_v2 skips both direct and intermediate reparse-point roots and deduplicates `.`
        state.lock().expect("lock").list_dir_calls.clear();
        let mut sink = PathSink::default();
        let roots = vec![
            String::from("corp/hr/link"),
            String::from("corp/hr/link/sub"),
            String::from("corp/hr/link/secret.txt"),
            String::from("corp/hr/sub"),
            String::from("corp/hr/./sub"),
        ];
        plugin
            .discover_objects_with_roots_sink(0, None, None, &roots, &mut sink)
            .expect("discover");
        assert_eq!(sink.paths, vec!["corp/hr/sub/ok.txt"]);
        assert_eq!(
            state.lock().expect("lock").list_dir_calls,
            vec!["corp/hr/sub"]
        );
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
    #[allow(clippy::too_many_lines)]
    fn case_insensitive_base_path_end_to_end_across_v1_5_and_v1_4() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().expect("lock");
            st.dirs.insert(
                String::from("corp/hr/2026"),
                vec![
                    // Self entry (defensive F9 skip check)
                    SmbDirEntry {
                        name: String::from("."),
                        size_bytes: 0,
                        mtime_ns: None,
                        file_id: 10,
                        is_dir: true,
                        is_reparse_point: false,
                    },
                    SmbDirEntry {
                        name: String::from("report.txt"),
                        size_bytes: 5,
                        mtime_ns: Some(100),
                        file_id: 11,
                        is_dir: false,
                        is_reparse_point: false,
                    },
                ],
            );
            st.files.insert(
                String::from("corp/hr/2026/report.txt"),
                MockFile {
                    data: b"hello".to_vec(),
                    mtime_ns: 100,
                    file_id: 11,
                    custom_etag: None,
                },
            );
        }

        let plugin = make_mock_plugin_with_base(Arc::clone(&state), "corp/hr");

        // 1. list_children with uppercase parent_key inside lowercase base_path
        let page = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("CORP/HR/2026"),
                    prefix_filter: None,
                    cursor: None,
                    page_size: 10,
                },
                || false,
            )
            .expect("list_children uppercase");
        assert_eq!(page.entries.len(), 1);
        let listed_key = page.entries[0].opaque_key.clone();
        assert_eq!(listed_key, "CORP/HR/2026/report.txt");

        // 2. discover_v2 with uppercase selected_roots
        let mut sink = PathSink::default();
        plugin
            .discover_objects_with_roots_sink(
                0,
                None,
                None,
                &[String::from("CORP/HR/2026")],
                &mut sink,
            )
            .expect("discover_v2 uppercase");
        assert_eq!(sink.paths, vec!["CORP/HR/2026/report.txt"]);

        // 3. open_object_v2 accepts key returned by list_children / discover_v2
        let opts = ConnectorOpenOptions {
            mode: ConnectorOpenMode::Read,
            read_plan_kind: 0,
            fast_scan_max_rows: 0,
            fast_scan_max_bytes: 0,
            resume_cursor: None,
            cancel: ConnectorCancelToken::none(),
        };
        let mut handle = plugin
            .open_smb_handle(&listed_key, &opts)
            .expect("open_object_v2 uppercase key");
        let mut buf = [0u8; 16];
        let n = plugin.read_bytes(&mut handle, &mut buf).expect("read");
        assert_eq!(&buf[..n], b"hello");

        // 4. resolve_uri_to_key accepts uppercase URI under base_path
        let uri = plugin.config.format_object_uri(&listed_key);
        let resolved = plugin
            .config
            .resolve_uri_to_key(&uri)
            .expect("resolve uppercase URI");
        assert_eq!(resolved, "CORP/HR/2026/report.txt");

        // 5. write_object accepts uppercase key returned by list_children / discover_v2
        let new_payload = b"updated!";
        let mut reader = SliceReader {
            data: new_payload,
            pos: 0,
        };
        let mut backup_buf = [std::mem::MaybeUninit::<u8>::uninit(); 256];
        let mut backup_slice = MutableSlice::new(&mut backup_buf);
        let write_req = ConnectorWriteRequest {
            opaque_key: &listed_key,
            total_bytes: new_payload.len() as u64,
            content_type: None,
            content_sha256: None,
            expected_mtime_ns: None,
            expected_size_bytes: None,
            expected_etag: None,
            create_backup_copy: false,
            backup_ext: None,
        };
        let written = plugin
            .write_object_with_reader(&write_req, &mut reader, &mut backup_slice)
            .expect("write_object uppercase key");
        assert_eq!(written.new_size_bytes, new_payload.len() as u64);

        // 6. Out-of-base-path sibling prefix "CORP/HR2/x" is strictly rejected everywhere
        assert_eq!(
            plugin
                .open_smb_handle("CORP/HR2/x", &opts)
                .expect_err("open outside base_path")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
        let out_of_base_uri = plugin.config.format_object_uri("CORP/HR2/x");
        assert_eq!(
            plugin
                .config
                .resolve_uri_to_key(&out_of_base_uri)
                .expect_err("resolve outside base_path")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
        let mut bad_reader = SliceReader { data: b"x", pos: 0 };
        let mut bad_backup_buf = [std::mem::MaybeUninit::<u8>::uninit(); 64];
        let mut bad_backup_slice = MutableSlice::new(&mut bad_backup_buf);
        let bad_write = ConnectorWriteRequest {
            opaque_key: "CORP/HR2/x",
            total_bytes: 1,
            content_type: None,
            content_sha256: None,
            expected_mtime_ns: None,
            expected_size_bytes: None,
            expected_etag: None,
            create_backup_copy: false,
            backup_ext: None,
        };
        assert_eq!(
            plugin
                .write_object_with_reader(&bad_write, &mut bad_reader, &mut bad_backup_slice)
                .expect_err("write outside base_path")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
    }

    #[test]
    fn list_children_rejects_invalid_and_mismatched_cursor_before_backend_calls() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().expect("lock");
            st.dirs.insert(
                String::from("corp/hr"),
                vec![
                    SmbDirEntry {
                        name: String::from("a.txt"),
                        size_bytes: 1,
                        mtime_ns: None,
                        file_id: 1,
                        is_dir: false,
                        is_reparse_point: false,
                    },
                    SmbDirEntry {
                        name: String::from("b.txt"),
                        size_bytes: 2,
                        mtime_ns: None,
                        file_id: 2,
                        is_dir: false,
                        is_reparse_point: false,
                    },
                ],
            );
        }

        let plugin = make_mock_plugin_with_base(Arc::clone(&state), "corp/hr");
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

        {
            let mut st = state.lock().expect("lock");
            st.list_dir_calls.clear();
            st.stat_entry_calls.clear();
        }

        // Corrupted cursor -> ADS_ERR_CURSOR_INVALID with 0 backend calls
        let err_bad = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: None,
                    prefix_filter: None,
                    cursor: Some("not-a-valid-cursor!!!"),
                    page_size: 10,
                },
                || false,
            )
            .expect_err("corrupted cursor");
        assert_eq!(
            err_bad.status(),
            ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID
        );

        // Foreign cursor (mismatched parent_key) -> ADS_ERR_CURSOR_INVALID with 0 backend calls
        let err_foreign = plugin
            .list_children_with_cancel(
                &ConnectorListRequest {
                    parent_key: Some("corp/hr/sub"),
                    prefix_filter: None,
                    cursor: Some(&valid_cursor),
                    page_size: 10,
                },
                || false,
            )
            .expect_err("mismatched parent_key cursor");
        assert_eq!(
            err_foreign.status(),
            ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID
        );

        let st = state.lock().expect("lock");
        assert!(
            st.list_dir_calls.is_empty() && st.stat_entry_calls.is_empty(),
            "invalid/mismatched cursors must fail before any SMB backend call"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn write_object_rejects_reparse_file_reparse_ancestor_dir_and_backup_escape() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().expect("lock");
            st.reparse_paths.insert(String::from("corp/hr/link.txt"));
            st.reparse_paths.insert(String::from("corp/hr/linkdir"));
            st.files.insert(
                String::from("corp/hr/linkdir/target.txt"),
                MockFile {
                    data: b"old".to_vec(),
                    mtime_ns: 100,
                    file_id: 1,
                    custom_etag: None,
                },
            );
            st.dirs.insert(String::from("corp/hr/subdir"), Vec::new());
            st.files.insert(
                String::from("corp/hr"),
                MockFile {
                    data: b"edge".to_vec(),
                    mtime_ns: 100,
                    file_id: 2,
                    custom_etag: None,
                },
            );
        }

        let plugin = make_mock_plugin_with_base(Arc::clone(&state), "corp/hr");
        let payload = b"blocked";

        // 1. Reparse-point file target -> PERMISSION_DENIED with 0 mutations
        let req_reparse_file = ConnectorWriteRequest {
            opaque_key: "corp/hr/link.txt",
            total_bytes: payload.len() as u64,
            expected_size_bytes: None,
            expected_mtime_ns: None,
            expected_etag: None,
            content_sha256: None,
            content_type: None,
            create_backup_copy: false,
            backup_ext: None,
        };
        let mut bbuf = [std::mem::MaybeUninit::uninit(); 128];
        let mut bslice = MutableSlice::new(&mut bbuf);
        let err = plugin
            .write_object_with_reader(
                &req_reparse_file,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut bslice,
            )
            .expect_err("reparse file must be rejected");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );

        // 2. Intermediate reparse-point directory ancestor -> PERMISSION_DENIED with 0 mutations
        let req_reparse_ancestor = ConnectorWriteRequest {
            opaque_key: "corp/hr/linkdir/target.txt",
            ..req_reparse_file
        };
        let err = plugin
            .write_object_with_reader(
                &req_reparse_ancestor,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut bslice,
            )
            .expect_err("reparse ancestor must be rejected");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );

        // 3. Directory target -> INVALID_ARGUMENT with 0 mutations
        let req_dir = ConnectorWriteRequest {
            opaque_key: "corp/hr/subdir",
            ..req_reparse_file
        };
        let err = plugin
            .write_object_with_reader(
                &req_dir,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut bslice,
            )
            .expect_err("directory target must be rejected");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );

        // 4. backup_rel escaping base_path (opaque_key == base_path -> "corp/hr.ads.bak") -> PERMISSION_DENIED
        let req_backup_escape = ConnectorWriteRequest {
            opaque_key: "corp/hr",
            create_backup_copy: true,
            backup_ext: Some(".ads.bak"),
            ..req_reparse_file
        };
        let err = plugin
            .write_object_with_reader(
                &req_backup_escape,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut bslice,
            )
            .expect_err("backup_rel outside base_path must be rejected");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );

        // 5. temp_rel escaping base_path (opaque_key == base_path -> "corp/.ads-tmp-...") -> PERMISSION_DENIED
        let req_temp_escape = ConnectorWriteRequest {
            opaque_key: "corp/hr",
            create_backup_copy: false,
            backup_ext: None,
            ..req_reparse_file
        };
        let err = plugin
            .write_object_with_reader(
                &req_temp_escape,
                &mut SliceReader {
                    data: payload,
                    pos: 0,
                },
                &mut bslice,
            )
            .expect_err("temp_rel outside base_path must be rejected");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );

        assert!(
            state.lock().expect("lock").mutations.is_empty(),
            "rejected writes must perform 0 remote mutations"
        );
    }

    #[test]
    #[ignore = "requires live Samba SMB2/SMB3 instance (run with ADS_CONN_IT=1 in Task 2.4)"]
    fn integration_live_smb_smoke() {
        if std::env::var("ADS_CONN_IT").as_deref() != Ok("1") {
            return;
        }
        let cfg_json = std::env::var("ADS_SMB_TEST_CONFIG")
            .expect("ADS_SMB_TEST_CONFIG must be set when ADS_CONN_IT=1");
        let cfg = SmbConfig::from_json(cfg_json.as_bytes()).expect("valid SMB test config");
        let rt = Arc::new(PluginTokioRuntime::new("smb-it", DEFAULT_WORKER_THREADS).expect("rt"));
        let backend = RealSmbBackend::new(cfg, Arc::clone(&rt));
        rt.block_on(backend.test_connection())
            .expect("test_connection");
        backend.shutdown();
    }
}
