//! Pure-Rust SMB2/SMB3 backend built on `smb 0.13` with connection reuse, signing/encryption,
//! reparse-point skipping, atomic handle metadata, concurrent `SMB2 READ`, `CREATE_NEW` backup,
//! and atomic rename.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;

use ads_connector_common::runtime::PluginTokioRuntime;
use ads_plugin_sdk::{SdkError, SdkResult};
use smb::client::{Client, ClientConfig, UncPath};
use smb::connection::config::{ConnectionConfig, EncryptionMode};
use smb::resource::{Directory, File, FileCreateArgs, Resource, SetLen};
use smb::{
    CreateOptions, FileAccessMask, FileAttributes, FileBasicInformation,
    FileIdBothDirectoryInformation, FileInternalInformation, FileRenameInformation,
    FileStandardInformation, ShareAccessFlags,
};
use tokio::sync::Mutex;

use crate::config::{SmbConfig, to_smb_wire_path};
use crate::ntstatus::{
    is_connection_invalidating_io_error, is_connection_invalidating_smb_error, is_eof_io_error,
    map_smb_error, map_smb_io_error,
};

/// Windows FILETIME ticks (100ns intervals) between 1601-01-01 and 1970-01-01.
const WINDOWS_TO_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
/// Maximum SMB2 read/write chunk size per request (64 KiB).
const SMB_IO_CHUNK_BYTES: usize = 64 * 1024;

/// Metadata atomically extracted from an open SMB file handle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenedSmbMeta {
    /// Total file size in bytes.
    pub total_len: Option<u64>,
    /// Last modification timestamp in nanoseconds since Unix epoch.
    pub mtime_ns: Option<i64>,
    /// Stable file identifier (`file_id:size:mtime_ns` or `size:mtime_ns`).
    pub etag_or_inode: Option<String>,
}

/// Directory entry returned by `SMB2 QUERY_DIRECTORY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmbDirEntry {
    /// Entry file or directory name (single segment).
    pub name: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Last modification timestamp in nanoseconds since Unix epoch.
    pub mtime_ns: Option<i64>,
    /// Stable SMB file ID (`index_number` / `file_id`).
    pub file_id: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
    /// Whether this entry has `FILE_ATTRIBUTE_REPARSE_POINT` set (symlink/junction).
    pub is_reparse_point: bool,
}

/// Entry metadata returned by [`SmbBackend::stat_entry`] without following reparse points.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SmbEntryStat {
    /// File size in bytes (`0` for directories).
    pub size_bytes: u64,
    /// Last modification timestamp in nanoseconds since Unix epoch.
    pub mtime_ns: Option<i64>,
    /// Stable SMB file ID (`index_number` / `file_id`).
    pub file_id: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
    /// Whether this entry has `FILE_ATTRIBUTE_REPARSE_POINT` set (symlink/junction/DFS).
    pub is_reparse_point: bool,
    /// Stable file identifier (`smb:...`).
    pub etag_or_inode: Option<String>,
}

/// Boxed async future type alias for SMB backend traits.
pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Open SMB file abstraction supporting concurrent random-access reads.
pub(crate) trait SmbOpenFile: Send + Sync + fmt::Debug {
    fn read_at(&self, offset: u64, max_len: usize) -> BoxFuture<'_, SdkResult<Vec<u8>>>;
}

/// Runtime-bound shared cache slot for a reusable `smb::client::Client`.
///
/// Implementing [`Drop`] directly on the cache guarantees that even if the last [`Arc`] to the
/// cache is dropped from a non-Tokio host thread after a contended `try_lock()` during shutdown,
/// the contained `Arc<Client>` is always dropped inside `runtime.handle().enter()`.
struct ManagedClientCache {
    slot: Mutex<Option<Arc<Client>>>,
    runtime: Arc<PluginTokioRuntime>,
}

impl ManagedClientCache {
    fn new(runtime: Arc<PluginTokioRuntime>) -> Self {
        Self {
            slot: Mutex::new(None),
            runtime,
        }
    }

    fn evict_in_runtime(&self) {
        let _guard = self.runtime.handle().enter();
        if let Ok(mut guard) = self.slot.try_lock() {
            drop(guard.take());
        }
    }
}

impl Drop for ManagedClientCache {
    fn drop(&mut self) {
        let _guard = self.runtime.handle().enter();
        drop(self.slot.get_mut().take());
    }
}

type ClientCache = Arc<ManagedClientCache>;

/// Evicts `failed` from `cache` iff `cache` still points to that exact `Arc<Client>`.
///
/// Intentionally does NOT call `Client::close().await` under the lock (nor kill sibling handles);
/// dropping the cached `Arc` lets `smb`'s `Drop` handlers tear down the session once all live
/// file handles referencing it complete.
async fn invalidate_cached_client(cache: &ClientCache, failed: &Arc<Client>) {
    let mut guard = cache.slot.lock().await;
    if guard
        .as_ref()
        .is_some_and(|existing| Arc::ptr_eq(existing, failed))
    {
        let _ = guard.take();
    }
}

/// Live `smb::resource::File` handle backed by a shared `smb::client::Client`.
///
/// Holds `Arc<PluginTokioRuntime>` so `Drop` always enters the plugin's Tokio runtime context
/// before dropping `smb::resource::File`, `smb::client::Client`, and `cache` (whose `Drop` impls
/// call `tokio::task::spawn`).
struct LiveSmbFile {
    file: Option<Arc<File>>,
    client: Option<Arc<Client>>,
    cache: Option<ClientCache>,
    runtime: Arc<PluginTokioRuntime>,
    config: SmbConfig,
}

impl Drop for LiveSmbFile {
    fn drop(&mut self) {
        let _guard = self.runtime.handle().enter();
        drop(self.file.take());
        drop(self.client.take());
        drop(self.cache.take());
    }
}

impl fmt::Debug for LiveSmbFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveSmbFile").finish_non_exhaustive()
    }
}

impl SmbOpenFile for LiveSmbFile {
    fn read_at(&self, offset: u64, max_len: usize) -> BoxFuture<'_, SdkResult<Vec<u8>>> {
        Box::pin(async move {
            if max_len == 0 {
                return Ok(Vec::new());
            }
            let Some(file) = self.file.as_ref() else {
                return Err(SdkError::io("SMB file handle is closed"));
            };
            let to_read = max_len.min(SMB_IO_CHUNK_BYTES);
            let mut buf = vec![0_u8; to_read];
            match file.read_block(&mut buf, offset, None, false).await {
                Ok(n) => {
                    buf.truncate(n);
                    Ok(buf)
                }
                Err(e) if is_eof_io_error(&e) => Ok(Vec::new()),
                Err(e) => {
                    if is_connection_invalidating_io_error(&e)
                        && let Some(client) = self.client.as_ref()
                        && let Some(cache) = self.cache.as_ref()
                    {
                        invalidate_cached_client(cache, client).await;
                    }
                    Err(map_smb_io_error(&e, "SMB read_block failed", |s| {
                        self.config.sanitize_error(s)
                    }))
                }
            }
        })
    }
}

/// Async SMB backend abstraction enabling live `smb 0.13` execution and deterministic in-process mocks.
pub(crate) trait SmbBackend: Send + Sync + fmt::Debug {
    fn test_connection(&self) -> BoxFuture<'_, SdkResult<()>>;

    fn list_dir<'a>(&'a self, rel_dir: &'a str) -> BoxFuture<'a, SdkResult<Vec<SmbDirEntry>>>;

    fn open_read<'a>(
        &'a self,
        rel_path: &'a str,
    ) -> BoxFuture<'a, SdkResult<(OpenedSmbMeta, Arc<dyn SmbOpenFile>)>>;

    fn stat<'a>(&'a self, rel_path: &'a str) -> BoxFuture<'a, SdkResult<OpenedSmbMeta>>;

    fn stat_entry<'a>(&'a self, rel_path: &'a str) -> BoxFuture<'a, SdkResult<SmbEntryStat>>;

    fn write_new_file<'a>(
        &'a self,
        rel_path: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, SdkResult<()>>;

    fn create_backup_new<'a>(
        &'a self,
        src_rel_path: &'a str,
        backup_rel_path: &'a str,
    ) -> BoxFuture<'a, SdkResult<()>>;

    fn rename_replace<'a>(
        &'a self,
        temp_rel_path: &'a str,
        target_rel_path: &'a str,
    ) -> BoxFuture<'a, SdkResult<OpenedSmbMeta>>;

    fn delete_file<'a>(&'a self, rel_path: &'a str) -> BoxFuture<'a, ()>;

    /// Releases cached resources inside the plugin's Tokio runtime before shutdown.
    fn shutdown(&self) {}
}

/// Live pure-Rust `smb 0.13` backend with cached share session reuse.
pub struct RealSmbBackend {
    config: SmbConfig,
    cached_client: ClientCache,
    runtime: Arc<PluginTokioRuntime>,
}

impl Drop for RealSmbBackend {
    fn drop(&mut self) {
        self.evict_cached_client_in_runtime();
    }
}

impl fmt::Debug for RealSmbBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealSmbBackend")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl RealSmbBackend {
    /// Creates a new live SMB backend for `config`, bound to `runtime` for safe async `Drop`.
    #[must_use]
    pub fn new(config: SmbConfig, runtime: Arc<PluginTokioRuntime>) -> Self {
        Self {
            config,
            cached_client: Arc::new(ManagedClientCache::new(Arc::clone(&runtime))),
            runtime,
        }
    }

    fn evict_cached_client_in_runtime(&self) {
        self.cached_client.evict_in_runtime();
    }

    fn build_client_config(&self) -> ClientConfig {
        let encryption_mode = if self.config.require_encryption {
            EncryptionMode::Required
        } else {
            EncryptionMode::Allowed
        };
        let conn = ConnectionConfig {
            port: Some(self.config.port),
            timeout: Some(self.config.io_timeout),
            encryption_mode,
            // Enforce signing when require_signing = true by disallowing unsigned guest fallback.
            allow_unsigned_guest_access: !self.config.require_signing,
            ..ConnectionConfig::default()
        };
        ClientConfig {
            dfs: false,
            connection: conn,
            ..ClientConfig::default()
        }
    }

    fn share_unc(&self) -> SdkResult<UncPath> {
        let base = UncPath::new(&self.config.host).map_err(|e| {
            map_smb_error(&e, "invalid SMB host", |s| self.config.sanitize_error(s))
        })?;
        base.with_share(&self.config.share)
            .map_err(|e| map_smb_error(&e, "invalid SMB share", |s| self.config.sanitize_error(s)))
    }

    fn path_unc(&self, rel_path: &str) -> SdkResult<UncPath> {
        let share = self.share_unc()?;
        if rel_path.is_empty() {
            Ok(share)
        } else {
            Ok(share.with_path(&to_smb_wire_path(rel_path)))
        }
    }

    /// Returns a cached connected SMB [`Client`], establishing a new share session only on first
    /// use or after a disconnect.
    async fn get_or_connect_client(&self) -> SdkResult<Arc<Client>> {
        let mut guard = self.cached_client.slot.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let client = Arc::new(Client::new(self.build_client_config()));
        let share_unc = self.share_unc()?;
        let username = self.config.formatted_username();
        let password = self.config.password.as_str().to_owned();
        tokio::time::timeout(
            self.config.connect_timeout,
            client.share_connect(&share_unc, &username, password),
        )
        .await
        .map_err(|_| SdkError::io("SMB share connection timed out"))?
        .map_err(|e| {
            map_smb_error(&e, "SMB share connect failed", |s| {
                self.config.sanitize_error(s)
            })
        })?;
        *guard = Some(Arc::clone(&client));
        Ok(client)
    }

    /// Invalidates the cached [`Client`] when a transport/timeout/session-expiry error occurs
    /// on `failed`, comparing pointer identity so newer healthy clients are never evicted.
    async fn maybe_invalidate_client(&self, failed: &Arc<Client>, err: &smb::Error) {
        if is_connection_invalidating_smb_error(err) {
            invalidate_cached_client(&self.cached_client, failed).await;
        }
    }

    async fn map_and_maybe_invalidate(
        &self,
        failed: &Arc<Client>,
        err: &smb::Error,
        context: &str,
    ) -> SdkError {
        self.maybe_invalidate_client(failed, err).await;
        map_smb_error(err, context, |s| self.config.sanitize_error(s))
    }

    async fn map_io_and_maybe_invalidate(
        &self,
        failed: &Arc<Client>,
        err: &std::io::Error,
        context: &str,
    ) -> SdkError {
        if is_connection_invalidating_io_error(err) {
            invalidate_cached_client(&self.cached_client, failed).await;
        }
        map_smb_io_error(err, context, |s| self.config.sanitize_error(s))
    }

    async fn query_open_file_meta(
        &self,
        client: &Arc<Client>,
        file: &File,
    ) -> SdkResult<OpenedSmbMeta> {
        let basic: FileBasicInformation = match file.query_info().await {
            Ok(v) => v,
            Err(e) => {
                return Err(self
                    .map_and_maybe_invalidate(client, &e, "SMB query FileBasicInformation failed")
                    .await);
            }
        };
        self.query_open_file_meta_with_basic(client, file, &basic)
            .await
    }

    async fn query_open_file_meta_with_basic(
        &self,
        client: &Arc<Client>,
        file: &File,
        basic: &FileBasicInformation,
    ) -> SdkResult<OpenedSmbMeta> {
        let standard: FileStandardInformation = match file.query_info().await {
            Ok(v) => v,
            Err(e) => {
                return Err(self
                    .map_and_maybe_invalidate(
                        client,
                        &e,
                        "SMB query FileStandardInformation failed",
                    )
                    .await);
            }
        };
        let internal: Option<FileInternalInformation> = file.query_info().await.ok();

        let total_len = Some(standard.end_of_file);
        let mtime_ns = filetime_to_unix_ns(*basic.last_write_time);
        let file_id = internal.map(|i| i.index_number).filter(|&id| id != 0);
        let etag_or_inode = Some(format_smb_etag(file_id, standard.end_of_file, mtime_ns));

        Ok(OpenedSmbMeta {
            total_len,
            mtime_ns,
            etag_or_inode,
        })
    }
}

/// Builds `FileCreateArgs` for `RealSmbBackend::list_dir`.
///
/// Requests `FILE_READ_ATTRIBUTES` in addition to `FileCreateArgs::make_list_dir()` so
/// `query_info::<FileBasicInformation>()` succeeds on Windows SMB2/SMB3 and strict Samba shares,
/// and sets `FILE_OPEN_REPARSE_POINT` to detect symlink/junction/DFS directories without traversing.
fn build_list_dir_args() -> FileCreateArgs {
    let base_args = FileCreateArgs::make_list_dir();
    let dir_access = base_args.desired_access().with_file_read_attributes(true);
    let dir_opts = base_args.options().with_open_reparse_point(true);
    base_args
        .with_desired_access(dir_access)
        .with_options(dir_opts)
}

/// Builds `FileCreateArgs` for opening an existing regular file for read/stat/backup-source
/// without traversing reparse points.
fn build_open_read_no_reparse_args() -> FileCreateArgs {
    let base_args = FileCreateArgs::make_open_existing(
        FileAccessMask::new()
            .with_generic_read(true)
            .with_file_read_attributes(true),
    );
    let open_opts = base_args.options().with_open_reparse_point(true);
    base_args.with_options(open_opts).with_share_access(
        ShareAccessFlags::new()
            .with_read(true)
            .with_write(true)
            .with_delete(true),
    )
}

/// Builds `FileCreateArgs` for `RealSmbBackend::stat` without traversing reparse points.
fn build_stat_args() -> FileCreateArgs {
    build_open_read_no_reparse_args()
}

/// Builds `FileCreateArgs` for opening the source file in `RealSmbBackend::create_backup_new`
/// without traversing reparse points.
fn build_backup_source_args() -> FileCreateArgs {
    build_open_read_no_reparse_args()
}

async fn close_resource(res: Resource) {
    match res {
        Resource::Directory(d) => {
            let _ = d.close().await;
        }
        Resource::File(f) => {
            let _ = f.close().await;
        }
        Resource::Pipe(p) => {
            let _ = p.close().await;
        }
    }
}

impl SmbBackend for RealSmbBackend {
    fn test_connection(&self) -> BoxFuture<'_, SdkResult<()>> {
        Box::pin(async move {
            let client = self.get_or_connect_client().await?;
            let root = self.path_unc(&self.config.base_path)?;
            let res = match client
                .create_file(&root, &FileCreateArgs::make_list_dir())
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    return Err(self
                        .map_and_maybe_invalidate(
                            &client,
                            &e,
                            "SMB test_connection open root failed",
                        )
                        .await);
                }
            };
            close_resource(res).await;
            Ok(())
        })
    }

    fn list_dir<'a>(&'a self, rel_dir: &'a str) -> BoxFuture<'a, SdkResult<Vec<SmbDirEntry>>> {
        Box::pin(async move {
            let client = self.get_or_connect_client().await?;
            let dir_unc = self.path_unc(rel_dir)?;
            let dir_args = build_list_dir_args();
            let resource = match client.create_file(&dir_unc, &dir_args).await {
                Ok(r) => r,
                Err(e) => {
                    return Err(self
                        .map_and_maybe_invalidate(&client, &e, "SMB open directory failed")
                        .await);
                }
            };
            let Resource::Directory(dir) = resource else {
                close_resource(resource).await;
                return Err(SdkError::invalid_argument("SMB path is not a directory"));
            };
            let basic: FileBasicInformation = match dir.query_info().await {
                Ok(v) => v,
                Err(e) => {
                    let _ = dir.close().await;
                    return Err(self
                        .map_and_maybe_invalidate(
                            &client,
                            &e,
                            "SMB query directory FileBasicInformation failed",
                        )
                        .await);
                }
            };
            if basic.file_attributes.reparse_point() {
                let _ = dir.close().await;
                return Err(SdkError::permission_denied(
                    "SMB directory is a reparse point / symlink",
                ));
            }
            let dir = Arc::new(dir);
            let mut stream =
                match Directory::query::<FileIdBothDirectoryInformation>(&dir, "*").await {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = dir.close().await;
                        return Err(self
                            .map_and_maybe_invalidate(&client, &e, "SMB QueryDirectory failed")
                            .await);
                    }
                };

            let mut entries = Vec::new();
            while let Some(item) = futures::StreamExt::next(&mut stream).await {
                let info = match item {
                    Ok(v) => v,
                    Err(e) => {
                        drop(stream);
                        let _ = dir.close().await;
                        return Err(self
                            .map_and_maybe_invalidate(
                                &client,
                                &e,
                                "SMB QueryDirectory entry failed",
                            )
                            .await);
                    }
                };
                let name = info.file_name.to_string();
                if name == "." || name == ".." || name.is_empty() {
                    continue;
                }
                entries.push(SmbDirEntry {
                    name,
                    size_bytes: info.end_of_file,
                    mtime_ns: filetime_to_unix_ns(*info.last_write_time),
                    file_id: info.file_id,
                    is_dir: info.file_attributes.directory(),
                    is_reparse_point: info.file_attributes.reparse_point(),
                });
            }
            drop(stream);
            let _ = dir.close().await;
            Ok(entries)
        })
    }

    fn open_read<'a>(
        &'a self,
        rel_path: &'a str,
    ) -> BoxFuture<'a, SdkResult<(OpenedSmbMeta, Arc<dyn SmbOpenFile>)>> {
        Box::pin(async move {
            let client = self.get_or_connect_client().await?;
            let file_unc = self.path_unc(rel_path)?;
            let args = build_open_read_no_reparse_args();
            let resource = match client.create_file(&file_unc, &args).await {
                Ok(r) => r,
                Err(e) => {
                    return Err(self
                        .map_and_maybe_invalidate(&client, &e, "SMB open file for read failed")
                        .await);
                }
            };
            let Resource::File(file) = resource else {
                close_resource(resource).await;
                return Err(SdkError::invalid_argument(
                    "SMB target path is not a regular file",
                ));
            };
            let basic: FileBasicInformation = match file.query_info().await {
                Ok(v) => v,
                Err(e) => {
                    let _ = file.close().await;
                    return Err(self
                        .map_and_maybe_invalidate(
                            &client,
                            &e,
                            "SMB query FileBasicInformation failed",
                        )
                        .await);
                }
            };
            if basic.file_attributes.reparse_point() {
                let _ = file.close().await;
                return Err(SdkError::permission_denied(
                    "SMB file is a reparse point / symlink",
                ));
            }
            let meta = match self
                .query_open_file_meta_with_basic(&client, &file, &basic)
                .await
            {
                Ok(m) => m,
                Err(err) => {
                    let _ = file.close().await;
                    return Err(err);
                }
            };
            let open_file: Arc<dyn SmbOpenFile> = Arc::new(LiveSmbFile {
                file: Some(Arc::new(file)),
                client: Some(client),
                cache: Some(Arc::clone(&self.cached_client)),
                runtime: Arc::clone(&self.runtime),
                config: self.config.clone(),
            });
            Ok((meta, open_file))
        })
    }

    fn stat<'a>(&'a self, rel_path: &'a str) -> BoxFuture<'a, SdkResult<OpenedSmbMeta>> {
        Box::pin(async move {
            let client = self.get_or_connect_client().await?;
            let file_unc = self.path_unc(rel_path)?;
            let args = build_stat_args();
            let resource = match client.create_file(&file_unc, &args).await {
                Ok(r) => r,
                Err(e) => {
                    return Err(self
                        .map_and_maybe_invalidate(&client, &e, "SMB stat open file failed")
                        .await);
                }
            };
            let Resource::File(file) = resource else {
                close_resource(resource).await;
                return Err(SdkError::invalid_argument(
                    "SMB target path is not a regular file",
                ));
            };
            let basic: FileBasicInformation = match file.query_info().await {
                Ok(v) => v,
                Err(e) => {
                    let _ = file.close().await;
                    return Err(self
                        .map_and_maybe_invalidate(
                            &client,
                            &e,
                            "SMB query FileBasicInformation failed",
                        )
                        .await);
                }
            };
            if basic.file_attributes.reparse_point() {
                let _ = file.close().await;
                return Err(SdkError::permission_denied(
                    "SMB file is a reparse point / symlink",
                ));
            }
            let res = self
                .query_open_file_meta_with_basic(&client, &file, &basic)
                .await;
            let _ = file.close().await;
            res
        })
    }

    fn stat_entry<'a>(&'a self, rel_path: &'a str) -> BoxFuture<'a, SdkResult<SmbEntryStat>> {
        Box::pin(async move {
            let client = self.get_or_connect_client().await?;
            let unc = self.path_unc(rel_path)?;
            let args = FileCreateArgs::make_open_existing(
                FileAccessMask::new().with_file_read_attributes(true),
            )
            .with_options(CreateOptions::new().with_open_reparse_point(true))
            .with_share_access(
                ShareAccessFlags::new()
                    .with_read(true)
                    .with_write(true)
                    .with_delete(true),
            );

            let resource = match client.create_file(&unc, &args).await {
                Ok(r) => r,
                Err(e) => {
                    return Err(self
                        .map_and_maybe_invalidate(&client, &e, "SMB stat_entry open failed")
                        .await);
                }
            };

            match resource {
                Resource::Directory(dir) => {
                    let basic: FileBasicInformation = match dir.query_info().await {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = dir.close().await;
                            return Err(self
                                .map_and_maybe_invalidate(
                                    &client,
                                    &e,
                                    "SMB stat_entry directory FileBasicInformation failed",
                                )
                                .await);
                        }
                    };
                    let internal: Option<FileInternalInformation> = dir.query_info().await.ok();
                    let _ = dir.close().await;
                    Ok(SmbEntryStat {
                        size_bytes: 0,
                        mtime_ns: filetime_to_unix_ns(*basic.last_write_time),
                        file_id: internal.map_or(0, |i| i.index_number),
                        is_dir: true,
                        is_reparse_point: basic.file_attributes.reparse_point(),
                        etag_or_inode: None,
                    })
                }
                Resource::File(file) => {
                    let basic: FileBasicInformation = match file.query_info().await {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = file.close().await;
                            return Err(self
                                .map_and_maybe_invalidate(
                                    &client,
                                    &e,
                                    "SMB stat_entry FileBasicInformation failed",
                                )
                                .await);
                        }
                    };
                    let standard: FileStandardInformation = match file.query_info().await {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = file.close().await;
                            return Err(self
                                .map_and_maybe_invalidate(
                                    &client,
                                    &e,
                                    "SMB stat_entry FileStandardInformation failed",
                                )
                                .await);
                        }
                    };
                    let internal: Option<FileInternalInformation> = file.query_info().await.ok();
                    let _ = file.close().await;
                    let mtime_ns = filetime_to_unix_ns(*basic.last_write_time);
                    let file_id = internal.map_or(0, |i| i.index_number);
                    let etag = format_smb_etag(
                        (file_id != 0).then_some(file_id),
                        standard.end_of_file,
                        mtime_ns,
                    );
                    Ok(SmbEntryStat {
                        size_bytes: standard.end_of_file,
                        mtime_ns,
                        file_id,
                        is_dir: basic.file_attributes.directory(),
                        is_reparse_point: basic.file_attributes.reparse_point(),
                        etag_or_inode: Some(etag),
                    })
                }
                Resource::Pipe(pipe) => {
                    let _ = pipe.close().await;
                    Err(SdkError::invalid_argument(
                        "SMB target path is not a file or directory",
                    ))
                }
            }
        })
    }

    fn write_new_file<'a>(
        &'a self,
        rel_path: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, SdkResult<()>> {
        Box::pin(async move {
            let client = self.get_or_connect_client().await?;
            let unc = self.path_unc(rel_path)?;
            // `make_create_new` sets `CreateDisposition::Create` (CREATE_NEW).
            let args = FileCreateArgs::make_create_new(
                FileAttributes::new().with_normal(true),
                CreateOptions::new(),
            )
            .with_desired_access(
                FileAccessMask::new()
                    .with_generic_write(true)
                    .with_generic_read(true)
                    .with_delete(true),
            );

            let resource = match client.create_file(&unc, &args).await {
                Ok(r) => r,
                Err(e) => {
                    return Err(self
                        .map_and_maybe_invalidate(&client, &e, "SMB create temp file failed")
                        .await);
                }
            };
            let Resource::File(file) = resource else {
                close_resource(resource).await;
                return Err(SdkError::io("SMB temp create did not return a file handle"));
            };

            let mut offset = 0_u64;
            for chunk in payload.chunks(SMB_IO_CHUNK_BYTES) {
                let mut written = 0usize;
                while written < chunk.len() {
                    let n = match file.write_block(&chunk[written..], offset, None).await {
                        Ok(n) => n,
                        Err(e) => {
                            let _ = file.mark_for_deletion().await;
                            let _ = file.close().await;
                            return Err(self
                                .map_io_and_maybe_invalidate(&client, &e, "SMB write_block failed")
                                .await);
                        }
                    };
                    if n == 0 {
                        let _ = file.mark_for_deletion().await;
                        let _ = file.close().await;
                        return Err(SdkError::io("SMB write_block wrote 0 bytes"));
                    }
                    written += n;
                    offset = offset.saturating_add(u64::try_from(n).unwrap_or(0));
                }
            }
            if let Err(e) = file.flush().await {
                let _ = file.mark_for_deletion().await;
                let _ = file.close().await;
                return Err(self
                    .map_io_and_maybe_invalidate(&client, &e, "SMB flush temp file failed")
                    .await);
            }
            let _ = file.close().await;
            Ok(())
        })
    }

    #[allow(clippy::too_many_lines)]
    fn create_backup_new<'a>(
        &'a self,
        src_rel_path: &'a str,
        backup_rel_path: &'a str,
    ) -> BoxFuture<'a, SdkResult<()>> {
        Box::pin(async move {
            let client = self.get_or_connect_client().await?;
            let src_unc = self.path_unc(src_rel_path)?;
            let bak_unc = self.path_unc(backup_rel_path)?;

            let src_args = build_backup_source_args();
            let src_res = match client.create_file(&src_unc, &src_args).await {
                Ok(r) => r,
                Err(e) => {
                    return Err(self
                        .map_and_maybe_invalidate(&client, &e, "SMB open source for backup failed")
                        .await);
                }
            };
            let Resource::File(src_file) = src_res else {
                close_resource(src_res).await;
                return Err(SdkError::invalid_argument(
                    "SMB backup source is not a file",
                ));
            };
            let src_basic: FileBasicInformation = match src_file.query_info().await {
                Ok(v) => v,
                Err(e) => {
                    let _ = src_file.close().await;
                    return Err(self
                        .map_and_maybe_invalidate(
                            &client,
                            &e,
                            "SMB query backup source FileBasicInformation failed",
                        )
                        .await);
                }
            };
            if src_basic.file_attributes.reparse_point() {
                let _ = src_file.close().await;
                return Err(SdkError::permission_denied(
                    "SMB backup source is a reparse point / symlink",
                ));
            }

            // Strictly CREATE_NEW (`make_create_new` sets `CreateDisposition::Create`):
            // fails with STATUS_OBJECT_NAME_COLLISION -> SdkError::already_exists if backup exists.
            // Request `delete(true)` so a partial backup can be atomically marked for deletion on error.
            let bak_args = FileCreateArgs::make_create_new(
                FileAttributes::new().with_normal(true),
                CreateOptions::new(),
            )
            .with_desired_access(
                FileAccessMask::new()
                    .with_generic_write(true)
                    .with_generic_read(true)
                    .with_delete(true),
            );
            let bak_res = match client.create_file(&bak_unc, &bak_args).await {
                Ok(r) => r,
                Err(e) => {
                    let _ = src_file.close().await;
                    return Err(self
                        .map_and_maybe_invalidate(&client, &e, "SMB CREATE_NEW backup failed")
                        .await);
                }
            };
            let Resource::File(bak_file) = bak_res else {
                close_resource(bak_res).await;
                let _ = src_file.close().await;
                return Err(SdkError::io("SMB backup create did not return a file"));
            };

            // Try server-side copy first; fall back to read/write copy if server lacks SRV_COPYCHUNK.
            let copy_res: SdkResult<Option<u64>> = if bak_file.srv_copy(&src_file).await.is_ok() {
                Ok(None)
            } else {
                let mut offset = 0_u64;
                let mut buf = vec![0_u8; SMB_IO_CHUNK_BYTES];
                loop {
                    let n = match src_file.read_block(&mut buf, offset, None, false).await {
                        Ok(0) => break Ok(Some(offset)),
                        Ok(n) => n,
                        Err(e) if is_eof_io_error(&e) => break Ok(Some(offset)),
                        Err(e) => {
                            break Err(self
                                .map_io_and_maybe_invalidate(&client, &e, "SMB backup read failed")
                                .await);
                        }
                    };
                    let mut written = 0usize;
                    let mut write_err = None;
                    while written < n {
                        match bak_file
                            .write_block(
                                &buf[written..n],
                                offset.saturating_add(u64::try_from(written).unwrap_or(0)),
                                None,
                            )
                            .await
                        {
                            Ok(0) => {
                                write_err =
                                    Some(SdkError::io("SMB backup write_block wrote 0 bytes"));
                                break;
                            }
                            Ok(w) => written += w,
                            Err(e) => {
                                write_err = Some(
                                    self.map_io_and_maybe_invalidate(
                                        &client,
                                        &e,
                                        "SMB backup write failed",
                                    )
                                    .await,
                                );
                                break;
                            }
                        }
                    }
                    if let Some(err) = write_err {
                        break Err(err);
                    }
                    offset = offset.saturating_add(u64::try_from(n).unwrap_or(0));
                }
            };

            // If fallback ran after a failed `srv_copy` that pre-extended `bak_file`, truncate to `offset`.
            let copy_res = match copy_res {
                Ok(Some(final_len)) => match bak_file.set_len(final_len).await {
                    Ok(()) => Ok(()),
                    Err(e) => Err(self
                        .map_and_maybe_invalidate(&client, &e, "SMB backup truncate failed")
                        .await),
                },
                Ok(None) => Ok(()),
                Err(err) => Err(err),
            };

            let flush_res = match copy_res {
                Ok(()) => match bak_file.flush().await {
                    Ok(()) => Ok(()),
                    Err(e) => Err(self
                        .map_io_and_maybe_invalidate(&client, &e, "SMB backup flush failed")
                        .await),
                },
                Err(err) => Err(err),
            };

            if let Err(err) = flush_res {
                let _ = bak_file.mark_for_deletion().await;
                let _ = bak_file.close().await;
                let _ = src_file.close().await;
                return Err(err);
            }

            let _ = bak_file.close().await;
            let _ = src_file.close().await;
            Ok(())
        })
    }

    fn rename_replace<'a>(
        &'a self,
        temp_rel_path: &'a str,
        target_rel_path: &'a str,
    ) -> BoxFuture<'a, SdkResult<OpenedSmbMeta>> {
        Box::pin(async move {
            let client = self.get_or_connect_client().await?;
            let temp_unc = self.path_unc(temp_rel_path)?;
            let args = FileCreateArgs::make_open_existing(
                FileAccessMask::new()
                    .with_delete(true)
                    .with_generic_read(true)
                    .with_generic_write(true),
            )
            .with_share_access(
                ShareAccessFlags::new()
                    .with_read(true)
                    .with_write(true)
                    .with_delete(true),
            );
            let res = match client.create_file(&temp_unc, &args).await {
                Ok(r) => r,
                Err(e) => {
                    return Err(self
                        .map_and_maybe_invalidate(
                            &client,
                            &e,
                            "SMB open temp file for rename failed",
                        )
                        .await);
                }
            };
            let Resource::File(temp_file) = res else {
                close_resource(res).await;
                return Err(SdkError::io("SMB temp handle is not a file"));
            };

            let target_wire = to_smb_wire_path(target_rel_path);
            let rename_info = FileRenameInformation {
                replace_if_exists: true.into(),
                root_directory: 0,
                file_name: target_wire.as_str().into(),
            };
            if let Err(e) = temp_file.set_info(rename_info).await {
                let _ = temp_file.close().await;
                return Err(self
                    .map_and_maybe_invalidate(
                        &client,
                        &e,
                        "SMB FileRenameInformation(ReplaceIfExists=true) failed",
                    )
                    .await);
            }

            // Post-commit invariant: rename succeeded; metadata query is best-effort and must not
            // turn a committed write into an error.
            let meta = self
                .query_open_file_meta(&client, &temp_file)
                .await
                .unwrap_or_default();
            let _ = temp_file.close().await;
            Ok(meta)
        })
    }

    fn delete_file<'a>(&'a self, rel_path: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Ok(client) = self.get_or_connect_client().await else {
                return;
            };
            let Ok(unc) = self.path_unc(rel_path) else {
                return;
            };
            let args = FileCreateArgs::make_open_existing(FileAccessMask::new().with_delete(true))
                .with_share_access(
                    ShareAccessFlags::new()
                        .with_read(true)
                        .with_write(true)
                        .with_delete(true),
                );
            if let Ok(res) = client.create_file(&unc, &args).await {
                if let Resource::File(file) = res {
                    let _ = file.mark_for_deletion().await;
                    let _ = file.close().await;
                } else {
                    close_resource(res).await;
                }
            }
        })
    }

    fn shutdown(&self) {
        self.evict_cached_client_in_runtime();
    }
}

/// Converts a Windows `FILETIME` (100ns ticks since 1601-01-01 UTC) into Unix epoch nanoseconds.
#[must_use]
pub fn filetime_to_unix_ns(filetime_ticks: u64) -> Option<i64> {
    if filetime_ticks == 0 {
        return None;
    }
    let delta_ticks = i128::from(filetime_ticks) - i128::from(WINDOWS_TO_UNIX_EPOCH_TICKS);
    let nanos = delta_ticks.checked_mul(100)?;
    i64::try_from(nanos).ok()
}

/// Formats a stable SMB ETag/inode string from `file_id`, `size_bytes`, and `mtime_ns`.
#[must_use]
pub fn format_smb_etag(file_id: Option<u64>, size_bytes: u64, mtime_ns: Option<i64>) -> String {
    match (file_id, mtime_ns) {
        (Some(id), Some(mt)) => format!("smb:{id:016x}:{size_bytes}:{mt}"),
        (Some(id), None) => format!("smb:{id:016x}:{size_bytes}"),
        (None, Some(mt)) => format!("smb:{size_bytes}:{mt}"),
        (None, None) => format!("smb:{size_bytes}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_windows_filetime_to_unix_nanoseconds() {
        assert_eq!(filetime_to_unix_ns(0), None);
        assert_eq!(filetime_to_unix_ns(WINDOWS_TO_UNIX_EPOCH_TICKS), Some(0));
        // 1 second after Unix epoch
        assert_eq!(
            filetime_to_unix_ns(WINDOWS_TO_UNIX_EPOCH_TICKS + 10_000_000),
            Some(1_000_000_000)
        );
    }

    #[test]
    fn invalidate_cached_client_checks_ptr_identity() {
        use ads_connector_common::runtime::DEFAULT_WORKER_THREADS;

        let rt =
            Arc::new(PluginTokioRuntime::new("smb-inv-test", DEFAULT_WORKER_THREADS).expect("rt"));
        let cache: ClientCache = Arc::new(ManagedClientCache::new(Arc::clone(&rt)));
        rt.block_on(async {
            let client_a = Arc::new(Client::new(ClientConfig::default()));
            let client_b = Arc::new(Client::new(ClientConfig::default()));
            *cache.slot.lock().await = Some(Arc::clone(&client_b));

            // Stale error on client_a must NOT evict newer client_b.
            invalidate_cached_client(&cache, &client_a).await;
            assert!(
                cache
                    .slot
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(|c| Arc::ptr_eq(c, &client_b))
            );

            // Matching client_b IS evicted cleanly without blocking.
            invalidate_cached_client(&cache, &client_b).await;
            assert!(cache.slot.lock().await.is_none());
        });
        drop(cache);
        drop(rt);
    }

    #[test]
    fn list_dir_and_file_open_args_request_read_attributes_and_open_reparse_point() {
        let dir_args = build_list_dir_args();
        assert!(dir_args.desired_access().file_read_attributes());
        assert!(dir_args.options().open_reparse_point());

        for args in [
            build_open_read_no_reparse_args(),
            build_stat_args(),
            build_backup_source_args(),
        ] {
            assert!(args.desired_access().generic_read());
            assert!(args.desired_access().file_read_attributes());
            assert!(args.options().open_reparse_point());
        }
    }

    #[test]
    fn real_smb_backend_drops_cached_client_safely_outside_tokio_context() {
        use ads_connector_common::runtime::DEFAULT_WORKER_THREADS;

        let rt =
            Arc::new(PluginTokioRuntime::new("smb-drop-test", DEFAULT_WORKER_THREADS).expect("rt"));
        let cfg = SmbConfig::from_json(br#"{"host":"127.0.0.1","share":"docs"}"#).expect("cfg");
        let backend = RealSmbBackend::new(cfg, Arc::clone(&rt));
        assert!(!backend.build_client_config().dfs);
        rt.block_on(async {
            let client = Arc::new(Client::new(backend.build_client_config()));
            *backend.cached_client.slot.lock().await = Some(client);
        });
        // Even if backend shutdown fails to evict (contended lock) and a cloned cache Arc is
        // dropped last on a plain OS thread, ManagedClientCache::drop enters Tokio safely!
        let extra_cache_ref = Arc::clone(&backend.cached_client);
        let guard = extra_cache_ref.slot.try_lock().expect("lock");
        drop(backend);
        assert!(guard.is_some());
        drop(guard);
        drop(extra_cache_ref);
        drop(rt);
    }
}
