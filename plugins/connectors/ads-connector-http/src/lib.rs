//! Read-only HTTP(S) file/object connector plugin (`ADS_ABI_V1` v1.5).

pub mod client;
pub mod config;
pub mod html;

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_connector_common::filter::compile_glob_filter;
use ads_connector_common::runtime::{DEFAULT_WORKER_THREADS, PluginTokioRuntime};
use ads_connector_common::uri::{extract_extension, extract_file_name};
use ads_plugin_sdk::traits::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpenMode,
    ConnectorOpenOptions, ConnectorPlugin, ConnectorWriteReader, ConnectorWriteRequest,
    ConnectorWriteResult, DiscoverCallbacks, DiscoveredObject, MutableSlice, NativePlugin,
    OwnedRecordRow,
};
use ads_plugin_sdk::{
    ADS_ABI_MINOR_V1_5, ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_RANDOM_ACCESS,
    ADS_CONNECTOR_CAP_TEST_CONNECTION, ConnectorCallCancel, ConnectorCancelToken,
    ConnectorListPage, ConnectorListRequest, HostContext, SdkError, SdkResult,
};
use reqwest::Response;
use tokio::sync::Mutex;
use url::Url;

use crate::client::{HttpConnectorClient, OpenedHttpMeta};
use crate::config::{
    HttpConfig, canonical_http_key, format_safe_url, is_same_origin, sanitize_http_uri_to_key,
};
use crate::html::extract_same_origin_links;

/// Maximum HTML bytes buffered per page for `<a href>` link extraction (4 MiB).
const MAX_HTML_CRAWL_BYTES: usize = 4 * 1024 * 1024;

/// Read-only HTTP(S) file/object connector plugin.
pub struct HttpConnector {
    config: HttpConfig,
    client: HttpConnectorClient,
    runtime: Arc<PluginTokioRuntime>,
}

impl fmt::Debug for HttpConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConnector")
            .field("config", &self.config)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

struct ReadStreamState {
    response: Option<Response>,
    pending: Vec<u8>,
    pending_pos: usize,
    bytes_read: u64,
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

/// Active HTTP(S) object handle supporting atomic metadata, sequential streaming, and `Range` reads.
pub struct HttpObjectHandle {
    url: Url,
    mode: ConnectorOpenMode,
    meta: OpenedHttpMeta,
    stream: Mutex<ReadStreamState>,
    random_cursor: AtomicU64,
    cancel: ConnectorCancelToken,
}

impl fmt::Debug for HttpObjectHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpObjectHandle")
            .field("url", &format_safe_url(&self.url))
            .field("mode", &self.mode)
            .field("meta", &self.meta)
            .finish_non_exhaustive()
    }
}

impl NativePlugin for HttpConnector {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = HttpConfig::from_json(cfg_json)?;
        let client = HttpConnectorClient::new(&config)?;
        let runtime = Arc::new(PluginTokioRuntime::new("http", DEFAULT_WORKER_THREADS)?);
        Ok(Self {
            config,
            client,
            runtime,
        })
    }
}

impl ConnectorPlugin for HttpConnector {
    type ObjectHandle = HttpObjectHandle;

    fn capabilities(&self) -> ConnectorCapabilities {
        ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_BYTE_READ
                | ADS_CONNECTOR_CAP_RANDOM_ACCESS
                | ADS_CONNECTOR_CAP_TEST_CONNECTION,
            max_concurrent_opens: 8,
            uri_schemes: vec![String::from("http"), String::from("https")],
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
        _req: &ConnectorListRequest<'_>,
        _cancel: &ConnectorCallCancel<'_>,
    ) -> SdkResult<ConnectorListPage> {
        Err(SdkError::unsupported(
            "HTTP connector does not support list_children",
        ))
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
        self.open_http_handle(opaque_key, &opts)
    }

    fn open_object_v2(
        &self,
        _host: &HostContext<'_>,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<Self::ObjectHandle> {
        self.open_http_handle(opaque_key, opts)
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
            return Err(SdkError::cancelled("HTTP read cancelled"));
        }
        if handle.mode == ConnectorOpenMode::RandomAccess && handle.meta.supports_random_access {
            let offset = handle.random_cursor.load(Ordering::SeqCst);
            let n = self.read_bytes_at(handle, offset, out_buf)?;
            handle
                .random_cursor
                .fetch_add(u64::try_from(n).unwrap_or(0), Ordering::SeqCst);
            return Ok(n);
        }

        let cancel = handle.cancel.clone();
        let max_bytes = self.config.max_bytes_per_object;
        self.runtime.block_on_cancellable(
            async {
                let mut state = handle.stream.lock().await;
                if state.pending_pos < state.pending.len() {
                    let avail = state.pending.len() - state.pending_pos;
                    let take = avail.min(out_buf.len());
                    let next_total = state
                        .bytes_read
                        .saturating_add(u64::try_from(take).unwrap_or(0));
                    if max_bytes > 0 && next_total > max_bytes {
                        return Err(SdkError::resource_limit(format!(
                            "HTTP stream exceeded max_bytes_per_object ({max_bytes} bytes)"
                        )));
                    }
                    out_buf[..take].copy_from_slice(
                        &state.pending[state.pending_pos..state.pending_pos + take],
                    );
                    state.pending_pos += take;
                    state.bytes_read = next_total;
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
                        let next_total = state
                            .bytes_read
                            .saturating_add(u64::try_from(take).unwrap_or(0));
                        if max_bytes > 0 && next_total > max_bytes {
                            return Err(SdkError::resource_limit(format!(
                                "HTTP stream exceeded max_bytes_per_object ({max_bytes} bytes)"
                            )));
                        }
                        out_buf[..take].copy_from_slice(&chunk[..take]);
                        state.bytes_read = next_total;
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
                            .sanitize_error(&format!("HTTP stream read failed: {err}")),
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
            return Err(SdkError::cancelled("HTTP range read cancelled"));
        }
        if !handle.meta.supports_random_access {
            return Err(SdkError::unsupported(
                "HTTP server does not advertise Accept-Ranges: bytes for random access",
            ));
        }

        let client = self.client.clone();
        let url = handle.url.clone();
        let total_len = handle.meta.total_len;
        let max_len = out_buf.len();
        let cancel = handle.cancel.clone();

        let bytes = self.runtime.block_on_cancellable(
            async move { client.read_range(&url, offset, total_len, max_len).await },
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
            "HTTP file_object connector does not support tabular record streams",
        ))
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        _segments_json: &[u8],
        _out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        Err(SdkError::unsupported(
            "HTTP file_object connector uses byte reads rather than DB locator slices",
        ))
    }

    fn write_object(
        &self,
        _host: &HostContext<'_>,
        _req: &ConnectorWriteRequest<'_>,
        _reader: &mut ConnectorWriteReader<'_>,
        _backup_uri: &mut MutableSlice<'_>,
    ) -> SdkResult<ConnectorWriteResult> {
        Err(SdkError::unsupported("http connector is read-only"))
    }

    fn resolve_uri_to_key(
        &self,
        uri: &str,
        out_opaque_key: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let key = sanitize_http_uri_to_key(uri)?;
        out_opaque_key.write_bytes(key.as_bytes())
    }
}

impl HttpConnector {
    fn test_connection_detail<C: Fn() -> bool>(&self, is_cancelled: C) -> SdkResult<String> {
        let first_seed = self
            .config
            .seed_urls
            .first()
            .ok_or_else(|| SdkError::invalid_argument("seed_urls must not be empty"))?
            .clone();
        let client = self.client.clone();
        let effective = self.runtime.block_on_cancellable(
            async move { client.probe_connection(&first_seed).await },
            is_cancelled,
        )?;
        Ok(format!("connected (HTTP): {}", format_safe_url(&effective)))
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
        if !selected_roots.is_empty() {
            return Err(SdkError::unsupported(
                "HTTP connector does not support selected_roots",
            ));
        }
        let filter = compile_glob_filter(
            &self.config.include_globs,
            &self.config.exclude_globs,
            include_globs_json,
            exclude_globs_json,
        )?;
        let max_per_object =
            effective_max_size(self.config.max_bytes_per_object, ctx_max_file_size);
        let max_total = self.config.max_total_bytes;

        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(Url, usize, Url)> = VecDeque::new();
        for seed in &self.config.seed_urls {
            let key = canonical_http_key(seed);
            if visited.insert(key) {
                queue.push_back((seed.clone(), 0, seed.clone()));
            }
        }

        let mut pages_visited: usize = 0;
        let mut total_bytes_seen: u64 = 0;

        while let Some((url, depth, seed_origin)) = queue.pop_front() {
            if sink.is_cancelled() {
                return Err(SdkError::cancelled("HTTP discovery cancelled"));
            }
            if pages_visited >= self.config.max_pages {
                break;
            }
            if max_total > 0 && total_bytes_seen >= max_total {
                break;
            }

            let current_key = canonical_http_key(&url);
            let client = self.client.clone();
            let collect_html = depth < self.config.max_depth;
            let html_limit = if max_per_object > 0 {
                usize::try_from(max_per_object)
                    .unwrap_or(MAX_HTML_CRAWL_BYTES)
                    .min(MAX_HTML_CRAWL_BYTES)
            } else {
                MAX_HTML_CRAWL_BYTES
            };
            let req_url = url.clone();

            let is_cancelled = || sink.is_cancelled();
            let fetch = self.runtime.block_on_cancellable(
                async {
                    client.wait_rate_limit(&is_cancelled).await?;
                    client
                        .fetch_for_discovery(&req_url, collect_html, html_limit)
                        .await
                },
                is_cancelled,
            )?;

            pages_visited += 1;

            let (size, budget_bytes) = Self::discovery_size_and_budget(&fetch);
            let effective_key = canonical_http_key(&fetch.effective_url);
            // Deduplicate if a redirect landed on an already-visited URL.
            if effective_key != current_key && !visited.insert(effective_key.clone()) {
                continue;
            }

            let path_for_glob = fetch.effective_url.path().trim_start_matches('/');
            let html_exceeded_per_object_limit = max_per_object > 0
                && fetch.html_overflowed
                && u64::try_from(html_limit).unwrap_or(u64::MAX) >= max_per_object;
            let size_ok =
                !html_exceeded_per_object_limit && (max_per_object == 0 || size <= max_per_object);

            if size_ok && filter.is_allowed(path_for_glob) {
                let total_ok =
                    max_total == 0 || total_bytes_seen.saturating_add(budget_bytes) <= max_total;
                if total_ok {
                    total_bytes_seen = total_bytes_seen.saturating_add(budget_bytes);
                    let display_uri = format_safe_url(&fetch.effective_url);
                    let file_name = extract_file_name(fetch.effective_url.path());
                    let extension = file_name.and_then(extract_extension);

                    sink.emit_object(&DiscoveredObject {
                        uri: &display_uri,
                        source_id: &display_uri,
                        total_bytes: size,
                        mtime_ns: fetch.meta.mtime_ns,
                        file_name,
                        extension: extension.as_deref(),
                        mime_hint: fetch.meta.content_type.as_deref(),
                        opaque_key: &effective_key,
                        etag_or_inode: fetch.meta.etag.as_deref(),
                        content_sha256: None,
                    })?;
                }
            }

            if depth < self.config.max_depth
                && let Some(html_body) = fetch.html_body.as_deref()
            {
                for link in extract_same_origin_links(&fetch.effective_url, html_body) {
                    if !is_same_origin(&seed_origin, &link) {
                        continue;
                    }
                    let link_key = canonical_http_key(&link);
                    if visited.insert(link_key) {
                        queue.push_back((link, depth + 1, seed_origin.clone()));
                    }
                }
            }
        }

        Ok(())
    }

    /// Returns `(reported_total_bytes, budget_bytes)` for a discovered HTTP object.
    ///
    /// When an HTML response without `Content-Length` overflows the crawl cap, `reported_total_bytes`
    /// stays `0` (unknown size) while `budget_bytes` uses `bytes_read + 1` so `max_total_bytes` still
    /// accounts for the overflowing page.
    fn discovery_size_and_budget(fetch: &client::DiscoveryFetch) -> (u64, u64) {
        let size = fetch.meta.total_len.unwrap_or(if fetch.html_overflowed {
            0
        } else {
            fetch.bytes_read
        });
        let budget = fetch.meta.total_len.unwrap_or(if fetch.html_overflowed {
            fetch.bytes_read.saturating_add(1)
        } else {
            fetch.bytes_read
        });
        (size, budget)
    }

    fn open_http_handle(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<HttpObjectHandle> {
        let sanitized = sanitize_http_uri_to_key(opaque_key)?;
        let url = Url::parse(&sanitized)
            .map_err(|err| SdkError::invalid_argument(format!("invalid HTTP opaque_key: {err}")))?;
        if opts.mode == ConnectorOpenMode::RecordStream {
            return Err(SdkError::unsupported(
                "HTTP file_object connector does not support RecordStream mode",
            ));
        }

        let client = self.client.clone();
        let req_url = url.clone();
        let cancel = opts.cancel.clone();

        match opts.mode {
            ConnectorOpenMode::Read => {
                let (meta, response) = self.runtime.block_on_cancellable(
                    async move { client.open_get_stream(&req_url).await },
                    || cancel.is_cancelled(),
                )?;
                if self.config.max_bytes_per_object > 0
                    && let Some(total) = meta.total_len
                    && total > self.config.max_bytes_per_object
                {
                    return Err(SdkError::resource_limit(format!(
                        "HTTP object size ({total} bytes) exceeds max_bytes_per_object ({})",
                        self.config.max_bytes_per_object
                    )));
                }
                let effective = meta.effective_url.clone().unwrap_or(url);
                Ok(HttpObjectHandle {
                    url: effective,
                    mode: ConnectorOpenMode::Read,
                    meta,
                    stream: Mutex::new(ReadStreamState {
                        response: Some(response),
                        pending: Vec::new(),
                        pending_pos: 0,
                        bytes_read: 0,
                        eof: false,
                    }),
                    random_cursor: AtomicU64::new(0),
                    cancel,
                })
            }
            ConnectorOpenMode::RandomAccess => {
                let (meta, fallback_resp) = self.runtime.block_on_cancellable(
                    async move { client.open_random_access(&req_url).await },
                    || cancel.is_cancelled(),
                )?;
                if self.config.max_bytes_per_object > 0
                    && let Some(total) = meta.total_len
                    && total > self.config.max_bytes_per_object
                {
                    return Err(SdkError::resource_limit(format!(
                        "HTTP object size ({total} bytes) exceeds max_bytes_per_object ({})",
                        self.config.max_bytes_per_object
                    )));
                }
                let effective = meta.effective_url.clone().unwrap_or(url);
                let has_stream = fallback_resp.is_some();
                Ok(HttpObjectHandle {
                    url: effective,
                    mode: ConnectorOpenMode::RandomAccess,
                    meta,
                    stream: Mutex::new(ReadStreamState {
                        response: fallback_resp,
                        pending: Vec::new(),
                        pending_pos: 0,
                        bytes_read: 0,
                        eof: !has_stream,
                    }),
                    random_cursor: AtomicU64::new(0),
                    cancel,
                })
            }
            ConnectorOpenMode::RecordStream => unreachable!(),
        }
    }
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
    plugin: HttpConnector,
    id: "ads-connector-http",
    version: env!("CARGO_PKG_VERSION"),
    flags: PLUGIN_ABI_FLAGS,
);

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use ads_plugin::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::{
        ADS_CONNECTOR_CAP_CURSOR_RESUME, ADS_CONNECTOR_CAP_LIST_CHILDREN,
        ADS_CONNECTOR_CAP_MULTI_ROOT, ADS_CONNECTOR_CAP_RECORD_STREAM,
        ADS_CONNECTOR_CAP_WRITE_BACK,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Debug, Clone)]
    struct RecordedReq {
        method: String,
        target: String,
        headers: Vec<(String, String)>,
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
        fn html(status: u16, body: impl Into<String>) -> Self {
            Self {
                status,
                headers: vec![(
                    String::from("Content-Type"),
                    String::from("text/html; charset=utf-8"),
                )],
                body: body.into().into_bytes(),
            }
        }

        fn bytes(status: u16, body: Vec<u8>) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body,
            }
        }

        fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
            self.headers.push((k.into(), v.into()));
            self
        }
    }

    fn spawn_mock_http<F>(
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
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                headers.push((k.trim().to_owned(), v.trim().to_owned()));
                            }
                        }
                        let req = RecordedReq {
                            method: method.clone(),
                            target,
                            headers,
                        };
                        rec.lock().expect("lock").push(req.clone());
                        let resp = h(&req);
                        let omit_cl = resp
                            .headers
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case("x-omit-content-length"));
                        let mut raw = if omit_cl {
                            format!("HTTP/1.1 {} Status\r\nConnection: close\r\n", resp.status)
                        } else {
                            format!(
                                "HTTP/1.1 {} Status\r\nContent-Length: {}\r\nConnection: close\r\n",
                                resp.status,
                                resp.body.len()
                            )
                        };
                        for (k, v) in resp.headers {
                            use std::fmt::Write as _;
                            if k.eq_ignore_ascii_case("x-omit-content-length") {
                                continue;
                            }
                            let _ = write!(raw, "{k}: {v}\r\n");
                        }
                        raw.push_str("\r\n");
                        let _ = stream.write_all(raw.as_bytes()).await;
                        if method != "HEAD" {
                            let _ = stream.write_all(&resp.body).await;
                        }
                    });
                }
            });
            port
        });

        (port, recorded)
    }

    fn make_plugin(cfg_json: &serde_json::Value) -> HttpConnector {
        let cfg = HttpConfig::from_json(cfg_json.to_string().as_bytes()).expect("cfg");
        let client = HttpConnectorClient::new(&cfg).expect("client");
        let runtime =
            Arc::new(PluginTokioRuntime::new("http-test", DEFAULT_WORKER_THREADS).expect("rt"));
        HttpConnector {
            config: cfg,
            client,
            runtime,
        }
    }

    #[derive(Default)]
    struct UriSink {
        uris: Vec<String>,
    }

    impl DiscoverSink for UriSink {
        fn is_cancelled(&self) -> bool {
            false
        }

        fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()> {
            self.uris.push(obj.uri.to_owned());
            Ok(())
        }
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_text =
            std::fs::read_to_string(crate_dir.join("manifest.toml")).expect("read manifest.toml");
        let manifest =
            PluginManifest::from_toml_unchecked_core(&manifest_text).expect("valid manifest.toml");
        assert_eq!(manifest.id, "ads-connector-http");

        let schema_text = std::fs::read_to_string(crate_dir.join("config.schema.json"))
            .expect("read config.schema.json");
        let schema = ConfigSchema::from_json_str(&schema_text).expect("valid json schema");
        let secrets = schema.secret_field_paths().expect("secret paths");
        assert!(secrets.contains("password"));
        assert!(secrets.contains("bearer_token"));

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
    fn capabilities_are_strictly_read_only() {
        let plugin = make_plugin(&serde_json::json!({
            "seed_urls": ["http://127.0.0.1:8080/index.html"]
        }));
        let caps = plugin.capabilities();
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_BYTE_READ, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_RANDOM_ACCESS, 0);
        assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_TEST_CONNECTION, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_WRITE_BACK, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_RECORD_STREAM, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_CURSOR_RESUME, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_LIST_CHILDREN, 0);
        assert_eq!(caps.cap_flags & ADS_CONNECTOR_CAP_MULTI_ROOT, 0);
        assert_eq!(caps.uri_schemes, vec!["http", "https"]);
    }

    #[test]
    fn list_children_returns_unsupported() {
        let plugin = make_plugin(&serde_json::json!({
            "seed_urls": ["http://127.0.0.1:8080/index.html"]
        }));
        let host = HostContext::empty();
        let cancel = ConnectorCallCancel::none();
        let req = ConnectorListRequest {
            parent_key: None,
            prefix_filter: None,
            cursor: None,
            page_size: 0,
        };
        let err = plugin
            .list_children(&host, &req, &cancel)
            .expect_err("HTTP connector must not support list_children");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED);
    }

    #[test]
    fn discover_v2_rejects_non_empty_selected_roots_without_network() {
        let srv_rt =
            PluginTokioRuntime::new("http-mock-roots", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_http(&srv_rt, |_req| {
            MockResp::html(200, "should never be requested")
        });

        let plugin = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port}/index.html")]
        }));
        let mut sink = UriSink::default();
        let roots = vec![String::from("docs")];
        let err = plugin
            .discover_objects_with_roots_sink(0, None, None, &roots, &mut sink)
            .expect_err("HTTP connector must reject selected_roots");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED);
        assert_eq!(sink.uris, Vec::<String>::new());
        assert!(
            recorded.lock().expect("lock").is_empty(),
            "must not issue any HTTP requests when selected_roots is non-empty"
        );
        drop(srv_rt);
    }

    #[test]
    fn mock_http_max_depth_zero_visits_only_seeds() {
        let srv_rt = PluginTokioRuntime::new("http-mock-d0", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, recorded) = spawn_mock_http(&srv_rt, |req| match req.target.as_str() {
            "/index.html" => MockResp::html(200, r#"<a href="/child.html">Child</a>"#),
            "/child.html" => MockResp::html(200, "should not be fetched"),
            _ => MockResp::bytes(404, b"not found".to_vec()),
        });

        let plugin = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port}/index.html")]
        }));
        assert_eq!(plugin.config.max_depth, 0);

        let mut sink = UriSink::default();
        plugin
            .discover_objects_with_sink(0, None, None, &mut sink)
            .expect("discover");

        assert_eq!(
            sink.uris,
            vec![format!("http://127.0.0.1:{port}/index.html")]
        );
        let reqs = recorded.lock().expect("lock");
        assert!(
            reqs.iter()
                .all(|r| r.target == "/index.html" && r.method == "HEAD")
        );
        drop(reqs);
        drop(srv_rt);
    }

    #[test]
    fn mock_http_max_depth_one_crawls_same_origin_with_cycle_guard_and_limits() {
        let srv_rt = PluginTokioRuntime::new("http-mock-d1", DEFAULT_WORKER_THREADS).expect("rt");
        let (port, _) = spawn_mock_http(&srv_rt, |req| match req.target.as_str() {
            "/index.html" => MockResp::html(
                200,
                r#"
                <a href="/a.txt">A</a>
                <a href="/b.html#frag">B</a>
                <a href="/index.html">SelfCycle</a>
                <a href="http://evil.example.com/stolen.txt">CrossOrigin</a>
                "#,
            ),
            "/a.txt" => {
                MockResp::bytes(200, b"hello-a".to_vec()).with_header("Content-Type", "text/plain")
            }
            "/b.html" => MockResp::html(
                200,
                r#"<a href="/deep.txt">Depth2ShouldNotBeFollowed</a><a href="/index.html">Back</a>"#,
            ),
            "/deep.txt" => MockResp::bytes(200, b"deep".to_vec()),
            _ => MockResp::bytes(404, b"not found".to_vec()),
        });

        let plugin = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port}/index.html")],
            "max_depth": 1,
            "max_pages": 10
        }));

        let mut sink = UriSink::default();
        plugin
            .discover_objects_with_sink(0, None, None, &mut sink)
            .expect("discover");

        assert_eq!(
            sink.uris,
            vec![
                format!("http://127.0.0.1:{port}/index.html"),
                format!("http://127.0.0.1:{port}/a.txt"),
                format!("http://127.0.0.1:{port}/b.html"),
            ]
        );

        // Enforce max_pages = 2
        let plugin_limited = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port}/index.html")],
            "max_depth": 1,
            "max_pages": 2
        }));
        let mut sink2 = UriSink::default();
        plugin_limited
            .discover_objects_with_sink(0, None, None, &mut sink2)
            .expect("discover limited");
        assert_eq!(sink2.uris.len(), 2);

        drop(srv_rt);
    }

    #[test]
    fn mock_http_cross_origin_redirect_strips_authorization_and_cookie() {
        let srv_rt =
            PluginTokioRuntime::new("http-mock-redir", DEFAULT_WORKER_THREADS).expect("rt");

        // Second server (different port => different origin!)
        let (port2, rec2) = spawn_mock_http(&srv_rt, |_req| {
            MockResp::bytes(200, b"redirect-target-body".to_vec())
                .with_header("Content-Type", "text/plain")
        });

        // First server redirects to second server (cross-origin!)
        let (port1, rec1) = spawn_mock_http(&srv_rt, move |_req| {
            MockResp::bytes(302, Vec::new())
                .with_header("Location", format!("http://127.0.0.1:{port2}/final.txt"))
        });

        let plugin = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port1}/start")],
            "auth_mode": "bearer",
            "bearer_token": "super-secret-bearer-token",
            "custom_headers": {
                "Cookie": "session=secret-cookie-value",
                "X-Custom-Auth": "secret-custom"
            }
        }));

        let mut handle = plugin
            .open_object(
                &format!("http://127.0.0.1:{port1}/start"),
                ConnectorOpenMode::Read,
            )
            .expect("open redirected");
        let mut buf = [0_u8; 64];
        let n = plugin.read_bytes(&mut handle, &mut buf).expect("read");
        assert_eq!(&buf[..n], b"redirect-target-body");

        // Server 1 MUST have received Authorization & Cookie
        {
            let r1 = rec1.lock().expect("lock");
            assert_eq!(r1.len(), 1);
            assert_eq!(
                r1[0].header("authorization"),
                Some("Bearer super-secret-bearer-token")
            );
            assert_eq!(r1[0].header("cookie"), Some("session=secret-cookie-value"));
            assert_eq!(r1[0].header("x-custom-auth"), Some("secret-custom"));
        }

        // Server 2 (cross-origin) MUST NOT receive Authorization, Cookie, or custom headers!
        {
            let r2 = rec2.lock().expect("lock");
            assert_eq!(r2.len(), 1);
            assert!(
                r2[0].header("authorization").is_none(),
                "Authorization leaked across origin!"
            );
            assert!(
                r2[0].header("cookie").is_none(),
                "Cookie leaked across origin!"
            );
            assert!(
                r2[0].header("x-custom-auth").is_none(),
                "Custom header leaked across origin!"
            );
        }

        drop(srv_rt);
    }

    #[test]
    fn mock_http_range_206_and_sequential_fallback_and_test_connection() {
        let srv_rt = PluginTokioRuntime::new("http-mock-rng", DEFAULT_WORKER_THREADS).expect("rt");
        let data = b"0123456789abcdef".to_vec();
        let data_clone = data.clone();

        let (port, _) = spawn_mock_http(&srv_rt, move |req| {
            if req.target == "/range.bin" {
                if let Some(range) = req.header("range")
                    && let Some(spec) = range.strip_prefix("bytes=")
                    && let Some((s, e)) = spec.split_once('-')
                {
                    let start: usize = s.parse().unwrap_or(0);
                    let end: usize = e.parse().unwrap_or(0).min(data_clone.len() - 1);
                    return MockResp::bytes(206, data_clone[start..=end].to_vec())
                        .with_header("Accept-Ranges", "bytes")
                        .with_header(
                            "Content-Range",
                            format!("bytes {start}-{end}/{}", data_clone.len()),
                        )
                        .with_header("ETag", "\"etag-rng\"");
                }
                return MockResp::bytes(200, data_clone.clone())
                    .with_header("Accept-Ranges", "bytes")
                    .with_header("ETag", "\"etag-rng\"");
            }
            if req.target == "/seq.bin" {
                // Sequential-only: ignores Range, no Accept-Ranges header.
                return MockResp::bytes(200, data_clone.clone())
                    .with_header("Content-Type", "application/octet-stream");
            }
            MockResp::bytes(404, b"not found".to_vec())
        });

        let plugin = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port}/range.bin")],
            "auth_mode": "basic",
            "username": "scanner",
            "password": "http-secret-password"
        }));

        // test_connection does not leak password
        let detail = plugin.test_connection_detail(|| false).expect("test_conn");
        assert!(!detail.contains("http-secret-password"));
        assert!(detail.contains("http://127.0.0.1"));

        // Range 206 random access
        let rng_handle = plugin
            .open_object(
                &format!("http://127.0.0.1:{port}/range.bin"),
                ConnectorOpenMode::RandomAccess,
            )
            .expect("open range");
        let meta = plugin.get_object_meta(&rng_handle).expect("meta");
        assert!(meta.supports_random_access);
        assert_eq!(meta.total_len, Some(16));
        assert_eq!(meta.etag_or_inode.as_deref(), Some("\"etag-rng\""));

        let mut buf = [0_u8; 6];
        let n = plugin
            .read_bytes_at(&rng_handle, 10, &mut buf)
            .expect("read_at");
        assert_eq!(&buf[..n], b"abcdef");

        // Sequential-only server fallback
        let mut seq_handle = plugin
            .open_object(
                &format!("http://127.0.0.1:{port}/seq.bin"),
                ConnectorOpenMode::RandomAccess,
            )
            .expect("open seq");
        let seq_meta = plugin.get_object_meta(&seq_handle).expect("seq meta");
        assert!(!seq_meta.supports_random_access);
        assert_eq!(
            plugin
                .read_bytes_at(&seq_handle, 0, &mut buf)
                .expect_err("range must fail on seq-only")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED
        );

        let mut collected = Vec::new();
        let mut small = [0_u8; 5];
        loop {
            let k = plugin
                .read_bytes(&mut seq_handle, &mut small)
                .expect("seq read");
            if k == 0 {
                break;
            }
            collected.extend_from_slice(&small[..k]);
        }
        assert_eq!(collected, data);

        drop(srv_rt);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_http_max_bytes_excluded_files_query_urls_redirect_dedup_and_head_405_fallback() {
        #[derive(Default)]
        struct KeySink {
            keys: Vec<String>,
        }
        impl DiscoverSink for KeySink {
            fn is_cancelled(&self) -> bool {
                false
            }
            fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()> {
                self.keys.push(obj.opaque_key.to_owned());
                Ok(())
            }
        }

        let srv_rt = PluginTokioRuntime::new("http-mock-edge", DEFAULT_WORKER_THREADS).expect("rt");

        // Server 2 (cross-origin) redirects BACK to Server 1 (/return) -> A -> B -> A
        let (port1, rec1) = {
            let port2_holder: Arc<Mutex<u16>> = Arc::new(Mutex::new(0));
            let port2_ref = Arc::clone(&port2_holder);
            let (p1, r1) = spawn_mock_http(&srv_rt, move |req| {
                let p2 = *port2_ref.lock().expect("lock");
                match req.target.as_str() {
                    "/index.html" => MockResp::html(
                        200,
                        r#"
                        <a href="/excluded.bin">Excl</a>
                        <a href="/item?id=1">Q1</a>
                        <a href="/item?id=2">Q2</a>
                        <a href="/redir-to-q1">RedirDup</a>
                        <a href="/big.bin">Big</a>
                        "#,
                    ),
                    "/excluded.bin" => MockResp::bytes(200, vec![b'x'; 500]),
                    "/item?id=1" => MockResp::bytes(200, b"item-one".to_vec())
                        .with_header("Content-Type", "text/plain"),
                    "/item?id=2" => MockResp::bytes(200, b"item-two".to_vec())
                        .with_header("Content-Type", "text/plain"),
                    "/redir-to-q1" => {
                        MockResp::bytes(302, Vec::new()).with_header("Location", "/item?id=1")
                    }
                    "/big.bin" => MockResp::bytes(200, vec![b'b'; 200]),
                    "/no-head" => {
                        if req.method == "HEAD" {
                            return MockResp::bytes(405, b"no head".to_vec());
                        }
                        MockResp::bytes(206, b"h".to_vec())
                            .with_header("Content-Range", "bytes 0-0/5")
                            .with_header("Accept-Ranges", "bytes")
                    }
                    "/hop-start" => MockResp::bytes(302, Vec::new())
                        .with_header("Location", format!("http://127.0.0.1:{p2}/bounce")),
                    "/hop-return" => MockResp::bytes(200, b"returned".to_vec()),
                    _ => MockResp::bytes(404, b"not found".to_vec()),
                }
            });
            let (p2, _) = spawn_mock_http(&srv_rt, move |_req| {
                MockResp::bytes(302, Vec::new())
                    .with_header("Location", format!("http://127.0.0.1:{p1}/hop-return"))
            });
            *port2_holder.lock().expect("lock") = p2;
            (p1, r1)
        };

        // 1. max_total_bytes = 400, max_bytes_per_object = 500, exclude "*.bin":
        //    excluded.bin (500 bytes) must NOT abort crawl; query URLs ?id=1 & ?id=2 must both be
        //    discovered with distinct opaque_keys; /redir-to-q1 must NOT emit duplicate /item?id=1!
        let plugin = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port1}/index.html")],
            "max_depth": 1,
            "max_pages": 20,
            "max_bytes_per_object": 500,
            "max_total_bytes": 400,
            "exclude_globs": ["*.bin"]
        }));
        let mut sink = KeySink::default();
        plugin
            .discover_objects_with_sink(0, None, None, &mut sink)
            .expect("discover");
        assert!(
            sink.keys
                .contains(&format!("http://127.0.0.1:{port1}/item?id=1"))
        );
        assert!(
            sink.keys
                .contains(&format!("http://127.0.0.1:{port1}/item?id=2"))
        );
        // /redir-to-q1 redirected to /item?id=1 -> must not duplicate!
        assert_eq!(
            sink.keys
                .iter()
                .filter(|k| k.ends_with("/item?id=1"))
                .count(),
            1
        );

        // open_object on query URL works
        let mut h = plugin
            .open_object(
                &format!("http://127.0.0.1:{port1}/item?id=2"),
                ConnectorOpenMode::Read,
            )
            .expect("open query url");
        let mut buf = [0_u8; 32];
        let n = plugin.read_bytes(&mut h, &mut buf).expect("read");
        assert_eq!(&buf[..n], b"item-two");

        // 2. max_bytes_per_object exceeded returns RESOURCE_LIMIT (not silent truncation)
        let plugin_small = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port1}/big.bin")],
            "max_bytes_per_object": 10
        }));
        assert_eq!(
            plugin_small
                .open_object(
                    &format!("http://127.0.0.1:{port1}/big.bin"),
                    ConnectorOpenMode::Read,
                )
                .expect_err("must fail resource_limit")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_RESOURCE_LIMIT
        );

        // 3. HEAD 405 -> GET Range fallback in test_connection
        let plugin_no_head = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port1}/no-head")]
        }));
        assert!(plugin_no_head.test_connection_detail(|| false).is_ok());

        // 4. A -> B -> A redirect keeps credentials stripped on return to A!
        let plugin_aba = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port1}/hop-start")],
            "auth_mode": "bearer",
            "bearer_token": "aba-secret-token"
        }));
        let mut h_aba = plugin_aba
            .open_object(
                &format!("http://127.0.0.1:{port1}/hop-start"),
                ConnectorOpenMode::Read,
            )
            .expect("open aba");
        let n_aba = plugin_aba
            .read_bytes(&mut h_aba, &mut buf)
            .expect("read aba");
        assert_eq!(&buf[..n_aba], b"returned");

        let reqs = rec1.lock().expect("lock");
        let return_req = reqs
            .iter()
            .find(|r| r.target == "/hop-return")
            .expect("return req recorded");
        assert!(
            return_req.header("authorization").is_none(),
            "Authorization must remain stripped on A -> B -> A return hop"
        );
        drop(reqs);
        drop(srv_rt);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_http_max_bytes_unknown_len_range_eof_max_total_and_secret_query_redaction() {
        #[derive(Default)]
        struct EntrySink {
            entries: Vec<(String, String, String)>, // (uri, source_id, opaque_key)
        }
        impl DiscoverSink for EntrySink {
            fn is_cancelled(&self) -> bool {
                false
            }
            fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()> {
                self.entries.push((
                    obj.uri.to_owned(),
                    obj.source_id.to_owned(),
                    obj.opaque_key.to_owned(),
                ));
                Ok(())
            }
        }

        let srv_rt =
            PluginTokioRuntime::new("http-mock-f9f10", DEFAULT_WORKER_THREADS).expect("rt");
        let exact_10 = b"0123456789".to_vec();
        let over_12 = b"0123456789ab".to_vec();

        let (port, _) = spawn_mock_http(&srv_rt, move |req| {
            let handle_unknown_total_range = |data: &[u8]| {
                if let Some(range) = req.header("range")
                    && let Some(spec) = range.strip_prefix("bytes=")
                    && let Some((s, e)) = spec.split_once('-')
                {
                    let start: usize = s.parse().unwrap_or(0);
                    if start >= data.len() {
                        return MockResp::bytes(416, Vec::new())
                            .with_header("Content-Range", "bytes */*");
                    }
                    let end: usize = e.parse().unwrap_or(0).min(data.len() - 1);
                    return MockResp::bytes(206, data[start..=end].to_vec())
                        .with_header("Accept-Ranges", "bytes")
                        .with_header("Content-Range", format!("bytes {start}-{end}/*"));
                }
                MockResp::bytes(200, data.to_vec()).with_header("Accept-Ranges", "bytes")
            };

            match req.target.as_str() {
                "/root.html" => MockResp::html(
                    200,
                    r#"
                    <a href="/excluded.bin">Excl</a>
                    <a href="/doc1.txt?token=super-secret-query-tok">Doc1</a>
                    <a href="/doc2.txt">Doc2</a>
                    "#,
                ),
                "/excluded.bin" => MockResp::bytes(200, vec![b'x'; 500]),
                "/doc1.txt?token=super-secret-query-tok" => {
                    MockResp::bytes(200, vec![b'a'; 60]).with_header("Content-Type", "text/plain")
                }
                "/doc2.txt" => {
                    MockResp::bytes(200, vec![b'b'; 60]).with_header("Content-Type", "text/plain")
                }
                "/exact10" => handle_unknown_total_range(&exact_10),
                "/over12" => handle_unknown_total_range(&over_12),
                "/stream-over12" => {
                    MockResp::bytes(200, over_12.clone()).with_header("X-Omit-Content-Length", "1")
                }
                "/known-big" => MockResp::bytes(206, b"0".to_vec())
                    .with_header("Accept-Ranges", "bytes")
                    .with_header("Content-Range", "bytes 0-0/100"),
                _ => MockResp::bytes(404, b"not found".to_vec()),
            }
        });

        // 1. max_total_bytes triggers on allowed objects while excluded 500-byte file does NOT
        //    exhaust budget; ?token=... is masked in uri/source_id and preserved in opaque_key.
        //    /root.html is ~190 bytes; doc1 is 60 bytes (<= 280); doc2 is 60 bytes (> 280 -> skipped).
        let plugin_budget = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port}/root.html")],
            "max_depth": 1,
            "max_total_bytes": 280,
            "exclude_globs": ["*.bin"]
        }));
        let mut sink = EntrySink::default();
        plugin_budget
            .discover_objects_with_sink(0, None, None, &mut sink)
            .expect("discover budget");
        let doc1 = sink
            .entries
            .iter()
            .find(|(_, _, key)| key.contains("/doc1.txt"))
            .expect("doc1 must be discovered");
        assert!(
            !doc1.0.contains("super-secret-query-tok"),
            "uri must redact secret query param: {}",
            doc1.0
        );
        assert!(
            !doc1.1.contains("super-secret-query-tok"),
            "source_id must redact secret query param: {}",
            doc1.1
        );
        assert!(
            doc1.2.contains("token=super-secret-query-tok"),
            "opaque_key must preserve query for open_object: {}",
            doc1.2
        );
        assert!(
            !sink
                .entries
                .iter()
                .any(|(_, _, key)| key.ends_with("/doc2.txt")),
            "doc2 must be skipped once allowed bytes reach max_total_bytes"
        );
        // open_object works with doc1 opaque_key
        let mut h_doc1 = plugin_budget
            .open_object(&doc1.2, ConnectorOpenMode::Read)
            .expect("open doc1");
        let mut buf64 = [0_u8; 64];
        assert_eq!(
            plugin_budget
                .read_bytes(&mut h_doc1, &mut buf64)
                .expect("read doc1"),
            60
        );

        // 2. max_bytes_per_object = 10 on known_total_len == None:
        //    - /exact10 (size == 10): sequential read via RandomAccess reads all 10 bytes and gets Ok(0) EOF!
        //    - /over12 (size == 12): returns RESOURCE_LIMIT (not silent truncation or >10 bytes)!
        //    - /known-big (total == 100): rejected immediately in open_object(RandomAccess)!
        let plugin_lim = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port}/exact10")],
            "max_bytes_per_object": 10
        }));

        let mut h_exact = plugin_lim
            .open_object(
                &format!("http://127.0.0.1:{port}/exact10"),
                ConnectorOpenMode::RandomAccess,
            )
            .expect("open exact10");
        assert!(
            plugin_lim
                .get_object_meta(&h_exact)
                .expect("meta")
                .total_len
                .is_none()
        );
        let mut collected = Vec::new();
        loop {
            let n = plugin_lim
                .read_bytes(&mut h_exact, &mut buf64)
                .expect("exact10 boundary read must not fail");
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&buf64[..n]);
        }
        assert_eq!(collected, b"0123456789");

        let mut h_over = plugin_lim
            .open_object(
                &format!("http://127.0.0.1:{port}/over12"),
                ConnectorOpenMode::RandomAccess,
            )
            .expect("open over12");
        assert_eq!(
            plugin_lim
                .read_bytes(&mut h_over, &mut buf64)
                .expect_err("over12 must return RESOURCE_LIMIT")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_RESOURCE_LIMIT
        );

        assert_eq!(
            plugin_lim
                .open_object(
                    &format!("http://127.0.0.1:{port}/known-big"),
                    ConnectorOpenMode::RandomAccess,
                )
                .expect_err("known-big must fail on RandomAccess open")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_RESOURCE_LIMIT
        );

        // Streaming read_bytes with Content-Length omitted exceeding max_bytes_per_object -> RESOURCE_LIMIT
        let mut h_stream = plugin_lim
            .open_object(
                &format!("http://127.0.0.1:{port}/stream-over12"),
                ConnectorOpenMode::Read,
            )
            .expect("open stream-over12");
        assert!(
            plugin_lim
                .get_object_meta(&h_stream)
                .expect("stream meta")
                .total_len
                .is_none()
        );
        let mut small = [0_u8; 6];
        assert_eq!(
            plugin_lim
                .read_bytes(&mut h_stream, &mut small)
                .expect("first 6 bytes"),
            6
        );
        assert_eq!(
            plugin_lim
                .read_bytes(&mut h_stream, &mut small)
                .expect_err("second 6 bytes exceeds 10-byte limit")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_RESOURCE_LIMIT
        );

        drop(srv_rt);
    }

    #[test]
    fn write_object_returns_unsupported() {
        use ads_plugin_sdk::traits::ConnectorWriteReaderOps;

        struct EmptyReaderOps;
        impl ConnectorWriteReaderOps for EmptyReaderOps {
            fn read(&mut self, _buf: &mut [u8]) -> SdkResult<usize> {
                Ok(0)
            }
            fn is_cancelled(&self) -> bool {
                false
            }
        }

        let plugin = make_plugin(&serde_json::json!({
            "seed_urls": ["http://127.0.0.1:8080/index.html"]
        }));
        let host = HostContext::empty();
        let req = ConnectorWriteRequest {
            opaque_key: "http://127.0.0.1:8080/index.html",
            total_bytes: 0,
            expected_size_bytes: None,
            expected_mtime_ns: None,
            expected_etag: None,
            content_sha256: None,
            content_type: None,
            create_backup_copy: false,
            backup_ext: None,
        };
        let mut ops = EmptyReaderOps;
        let mut reader = ConnectorWriteReader::new(&mut ops);
        let mut buf = [std::mem::MaybeUninit::uninit(); 64];
        let mut slice = MutableSlice::new(&mut buf);
        let err = plugin
            .write_object(&host, &req, &mut reader, &mut slice)
            .expect_err("write_object must be unsupported");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_UNSUPPORTED);
    }

    #[test]
    fn fetch_for_discovery_handles_exact_boundary_overflow_and_empty_body() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let srv_rt = PluginTokioRuntime::new("http-chunk-f14", DEFAULT_WORKER_THREADS).expect("rt");
        let port = srv_rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let port = listener.local_addr().expect("addr").port();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut req_buf = [0_u8; 2048];
                        let n = stream.read(&mut req_buf).await.unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&req_buf[..n]);
                        let target = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        match target {
                            "/overflow-after-boundary" => {
                                // Send headers + exact 10-byte chunk first, pause so reqwest reads
                                // it and reaches remaining == 0, then send a trailing 1-byte chunk.
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.write_all(b"a\r\n0123456789\r\n").await;
                                let _ = stream.flush().await;
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                let _ = stream.write_all(b"1\r\nX\r\n0\r\n\r\n").await;
                                let _ = stream.flush().await;
                            }
                            "/exact-boundary" => {
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.write_all(b"a\r\n0123456789\r\n0\r\n\r\n").await;
                                let _ = stream.flush().await;
                            }
                            "/empty-body" => {
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                            }
                            _ => {
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                            }
                        }
                    });
                }
            });
            port
        });

        let cfg = HttpConfig::from_json(
            serde_json::json!({
                "seed_urls": [format!("http://127.0.0.1:{port}/overflow-after-boundary")]
            })
            .to_string()
            .as_bytes(),
        )
        .expect("cfg");
        let client = HttpConnectorClient::new(&cfg).expect("client");

        // 1. Exact 10 bytes followed by trailing non-empty chunk overflows html_byte_limit=10.
        let url_over =
            Url::parse(&format!("http://127.0.0.1:{port}/overflow-after-boundary")).expect("url");
        let fetch_over = srv_rt
            .block_on(client.fetch_for_discovery(&url_over, true, 10))
            .expect("fetch overflow");
        assert!(fetch_over.html_overflowed);
        assert_eq!(fetch_over.bytes_read, 10);
        assert!(fetch_over.meta.total_len.is_none());

        // 2. Exact 10 bytes followed by EOF does NOT overflow and sets total_len=Some(10).
        let url_exact =
            Url::parse(&format!("http://127.0.0.1:{port}/exact-boundary")).expect("url");
        let fetch_exact = srv_rt
            .block_on(client.fetch_for_discovery(&url_exact, true, 10))
            .expect("fetch exact");
        assert!(!fetch_exact.html_overflowed);
        assert_eq!(fetch_exact.bytes_read, 10);
        assert_eq!(fetch_exact.meta.total_len, Some(10));

        // 3. Empty chunked body with html_byte_limit=0 does NOT report overflow.
        let url_empty = Url::parse(&format!("http://127.0.0.1:{port}/empty-body")).expect("url");
        let fetch_empty = srv_rt
            .block_on(client.fetch_for_discovery(&url_empty, true, 0))
            .expect("fetch empty");
        assert!(!fetch_empty.html_overflowed);
        assert_eq!(fetch_empty.bytes_read, 0);
        assert_eq!(fetch_empty.meta.total_len, Some(0));

        drop(srv_rt);
    }

    #[test]
    fn overflowing_html_without_content_length_respects_max_total_bytes() {
        #[derive(Default)]
        struct SizedSink {
            items: Vec<(String, u64)>,
        }
        impl DiscoverSink for SizedSink {
            fn is_cancelled(&self) -> bool {
                false
            }
            fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()> {
                self.items.push((obj.uri.to_owned(), obj.total_bytes));
                Ok(())
            }
        }

        let srv_rt =
            PluginTokioRuntime::new("http-overflow-budget", DEFAULT_WORKER_THREADS).expect("rt");
        let mut big_html = Vec::with_capacity(MAX_HTML_CRAWL_BYTES + 128);
        big_html.extend_from_slice(br#"<html><body><a href="/next.txt">next</a>"#);
        big_html.resize(MAX_HTML_CRAWL_BYTES + 64, b'a');
        let big_html = Arc::new(big_html);

        let (port, _) = spawn_mock_http(&srv_rt, move |req| match req.target.as_str() {
            "/big.html" => MockResp::bytes(200, (*big_html).clone())
                .with_header("Content-Type", "text/html; charset=utf-8")
                .with_header("X-Omit-Content-Length", "1"),
            "/next.txt" => {
                MockResp::bytes(200, vec![b'b'; 200]).with_header("Content-Type", "text/plain")
            }
            _ => MockResp::bytes(404, b"not found".to_vec()),
        });

        let crawl_cap = u64::try_from(MAX_HTML_CRAWL_BYTES).expect("u64");

        // 1. max_bytes_per_object = 0, max_total_bytes = MAX_HTML_CRAWL_BYTES:
        //    overflowing HTML (> MAX_HTML_CRAWL_BYTES) has budget_bytes = MAX_HTML_CRAWL_BYTES + 1,
        //    so it must be skipped by max_total_bytes instead of bypassing with size=0.
        let plugin_tight = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port}/big.html")],
            "max_depth": 1,
            "max_bytes_per_object": 0,
            "max_total_bytes": crawl_cap
        }));
        let mut sink_tight = SizedSink::default();
        plugin_tight
            .discover_objects_with_sink(0, None, None, &mut sink_tight)
            .expect("discover tight");
        assert!(
            !sink_tight
                .items
                .iter()
                .any(|(u, _)| u.ends_with("/big.html")),
            "overflowing HTML without Content-Length must be rejected when max_total_bytes == MAX_HTML_CRAWL_BYTES"
        );

        // 2. max_bytes_per_object > MAX_HTML_CRAWL_BYTES and max_total_bytes = MAX_HTML_CRAWL_BYTES + 100:
        //    /big.html fits (budget_bytes = MAX_HTML_CRAWL_BYTES + 1) and is emitted with total_bytes = 0
        //    (unknown size), while /next.txt (200 bytes) is rejected because remaining budget is only 99 bytes.
        let plugin_room = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port}/big.html")],
            "max_depth": 1,
            "max_bytes_per_object": crawl_cap + 1024,
            "max_total_bytes": crawl_cap + 100
        }));
        let mut sink_room = SizedSink::default();
        plugin_room
            .discover_objects_with_sink(0, None, None, &mut sink_room)
            .expect("discover room");
        assert_eq!(
            sink_room.items,
            vec![(format!("http://127.0.0.1:{port}/big.html"), 0)],
            "big.html should be emitted with total_bytes=0 (unknown) and exhaust budget before /next.txt"
        );

        drop(srv_rt);
    }

    #[test]
    fn mock_http_cross_origin_open_object_does_not_leak_credentials() {
        #[derive(Default)]
        struct KeySink {
            keys: Vec<String>,
        }
        impl DiscoverSink for KeySink {
            fn is_cancelled(&self) -> bool {
                false
            }
            fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()> {
                self.keys.push(obj.opaque_key.to_owned());
                Ok(())
            }
        }

        let srv_rt =
            PluginTokioRuntime::new("http-mock-xorig", DEFAULT_WORKER_THREADS).expect("rt");
        let (port_b, rec_b) = spawn_mock_http(&srv_rt, |req| {
            if req.target == "/target.txt" {
                return MockResp::bytes(200, b"cross-origin-body".to_vec())
                    .with_header("Content-Type", "text/plain");
            }
            MockResp::bytes(404, b"not found".to_vec())
        });
        let (port_a, rec_a) = spawn_mock_http(&srv_rt, move |req| {
            if req.target == "/start" {
                return MockResp::bytes(302, Vec::new())
                    .with_header("Location", format!("http://127.0.0.1:{port_b}/target.txt"));
            }
            MockResp::bytes(404, b"not found".to_vec())
        });

        let plugin = make_plugin(&serde_json::json!({
            "seed_urls": [format!("http://127.0.0.1:{port_a}/start")],
            "auth_mode": "bearer",
            "bearer_token": "super-secret-token",
            "custom_headers": {
                "X-Api-Key": "custom-secret-key"
            }
        }));

        let mut sink = KeySink::default();
        plugin
            .discover_objects_with_sink(0, None, None, &mut sink)
            .expect("discover");
        let expected_key = format!("http://127.0.0.1:{port_b}/target.txt");
        assert_eq!(sink.keys, vec![expected_key.clone()]);

        let mut handle = plugin
            .open_object(&expected_key, ConnectorOpenMode::Read)
            .expect("open cross-origin key");
        let mut buf = [0_u8; 64];
        let n = plugin.read_bytes(&mut handle, &mut buf).expect("read");
        assert_eq!(&buf[..n], b"cross-origin-body");

        // Seed origin A received the configured credentials.
        let reqs_a = rec_a.lock().expect("lock a");
        assert!(!reqs_a.is_empty());
        assert_eq!(
            reqs_a[0].header("authorization"),
            Some("Bearer super-secret-token")
        );
        assert_eq!(reqs_a[0].header("x-api-key"), Some("custom-secret-key"));
        drop(reqs_a);

        // Cross-origin B must NEVER receive Authorization or custom_headers on discovery OR open_object.
        let reqs_b = rec_b.lock().expect("lock b");
        assert!(
            reqs_b.len() >= 2,
            "expected both discovery redirect and open_object requests to origin B, got {}",
            reqs_b.len()
        );
        for req in reqs_b.iter() {
            assert!(
                req.header("authorization").is_none(),
                "Authorization leaked to cross-origin B on {} {}",
                req.method,
                req.target
            );
            assert!(
                req.header("x-api-key").is_none(),
                "custom header leaked to cross-origin B on {} {}",
                req.method,
                req.target
            );
        }
        drop(reqs_b);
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
    #[ignore = "requires live local HTTPS + custom CA server (run with ADS_CONN_IT=1 in Task 2.4)"]
    fn integration_live_https_smoke() {
        if std::env::var("ADS_CONN_IT").as_deref() != Ok("1") {
            return;
        }
        let cfg_json = std::env::var("ADS_HTTP_TEST_CONFIG")
            .expect("ADS_HTTP_TEST_CONFIG must be set when ADS_CONN_IT=1");
        let cfg = HttpConfig::from_json(cfg_json.as_bytes()).expect("valid HTTP test config");
        let client = HttpConnectorClient::new(&cfg).expect("client");
        let rt = PluginTokioRuntime::new("http-it", DEFAULT_WORKER_THREADS).expect("rt");
        let seed = cfg.seed_urls[0].clone();
        let _effective = rt
            .block_on(client.probe_connection(&seed))
            .expect("probe_connection");
    }
}
