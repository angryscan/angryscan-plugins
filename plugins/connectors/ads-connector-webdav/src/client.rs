//! `WebDAV` HTTP(S) client (`PROPFIND`, `GET`/`Range`, `COPY Overwrite: F`, `PUT If-Match`).

use ads_connector_common::retry::{RetryPolicy, is_transient_status, run_with_retry};
use ads_connector_common::tls::build_reqwest_client;
use ads_plugin_sdk::{SdkError, SdkResult};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, Response};
use time::OffsetDateTime;
use time::format_description::well_known::{Rfc2822, Rfc3339};
use url::Url;

use crate::config::WebDavConfig;
use crate::xml::{
    MAX_MULTISTATUS_BYTES, PROPFIND_REQUEST_XML, PropfindEntry, parse_propfind_multistatus,
};

/// Maximum error response body bytes read for diagnostics.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Metadata atomically extracted from an open `GET` response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenedWebDavMeta {
    /// Total object length in bytes.
    pub total_len: Option<u64>,
    /// Modification timestamp in nanoseconds since Unix epoch.
    pub mtime_ns: Option<i64>,
    /// Object `ETag` header value.
    pub etag: Option<String>,
    /// Object `Content-Type` header value.
    pub content_type: Option<String>,
    /// Whether the server supports byte `Range` random access.
    pub supports_random_access: bool,
}

/// Result of `WebDAV` `PUT`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PutWebDavOutput {
    /// New `ETag` returned by server.
    pub etag: Option<String>,
    /// New modification timestamp if returned in response headers.
    pub mtime_ns: Option<i64>,
}

/// `WebDAV` HTTP(S) client backed by `reqwest` (`rustls` + `ring`) with automatic redirects disabled.
#[derive(Debug, Clone)]
pub struct WebDavClient {
    config: WebDavConfig,
    http: Client,
}

impl WebDavClient {
    /// Constructs a new `WebDAV` client with automatic redirects disabled (no cross-origin credential leak).
    pub fn new(config: &WebDavConfig) -> SdkResult<Self> {
        let http = build_reqwest_client(config.timeout, &config.tls_config(), false)?;
        Ok(Self {
            config: config.clone(),
            http,
        })
    }

    fn apply_auth(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self.config.basic_auth_header.as_ref() {
            Some(auth) => builder.header("Authorization", auth.as_str()),
            None => builder,
        }
    }

    /// Executes `PROPFIND` with the requested `Depth` (`"0"` or `"1"`).
    pub async fn propfind<C: Fn() -> bool>(
        &self,
        url: &Url,
        depth: &str,
        check_cancelled: C,
    ) -> SdkResult<Vec<PropfindEntry>> {
        let method = Method::from_bytes(b"PROPFIND")
            .map_err(|err| SdkError::io(format!("failed to construct PROPFIND method: {err}")))?;

        let policy = RetryPolicy {
            max_retries: 2,
            timeout: self.config.timeout,
            ..RetryPolicy::default()
        };

        let xml_body = run_with_retry(
            &policy,
            |_attempt| {
                let url = url.clone();
                let method = method.clone();
                let depth = depth.to_owned();
                async move {
                    let req = self
                        .apply_auth(self.http.request(method, url))
                        .header("Depth", depth)
                        .header("Content-Type", "application/xml; charset=utf-8")
                        .body(PROPFIND_REQUEST_XML);
                    let resp = req.send().await.map_err(|err| {
                        SdkError::io(
                            self.config
                                .sanitize_error(&format!("WebDAV PROPFIND failed: {err}")),
                        )
                    })?;
                    let status = resp.status().as_u16();
                    if status == 207 || (200..300).contains(&status) {
                        return self
                            .read_bounded_utf8_body(resp, MAX_MULTISTATUS_BYTES)
                            .await;
                    }
                    let err_body = read_bounded_error_body(resp).await;
                    Err(self.map_http_error(status, &err_body))
                }
            },
            |err| err.status() == ads_plugin_sdk::error::ADS_ERR_IO,
            check_cancelled,
        )
        .await?;

        parse_propfind_multistatus(&xml_body)
    }

    /// Opens an object with a streaming `GET` and captures metadata atomically from response headers.
    pub async fn open_get_stream(&self, rel_path: &str) -> SdkResult<(OpenedWebDavMeta, Response)> {
        let url = self.config.build_resource_url(rel_path, false)?;
        let resp = self
            .apply_auth(self.http.get(url))
            .send()
            .await
            .map_err(|err| {
                SdkError::io(
                    self.config
                        .sanitize_error(&format!("WebDAV GET request failed: {err}")),
                )
            })?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let err_body = read_bounded_error_body(resp).await;
            return Err(self.map_http_error(status, &err_body));
        }
        let meta = extract_object_meta(resp.headers(), status);
        Ok((meta, resp))
    }

    /// Opens an object in random-access mode via `GET Range: bytes=0-0`, capturing metadata atomically
    /// without issuing a separate `HEAD` request.
    pub async fn open_random_access_meta(&self, rel_path: &str) -> SdkResult<OpenedWebDavMeta> {
        let url = self.config.build_resource_url(rel_path, false)?;
        let resp = self
            .apply_auth(self.http.get(url).header("Range", "bytes=0-0"))
            .send()
            .await
            .map_err(|err| {
                SdkError::io(
                    self.config
                        .sanitize_error(&format!("WebDAV Range GET failed: {err}")),
                )
            })?;
        let status = resp.status().as_u16();
        match status {
            200 | 206 => Ok(extract_object_meta(resp.headers(), status)),
            416 => {
                let mut meta = extract_object_meta(resp.headers(), status);
                if meta.total_len.is_none() {
                    meta.total_len = Some(0);
                }
                Ok(meta)
            }
            _ => {
                let err_body = read_bounded_error_body(resp).await;
                Err(self.map_http_error(status, &err_body))
            }
        }
    }

    /// Performs a thread-safe `GET` with `Range: bytes=offset-end`.
    pub async fn read_range(
        &self,
        rel_path: &str,
        offset: u64,
        known_total_len: Option<u64>,
        max_len: usize,
    ) -> SdkResult<Vec<u8>> {
        if max_len == 0 {
            return Ok(Vec::new());
        }
        if let Some(total) = known_total_len
            && offset >= total
        {
            return Ok(Vec::new());
        }

        let span = u64::try_from(max_len).unwrap_or(u64::MAX);
        let mut end = offset.saturating_add(span.saturating_sub(1));
        if let Some(total) = known_total_len
            && total > 0
        {
            end = end.min(total.saturating_sub(1));
        }

        let url = self.config.build_resource_url(rel_path, false)?;
        let mut resp = self
            .apply_auth(
                self.http
                    .get(url)
                    .header("Range", format!("bytes={offset}-{end}")),
            )
            .send()
            .await
            .map_err(|err| {
                SdkError::io(
                    self.config
                        .sanitize_error(&format!("WebDAV Range GET failed: {err}")),
                )
            })?;
        let status = resp.status().as_u16();

        match status {
            206 => {
                let mut out = Vec::with_capacity(max_len.min(64 * 1024));
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    SdkError::io(
                        self.config
                            .sanitize_error(&format!("WebDAV range read failed: {err}")),
                    )
                })? {
                    let remaining = max_len.saturating_sub(out.len());
                    if remaining == 0 {
                        break;
                    }
                    let take = chunk.len().min(remaining);
                    out.extend_from_slice(&chunk[..take]);
                }
                Ok(out)
            }
            200 => {
                if offset != 0 {
                    return Err(SdkError::unsupported(
                        "WebDAV server returned 200 OK instead of 206 Partial Content for non-zero Range offset",
                    ));
                }
                let content_len = header_str(resp.headers(), "content-length")
                    .and_then(|s| s.parse::<u64>().ok());
                if let (Some(expected), Some(actual)) = (known_total_len, content_len)
                    && expected != actual
                {
                    return Err(SdkError::precondition_failed(format!(
                        "WebDAV object size changed during range read (expected {expected}, got {actual})"
                    )));
                }
                let mut out = Vec::with_capacity(max_len.min(64 * 1024));
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    SdkError::io(
                        self.config
                            .sanitize_error(&format!("WebDAV read failed: {err}")),
                    )
                })? {
                    let remaining = max_len.saturating_sub(out.len());
                    if remaining == 0 {
                        break;
                    }
                    let take = chunk.len().min(remaining);
                    out.extend_from_slice(&chunk[..take]);
                }
                Ok(out)
            }
            416 => Ok(Vec::new()),
            _ => {
                let err_body = read_bounded_error_body(resp).await;
                Err(self.map_http_error(status, &err_body))
            }
        }
    }

    /// Executes `WebDAV` `COPY` with `Destination: <backup_url>` and `Overwrite: F`.
    pub async fn copy_no_overwrite(&self, source_rel: &str, dest_rel: &str) -> SdkResult<()> {
        let method = Method::from_bytes(b"COPY")
            .map_err(|err| SdkError::io(format!("failed to construct COPY method: {err}")))?;
        let src_url = self.config.build_resource_url(source_rel, false)?;
        let dst_url = self.config.build_resource_url(dest_rel, false)?;

        let resp = self
            .apply_auth(self.http.request(method, src_url))
            .header("Destination", dst_url.as_str())
            .header("Overwrite", "F")
            .send()
            .await
            .map_err(|err| {
                SdkError::io(
                    self.config
                        .sanitize_error(&format!("WebDAV COPY failed: {err}")),
                )
            })?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(());
        }
        let err_body = read_bounded_error_body(resp).await;
        if status == 412 {
            return Err(SdkError::already_exists(self.config.sanitize_error(
                &format!("WebDAV backup copy already exists (HTTP 412): {err_body}"),
            )));
        }
        Err(self.map_http_error(status, &err_body))
    }

    /// Executes `WebDAV` `PUT` with optional `If-Match` (strictly fail-closed on `501`).
    pub async fn put_object(
        &self,
        rel_path: &str,
        body: Vec<u8>,
        content_type: Option<&str>,
        expected_etag: Option<&str>,
    ) -> SdkResult<PutWebDavOutput> {
        let url = self.config.build_resource_url(rel_path, false)?;
        let mut req = self.apply_auth(self.http.put(url));
        if let Some(ct) = content_type
            && !ct.is_empty()
        {
            req = req.header("Content-Type", ct);
        }
        if let Some(etag) = expected_etag
            && !etag.is_empty()
        {
            req = req.header("If-Match", etag);
        }

        let resp = req.body(body).send().await.map_err(|err| {
            SdkError::io(
                self.config
                    .sanitize_error(&format!("WebDAV PUT failed: {err}")),
            )
        })?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            let etag = header_str(resp.headers(), "etag").map(str::to_owned);
            let mtime_ns =
                header_str(resp.headers(), "last-modified").and_then(parse_http_or_rfc3339_ns);
            return Ok(PutWebDavOutput { etag, mtime_ns });
        }
        let err_body = read_bounded_error_body(resp).await;
        Err(self.map_http_error(status, &err_body))
    }

    fn map_http_error(&self, code: u16, body: &str) -> SdkError {
        let detail = self.config.sanitize_error(body.trim());
        match code {
            401 => {
                SdkError::auth_failed(format!("WebDAV authentication failed (HTTP 401): {detail}"))
            }
            403 | 405 => SdkError::permission_denied(format!(
                "WebDAV permission denied (HTTP {code}): {detail}"
            )),
            404 => SdkError::not_found(format!("WebDAV resource not found (HTTP 404): {detail}")),
            409 => SdkError::already_exists(format!("WebDAV conflict (HTTP 409): {detail}")),
            412 => SdkError::precondition_failed(format!(
                "WebDAV precondition failed (HTTP 412): {detail}"
            )),
            423 => SdkError::locked(format!("WebDAV resource is locked (HTTP 423): {detail}")),
            501 => SdkError::unsupported(format!(
                "WebDAV operation or conditional header not implemented (HTTP 501): {detail}"
            )),
            c if is_transient_status(c) => {
                SdkError::io(format!("WebDAV transient HTTP {c}: {detail}"))
            }
            c => SdkError::invalid_argument(format!("WebDAV HTTP {c}: {detail}")),
        }
    }

    async fn read_bounded_utf8_body(&self, mut resp: Response, limit: usize) -> SdkResult<String> {
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            SdkError::io(
                self.config
                    .sanitize_error(&format!("failed to read WebDAV response body: {err}")),
            )
        })? {
            if buf.len().saturating_add(chunk.len()) > limit {
                return Err(SdkError::resource_limit(format!(
                    "WebDAV response body exceeds limit ({limit} bytes)"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        String::from_utf8(buf).map_err(|_| SdkError::io("WebDAV response body is not valid UTF-8"))
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_object_meta(headers: &HeaderMap, status: u16) -> OpenedWebDavMeta {
    let total_len = if status == 206 || status == 416 {
        header_str(headers, "content-range").and_then(parse_content_range_total)
    } else {
        header_str(headers, "content-length").and_then(|s| s.parse::<u64>().ok())
    };
    let etag = header_str(headers, "etag").map(str::to_owned);
    let content_type = header_str(headers, "content-type").map(str::to_owned);
    let mtime_ns = header_str(headers, "last-modified").and_then(parse_http_or_rfc3339_ns);
    let accept_ranges_bytes = header_str(headers, "accept-ranges")
        .is_some_and(|v| v.split(',').any(|p| p.trim().eq_ignore_ascii_case("bytes")));
    let supports_random_access = matches!(status, 206 | 416) || accept_ranges_bytes;

    OpenedWebDavMeta {
        total_len,
        mtime_ns,
        etag,
        content_type,
        supports_random_access,
    }
}

/// Parses total length from `Content-Range: bytes 0-0/1234` or `bytes */0`.
#[must_use]
pub fn parse_content_range_total(header: &str) -> Option<u64> {
    let (_, total_part) = header.rsplit_once('/')?;
    let trimmed = total_part.trim();
    if trimmed == "*" {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

/// Parses RFC 3339 or RFC 2822 / IMF-fixdate timestamps into nanoseconds since Unix epoch.
#[must_use]
pub fn parse_http_or_rfc3339_ns(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if let Ok(dt) = OffsetDateTime::parse(trimmed, &Rfc3339) {
        return i64::try_from(dt.unix_timestamp_nanos()).ok();
    }
    if let Ok(dt) = OffsetDateTime::parse(trimmed, &Rfc2822) {
        return i64::try_from(dt.unix_timestamp_nanos()).ok();
    }
    None
}

async fn read_bounded_error_body(mut resp: Response) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}
