//! Redirect-safe HTTP(S) client with cross-origin credential stripping, `Range` support, and rate limiting.

use std::sync::Arc;
use std::time::Duration;

use ads_connector_common::retry::is_transient_status;
use ads_connector_common::tls::build_rustls_client_config;
use ads_plugin_sdk::{SdkError, SdkResult};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, Response};
use time::OffsetDateTime;
use time::format_description::well_known::{Rfc2822, Rfc3339};
use tokio::sync::Mutex;
use tokio::time::Instant;
use url::Url;

use crate::config::{HttpConfig, is_same_origin};

/// Maximum redirect hops followed manually per request.
pub const MAX_REDIRECTS: usize = 10;
/// Maximum error response body bytes read for diagnostics.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Metadata atomically extracted from an open HTTP response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenedHttpMeta {
    /// Total object length in bytes (if known).
    pub total_len: Option<u64>,
    /// Modification timestamp in nanoseconds since Unix epoch.
    pub mtime_ns: Option<i64>,
    /// Object `ETag` header value.
    pub etag: Option<String>,
    /// Object `Content-Type` header value.
    pub content_type: Option<String>,
    /// Whether the server supports byte `Range` random access.
    pub supports_random_access: bool,
    /// Effective URL after following any redirects.
    pub effective_url: Option<Url>,
}

/// Result of fetching a resource for discovery (bounded body for HTML link extraction).
#[derive(Debug)]
pub struct DiscoveryFetch {
    /// Effective URL after redirects.
    pub effective_url: Url,
    /// Extracted response metadata.
    pub meta: OpenedHttpMeta,
    /// Optional HTML body (only populated when crawling with `max_depth > 0` and `text/html`).
    pub html_body: Option<String>,
    /// Number of body bytes read during discovery.
    pub bytes_read: u64,
    /// `true` if an HTML body exceeded `html_byte_limit` and was truncated during link extraction.
    pub html_overflowed: bool,
}

#[derive(Debug)]
struct RateLimiter {
    min_interval: Duration,
    next_allowed: Mutex<Instant>,
}

impl RateLimiter {
    fn new(rps: u32) -> Option<Self> {
        if rps == 0 {
            return None;
        }
        let nanos = 1_000_000_000_u64 / u64::from(rps);
        Some(Self {
            min_interval: Duration::from_nanos(nanos.max(1)),
            next_allowed: Mutex::new(Instant::now()),
        })
    }

    async fn acquire<C: Fn() -> bool>(&self, check_cancelled: &C) -> Result<(), SdkError> {
        let sleep_until = {
            let mut next = self.next_allowed.lock().await;
            let now = Instant::now();
            let target = (*next).max(now);
            *next = target + self.min_interval;
            target
        };
        let now = Instant::now();
        if sleep_until > now {
            let mut remaining = sleep_until - now;
            while !remaining.is_zero() {
                if check_cancelled() {
                    return Err(SdkError::cancelled("HTTP rate-limit wait cancelled"));
                }
                let step = remaining.min(Duration::from_millis(25));
                tokio::time::sleep(step).await;
                remaining = remaining.saturating_sub(step);
            }
        }
        Ok(())
    }
}

/// HTTP(S) client backed by `reqwest` (`rustls` + `ring`) with `redirect::Policy::none()`
/// and manual redirect handling that strictly strips credentials on cross-origin hops.
#[derive(Debug, Clone)]
pub struct HttpConnectorClient {
    config: HttpConfig,
    http: Client,
    limiter: Option<Arc<RateLimiter>>,
}

impl HttpConnectorClient {
    /// Constructs a new HTTP client with automatic redirects disabled, explicit `connect_timeout`
    /// and `request_timeout`, and `rustls` + `ring` TLS backend.
    pub fn new(config: &HttpConfig) -> SdkResult<Self> {
        let tls_config = build_rustls_client_config(&config.tls_config())?;
        let http = Client::builder()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .tls_backend_preconfigured(Arc::unwrap_or_clone(tls_config))
            .build()
            .map_err(|err| SdkError::io(format!("failed to build HTTP client: {err}")))?;
        let limiter = RateLimiter::new(config.rate_limit_rps).map(Arc::new);
        Ok(Self {
            config: config.clone(),
            http,
            limiter,
        })
    }

    /// Waits for the optional `rate_limit_rps` token bucket before issuing a discovery request.
    pub async fn wait_rate_limit<C: Fn() -> bool>(&self, check_cancelled: &C) -> SdkResult<()> {
        if let Some(limiter) = &self.limiter {
            limiter.acquire(check_cancelled).await?;
        }
        Ok(())
    }

    /// Sends a request while manually following 301/302/303/307/308 redirects.
    ///
    /// On any cross-origin hop (scheme, host, or effective port change), `Authorization`,
    /// `Cookie`, `Proxy-Authorization`, and all `custom_headers` are strictly stripped.
    pub async fn send_following_redirects(
        &self,
        method: Method,
        initial_url: &Url,
        range_header: Option<&str>,
    ) -> SdkResult<(Response, Url)> {
        let mut current_url = initial_url.clone();
        let mut current_method = method;
        let mut send_credentials = self
            .config
            .seed_urls
            .iter()
            .any(|seed| is_same_origin(seed, initial_url));

        for _hop in 0..=MAX_REDIRECTS {
            let mut req = self
                .http
                .request(current_method.clone(), current_url.clone());
            if send_credentials {
                if let Some(auth) = self.config.auth_header.as_ref() {
                    req = req.header("Authorization", auth.as_str());
                }
                for (name, val) in &self.config.custom_headers {
                    req = req.header(name.as_str(), val.as_str());
                }
            }
            if let Some(range) = range_header {
                req = req.header("Range", range);
            }

            let resp = req.send().await.map_err(|err| {
                SdkError::io(
                    self.config
                        .sanitize_error(&format!("HTTP request failed: {err}")),
                )
            })?;
            let status = resp.status().as_u16();
            if is_redirect_status(status) {
                let Some(loc) = header_str(resp.headers(), "location") else {
                    return Err(SdkError::io(format!(
                        "HTTP redirect ({status}) missing Location header"
                    )));
                };
                let mut next_url = current_url.join(loc).map_err(|err| {
                    SdkError::io(
                        self.config
                            .sanitize_error(&format!("invalid HTTP redirect Location: {err}")),
                    )
                })?;
                if !matches!(next_url.scheme(), "http" | "https") {
                    return Err(SdkError::permission_denied(format!(
                        "HTTP redirect to non-HTTP(S) scheme '{}' is forbidden",
                        next_url.scheme()
                    )));
                }
                let _ = next_url.set_username("");
                let _ = next_url.set_password(None);
                next_url.set_fragment(None);
                // Strip credentials permanently once a redirect leaves the initial origin.
                if !is_same_origin(initial_url, &next_url)
                    || !is_same_origin(&current_url, &next_url)
                {
                    send_credentials = false;
                }
                if status == 303 && current_method != Method::HEAD {
                    current_method = Method::GET;
                }
                current_url = next_url;
                continue;
            }
            return Ok((resp, current_url));
        }

        Err(SdkError::resource_limit(format!(
            "HTTP redirect limit exceeded ({MAX_REDIRECTS} hops)"
        )))
    }

    /// Tests connectivity against `url` (tries `HEAD`, falling back to `GET Range: bytes=0-0` on 405).
    pub async fn probe_connection(&self, url: &Url) -> SdkResult<Url> {
        let (resp, effective_url) = self
            .send_following_redirects(Method::HEAD, url, None)
            .await?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(effective_url);
        }
        if status == 405 || status == 501 {
            let (resp2, effective_url2) = self
                .send_following_redirects(Method::GET, url, Some("bytes=0-0"))
                .await?;
            let status2 = resp2.status().as_u16();
            if matches!(status2, 200 | 206 | 416) {
                return Ok(effective_url2);
            }
            let err_body = read_bounded_error_body(resp2).await;
            return Err(self.map_http_error(status2, &err_body));
        }
        let err_body = read_bounded_error_body(resp).await;
        Err(self.map_http_error(status, &err_body))
    }

    /// Fetches a URL for discovery. If `collect_html` is `true` and response is HTML, reads up to
    /// `html_byte_limit` bytes to extract links.
    pub async fn fetch_for_discovery(
        &self,
        url: &Url,
        collect_html: bool,
        html_byte_limit: usize,
    ) -> SdkResult<DiscoveryFetch> {
        let (mut resp, effective_url) = if collect_html {
            self.send_following_redirects(Method::GET, url, None)
                .await?
        } else {
            // When max_depth == 0 (no HTML crawl), prefer HEAD with Range GET fallback to avoid
            // downloading large payloads during discovery.
            let (head_resp, head_url) = self
                .send_following_redirects(Method::HEAD, url, None)
                .await?;
            let head_status = head_resp.status().as_u16();
            if head_status == 405 || head_status == 501 {
                self.send_following_redirects(Method::GET, url, Some("bytes=0-0"))
                    .await?
            } else {
                (head_resp, head_url)
            }
        };

        let status = resp.status().as_u16();
        if !(200..300).contains(&status) && status != 416 {
            let err_body = read_bounded_error_body(resp).await;
            return Err(self.map_http_error(status, &err_body));
        }

        let mut meta = extract_object_meta(resp.headers(), status);
        meta.effective_url = Some(effective_url.clone());

        let mut html_body = None;
        let mut bytes_read = 0_u64;
        let mut html_overflowed = false;
        if collect_html && crate::html::is_html_content_type(meta.content_type.as_deref()) {
            let mut buf = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|err| {
                SdkError::io(
                    self.config
                        .sanitize_error(&format!("failed to read HTML body: {err}")),
                )
            })? {
                if chunk.is_empty() {
                    continue;
                }
                let remaining = html_byte_limit.saturating_sub(buf.len());
                if remaining == 0 {
                    html_overflowed = true;
                    break;
                }
                if chunk.len() > remaining {
                    buf.extend_from_slice(&chunk[..remaining]);
                    html_overflowed = true;
                    break;
                }
                buf.extend_from_slice(&chunk);
            }
            bytes_read = u64::try_from(buf.len()).unwrap_or(u64::MAX);
            if meta.total_len.is_none() && !html_overflowed {
                meta.total_len = Some(bytes_read);
            }
            html_body = Some(String::from_utf8_lossy(&buf).into_owned());
        }

        Ok(DiscoveryFetch {
            effective_url,
            meta,
            html_body,
            bytes_read,
            html_overflowed,
        })
    }

    /// Opens an object with a streaming `GET` and atomically extracts metadata from response headers.
    pub async fn open_get_stream(&self, url: &Url) -> SdkResult<(OpenedHttpMeta, Response)> {
        let (resp, effective_url) = self
            .send_following_redirects(Method::GET, url, None)
            .await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let err_body = read_bounded_error_body(resp).await;
            return Err(self.map_http_error(status, &err_body));
        }
        let mut meta = extract_object_meta(resp.headers(), status);
        meta.effective_url = Some(effective_url);
        Ok((meta, resp))
    }

    /// Opens an object in random-access mode via `GET Range: bytes=0-0`.
    ///
    /// If the server supports ranges (`206`, `416`, or `Accept-Ranges: bytes`), returns
    /// `supports_random_access = true` and `None` stream.
    /// If the server ignores `Range` and returns `200 OK` without `Accept-Ranges: bytes`,
    /// returns `supports_random_access = false` alongside the open `Response` for sequential fallback.
    pub async fn open_random_access(
        &self,
        url: &Url,
    ) -> SdkResult<(OpenedHttpMeta, Option<Response>)> {
        let (resp, effective_url) = self
            .send_following_redirects(Method::GET, url, Some("bytes=0-0"))
            .await?;
        let status = resp.status().as_u16();
        match status {
            206 => {
                let mut meta = extract_object_meta(resp.headers(), status);
                meta.supports_random_access = true;
                meta.effective_url = Some(effective_url);
                Ok((meta, None))
            }
            416 => {
                let mut meta = extract_object_meta(resp.headers(), status);
                if meta.total_len.is_none() {
                    meta.total_len = Some(0);
                }
                meta.supports_random_access = true;
                meta.effective_url = Some(effective_url);
                Ok((meta, None))
            }
            200 => {
                let mut meta = extract_object_meta(resp.headers(), status);
                meta.effective_url = Some(effective_url);
                if meta.supports_random_access {
                    Ok((meta, None))
                } else {
                    // Sequential-only server: keep open GET stream for read_bytes fallback.
                    Ok((meta, Some(resp)))
                }
            }
            _ => {
                let err_body = read_bounded_error_body(resp).await;
                Err(self.map_http_error(status, &err_body))
            }
        }
    }

    /// Performs a thread-safe `GET` with `Range: bytes=offset-end`.
    #[allow(clippy::too_many_lines)]
    pub async fn read_range(
        &self,
        url: &Url,
        offset: u64,
        known_total_len: Option<u64>,
        max_len: usize,
    ) -> SdkResult<Vec<u8>> {
        if max_len == 0 {
            return Ok(Vec::new());
        }
        let limit = self.config.max_bytes_per_object;
        if let Some(total) = known_total_len {
            if limit > 0 && total > limit {
                return Err(SdkError::resource_limit(format!(
                    "HTTP object size ({total} bytes) exceeds max_bytes_per_object ({limit})"
                )));
            }
            if offset >= total {
                return Ok(Vec::new());
            }
        }

        // When total_len is unknown and offset is already at/beyond max_bytes_per_object,
        // probe 1 byte to distinguish true EOF (416) from an oversized object (> limit).
        let probing_overflow = known_total_len.is_none() && limit > 0 && offset >= limit;
        let end = if probing_overflow {
            offset
        } else {
            let span = u64::try_from(max_len).unwrap_or(u64::MAX);
            let mut e = offset.saturating_add(span.saturating_sub(1));
            if let Some(total) = known_total_len
                && total > 0
            {
                e = e.min(total.saturating_sub(1));
            }
            // Request at most 1 byte past `limit - 1` (index `limit`) so we detect overflow
            // without buffering unbounded bytes.
            if limit > 0 {
                e = e.min(limit);
            }
            e
        };

        let range = format!("bytes={offset}-{end}");
        let (mut resp, _) = self
            .send_following_redirects(Method::GET, url, Some(&range))
            .await?;
        let status = resp.status().as_u16();
        match status {
            206 => {
                if limit > 0
                    && let Some(total) = header_str(resp.headers(), "content-range")
                        .and_then(parse_content_range_total)
                    && total > limit
                {
                    return Err(SdkError::resource_limit(format!(
                        "HTTP object size ({total} bytes) exceeds max_bytes_per_object ({limit})"
                    )));
                }
                let cap_bytes = if probing_overflow { 1 } else { max_len };
                let mut out = Vec::with_capacity(cap_bytes.min(64 * 1024));
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    SdkError::io(
                        self.config
                            .sanitize_error(&format!("HTTP range read failed: {err}")),
                    )
                })? {
                    if probing_overflow && !chunk.is_empty() {
                        return Err(SdkError::resource_limit(format!(
                            "HTTP object exceeds max_bytes_per_object ({limit} bytes)"
                        )));
                    }
                    let remaining = cap_bytes.saturating_sub(out.len());
                    if remaining == 0 {
                        break;
                    }
                    let take = chunk.len().min(remaining);
                    let next_end = offset
                        .saturating_add(u64::try_from(out.len()).unwrap_or(u64::MAX))
                        .saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
                    if limit > 0 && next_end > limit {
                        return Err(SdkError::resource_limit(format!(
                            "HTTP object exceeds max_bytes_per_object ({limit} bytes)"
                        )));
                    }
                    out.extend_from_slice(&chunk[..take]);
                }
                Ok(out)
            }
            200 => {
                if offset != 0 {
                    return Err(SdkError::unsupported(
                        "HTTP server returned 200 OK instead of 206 Partial Content for non-zero Range offset",
                    ));
                }
                if limit > 0
                    && let Some(content_len) = header_str(resp.headers(), "content-length")
                        .and_then(|s| s.parse::<u64>().ok())
                    && content_len > limit
                {
                    return Err(SdkError::resource_limit(format!(
                        "HTTP object size ({content_len} bytes) exceeds max_bytes_per_object ({limit})"
                    )));
                }
                let mut out = Vec::with_capacity(max_len.min(64 * 1024));
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    SdkError::io(
                        self.config
                            .sanitize_error(&format!("HTTP read failed: {err}")),
                    )
                })? {
                    let remaining = max_len.saturating_sub(out.len());
                    if remaining == 0 {
                        break;
                    }
                    let take = chunk.len().min(remaining);
                    let next_end = offset
                        .saturating_add(u64::try_from(out.len()).unwrap_or(u64::MAX))
                        .saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
                    if limit > 0 && next_end > limit {
                        return Err(SdkError::resource_limit(format!(
                            "HTTP object exceeds max_bytes_per_object ({limit} bytes)"
                        )));
                    }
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

    fn map_http_error(&self, code: u16, body: &str) -> SdkError {
        let detail = self.config.sanitize_error(body.trim());
        match code {
            401 => SdkError::auth_failed(format!("HTTP authentication failed (401): {detail}")),
            403 => SdkError::permission_denied(format!("HTTP forbidden (403): {detail}")),
            404 | 410 => SdkError::not_found(format!("HTTP resource not found ({code}): {detail}")),
            405 | 501 => {
                SdkError::unsupported(format!("HTTP method unsupported ({code}): {detail}"))
            }
            c if is_transient_status(c) => {
                SdkError::io(format!("HTTP transient error ({c}): {detail}"))
            }
            c => SdkError::io(format!("HTTP error ({c}): {detail}")),
        }
    }
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_object_meta(headers: &HeaderMap, status: u16) -> OpenedHttpMeta {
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
    let supports_random_access = status == 206 || accept_ranges_bytes;

    OpenedHttpMeta {
        total_len,
        mtime_ns,
        etag,
        content_type,
        supports_random_access,
        effective_url: None,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_content_range_totals() {
        assert_eq!(parse_content_range_total("bytes 0-0/1234"), Some(1234));
        assert_eq!(parse_content_range_total("bytes */0"), Some(0));
        assert_eq!(parse_content_range_total("bytes 0-9/*"), None);
        assert_eq!(parse_content_range_total("invalid"), None);
    }

    #[test]
    fn parses_http_imf_fixdate_and_rfc3339_timestamps() {
        // RFC 2822 / IMF-fixdate: Wed, 21 Oct 2015 07:28:00 GMT == 1445412480s
        assert_eq!(
            parse_http_or_rfc3339_ns("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(1_445_412_480_000_000_000)
        );
        assert_eq!(
            parse_http_or_rfc3339_ns("2015-10-21T07:28:00Z"),
            Some(1_445_412_480_000_000_000)
        );
        assert_eq!(parse_http_or_rfc3339_ns("not-a-date"), None);
    }
}
