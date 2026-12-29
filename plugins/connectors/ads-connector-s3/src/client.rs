//! S3 HTTP(S) client with AWS `SigV4` request signing, `Range` random access, and conditional write-back.

use std::time::SystemTime;

use ads_connector_common::retry::{RetryPolicy, is_transient_status, run_with_retry};
use ads_connector_common::tls::build_reqwest_client;
use ads_plugin_sdk::{SdkError, SdkResult};
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, SignableBody, SignableRequest, SigningParams, SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, Response};
use time::OffsetDateTime;
use time::format_description::well_known::{Rfc2822, Rfc3339};
use url::Url;

use crate::config::S3Config;
use crate::xml::{
    ListObjectsPage, MAX_ERROR_XML_BYTES, MAX_XML_RESPONSE_BYTES, parse_list_objects_v2,
    parse_s3_error_xml,
};

/// SHA-256 hex digest of an empty byte slice.
pub const EMPTY_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Maximum error response body bytes read for diagnostics.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Metadata atomically extracted from an open `GET` response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenedObjectMeta {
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

/// Result of `PutObject`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PutObjectOutput {
    /// New `ETag` returned by S3.
    pub etag: Option<String>,
    /// New modification timestamp if returned in response headers.
    pub mtime_ns: Option<i64>,
}

/// S3 HTTP(S) client backed by `reqwest` (`rustls` + `ring`) and `aws-sigv4`.
#[derive(Debug, Clone)]
pub struct S3Client {
    config: S3Config,
    http: Client,
}

impl S3Client {
    /// Constructs a new S3 client with automatic redirects disabled (never leaks `Authorization`).
    pub fn new(config: &S3Config) -> SdkResult<Self> {
        let http = build_reqwest_client(config.timeout, &config.tls_config(), false)?;
        Ok(Self {
            config: config.clone(),
            http,
        })
    }

    /// Signs an S3 HTTP request using AWS `SigV4` and returns the ready `reqwest::Request`.
    fn build_signed_request(
        &self,
        method: Method,
        url: &Url,
        extra_headers: &[(&str, &str)],
        payload_sha256_hex: &str,
        body: Option<Vec<u8>>,
    ) -> SdkResult<reqwest::Request> {
        let mut sign_headers: Vec<(String, String)> = Vec::with_capacity(extra_headers.len() + 2);
        if let Some(host_val) = host_header_value(url) {
            sign_headers.push((String::from("host"), host_val));
        }
        sign_headers.push((
            String::from("x-amz-content-sha256"),
            payload_sha256_hex.to_owned(),
        ));
        for (k, v) in extra_headers {
            sign_headers.push((k.to_ascii_lowercase(), (*v).to_owned()));
        }

        let header_refs: Vec<(&str, &str)> = sign_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let signable = SignableRequest::new(
            method.as_str(),
            url.as_str(),
            header_refs.into_iter(),
            SignableBody::Precomputed(payload_sha256_hex.to_owned()),
        )
        .map_err(|err| {
            SdkError::invalid_argument(
                self.config
                    .sanitize_error(&format!("failed to build SigV4 signable request: {err}")),
            )
        })?;

        let creds = Credentials::new(
            self.config.access_key_id.as_str(),
            self.config.secret_access_key.as_str(),
            self.config
                .session_token
                .as_ref()
                .map(|t| t.as_str().to_owned()),
            None,
            "ads-connector-s3",
        );
        let identity = creds.into();

        let mut settings = SigningSettings::default();
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;

        let signing_params = v4::SigningParams::builder()
            .identity(&identity)
            .region(self.config.region.as_str())
            .name("s3")
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|err| {
                SdkError::invalid_argument(
                    self.config
                        .sanitize_error(&format!("failed to build SigV4 params: {err}")),
                )
            })?;

        let (instructions, _signature) = sign(signable, &SigningParams::V4(signing_params))
            .map_err(|err| {
                SdkError::io(
                    self.config
                        .sanitize_error(&format!("SigV4 request signing failed: {err}")),
                )
            })?
            .into_parts();

        let mut req_builder = self.http.request(method, url.clone());
        let mut header_map = HeaderMap::new();
        for (k, v) in extra_headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
                SdkError::invalid_argument(format!("invalid HTTP header name '{k}': {err}"))
            })?;
            let val = HeaderValue::from_str(v).map_err(|err| {
                SdkError::invalid_argument(format!("invalid HTTP header value for '{k}': {err}"))
            })?;
            header_map.insert(name, val);
        }
        // Apply x-amz-content-sha256 (may also be emitted by instructions; insert cleanly).
        header_map.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(payload_sha256_hex).map_err(|err| {
                SdkError::invalid_argument(format!("invalid x-amz-content-sha256: {err}"))
            })?,
        );
        for (k, v) in instructions.headers() {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|err| SdkError::io(format!("invalid SigV4 header name '{k}': {err}")))?;
            let val = HeaderValue::from_str(v)
                .map_err(|err| SdkError::io(format!("invalid SigV4 header value: {err}")))?;
            header_map.insert(name, val);
        }

        req_builder = req_builder.headers(header_map);
        if let Some(bytes) = body {
            req_builder = req_builder.body(bytes);
        }
        req_builder.build().map_err(|err| {
            SdkError::io(
                self.config
                    .sanitize_error(&format!("failed to construct HTTP request: {err}")),
            )
        })
    }

    /// Executes a signed `ListObjectsV2` request without a delimiter.
    pub async fn list_objects_v2<C: Fn() -> bool>(
        &self,
        prefix: Option<&str>,
        continuation_token: Option<&str>,
        max_keys: Option<u32>,
        check_cancelled: C,
    ) -> SdkResult<ListObjectsPage> {
        self.list_objects_v2_delimited(prefix, None, continuation_token, max_keys, check_cancelled)
            .await
    }

    /// Executes a signed `ListObjectsV2` request with an optional `delimiter` (e.g. `"/"`).
    pub async fn list_objects_v2_delimited<C: Fn() -> bool>(
        &self,
        prefix: Option<&str>,
        delimiter: Option<&str>,
        continuation_token: Option<&str>,
        max_keys: Option<u32>,
        check_cancelled: C,
    ) -> SdkResult<ListObjectsPage> {
        let mut query: Vec<(&str, String)> = vec![("list-type", String::from("2"))];
        if let Some(d) = delimiter
            && !d.is_empty()
        {
            query.push(("delimiter", d.to_owned()));
        }
        if let Some(p) = prefix
            && !p.is_empty()
        {
            query.push(("prefix", p.to_owned()));
        }
        if let Some(tok) = continuation_token
            && !tok.is_empty()
        {
            query.push(("continuation-token", tok.to_owned()));
        }
        if let Some(mk) = max_keys {
            query.push(("max-keys", mk.to_string()));
        }
        let query_refs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let url = self.config.build_request_url(None, &query_refs)?;

        let policy = RetryPolicy {
            max_retries: 2,
            timeout: self.config.timeout,
            ..RetryPolicy::default()
        };

        let xml_body = run_with_retry(
            &policy,
            |_attempt| {
                let url = url.clone();
                async move {
                    let req =
                        self.build_signed_request(Method::GET, &url, &[], EMPTY_SHA256_HEX, None)?;
                    let resp = self.send_request(req).await?;
                    let status = resp.status();
                    if !status.is_success() {
                        let err_body = read_bounded_error_body(resp).await;
                        return Err(self.map_http_error(status.as_u16(), &err_body, false));
                    }
                    self.read_bounded_utf8_body(resp, MAX_XML_RESPONSE_BYTES)
                        .await
                }
            },
            |err| err.status() == ads_plugin_sdk::error::ADS_ERR_IO,
            check_cancelled,
        )
        .await?;

        parse_list_objects_v2(&xml_body)
    }

    /// Opens an object with a streaming `GET` and captures metadata atomically from the response headers.
    pub async fn open_get_stream(&self, key: &str) -> SdkResult<(OpenedObjectMeta, Response)> {
        let url = self.config.build_request_url(Some(key), &[])?;
        let req = self.build_signed_request(Method::GET, &url, &[], EMPTY_SHA256_HEX, None)?;
        let resp = self.send_request(req).await?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = read_bounded_error_body(resp).await;
            return Err(self.map_http_error(status.as_u16(), &err_body, false));
        }
        let meta = extract_object_meta(resp.headers(), status.as_u16());
        Ok((meta, resp))
    }

    /// Opens an object in random-access mode via `GET Range: bytes=0-0`, capturing metadata atomically
    /// without issuing a separate `HEAD` request.
    pub async fn open_random_access_meta(&self, key: &str) -> SdkResult<OpenedObjectMeta> {
        let url = self.config.build_request_url(Some(key), &[])?;
        let req = self.build_signed_request(
            Method::GET,
            &url,
            &[("range", "bytes=0-0")],
            EMPTY_SHA256_HEX,
            None,
        )?;
        let resp = self.send_request(req).await?;
        let status = resp.status().as_u16();
        match status {
            200 | 206 => {
                let meta = extract_object_meta(resp.headers(), status);
                Ok(meta)
            }
            416 => {
                // Empty 0-byte object returns 416 with `Content-Range: bytes */0`.
                let mut meta = extract_object_meta(resp.headers(), status);
                if meta.total_len.is_none() {
                    meta.total_len = Some(0);
                }
                Ok(meta)
            }
            _ => {
                let err_body = read_bounded_error_body(resp).await;
                Err(self.map_http_error(status, &err_body, false))
            }
        }
    }

    /// Performs a thread-safe `GET` with `Range: bytes=offset-end` into `out_buf`.
    pub async fn read_range(
        &self,
        key: &str,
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

        let range_val = format!("bytes={offset}-{end}");
        let url = self.config.build_request_url(Some(key), &[])?;
        let req = self.build_signed_request(
            Method::GET,
            &url,
            &[("range", range_val.as_str())],
            EMPTY_SHA256_HEX,
            None,
        )?;
        let mut resp = self.send_request(req).await?;
        let status = resp.status().as_u16();

        match status {
            206 => {
                let mut out = Vec::with_capacity(max_len.min(64 * 1024));
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    SdkError::io(
                        self.config
                            .sanitize_error(&format!("S3 range read failed: {err}")),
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
                        "S3 server returned 200 OK instead of 206 Partial Content for non-zero Range offset",
                    ));
                }
                let content_len = resp
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok());
                if let (Some(expected), Some(actual)) = (known_total_len, content_len)
                    && expected != actual
                {
                    return Err(SdkError::precondition_failed(format!(
                        "S3 object size changed during range read (expected {expected}, got {actual})"
                    )));
                }
                let mut out = Vec::with_capacity(max_len.min(64 * 1024));
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    SdkError::io(
                        self.config
                            .sanitize_error(&format!("S3 full read failed: {err}")),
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
                Err(self.map_http_error(status, &err_body, false))
            }
        }
    }

    /// Executes a signed `CopyObject` (`PUT` with `x-amz-copy-source` and `If-None-Match: *`).
    pub async fn copy_object_if_not_exists(
        &self,
        source_key: &str,
        dest_key: &str,
    ) -> SdkResult<()> {
        let url = self.config.build_request_url(Some(dest_key), &[])?;
        let copy_source = self.config.copy_source_header(source_key);
        let req = self.build_signed_request(
            Method::PUT,
            &url,
            &[
                ("x-amz-copy-source", copy_source.as_str()),
                ("if-none-match", "*"),
            ],
            EMPTY_SHA256_HEX,
            None,
        )?;
        let resp = self.send_request(req).await?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            // S3 CopyObject may return HTTP 200 OK with an XML <Error> body if a failure occurs
            // after response headers were flushed. Bound body to MAX_ERROR_XML_BYTES so error
            // inspection is strictly aligned with `parse_s3_error_xml` (fail-closed).
            let body = self
                .read_bounded_utf8_body(resp, MAX_ERROR_XML_BYTES)
                .await?;
            let xml_err = parse_s3_error_xml(&body);
            if let Some(code) = xml_err.code.as_deref() {
                let detail = self
                    .config
                    .sanitize_error(xml_err.message.as_deref().unwrap_or(code));
                if code.eq_ignore_ascii_case("PreconditionFailed") {
                    return Err(SdkError::already_exists(format!(
                        "S3 CopyObject 200 error ({code}): {detail}"
                    )));
                }
                if code.eq_ignore_ascii_case("AccessDenied") {
                    return Err(SdkError::permission_denied(format!(
                        "S3 CopyObject 200 error ({code}): {detail}"
                    )));
                }
                return Err(SdkError::io(format!(
                    "S3 CopyObject 200 error ({code}): {detail}"
                )));
            }
            return Ok(());
        }
        let err_body = read_bounded_error_body(resp).await;
        if status == 412 {
            return Err(SdkError::already_exists(self.config.sanitize_error(
                &format!("S3 backup object already exists (HTTP 412): {err_body}"),
            )));
        }
        Err(self.map_http_error(status, &err_body, true))
    }

    /// Executes a signed `PutObject` with optional `If-Match` (strictly fail-closed, never retried without `If-Match`).
    pub async fn put_object(
        &self,
        key: &str,
        body: Vec<u8>,
        sha256_hex: &str,
        content_type: Option<&str>,
        expected_etag: Option<&str>,
    ) -> SdkResult<PutObjectOutput> {
        let url = self.config.build_request_url(Some(key), &[])?;
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(ct) = content_type
            && !ct.is_empty()
        {
            headers.push(("content-type", ct));
        }
        if let Some(etag) = expected_etag
            && !etag.is_empty()
        {
            headers.push(("if-match", etag));
        }

        let req = self.build_signed_request(Method::PUT, &url, &headers, sha256_hex, Some(body))?;
        let resp = self.send_request(req).await?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            let etag = header_str(resp.headers(), "etag").map(str::to_owned);
            let mtime_ns =
                header_str(resp.headers(), "last-modified").and_then(parse_http_or_rfc3339_ns);
            return Ok(PutObjectOutput { etag, mtime_ns });
        }

        let err_body = read_bounded_error_body(resp).await;
        Err(self.map_http_error(
            status,
            &err_body,
            expected_etag.is_some_and(|e| !e.is_empty()),
        ))
    }

    async fn send_request(&self, req: reqwest::Request) -> SdkResult<Response> {
        self.http.execute(req).await.map_err(|err| {
            SdkError::io(
                self.config
                    .sanitize_error(&format!("S3 HTTP request failed: {err}")),
            )
        })
    }

    fn map_http_error(&self, code: u16, body: &str, conditional_write: bool) -> SdkError {
        let xml_err = parse_s3_error_xml(body);
        let detail = match (&xml_err.code, &xml_err.message) {
            (Some(c), Some(m)) => self.config.sanitize_error(&format!("{c}: {m}")),
            (Some(c), None) => self.config.sanitize_error(c),
            _ => self.config.sanitize_error(body.trim()),
        };

        match code {
            401 => SdkError::auth_failed(format!("S3 authentication failed (HTTP 401): {detail}")),
            403 => {
                SdkError::permission_denied(format!("S3 permission denied (HTTP 403): {detail}"))
            }
            404 => SdkError::not_found(format!("S3 resource not found (HTTP 404): {detail}")),
            409 => SdkError::already_exists(format!("S3 conflict (HTTP 409): {detail}")),
            412 => SdkError::precondition_failed(format!(
                "S3 precondition failed (HTTP 412): {detail}"
            )),
            501 => SdkError::unsupported(format!(
                "S3 operation or conditional header not implemented (HTTP 501): {detail}"
            )),
            400 if conditional_write && is_conditional_unsupported(&xml_err, body) => {
                SdkError::unsupported(format!(
                    "S3 endpoint does not support conditional If-Match write (HTTP 400): {detail}"
                ))
            }
            c if is_transient_status(c) => SdkError::io(format!("S3 transient HTTP {c}: {detail}")),
            c => SdkError::invalid_argument(format!("S3 HTTP {c}: {detail}")),
        }
    }
    async fn read_bounded_utf8_body(&self, mut resp: Response, limit: usize) -> SdkResult<String> {
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            SdkError::io(
                self.config
                    .sanitize_error(&format!("failed to read S3 response body: {err}")),
            )
        })? {
            if buf.len().saturating_add(chunk.len()) > limit {
                return Err(SdkError::resource_limit(format!(
                    "S3 response body exceeds limit ({limit} bytes)"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        String::from_utf8(buf).map_err(|_| SdkError::io("S3 response body is not valid UTF-8"))
    }
}

fn is_conditional_unsupported(xml_err: &crate::xml::S3XmlError, raw_body: &str) -> bool {
    if let Some(code) = xml_err.code.as_deref()
        && code.eq_ignore_ascii_case("NotImplemented")
    {
        return true;
    }
    let lower = raw_body.to_ascii_lowercase();
    lower.contains("notimplemented")
        || (lower.contains("if-match") && lower.contains("not supported"))
        || (lower.contains("conditional") && lower.contains("not supported"))
}

fn host_header_value(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    match url.port() {
        Some(port) => Some(format!("{host}:{port}")),
        None => Some(host.to_owned()),
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_object_meta(headers: &HeaderMap, status: u16) -> OpenedObjectMeta {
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

    OpenedObjectMeta {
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
