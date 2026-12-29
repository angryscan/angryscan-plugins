//! Configuration, validation, same-origin enforcement, URI helpers, and secret redaction for `WebDAV`.

use std::fmt;
use std::time::Duration;

use ads_connector_common::tls::TlsConfig;
use ads_connector_common::uri::{
    format_host_for_uri, percent_decode_segment, sanitize_connection_string, sanitize_uri,
};
use ads_plugin_sdk::{SdkError, SdkResult};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

/// Default recursive `PROPFIND` depth limit.
pub const DEFAULT_MAX_DEPTH: usize = 16;
/// Maximum permitted recursive `PROPFIND` depth limit.
pub const MAX_ALLOWED_DEPTH: usize = 64;
/// Default HTTP request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWebDavConfig {
    base_url: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    root_path: String,
    #[serde(default)]
    include_globs: Vec<String>,
    #[serde(default)]
    exclude_globs: Vec<String>,
    #[serde(default)]
    max_file_size_bytes: u64,
    #[serde(default = "default_max_depth")]
    max_depth: usize,
    #[serde(default)]
    ca_cert_pem: Option<String>,
    #[serde(default)]
    tls_insecure_skip_verify: bool,
    #[serde(default = "default_timeout_secs")]
    timeout_secs: u64,
}

const fn default_max_depth() -> usize {
    DEFAULT_MAX_DEPTH
}

const fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

/// Validated runtime configuration for the `WebDAV` connector plugin.
#[derive(Clone)]
pub struct WebDavConfig {
    /// Normalized HTTP(S) base URL (no credentials, no query/fragment).
    pub base_url: Url,
    /// Normalized base path with no trailing slash (empty string for root `/`).
    pub base_path: String,
    /// Optional Basic Auth username.
    pub username: String,
    /// Optional Basic Auth password wrapped in [`Zeroizing`].
    pub password: Zeroizing<String>,
    /// Precomputed `Basic ...` Authorization header wrapped in [`Zeroizing`].
    pub basic_auth_header: Option<Zeroizing<String>>,
    /// Normalized relative root path under `base_url`.
    pub root_path: String,
    /// Optional include glob patterns.
    pub include_globs: Vec<String>,
    /// Optional exclude glob patterns.
    pub exclude_globs: Vec<String>,
    /// Maximum file size in bytes (0 = unlimited).
    pub max_file_size_bytes: u64,
    /// Maximum recursion depth for `PROPFIND Depth: 1`.
    pub max_depth: usize,
    /// Optional custom root CA PEM wrapped in [`Zeroizing`].
    pub ca_cert_pem: Option<Zeroizing<String>>,
    /// Explicit opt-in to disable TLS certificate verification.
    pub tls_insecure_skip_verify: bool,
    /// Per-request HTTP timeout.
    pub timeout: Duration,
}

impl fmt::Debug for WebDavConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavConfig")
            .field("base_url", &self.base_url.as_str())
            .field("base_path", &self.base_path)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field(
                "basic_auth_header",
                &self.basic_auth_header.as_ref().map(|_| "[REDACTED]"),
            )
            .field("root_path", &self.root_path)
            .field("include_globs", &self.include_globs)
            .field("exclude_globs", &self.exclude_globs)
            .field("max_file_size_bytes", &self.max_file_size_bytes)
            .field("max_depth", &self.max_depth)
            .field(
                "ca_cert_pem",
                &self.ca_cert_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tls_insecure_skip_verify", &self.tls_insecure_skip_verify)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl WebDavConfig {
    /// Parses and validates `WebDAV` configuration JSON bytes.
    pub fn from_json(cfg_json: &[u8]) -> SdkResult<Self> {
        let raw: RawWebDavConfig = serde_json::from_slice(cfg_json).map_err(|err| {
            SdkError::invalid_argument(format!("invalid webdav connector config: {err}"))
        })?;

        let raw_url = raw.base_url.trim();
        if raw_url.is_empty() {
            return Err(SdkError::invalid_argument("base_url must not be empty"));
        }
        let mut base_url = Url::parse(raw_url)
            .map_err(|err| SdkError::invalid_argument(format!("invalid WebDAV base_url: {err}")))?;
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(SdkError::invalid_argument(
                "WebDAV base_url scheme must be http or https",
            ));
        }
        if base_url.host_str().is_none() {
            return Err(SdkError::invalid_argument(
                "WebDAV base_url must contain a host",
            ));
        }
        if !base_url.username().is_empty() || base_url.password().is_some() {
            return Err(SdkError::invalid_argument(
                "WebDAV base_url must not contain embedded credentials",
            ));
        }
        base_url.set_query(None);
        base_url.set_fragment(None);

        if raw.max_depth == 0 || raw.max_depth > MAX_ALLOWED_DEPTH {
            return Err(SdkError::invalid_argument(format!(
                "max_depth must be in 1..={MAX_ALLOWED_DEPTH}"
            )));
        }
        if raw.timeout_secs == 0 || raw.timeout_secs > 3600 {
            return Err(SdkError::invalid_argument(
                "timeout_secs must be in 1..=3600",
            ));
        }

        let base_path = base_url.path().trim_end_matches('/').to_owned();
        let root_path = normalize_relative_path(&raw.root_path)?;

        let basic_auth_header = if !raw.username.is_empty() || !raw.password.is_empty() {
            let pair = Zeroizing::new(format!("{}:{}", raw.username, raw.password));
            let encoded = Zeroizing::new(STANDARD.encode(pair.as_bytes()));
            Some(Zeroizing::new(format!("Basic {}", encoded.as_str())))
        } else {
            None
        };

        let ca_cert_pem = raw
            .ca_cert_pem
            .filter(|pem| !pem.trim().is_empty())
            .map(Zeroizing::new);

        Ok(Self {
            base_url,
            base_path,
            username: raw.username,
            password: Zeroizing::new(raw.password),
            basic_auth_header,
            root_path,
            include_globs: raw.include_globs,
            exclude_globs: raw.exclude_globs,
            max_file_size_bytes: raw.max_file_size_bytes,
            max_depth: raw.max_depth,
            ca_cert_pem,
            tls_insecure_skip_verify: raw.tls_insecure_skip_verify,
            timeout: Duration::from_secs(raw.timeout_secs),
        })
    }

    /// Builds a [`TlsConfig`] for `ads-connector-common::tls`.
    #[must_use]
    pub fn tls_config(&self) -> TlsConfig {
        TlsConfig {
            ca_cert_pem: self.ca_cert_pem.as_ref().map(|pem| pem.as_str().to_owned()),
            tls_insecure_skip_verify: self.tls_insecure_skip_verify,
        }
    }

    /// Returns `true` iff `candidate` has the exact same scheme, host, and effective port as `base_url`.
    #[must_use]
    pub fn is_same_origin(&self, candidate: &Url) -> bool {
        candidate
            .scheme()
            .eq_ignore_ascii_case(self.base_url.scheme())
            && candidate.host_str().map(str::to_ascii_lowercase)
                == self.base_url.host_str().map(str::to_ascii_lowercase)
            && candidate.port_or_known_default() == self.base_url.port_or_known_default()
    }

    /// Builds an HTTP(S) resource URL for a relative path under `base_url`.
    pub fn build_resource_url(&self, rel_path: &str, is_dir: bool) -> SdkResult<Url> {
        let norm = normalize_relative_path(rel_path)?;
        let mut url = self.base_url.clone();
        let encoded_rel = percent_encode_path(&norm);
        let full_path = match (self.base_path.is_empty(), encoded_rel.is_empty()) {
            (true, true) => String::from("/"),
            (true, false) => format!("/{encoded_rel}"),
            (false, true) => self.base_path.clone(),
            (false, false) => format!("{}/{encoded_rel}", self.base_path),
        };
        let final_path = if is_dir && !full_path.ends_with('/') {
            format!("{full_path}/")
        } else {
            full_path
        };
        url.set_path(&final_path);
        Ok(url)
    }

    /// Resolves a `WebDAV` `PROPFIND` `<href>` against `parent_url`, enforcing same-origin and
    /// returning `(canonical_url, decoded_relative_path_under_base)`.
    ///
    /// Returns `None` if the `href` points to a different origin or escapes outside `base_path`.
    #[must_use]
    pub fn resolve_same_origin_href(
        &self,
        parent_url: &Url,
        raw_href: &str,
    ) -> Option<(Url, String)> {
        let mut resolved = parent_url.join(raw_href.trim()).ok()?;
        resolved.set_query(None);
        resolved.set_fragment(None);
        if !self.is_same_origin(&resolved) {
            return None;
        }
        let decoded_path = percent_decode_segment(resolved.path()).ok()?;
        let decoded_base = percent_decode_segment(&self.base_path).ok()?;
        let trimmed_path = decoded_path.trim_end_matches('/');
        let trimmed_base = decoded_base.trim_end_matches('/');

        let rel = if trimmed_base.is_empty() {
            trimmed_path.trim_start_matches('/').to_owned()
        } else if trimmed_path == trimmed_base {
            String::new()
        } else {
            let prefix = format!("{trimmed_base}/");
            trimmed_path.strip_prefix(&prefix)?.to_owned()
        };

        let norm_rel = normalize_relative_path(&rel).ok()?;
        if !self.is_within_root_path(&norm_rel) {
            return None;
        }
        Some((resolved, norm_rel))
    }

    /// Returns `true` iff `rel_path` is equal to or nested inside `self.root_path`.
    #[must_use]
    pub fn is_within_root_path(&self, rel_path: &str) -> bool {
        if self.root_path.is_empty() {
            return true;
        }
        rel_path == self.root_path
            || rel_path
                .strip_prefix(self.root_path.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Formats a canonical, credential-free `webdav://` or `webdavs://` URI for `rel_path`.
    #[must_use]
    pub fn format_object_uri(&self, rel_path: &str) -> String {
        let scheme = if self.base_url.scheme().eq_ignore_ascii_case("https") {
            "webdavs"
        } else {
            "webdav"
        };
        let host = self.base_url.host_str().unwrap_or("localhost");
        let host_part = format_host_for_uri(host);
        let port_part = self
            .base_url
            .port()
            .map(|p| format!(":{p}"))
            .unwrap_or_default();
        let trimmed = rel_path.trim_start_matches('/');
        let encoded_rel = percent_encode_path(trimmed);
        let full_path = match (self.base_path.is_empty(), encoded_rel.is_empty()) {
            (true, true) => String::from("/"),
            (true, false) => format!("/{encoded_rel}"),
            (false, true) => self.base_path.clone(),
            (false, false) => format!("{}/{encoded_rel}", self.base_path),
        };
        let raw = format!("{scheme}://{host_part}{port_part}{full_path}");
        sanitize_uri(&raw).into_owned()
    }

    /// Parses a `webdav://` or `webdavs://` URI into a relative `opaque_key` under `base_url`.
    pub fn resolve_uri_to_key(&self, uri: &str) -> SdkResult<String> {
        let parsed = Url::parse(uri).map_err(|err| {
            SdkError::invalid_argument(self.sanitize_error(&format!("invalid WebDAV URI: {err}")))
        })?;
        let http_scheme = match parsed.scheme() {
            "webdav" => "http",
            "webdavs" => "https",
            other => {
                return Err(SdkError::invalid_argument(format!(
                    "unsupported URI scheme '{other}' for webdav connector"
                )));
            }
        };
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(SdkError::invalid_argument(
                "WebDAV URI must not contain embedded credentials",
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(SdkError::invalid_argument(
                "WebDAV URI must not contain query parameters or fragments",
            ));
        }
        if !http_scheme.eq_ignore_ascii_case(self.base_url.scheme()) {
            return Err(SdkError::invalid_argument(format!(
                "WebDAV URI scheme '{}' does not match configured base_url scheme '{}'",
                parsed.scheme(),
                self.base_url.scheme()
            )));
        }
        let host_match = parsed.host_str().map(str::to_ascii_lowercase)
            == self.base_url.host_str().map(str::to_ascii_lowercase);
        let parsed_port = parsed
            .port()
            .unwrap_or(if http_scheme == "https" { 443 } else { 80 });
        let base_port = self
            .base_url
            .port_or_known_default()
            .unwrap_or(if http_scheme == "https" { 443 } else { 80 });
        if !host_match || parsed_port != base_port {
            return Err(SdkError::invalid_argument(
                "WebDAV URI host/port does not match configured base_url",
            ));
        }

        let decoded_path = percent_decode_segment(parsed.path())?;
        let decoded_base = percent_decode_segment(&self.base_path)?;
        let trimmed_path = decoded_path.trim_end_matches('/');
        let trimmed_base = decoded_base.trim_end_matches('/');

        let rel = if trimmed_base.is_empty() {
            trimmed_path.trim_start_matches('/').to_owned()
        } else {
            let prefix = format!("{trimmed_base}/");
            trimmed_path
                .strip_prefix(&prefix)
                .ok_or_else(|| {
                    SdkError::invalid_argument(
                        "WebDAV URI path is outside configured base_url path",
                    )
                })?
                .to_owned()
        };

        let norm = normalize_relative_path(&rel)?;
        if norm.is_empty() {
            return Err(SdkError::invalid_argument(
                "WebDAV URI must reference an object path",
            ));
        }
        if !self.is_within_root_path(&norm) {
            return Err(SdkError::permission_denied(
                "WebDAV URI path is outside configured root_path",
            ));
        }
        Ok(norm)
    }

    /// Redacts secrets (password, Basic Authorization token, custom CA PEM) from error messages.
    #[must_use]
    pub fn sanitize_error(&self, message: &str) -> String {
        let mut sanitized = sanitize_connection_string(message).into_owned();
        for secret in [
            Some(self.password.as_str()),
            self.basic_auth_header.as_deref().map(String::as_str),
            self.ca_cert_pem.as_deref().map(String::as_str),
        ]
        .into_iter()
        .flatten()
        {
            if !secret.is_empty() {
                sanitized = sanitized.replace(secret, "[REDACTED]");
            }
        }
        sanitized
    }
}

/// Normalizes a relative `WebDAV` path and rejects `..` traversal or control characters.
pub fn normalize_relative_path(raw: &str) -> SdkResult<String> {
    if raw.chars().any(char::is_control) {
        return Err(SdkError::invalid_argument(
            "WebDAV path must not contain control characters",
        ));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(SdkError::invalid_argument(
                "WebDAV path must not contain '..' traversal segments",
            ));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

fn percent_encode_path(path: &str) -> String {
    path.split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(hex_upper(byte >> 4));
            out.push(hex_upper(byte & 0x0F));
        }
    }
    out
}

const fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_config_redacts_secrets_and_enforces_same_origin() {
        let cfg = WebDavConfig::from_json(
            br#"{
                "base_url": "https://dav.internal:8443/files",
                "username": "scanner",
                "password": "dav-super-secret-password",
                "root_path": "docs/"
            }"#,
        )
        .expect("cfg");

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("dav-super-secret-password"));
        assert!(!dbg.contains("Basic "));
        assert!(dbg.contains("[REDACTED]"));

        let sanitized = cfg.sanitize_error("failed with dav-super-secret-password");
        assert!(!sanitized.contains("dav-super-secret-password"));

        let parent = cfg.build_resource_url("docs", true).expect("parent");
        // Same-origin href succeeds
        let (_, rel) = cfg
            .resolve_same_origin_href(&parent, "/files/docs/a%20b.txt")
            .expect("same origin");
        assert_eq!(rel, "docs/a b.txt");

        // Cross-origin hrefs MUST be rejected
        assert!(
            cfg.resolve_same_origin_href(&parent, "https://evil.example/files/docs/a.txt")
                .is_none()
        );
        assert!(
            cfg.resolve_same_origin_href(&parent, "http://dav.internal:8443/files/docs/a.txt")
                .is_none()
        );
        assert!(
            cfg.resolve_same_origin_href(&parent, "https://dav.internal:9999/files/docs/a.txt")
                .is_none()
        );
        // Outside base_path rejected
        assert!(
            cfg.resolve_same_origin_href(&parent, "/other/secret.txt")
                .is_none()
        );
    }

    #[test]
    fn formats_and_resolves_webdav_uris_without_credentials() {
        let cfg = WebDavConfig::from_json(
            br#"{
                "base_url": "http://127.0.0.1:8080/dav",
                "username": "alice",
                "password": "secret"
            }"#,
        )
        .expect("cfg");

        let uri = cfg.format_object_uri("team/report.txt");
        assert_eq!(uri, "webdav://127.0.0.1:8080/dav/team/report.txt");
        assert!(!uri.contains("secret"));
        assert!(!uri.contains("alice"));

        assert_eq!(
            cfg.resolve_uri_to_key(&uri).expect("resolve"),
            "team/report.txt"
        );
        // Round-trip paths containing spaces, ?, #, and literal %20
        for tricky in [
            "team/my file.txt",
            "team/file?v=1.txt.bak",
            "team/doc#sec.txt",
            "team/literal%20space.txt",
        ] {
            let formatted = cfg.format_object_uri(tricky);
            assert!(!formatted.contains('?') && !formatted.contains('#'));
            assert_eq!(
                cfg.resolve_uri_to_key(&formatted).expect("round-trip"),
                tricky
            );
        }
        assert!(
            cfg.resolve_uri_to_key("webdavs://127.0.0.1:8080/dav/team/report.txt")
                .is_err()
        );
        assert!(
            cfg.resolve_uri_to_key("webdav://other:8080/dav/team/report.txt")
                .is_err()
        );
        assert!(
            cfg.resolve_uri_to_key("webdav://u:p@127.0.0.1:8080/dav/team/report.txt")
                .is_err()
        );
        assert!(
            cfg.resolve_uri_to_key("webdav://127.0.0.1:8080/dav/team/report.txt?q=1")
                .is_err()
        );
        assert!(
            cfg.resolve_uri_to_key("webdav://127.0.0.1:8080/dav/team/report.txt#f")
                .is_err()
        );
    }

    #[test]
    fn resolve_uri_to_key_enforces_configured_root_path() {
        let cfg = WebDavConfig::from_json(
            br#"{
                "base_url": "http://127.0.0.1:8080/dav",
                "root_path": "corp/hr"
            }"#,
        )
        .expect("cfg");

        assert_eq!(
            cfg.resolve_uri_to_key("webdav://127.0.0.1:8080/dav/corp/hr/doc.txt")
                .expect("within root_path"),
            "corp/hr/doc.txt"
        );
        let err = cfg
            .resolve_uri_to_key("webdav://127.0.0.1:8080/dav/corp/hr2/secret.txt")
            .expect_err("sibling root_path escape must be rejected");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
        let err2 = cfg
            .resolve_uri_to_key("webdav://127.0.0.1:8080/dav/other/file.txt")
            .expect_err("outside root_path must be rejected");
        assert_eq!(
            err2.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
    }

    #[test]
    fn rejects_embedded_creds_and_traversal() {
        assert!(WebDavConfig::from_json(br#"{"base_url":"https://u:p@dav.local/files"}"#).is_err());
        assert!(
            WebDavConfig::from_json(br#"{"base_url":"https://dav.local","root_path":"../etc"}"#)
                .is_err()
        );
    }
}
