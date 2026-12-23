//! Configuration, validation, origin comparison, URL sanitization, and secret redaction for HTTP(S).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use ads_connector_common::tls::TlsConfig;
use ads_connector_common::uri::{sanitize_connection_string, sanitize_uri};
use ads_plugin_sdk::{SdkError, SdkResult};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

/// Default maximum HTML crawl depth (0 = strictly scan `seed_urls` only).
pub const DEFAULT_MAX_DEPTH: usize = 0;
/// Maximum allowed HTML crawl depth.
pub const MAX_ALLOWED_DEPTH: usize = 16;
/// Default maximum number of pages visited during discovery.
pub const DEFAULT_MAX_PAGES: usize = 100;
/// Maximum allowed `max_pages`.
pub const MAX_ALLOWED_PAGES: usize = 100_000;
/// Default connect timeout in seconds.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Default request timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 60;

/// HTTP authentication mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpAuthMode {
    /// No authentication header.
    #[default]
    None,
    /// HTTP Basic authentication (`username` + `password`).
    Basic,
    /// HTTP Bearer token authentication (`bearer_token`).
    Bearer,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttpConfig {
    seed_urls: Vec<String>,
    #[serde(default)]
    auth_mode: HttpAuthMode,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    bearer_token: String,
    #[serde(default)]
    custom_headers: BTreeMap<String, String>,
    #[serde(default = "default_max_depth")]
    max_depth: usize,
    #[serde(default = "default_max_pages")]
    max_pages: usize,
    #[serde(default)]
    max_bytes_per_object: u64,
    #[serde(default)]
    max_total_bytes: u64,
    #[serde(default)]
    rate_limit_rps: u32,
    #[serde(default)]
    include_globs: Vec<String>,
    #[serde(default)]
    exclude_globs: Vec<String>,
    #[serde(default)]
    ca_cert_pem: Option<String>,
    #[serde(default)]
    tls_insecure_skip_verify: bool,
    #[serde(default = "default_connect_timeout_secs")]
    connect_timeout_secs: u64,
    #[serde(default = "default_request_timeout_secs")]
    request_timeout_secs: u64,
}

const fn default_max_depth() -> usize {
    DEFAULT_MAX_DEPTH
}

const fn default_max_pages() -> usize {
    DEFAULT_MAX_PAGES
}

const fn default_connect_timeout_secs() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_SECS
}

const fn default_request_timeout_secs() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_SECS
}

/// Validated runtime configuration for the HTTP(S) connector plugin.
#[derive(Clone)]
pub struct HttpConfig {
    /// Normalized seed URLs (strictly `http`/`https`, no embedded credentials, no `#fragment`).
    pub seed_urls: Vec<Url>,
    /// Authentication mode.
    pub auth_mode: HttpAuthMode,
    /// Optional Basic Auth username.
    pub username: String,
    /// Optional Basic Auth password wrapped in [`Zeroizing`].
    pub password: Zeroizing<String>,
    /// Optional Bearer token wrapped in [`Zeroizing`].
    pub bearer_token: Zeroizing<String>,
    /// Precomputed `Authorization` header wrapped in [`Zeroizing`].
    pub auth_header: Option<Zeroizing<String>>,
    /// Optional custom headers (values wrapped in [`Zeroizing`] to avoid leaks).
    pub custom_headers: Vec<(String, Zeroizing<String>)>,
    /// Maximum HTML crawl depth (`0` = strictly `seed_urls` only).
    pub max_depth: usize,
    /// Maximum pages visited during discovery.
    pub max_pages: usize,
    /// Maximum bytes per object (`0` = unlimited).
    pub max_bytes_per_object: u64,
    /// Maximum cumulative bytes across discovery (`0` = unlimited).
    pub max_total_bytes: u64,
    /// Optional rate limit in requests per second (`0` = unlimited).
    pub rate_limit_rps: u32,
    /// Optional include glob patterns.
    pub include_globs: Vec<String>,
    /// Optional exclude glob patterns.
    pub exclude_globs: Vec<String>,
    /// Optional custom root CA PEM wrapped in [`Zeroizing`].
    pub ca_cert_pem: Option<Zeroizing<String>>,
    /// Explicit opt-in to disable TLS certificate verification.
    pub tls_insecure_skip_verify: bool,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Per-request timeout.
    pub request_timeout: Duration,
}

impl fmt::Debug for HttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seed_strs: Vec<String> = self.seed_urls.iter().map(format_safe_url).collect();
        let header_names: Vec<&str> = self
            .custom_headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        f.debug_struct("HttpConfig")
            .field("seed_urls", &seed_strs)
            .field("auth_mode", &self.auth_mode)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("bearer_token", &"[REDACTED]")
            .field(
                "auth_header",
                &self.auth_header.as_ref().map(|_| "[REDACTED]"),
            )
            .field("custom_header_names", &header_names)
            .field("max_depth", &self.max_depth)
            .field("max_pages", &self.max_pages)
            .field("max_bytes_per_object", &self.max_bytes_per_object)
            .field("max_total_bytes", &self.max_total_bytes)
            .field("rate_limit_rps", &self.rate_limit_rps)
            .field("include_globs", &self.include_globs)
            .field("exclude_globs", &self.exclude_globs)
            .field(
                "ca_cert_pem",
                &self.ca_cert_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tls_insecure_skip_verify", &self.tls_insecure_skip_verify)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl HttpConfig {
    /// Parses and validates HTTP connector configuration JSON bytes.
    #[allow(clippy::too_many_lines)]
    pub fn from_json(cfg_json: &[u8]) -> SdkResult<Self> {
        let raw: RawHttpConfig = serde_json::from_slice(cfg_json).map_err(|err| {
            SdkError::invalid_argument(format!("invalid http connector config: {err}"))
        })?;

        if raw.seed_urls.is_empty() {
            return Err(SdkError::invalid_argument(
                "seed_urls must contain at least one HTTP(S) URL",
            ));
        }

        let mut seed_urls = Vec::with_capacity(raw.seed_urls.len());
        for raw_url in &raw.seed_urls {
            let trimmed = raw_url.trim();
            if trimmed.is_empty() {
                return Err(SdkError::invalid_argument(
                    "seed_urls entries must not be empty",
                ));
            }
            let mut parsed = Url::parse(trimmed)
                .map_err(|err| SdkError::invalid_argument(format!("invalid seed_url: {err}")))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(SdkError::invalid_argument(
                    "seed_url scheme must be http or https",
                ));
            }
            if parsed.host_str().is_none() {
                return Err(SdkError::invalid_argument("seed_url must contain a host"));
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(SdkError::invalid_argument(
                    "seed_url must not contain embedded credentials",
                ));
            }
            parsed.set_fragment(None);
            seed_urls.push(parsed);
        }

        if raw.max_depth > MAX_ALLOWED_DEPTH {
            return Err(SdkError::invalid_argument(format!(
                "max_depth must be in 0..={MAX_ALLOWED_DEPTH}"
            )));
        }
        if raw.max_pages == 0 || raw.max_pages > MAX_ALLOWED_PAGES {
            return Err(SdkError::invalid_argument(format!(
                "max_pages must be in 1..={MAX_ALLOWED_PAGES}"
            )));
        }
        if raw.rate_limit_rps > 10_000 {
            return Err(SdkError::invalid_argument(
                "rate_limit_rps must be in 0..=10000",
            ));
        }
        if raw.connect_timeout_secs == 0 || raw.connect_timeout_secs > 3600 {
            return Err(SdkError::invalid_argument(
                "connect_timeout_secs must be in 1..=3600",
            ));
        }
        if raw.request_timeout_secs == 0 || raw.request_timeout_secs > 3600 {
            return Err(SdkError::invalid_argument(
                "request_timeout_secs must be in 1..=3600",
            ));
        }

        let auth_header = match raw.auth_mode {
            HttpAuthMode::None => None,
            HttpAuthMode::Basic => {
                if raw.username.is_empty() && raw.password.is_empty() {
                    return Err(SdkError::invalid_argument(
                        "auth_mode 'basic' requires username or password",
                    ));
                }
                let pair = Zeroizing::new(format!("{}:{}", raw.username, raw.password));
                let encoded = Zeroizing::new(STANDARD.encode(pair.as_bytes()));
                Some(Zeroizing::new(format!("Basic {}", encoded.as_str())))
            }
            HttpAuthMode::Bearer => {
                if raw.bearer_token.trim().is_empty() {
                    return Err(SdkError::invalid_argument(
                        "auth_mode 'bearer' requires a non-empty bearer_token",
                    ));
                }
                Some(Zeroizing::new(format!(
                    "Bearer {}",
                    raw.bearer_token.trim()
                )))
            }
        };

        let mut custom_headers = Vec::with_capacity(raw.custom_headers.len());
        for (name, value) in raw.custom_headers {
            let trimmed_name = name.trim().to_owned();
            if trimmed_name.is_empty()
                || trimmed_name
                    .bytes()
                    .any(|b| b.is_ascii_control() || b == b':')
            {
                return Err(SdkError::invalid_argument(
                    "custom_headers contains an invalid header name",
                ));
            }
            if auth_header.is_some() && trimmed_name.eq_ignore_ascii_case("authorization") {
                return Err(SdkError::invalid_argument(
                    "custom_headers must not specify 'Authorization' when auth_mode is enabled",
                ));
            }
            if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(SdkError::invalid_argument(
                    "custom_headers contains an invalid header value",
                ));
            }
            custom_headers.push((trimmed_name, Zeroizing::new(value)));
        }

        let ca_cert_pem = raw
            .ca_cert_pem
            .filter(|pem| !pem.trim().is_empty())
            .map(Zeroizing::new);

        Ok(Self {
            seed_urls,
            auth_mode: raw.auth_mode,
            username: raw.username,
            password: Zeroizing::new(raw.password),
            bearer_token: Zeroizing::new(raw.bearer_token),
            auth_header,
            custom_headers,
            max_depth: raw.max_depth,
            max_pages: raw.max_pages,
            max_bytes_per_object: raw.max_bytes_per_object,
            max_total_bytes: raw.max_total_bytes,
            rate_limit_rps: raw.rate_limit_rps,
            include_globs: raw.include_globs,
            exclude_globs: raw.exclude_globs,
            ca_cert_pem,
            tls_insecure_skip_verify: raw.tls_insecure_skip_verify,
            connect_timeout: Duration::from_secs(raw.connect_timeout_secs),
            request_timeout: Duration::from_secs(raw.request_timeout_secs),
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

    /// Redacts secrets (password, bearer token, Authorization header, custom header values, CA PEM, query secrets).
    #[must_use]
    pub fn sanitize_error(&self, message: &str) -> String {
        let mut sanitized =
            sanitize_embedded_http_urls(sanitize_connection_string(message).as_ref());
        for secret in [
            Some(self.password.as_str()),
            Some(self.bearer_token.as_str()),
            self.auth_header.as_deref().map(String::as_str),
            self.ca_cert_pem.as_deref().map(String::as_str),
        ]
        .into_iter()
        .flatten()
        {
            if !secret.is_empty() {
                sanitized = sanitized.replace(secret, "[REDACTED]");
            }
        }
        for (name, val) in &self.custom_headers {
            if !val.is_empty() && (val.len() >= 6 || is_sensitive_header_name(name)) {
                sanitized = sanitized.replace(val.as_str(), "[REDACTED]");
            }
        }
        sanitized
    }
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("auth")
        || lower.contains("token")
        || lower.contains("key")
        || lower.contains("secret")
        || lower.contains("cookie")
        || lower.contains("session")
        || lower.contains("pass")
}

/// Finds embedded `http://` / `https://` URLs anywhere inside `message` and runs `sanitize_uri`
/// on each URL substring so query secrets (e.g. `?token=...`, `?api_key=...`) and embedded
/// credentials are redacted even inside prefixed `reqwest` error messages.
fn sanitize_embedded_http_urls(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(pos) = find_http_scheme(rest) {
        out.push_str(&rest[..pos]);
        let candidate = &rest[pos..];
        let end = candidate
            .find(|c: char| {
                c.is_whitespace() || matches!(c, ')' | '>' | '"' | '\'' | ',' | ';' | ']' | '}')
            })
            .unwrap_or(candidate.len());
        let url_slice = &candidate[..end];
        out.push_str(sanitize_uri(url_slice).as_ref());
        rest = &candidate[end..];
    }
    out.push_str(rest);
    out
}

fn find_http_scheme(s: &str) -> Option<usize> {
    let http = s.find("http://");
    let https = s.find("https://");
    match (http, https) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Returns `true` iff `a` and `b` share the exact same scheme, host, and effective port.
#[must_use]
pub fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str().map(str::to_ascii_lowercase) == b.host_str().map(str::to_ascii_lowercase)
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Sanitizes an HTTP(S) URI into a canonical opaque key (validates `http`/`https`, strips userinfo and fragment).
pub fn sanitize_http_uri_to_key(uri: &str) -> SdkResult<String> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(SdkError::invalid_argument("HTTP URI must not be empty"));
    }
    let mut parsed = Url::parse(trimmed).map_err(|_| {
        SdkError::invalid_argument("invalid HTTP URI: expected http:// or https://")
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SdkError::invalid_argument(format!(
            "unsupported URI scheme '{}' for http connector",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none() {
        return Err(SdkError::invalid_argument("HTTP URI must contain a host"));
    }
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_fragment(None);
    Ok(parsed.into())
}

/// Formats a canonical HTTP(S) opaque key from a parsed URL (strips userinfo and `#fragment`,
/// preserving query parameters for exact deduplication and `open_object` round-trips).
#[must_use]
pub fn canonical_http_key(url: &Url) -> String {
    let mut cleaned = url.clone();
    let _ = cleaned.set_username("");
    let _ = cleaned.set_password(None);
    cleaned.set_fragment(None);
    cleaned.into()
}

/// Formats a credential-free display URI for diagnostics/discovery (also redacts query secrets).
#[must_use]
pub fn format_safe_url(url: &Url) -> String {
    let mut cleaned = url.clone();
    let _ = cleaned.set_username("");
    let _ = cleaned.set_password(None);
    cleaned.set_fragment(None);
    sanitize_uri(cleaned.as_str()).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_max_depth_is_zero_and_secrets_are_redacted() {
        let cfg = HttpConfig::from_json(
            br#"{
                "seed_urls": ["https://docs.example.com/index.html?token=seed-query-secret#top"],
                "auth_mode": "bearer",
                "bearer_token": "tok-super-secret-value",
                "custom_headers": {
                    "X-Api-Key": "custom-secret-key"
                }
            }"#,
        )
        .expect("cfg");

        assert_eq!(cfg.max_depth, 0);
        assert_eq!(cfg.max_pages, DEFAULT_MAX_PAGES);
        assert_eq!(
            cfg.seed_urls[0].as_str(),
            "https://docs.example.com/index.html?token=seed-query-secret"
        );

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("tok-super-secret-value"));
        assert!(!dbg.contains("custom-secret-key"));
        assert!(!dbg.contains("seed-query-secret"));
        assert!(dbg.contains("[REDACTED]"));

        let err_msg = cfg.sanitize_error(
            "HTTP request failed: error sending request for url (https://example.com/a?token=url-secret-123) with tok-super-secret-value and custom-secret-key",
        );
        assert!(!err_msg.contains("tok-super-secret-value"));
        assert!(!err_msg.contains("custom-secret-key"));
        assert!(!err_msg.contains("url-secret-123"));
    }

    #[test]
    fn rejects_empty_seeds_and_embedded_credentials() {
        assert!(HttpConfig::from_json(br#"{"seed_urls":[]}"#).is_err());
        assert!(HttpConfig::from_json(br#"{"seed_urls":["ftp://example.com/a"]}"#).is_err());
        assert!(
            HttpConfig::from_json(br#"{"seed_urls":["https://user:pass@example.com/a"]}"#).is_err()
        );
    }

    #[test]
    fn sanitizes_uri_to_key_and_checks_origin() {
        let key = sanitize_http_uri_to_key("https://alice:secret@example.com:8443/a/b?x=1#frag")
            .expect("sanitize");
        assert_eq!(key, "https://example.com:8443/a/b?x=1");
        assert!(!key.contains("secret"));
        assert!(!key.contains("alice"));

        assert!(sanitize_http_uri_to_key("not-a-url").is_err());
        assert!(sanitize_http_uri_to_key("file:///etc/passwd").is_err());

        let u1 = Url::parse("https://example.com:443/a").expect("u1");
        let u2 = Url::parse("https://EXAMPLE.COM/b").expect("u2");
        let u3 = Url::parse("http://example.com/b").expect("u3");
        let u4 = Url::parse("https://example.com:8443/b").expect("u4");
        assert!(is_same_origin(&u1, &u2));
        assert!(!is_same_origin(&u1, &u3));
        assert!(!is_same_origin(&u1, &u4));
    }
}
