//! Configuration, validation, URL/URI helpers, and secret redaction for the S3 connector.

use std::fmt;
use std::time::Duration;

use ads_connector_common::hierarchy::{is_within_path_prefix, normalize_relative_path};
use ads_connector_common::tls::TlsConfig;
use ads_connector_common::uri::{percent_decode_segment, sanitize_connection_string, sanitize_uri};
use ads_plugin_sdk::{SdkError, SdkResult};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

/// Default AWS region for `SigV4` signing.
pub const DEFAULT_REGION: &str = "us-east-1";
/// Default HTTP request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;

/// S3 bucket addressing style.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressingStyle {
    /// Path-style addressing (`https://endpoint/bucket/key`).
    #[default]
    Path,
    /// Virtual-hosted-style addressing (`https://bucket.endpoint/key`).
    VirtualHosted,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawS3Config {
    bucket: String,
    #[serde(default = "default_region")]
    region: String,
    #[serde(default)]
    endpoint: Option<String>,
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    addressing_style: AddressingStyle,
    #[serde(default)]
    include_globs: Vec<String>,
    #[serde(default)]
    exclude_globs: Vec<String>,
    #[serde(default)]
    max_file_size_bytes: u64,
    #[serde(default)]
    ca_cert_pem: Option<String>,
    #[serde(default)]
    tls_insecure_skip_verify: bool,
    #[serde(default = "default_timeout_secs")]
    timeout_secs: u64,
}

fn default_region() -> String {
    String::from(DEFAULT_REGION)
}

const fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

/// Validated runtime configuration for the S3 connector plugin.
#[derive(Clone)]
pub struct S3Config {
    /// Target bucket name.
    pub bucket: String,
    /// AWS region for `SigV4` signing.
    pub region: String,
    /// Normalized base endpoint URL (scheme + host + optional port + optional base path).
    pub endpoint: Url,
    /// AWS access key ID (stored in [`Zeroizing`] to minimize exposure).
    pub access_key_id: Zeroizing<String>,
    /// AWS secret access key (stored in [`Zeroizing`]).
    pub secret_access_key: Zeroizing<String>,
    /// Optional AWS STS session token (stored in [`Zeroizing`]).
    pub session_token: Option<Zeroizing<String>>,
    /// Optional key prefix.
    pub prefix: String,
    /// Bucket addressing style (`path` or `virtual_hosted`).
    pub addressing_style: AddressingStyle,
    /// Optional include glob patterns.
    pub include_globs: Vec<String>,
    /// Optional exclude glob patterns.
    pub exclude_globs: Vec<String>,
    /// Maximum file size in bytes (0 = unlimited).
    pub max_file_size_bytes: u64,
    /// Optional custom root CA PEM wrapped in [`Zeroizing`].
    pub ca_cert_pem: Option<Zeroizing<String>>,
    /// Explicit opt-in to disable TLS certificate verification.
    pub tls_insecure_skip_verify: bool,
    /// Per-request HTTP timeout.
    pub timeout: Duration,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint", &self.endpoint.as_str())
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("prefix", &self.prefix)
            .field("addressing_style", &self.addressing_style)
            .field("include_globs", &self.include_globs)
            .field("exclude_globs", &self.exclude_globs)
            .field("max_file_size_bytes", &self.max_file_size_bytes)
            .field(
                "ca_cert_pem",
                &self.ca_cert_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tls_insecure_skip_verify", &self.tls_insecure_skip_verify)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl S3Config {
    /// Parses and validates configuration JSON bytes.
    pub fn from_json(cfg_json: &[u8]) -> SdkResult<Self> {
        let raw: RawS3Config = serde_json::from_slice(cfg_json).map_err(|err| {
            SdkError::invalid_argument(format!("invalid s3 connector config: {err}"))
        })?;

        let bucket = raw.bucket.trim();
        validate_bucket_name(bucket)?;

        let region = raw.region.trim();
        if region.is_empty()
            || region
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
        {
            return Err(SdkError::invalid_argument(
                "region must be a non-empty valid AWS region identifier",
            ));
        }

        if raw.access_key_id.trim().is_empty() {
            return Err(SdkError::invalid_argument(
                "access_key_id must not be empty",
            ));
        }
        if raw.secret_access_key.is_empty() {
            return Err(SdkError::invalid_argument(
                "secret_access_key must not be empty",
            ));
        }
        if raw.timeout_secs == 0 || raw.timeout_secs > 3600 {
            return Err(SdkError::invalid_argument(
                "timeout_secs must be in 1..=3600",
            ));
        }

        let endpoint_str = match raw.endpoint.as_deref().map(str::trim) {
            Some(ep) if !ep.is_empty() => ep.to_owned(),
            _ => format!("https://s3.{region}.amazonaws.com"),
        };
        let mut endpoint = Url::parse(&endpoint_str)
            .map_err(|err| SdkError::invalid_argument(format!("invalid S3 endpoint URL: {err}")))?;
        if !matches!(endpoint.scheme(), "http" | "https") {
            return Err(SdkError::invalid_argument(
                "endpoint scheme must be http or https",
            ));
        }
        if endpoint.host_str().is_none() {
            return Err(SdkError::invalid_argument("endpoint must have a host"));
        }
        if !endpoint.username().is_empty() || endpoint.password().is_some() {
            return Err(SdkError::invalid_argument(
                "endpoint URL must not contain embedded credentials",
            ));
        }
        endpoint.set_query(None);
        endpoint.set_fragment(None);

        let session_token = raw
            .session_token
            .filter(|t| !t.is_empty())
            .map(Zeroizing::new);
        let ca_cert_pem = raw
            .ca_cert_pem
            .filter(|pem| !pem.trim().is_empty())
            .map(Zeroizing::new);

        Ok(Self {
            bucket: bucket.to_owned(),
            region: region.to_owned(),
            endpoint,
            access_key_id: Zeroizing::new(raw.access_key_id),
            secret_access_key: Zeroizing::new(raw.secret_access_key),
            session_token,
            prefix: raw.prefix,
            addressing_style: raw.addressing_style,
            include_globs: raw.include_globs,
            exclude_globs: raw.exclude_globs,
            max_file_size_bytes: raw.max_file_size_bytes,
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

    /// Builds the HTTP(S) request URL for the bucket (for `ListObjectsV2`) or a specific object key.
    pub fn build_request_url(&self, key: Option<&str>, query: &[(&str, &str)]) -> SdkResult<Url> {
        let mut url = self.endpoint.clone();
        let base_path = url.path().trim_end_matches('/').to_owned();

        let target_path = match self.addressing_style {
            AddressingStyle::Path => {
                let bucket_enc = percent_encode_segment(&self.bucket);
                match key {
                    Some(k) => {
                        let key_enc = percent_encode_s3_key(k);
                        format!("{base_path}/{bucket_enc}/{key_enc}")
                    }
                    None => format!("{base_path}/{bucket_enc}"),
                }
            }
            AddressingStyle::VirtualHosted => {
                let host = url
                    .host_str()
                    .ok_or_else(|| SdkError::invalid_argument("S3 endpoint is missing a host"))?;
                let vhost = format!("{}.{host}", self.bucket);
                url.set_host(Some(&vhost)).map_err(|err| {
                    SdkError::invalid_argument(format!(
                        "failed to construct virtual-hosted S3 URL: {err}"
                    ))
                })?;
                match key {
                    Some(k) => {
                        let key_enc = percent_encode_s3_key(k);
                        format!("{base_path}/{key_enc}")
                    }
                    None => {
                        if base_path.is_empty() {
                            String::from("/")
                        } else {
                            base_path
                        }
                    }
                }
            }
        };

        url.set_path(&target_path);
        if !query.is_empty() {
            let qs = query
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        percent_encode_segment(k),
                        percent_encode_segment(v)
                    )
                })
                .collect::<Vec<_>>()
                .join("&");
            url.set_query(Some(&qs));
        }
        Ok(url)
    }

    /// Formats the `x-amz-copy-source` header value (`/<bucket>/<percent-encoded-key>`).
    #[must_use]
    pub fn copy_source_header(&self, source_key: &str) -> String {
        format!(
            "/{}/{}",
            percent_encode_segment(&self.bucket),
            percent_encode_s3_key(source_key)
        )
    }

    /// Formats a canonical, credential-free `s3://<bucket>/<key>` URI with RFC 3986 percent-encoding.
    #[must_use]
    pub fn format_object_uri(&self, key: &str) -> String {
        let encoded_key = percent_encode_s3_key(key);
        let raw = format!("s3://{}/{encoded_key}", self.bucket);
        sanitize_uri(&raw).into_owned()
    }

    /// Returns `self.prefix` with leading `/` stripped, preserving a trailing `/` when present.
    #[must_use]
    pub fn normalized_query_prefix(&self) -> String {
        let norm = normalize_relative_path(&self.prefix);
        if norm.is_empty() {
            String::new()
        } else if self.prefix.ends_with('/') {
            format!("{norm}/")
        } else {
            norm
        }
    }

    /// Validates that an S3 object key has no `..` traversal segments and lies within `self.prefix`.
    pub fn validate_key_within_prefix(&self, key: &str) -> SdkResult<()> {
        if key.is_empty() {
            return Err(SdkError::invalid_argument("S3 key must not be empty"));
        }
        if key.split('/').any(|seg| seg == "..") {
            return Err(SdkError::invalid_argument(
                "S3 key must not contain '..' path traversal segments",
            ));
        }
        if !self.prefix.is_empty() {
            let norm_prefix = normalize_relative_path(&self.prefix);
            if !norm_prefix.is_empty() {
                if key.starts_with('/') {
                    return Err(SdkError::permission_denied(
                        "S3 key is outside configured prefix",
                    ));
                }
                if !is_within_path_prefix(&norm_prefix, key, false) {
                    return Err(SdkError::permission_denied(
                        "S3 key is outside configured prefix",
                    ));
                }
                if self.prefix.ends_with('/') && normalize_relative_path(key) == norm_prefix {
                    return Err(SdkError::permission_denied(
                        "S3 key is outside configured prefix",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Parses an `s3://<bucket>/<key>` or `s3a://<bucket>/<key>` URI, verifying bucket match.
    pub fn resolve_uri_to_key(&self, uri: &str) -> SdkResult<String> {
        let parsed = Url::parse(uri).map_err(|err| {
            SdkError::invalid_argument(self.sanitize_error(&format!("invalid S3 URI: {err}")))
        })?;
        let scheme = parsed.scheme();
        if !matches!(scheme, "s3" | "s3a") {
            return Err(SdkError::invalid_argument(format!(
                "unsupported URI scheme '{scheme}' for s3 connector"
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(SdkError::invalid_argument(
                "S3 URI must not contain embedded credentials",
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(SdkError::invalid_argument(
                "S3 URI must not contain query parameters or fragments",
            ));
        }
        let host_bucket = parsed
            .host_str()
            .ok_or_else(|| SdkError::invalid_argument("S3 URI is missing bucket name"))?;
        if host_bucket != self.bucket {
            return Err(SdkError::invalid_argument(format!(
                "S3 URI bucket '{host_bucket}' does not match configured bucket '{}'",
                self.bucket
            )));
        }
        let raw_path = parsed.path().strip_prefix('/').unwrap_or(parsed.path());
        if raw_path.is_empty() {
            return Err(SdkError::invalid_argument("S3 URI is missing object key"));
        }
        let decoded = percent_decode_segment(raw_path)?;
        self.validate_key_within_prefix(&decoded)?;
        Ok(decoded)
    }

    /// Redacts secrets from an error or diagnostic message.
    #[must_use]
    pub fn sanitize_error(&self, message: &str) -> String {
        let mut sanitized = sanitize_connection_string(message).into_owned();
        for secret in [
            Some(self.access_key_id.as_str()),
            Some(self.secret_access_key.as_str()),
            self.session_token.as_deref().map(String::as_str),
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

fn validate_bucket_name(bucket: &str) -> SdkResult<()> {
    if bucket.is_empty() || bucket.len() > 255 {
        return Err(SdkError::invalid_argument(
            "bucket must be non-empty and at most 255 characters",
        ));
    }
    if bucket.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '@' | ':')
    }) {
        return Err(SdkError::invalid_argument(
            "bucket name contains forbidden characters",
        ));
    }
    Ok(())
}

/// Percent-encodes a single URI segment according to RFC 3986 (`SigV4` canonical URI rules).
#[must_use]
pub fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if is_unreserved(byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(hex_upper(byte >> 4));
            out.push(hex_upper(byte & 0x0F));
        }
    }
    out
}

/// Percent-encodes an S3 key, preserving `/` delimiters.
#[must_use]
pub fn percent_encode_s3_key(key: &str) -> String {
    key.split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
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
    fn parses_config_redacts_secrets_and_builds_urls() {
        let json = br#"{
            "bucket": "corp-data",
            "region": "eu-central-1",
            "endpoint": "https://minio.local:9000",
            "access_key_id": "AKIA_TEST_KEY",
            "secret_access_key": "SUPER_SECRET_KEY_VALUE",
            "session_token": "STS_TOKEN_VALUE",
            "addressing_style": "path",
            "ca_cert_pem": "-----BEGIN CERTIFICATE-----\nCERTDATA\n-----END CERTIFICATE-----"
        }"#;
        let cfg = S3Config::from_json(json).expect("valid config");
        assert_eq!(cfg.bucket, "corp-data");
        assert_eq!(cfg.region, "eu-central-1");
        assert_eq!(cfg.addressing_style, AddressingStyle::Path);
        assert!(!cfg.tls_insecure_skip_verify);

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("AKIA_TEST_KEY"));
        assert!(!dbg.contains("SUPER_SECRET_KEY_VALUE"));
        assert!(!dbg.contains("STS_TOKEN_VALUE"));
        assert!(!dbg.contains("CERTDATA"));
        assert!(dbg.contains("[REDACTED]"));

        let sanitized = cfg
            .sanitize_error("failed with AKIA_TEST_KEY / SUPER_SECRET_KEY_VALUE / STS_TOKEN_VALUE");
        assert!(!sanitized.contains("AKIA_TEST_KEY"));
        assert!(!sanitized.contains("SUPER_SECRET_KEY_VALUE"));
        assert!(!sanitized.contains("STS_TOKEN_VALUE"));

        let path_url = cfg
            .build_request_url(
                Some("dir/my file.txt"),
                &[("prefix", "a b+c/"), ("continuation-token", "tok +1")],
            )
            .expect("path url");
        assert_eq!(
            path_url.as_str(),
            "https://minio.local:9000/corp-data/dir/my%20file.txt?prefix=a%20b%2Bc%2F&continuation-token=tok%20%2B1"
        );

        let mut vhost_cfg = cfg.clone();
        vhost_cfg.addressing_style = AddressingStyle::VirtualHosted;
        let vhost_url = vhost_cfg
            .build_request_url(Some("dir/my file.txt"), &[])
            .expect("vhost url");
        assert_eq!(
            vhost_url.as_str(),
            "https://corp-data.minio.local:9000/dir/my%20file.txt"
        );
    }

    #[test]
    fn resolves_s3_and_s3a_uris_and_validates_bucket() {
        let cfg = S3Config::from_json(
            br#"{
                "bucket": "my-bucket",
                "access_key_id": "ak",
                "secret_access_key": "sk"
            }"#,
        )
        .expect("cfg");

        assert_eq!(cfg.format_object_uri("a/b.txt"), "s3://my-bucket/a/b.txt");
        // Round-trip keys containing spaces, ?, #, and literal %20
        for tricky_key in [
            "dir/my file.txt",
            "dir/file?v=1.txt.bak",
            "dir/doc#part.txt",
            "dir/literal%20space.txt",
            "/leading-slash.txt",
        ] {
            let uri = cfg.format_object_uri(tricky_key);
            assert!(
                !uri.contains('?') && !uri.contains('#'),
                "URI must percent-encode ? and #: {uri}"
            );
            assert_eq!(
                cfg.resolve_uri_to_key(&uri).expect("round-trip"),
                tricky_key
            );
        }
        assert_eq!(
            cfg.resolve_uri_to_key("s3://my-bucket/a/b%20c.txt")
                .expect("s3 uri"),
            "a/b c.txt"
        );
        assert_eq!(
            cfg.resolve_uri_to_key("s3a://my-bucket/prefix/doc.pdf")
                .expect("s3a uri"),
            "prefix/doc.pdf"
        );
        assert!(cfg.resolve_uri_to_key("s3://other-bucket/a/b.txt").is_err());
        assert!(cfg.resolve_uri_to_key("https://my-bucket/a/b.txt").is_err());
        assert!(cfg.resolve_uri_to_key("s3://my-bucket/").is_err());
        assert!(cfg.resolve_uri_to_key("s3://u:p@my-bucket/a.txt").is_err());
        assert!(
            cfg.resolve_uri_to_key("s3://my-bucket/a.txt?foo=1")
                .is_err()
        );
        assert!(cfg.resolve_uri_to_key("s3://my-bucket/a.txt#frag").is_err());
    }

    #[test]
    fn resolve_uri_to_key_enforces_configured_prefix() {
        let cfg = S3Config::from_json(
            br#"{
                "bucket": "my-bucket",
                "prefix": "/corp/hr/",
                "access_key_id": "ak",
                "secret_access_key": "sk"
            }"#,
        )
        .expect("cfg");

        assert_eq!(
            cfg.resolve_uri_to_key("s3://my-bucket/corp/hr/payroll.csv")
                .expect("within prefix"),
            "corp/hr/payroll.csv"
        );
        let err = cfg
            .resolve_uri_to_key("s3://my-bucket/corp/hr2/secret.csv")
            .expect_err("sibling prefix escape must be rejected");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
        let err2 = cfg
            .resolve_uri_to_key("s3://my-bucket/other/file.txt")
            .expect_err("outside prefix must be rejected");
        assert_eq!(
            err2.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
        // Trailing '/' in prefix rejects the bare prefix key itself
        let err_bare = cfg
            .resolve_uri_to_key("s3://my-bucket/corp/hr")
            .expect_err("bare prefix key must be rejected when prefix ends with '/'");
        assert_eq!(
            err_bare.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
        // '..' traversal segments (raw or percent-encoded) are rejected
        let err_trav = cfg
            .resolve_uri_to_key("s3://my-bucket/corp/hr/..%2Fsecret.csv")
            .expect_err("encoded '..' traversal must be rejected");
        assert_eq!(
            err_trav.status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );
        let err_trav_raw = cfg
            .validate_key_within_prefix("corp/hr/../secret.txt")
            .expect_err("raw '..' traversal must be rejected");
        assert_eq!(
            err_trav_raw.status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );
        assert_eq!(cfg.normalized_query_prefix(), "corp/hr/");

        // Leading '/' in key or double-slash URI is rejected when prefix is non-empty
        let cfg_corp = S3Config::from_json(
            br#"{
                "bucket": "corp-data",
                "prefix": "corp/hr/",
                "access_key_id": "ak",
                "secret_access_key": "sk"
            }"#,
        )
        .expect("cfg");
        let err_leading_key = cfg_corp
            .validate_key_within_prefix("/corp/hr/secret.txt")
            .expect_err("leading slash key must be rejected when prefix is non-empty");
        assert_eq!(
            err_leading_key.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
        let err_leading_uri = cfg_corp
            .resolve_uri_to_key("s3://corp-data//corp/hr/secret.txt")
            .expect_err("double-slash URI must be rejected when prefix is non-empty");
        assert_eq!(
            err_leading_uri.status(),
            ads_plugin_sdk::error::ADS_ERR_PERMISSION_DENIED
        );
    }

    #[test]
    fn rejects_invalid_config_and_embedded_endpoint_creds() {
        assert!(
            S3Config::from_json(br#"{"bucket":"","access_key_id":"a","secret_access_key":"s"}"#)
                .is_err()
        );
        assert!(
            S3Config::from_json(
                br#"{"bucket":"b","endpoint":"https://u:p@s3.local","access_key_id":"a","secret_access_key":"s"}"#
            )
            .is_err()
        );
        assert!(
            S3Config::from_json(
                br#"{"bucket":"b","access_key_id":"a","secret_access_key":"s","unknown":1}"#
            )
            .is_err()
        );
    }
}
