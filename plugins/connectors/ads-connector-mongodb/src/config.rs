//! Configuration, validation, URI formatting/parsing, and secret redaction for `MongoDB`.

use std::fmt;
use std::time::Duration;

use ads_connector_common::uri::{sanitize_connection_string, sanitize_uri};
use ads_plugin_sdk::{SdkError, SdkResult};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

/// Default row/document batch size.
pub const DEFAULT_BATCH_SIZE: usize = 500;
/// Maximum permitted batch size.
pub const MAX_BATCH_SIZE: usize = 10_000;
/// Default connection timeout in seconds.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Default query timeout in seconds.
pub const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 60;

/// Unique identifier for a discovered `MongoDB` collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MongoCollectionKey {
    /// Database name.
    pub database: String,
    /// Collection name.
    pub collection: String,
}

impl MongoCollectionKey {
    /// Encodes the collection key into an opaque JSON string.
    pub fn to_opaque_key(&self) -> SdkResult<String> {
        serde_json::to_string(self).map_err(|err| {
            SdkError::invalid_argument(format!("failed to encode collection key: {err}"))
        })
    }

    /// Decodes an opaque JSON key back into a [`MongoCollectionKey`].
    pub fn from_opaque_key(raw: &str) -> SdkResult<Self> {
        let key: Self = serde_json::from_str(raw).map_err(|err| {
            SdkError::invalid_argument(format!("invalid opaque collection key: {err}"))
        })?;
        if key.database.is_empty() || key.collection.is_empty() {
            return Err(SdkError::invalid_argument(
                "opaque collection key must have non-empty database and collection",
            ));
        }
        Ok(key)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMongoConfig {
    connection_uri: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    auth_source: String,
    #[serde(default)]
    databases: Vec<String>,
    #[serde(default)]
    include_collections: Vec<String>,
    #[serde(default)]
    exclude_collections: Vec<String>,
    #[serde(default = "default_batch_size")]
    batch_size: usize,
    #[serde(default)]
    tls_enabled: bool,
    #[serde(default)]
    ca_cert_pem: Option<String>,
    #[serde(default)]
    tls_insecure_skip_verify: bool,
    #[serde(default = "default_connect_timeout_secs")]
    connect_timeout_secs: u64,
    #[serde(default = "default_query_timeout_secs")]
    query_timeout_secs: u64,
}

const fn default_batch_size() -> usize {
    DEFAULT_BATCH_SIZE
}

const fn default_connect_timeout_secs() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_SECS
}

const fn default_query_timeout_secs() -> u64 {
    DEFAULT_QUERY_TIMEOUT_SECS
}

/// Validated runtime configuration for the `MongoDB` connector plugin.
#[derive(Clone)]
pub struct MongoConfig {
    /// Secret `MongoDB` connection URI wrapped in [`Zeroizing`].
    pub connection_uri: Zeroizing<String>,
    /// Optional username override.
    pub username: Option<String>,
    /// Optional secret password wrapped in [`Zeroizing`].
    pub password: Option<Zeroizing<String>>,
    /// Optional authentication database.
    pub auth_source: Option<String>,
    /// Optional database allow-list.
    pub databases: Vec<String>,
    /// Optional include collection glob patterns (`database.collection`).
    pub include_collections: Vec<String>,
    /// Optional exclude collection glob patterns (`database.collection`).
    pub exclude_collections: Vec<String>,
    /// Document batch size (`1..=10_000`).
    pub batch_size: usize,
    /// Force TLS encryption.
    pub tls_enabled: bool,
    /// Optional custom root CA PEM wrapped in [`Zeroizing`].
    pub ca_cert_pem: Option<Zeroizing<String>>,
    /// Explicit opt-in to skip TLS certificate verification.
    pub tls_insecure_skip_verify: bool,
    /// Connection timeout.
    pub connect_timeout: Duration,
    /// Per-query timeout.
    pub query_timeout: Duration,
    /// Sanitized host/authority for canonical URIs (never contains credentials).
    pub sanitized_authority: String,
    /// Canonical URI scheme (`mongodb` or `mongodb+srv`).
    pub uri_scheme: String,
    /// Password extracted from `connection_uri` (raw + percent-decoded, for redaction only).
    uri_passwords_for_redaction: Vec<Zeroizing<String>>,
}

impl fmt::Debug for MongoConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MongoConfig")
            .field("connection_uri", &"[REDACTED]")
            .field("sanitized_authority", &self.sanitized_authority)
            .field("uri_scheme", &self.uri_scheme)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("auth_source", &self.auth_source)
            .field("databases", &self.databases)
            .field("include_collections", &self.include_collections)
            .field("exclude_collections", &self.exclude_collections)
            .field("batch_size", &self.batch_size)
            .field("tls_enabled", &self.tls_enabled)
            .field(
                "ca_cert_pem",
                &self.ca_cert_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tls_insecure_skip_verify", &self.tls_insecure_skip_verify)
            .field("connect_timeout", &self.connect_timeout)
            .field("query_timeout", &self.query_timeout)
            .finish_non_exhaustive()
    }
}

impl MongoConfig {
    /// Parses and validates configuration JSON bytes.
    pub fn from_json(cfg_json: &[u8]) -> SdkResult<Self> {
        let raw: RawMongoConfig = serde_json::from_slice(cfg_json).map_err(|err| {
            SdkError::invalid_argument(format!("invalid mongodb connector config: {err}"))
        })?;

        let uri_trimmed = raw.connection_uri.trim();
        if uri_trimmed.is_empty() {
            return Err(SdkError::invalid_argument(
                "connection_uri must not be empty",
            ));
        }

        let (uri_scheme, sanitized_authority, uri_passwords) =
            parse_and_sanitize_base_uri(uri_trimmed)?;

        if raw.batch_size == 0 || raw.batch_size > MAX_BATCH_SIZE {
            return Err(SdkError::invalid_argument(format!(
                "batch_size must be in 1..={MAX_BATCH_SIZE}"
            )));
        }
        if raw.connect_timeout_secs == 0 || raw.connect_timeout_secs > 300 {
            return Err(SdkError::invalid_argument(
                "connect_timeout_secs must be in 1..=300",
            ));
        }
        if raw.query_timeout_secs == 0 || raw.query_timeout_secs > 3600 {
            return Err(SdkError::invalid_argument(
                "query_timeout_secs must be in 1..=3600",
            ));
        }

        let username = (!raw.username.trim().is_empty()).then_some(raw.username);
        let password = (!raw.password.is_empty()).then(|| Zeroizing::new(raw.password));
        let auth_source = (!raw.auth_source.trim().is_empty()).then_some(raw.auth_source);
        let ca_cert_pem = raw
            .ca_cert_pem
            .filter(|pem| !pem.trim().is_empty())
            .map(Zeroizing::new);

        Ok(Self {
            connection_uri: Zeroizing::new(uri_trimmed.to_owned()),
            username,
            password,
            auth_source,
            databases: raw.databases,
            include_collections: raw.include_collections,
            exclude_collections: raw.exclude_collections,
            batch_size: raw.batch_size,
            tls_enabled: raw.tls_enabled,
            ca_cert_pem,
            tls_insecure_skip_verify: raw.tls_insecure_skip_verify,
            connect_timeout: Duration::from_secs(raw.connect_timeout_secs),
            query_timeout: Duration::from_secs(raw.query_timeout_secs),
            sanitized_authority,
            uri_scheme,
            uri_passwords_for_redaction: uri_passwords,
        })
    }

    /// Builds a sanitized, credential-free canonical URI for a collection.
    #[must_use]
    pub fn format_collection_uri(&self, database: &str, collection: &str) -> String {
        let base = format!("{}://{}", self.uri_scheme, self.sanitized_authority);
        if let Ok(mut parsed) = Url::parse(&base) {
            if let Ok(mut segs) = parsed.path_segments_mut() {
                segs.push(database).push(collection);
            }
            return sanitize_uri(parsed.as_str()).into_owned();
        }
        let raw = format!("{base}/{database}/{collection}");
        sanitize_uri(&raw).into_owned()
    }

    /// Parses a `mongodb://` or `mongodb+srv://` collection URI into a [`MongoCollectionKey`].
    pub fn parse_collection_uri(&self, uri: &str) -> SdkResult<MongoCollectionKey> {
        let parsed = Url::parse(uri)
            .map_err(|err| SdkError::invalid_argument(format!("invalid URI: {err}")))?;
        let scheme = parsed.scheme();
        if !matches!(scheme, "mongodb" | "mongodb+srv") {
            return Err(SdkError::invalid_argument(format!(
                "unsupported URI scheme '{scheme}' for mongodb connector"
            )));
        }
        let segments: Vec<String> = parsed
            .path_segments()
            .map(|iter| {
                iter.filter(|s| !s.is_empty())
                    .map(percent_decode_segment)
                    .collect::<SdkResult<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default();
        if segments.len() != 2 {
            return Err(SdkError::invalid_argument(
                "mongodb URI must have exact path /<database>/<collection>",
            ));
        }
        Ok(MongoCollectionKey {
            database: segments[0].clone(),
            collection: segments[1].clone(),
        })
    }

    /// Redacts secrets from an error message.
    #[must_use]
    pub fn sanitize_error(&self, message: &str) -> String {
        let mut sanitized = sanitize_connection_string(message).into_owned();
        if !self.connection_uri.is_empty() {
            sanitized = sanitized.replace(self.connection_uri.as_str(), "[REDACTED]");
        }
        if let Some(pw) = self.password.as_ref()
            && !pw.is_empty()
        {
            sanitized = sanitized.replace(pw.as_str(), "[REDACTED]");
        }
        for pw in &self.uri_passwords_for_redaction {
            if !pw.is_empty() {
                sanitized = sanitized.replace(pw.as_str(), "[REDACTED]");
            }
        }
        if let Some(pem) = self.ca_cert_pem.as_ref() {
            sanitized = sanitized.replace(pem.as_str(), "[REDACTED]");
        }
        sanitized
    }
}

fn parse_and_sanitize_base_uri(uri: &str) -> SdkResult<(String, String, Vec<Zeroizing<String>>)> {
    let (scheme, rest) = uri.split_once("://").ok_or_else(|| {
        SdkError::invalid_argument("connection_uri must start with mongodb:// or mongodb+srv://")
    })?;
    if !matches!(scheme, "mongodb" | "mongodb+srv") {
        return Err(SdkError::invalid_argument(format!(
            "unsupported MongoDB URI scheme '{scheme}'"
        )));
    }
    let authority_and_path = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (authority, extracted_pws) =
        if let Some((userinfo, host_part)) = authority_and_path.rsplit_once('@') {
            let mut pws = Vec::new();
            if let Some((_, raw_pw)) = userinfo.split_once(':')
                && !raw_pw.is_empty()
            {
                pws.push(Zeroizing::new(raw_pw.to_owned()));
                if let Ok(decoded) = percent_decode_segment(raw_pw)
                    && decoded != raw_pw
                {
                    pws.push(Zeroizing::new(decoded));
                }
            }
            (host_part, pws)
        } else {
            (authority_and_path, Vec::new())
        };
    if authority.trim().is_empty() {
        return Err(SdkError::invalid_argument(
            "connection_uri must specify at least one host",
        ));
    }
    // For multi-host seed lists, take the first host for canonical single-authority URI.
    let first_host = authority.split(',').next().unwrap_or(authority).trim();
    Ok((scheme.to_owned(), first_host.to_owned(), extracted_pws))
}

fn percent_decode_segment(raw: &str) -> SdkResult<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(SdkError::invalid_argument(
                    "invalid percent-encoding in URI",
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| SdkError::invalid_argument("invalid percent-encoding in URI"))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| SdkError::invalid_argument("invalid percent-encoding in URI"))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| SdkError::invalid_argument("URI path segment is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_config_and_redacts_secrets() {
        let json = br#"{
            "connection_uri": "mongodb://ro_user:super-secret-uri-pass@mongo.internal:27017/?authSource=admin",
            "password": "extra-secret-password",
            "ca_cert_pem": "-----BEGIN CERTIFICATE-----\nSECRET\n-----END CERTIFICATE-----"
        }"#;
        let cfg = MongoConfig::from_json(json).expect("valid config");
        assert_eq!(cfg.batch_size, DEFAULT_BATCH_SIZE);
        assert!(!cfg.tls_insecure_skip_verify);

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-uri-pass"));
        assert!(!dbg.contains("extra-secret-password"));
        assert!(!dbg.contains("BEGIN CERTIFICATE"));
        assert!(dbg.contains("[REDACTED]"));

        let err = cfg.sanitize_error(
            "failed connecting to mongodb://ro_user:super-secret-uri-pass@mongo.internal:27017 with extra-secret-password",
        );
        assert!(!err.contains("super-secret-uri-pass"));
        assert!(!err.contains("extra-secret-password"));

        // Fragment stripped from authority and percent-decoded URI password redacted.
        let encoded_cfg = MongoConfig::from_json(
            br#"{"connection_uri":"mongodb://ro:p%40ssword!@mongo.internal:27017#frag"}"#,
        )
        .expect("encoded cfg");
        assert_eq!(encoded_cfg.sanitized_authority, "mongo.internal:27017");
        let redacted = encoded_cfg.sanitize_error("driver error with decoded p@ssword!");
        assert!(!redacted.contains("p@ssword!"));
    }

    #[test]
    fn formats_and_parses_collection_uris_without_credentials() {
        let cfg = MongoConfig::from_json(
            br#"{"connection_uri":"mongodb://user:pass@mongo.example.com:27017/"}"#,
        )
        .expect("cfg");
        let uri = cfg.format_collection_uri("app", "customers");
        assert_eq!(uri, "mongodb://mongo.example.com:27017/app/customers");
        assert!(!uri.contains("pass"));
        assert!(!uri.contains("user"));

        for scheme in ["mongodb", "mongodb+srv"] {
            let parsed = cfg
                .parse_collection_uri(&format!("{scheme}://mongo.example.com:27017/app/customers"))
                .expect("parse");
            assert_eq!(
                parsed,
                MongoCollectionKey {
                    database: String::from("app"),
                    collection: String::from("customers"),
                }
            );
        }

        assert!(
            cfg.parse_collection_uri("postgres://mongo.example.com/app/customers")
                .is_err()
        );
        assert!(
            cfg.parse_collection_uri("mongodb://mongo.example.com/app/customers%+1")
                .is_err()
        );
    }
}
