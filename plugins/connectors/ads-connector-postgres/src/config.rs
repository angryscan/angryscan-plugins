//! Configuration, validation, URI formatting/parsing, and error sanitization for PostgreSQL.

use std::fmt;
use std::time::Duration;

use ads_connector_common::tls::TlsConfig;
use ads_connector_common::uri::{sanitize_connection_string, sanitize_uri};
use ads_plugin_sdk::{SdkError, SdkResult};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

/// Default PostgreSQL TCP port.
pub const DEFAULT_PORT: u16 = 5432;
/// Default row batch size.
pub const DEFAULT_BATCH_SIZE: usize = 500;
/// Maximum permitted row batch size.
pub const MAX_BATCH_SIZE: usize = 10_000;
/// Default connection timeout in seconds.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Default query timeout in seconds.
pub const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 60;

/// Configured SQL dialect override or auto-detection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PgDialectConfig {
    /// Detect PostgreSQL vs Amazon Redshift automatically via `SELECT version()`.
    #[default]
    Auto,
    /// Force standard PostgreSQL behavior.
    Postgres,
    /// Force Amazon Redshift behavior (no `ctid` keyset pagination).
    Redshift,
}

/// Transport encryption mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// Plaintext connection without TLS.
    Disable,
    /// Attempt TLS first, falling back to plaintext if the server refuses SSL.
    #[default]
    Prefer,
    /// Require TLS; fail if the server does not support SSL.
    Require,
}

/// Unique identifier for a discovered PostgreSQL/Redshift table or view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgTableKey {
    /// Schema name.
    pub schema: String,
    /// Table or view name.
    pub table: String,
}

impl PgTableKey {
    /// Encodes the table key into an opaque JSON string.
    pub fn to_opaque_key(&self) -> SdkResult<String> {
        serde_json::to_string(self)
            .map_err(|err| SdkError::invalid_argument(format!("failed to encode table key: {err}")))
    }

    /// Decodes an opaque JSON key back into a [`PgTableKey`].
    pub fn from_opaque_key(raw: &str) -> SdkResult<Self> {
        let key: Self = serde_json::from_str(raw).map_err(|err| {
            SdkError::invalid_argument(format!("invalid opaque table key: {err}"))
        })?;
        if key.schema.is_empty() || key.table.is_empty() {
            return Err(SdkError::invalid_argument(
                "opaque table key must have non-empty schema and table",
            ));
        }
        Ok(key)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPgConfig {
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    database: String,
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    dialect: PgDialectConfig,
    #[serde(default)]
    schemas: Vec<String>,
    #[serde(default)]
    include_tables: Vec<String>,
    #[serde(default)]
    exclude_tables: Vec<String>,
    #[serde(default = "default_batch_size")]
    batch_size: usize,
    #[serde(default)]
    tls_mode: TlsMode,
    #[serde(default)]
    ca_cert_pem: Option<String>,
    #[serde(default)]
    tls_insecure_skip_verify: bool,
    #[serde(default = "default_connect_timeout_secs")]
    connect_timeout_secs: u64,
    #[serde(default = "default_query_timeout_secs")]
    query_timeout_secs: u64,
}

const fn default_port() -> u16 {
    DEFAULT_PORT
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

/// Validated runtime configuration for the PostgreSQL/Redshift connector plugin.
#[derive(Clone)]
pub struct PgConfig {
    /// Server hostname or IP.
    pub host: String,
    /// Server TCP port.
    pub port: u16,
    /// Target database name.
    pub database: String,
    /// Read-only database username.
    pub username: String,
    /// Secret password wrapped in [`Zeroizing`].
    pub password: Zeroizing<String>,
    /// Configured dialect (`auto`, `postgres`, or `redshift`).
    pub dialect: PgDialectConfig,
    /// Optional schema allow-list.
    pub schemas: Vec<String>,
    /// Optional include table glob patterns.
    pub include_tables: Vec<String>,
    /// Optional exclude table glob patterns.
    pub exclude_tables: Vec<String>,
    /// Row batch size (`1..=10_000`).
    pub batch_size: usize,
    /// TLS mode (`disable`, `prefer`, `require`).
    pub tls_mode: TlsMode,
    /// Optional custom root CA PEM wrapped in [`Zeroizing`].
    pub ca_cert_pem: Option<Zeroizing<String>>,
    /// Explicit opt-in to skip TLS certificate verification.
    pub tls_insecure_skip_verify: bool,
    /// Connection timeout.
    pub connect_timeout: Duration,
    /// Per-query timeout.
    pub query_timeout: Duration,
}

impl fmt::Debug for PgConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("dialect", &self.dialect)
            .field("schemas", &self.schemas)
            .field("include_tables", &self.include_tables)
            .field("exclude_tables", &self.exclude_tables)
            .field("batch_size", &self.batch_size)
            .field("tls_mode", &self.tls_mode)
            .field(
                "ca_cert_pem",
                &self.ca_cert_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tls_insecure_skip_verify", &self.tls_insecure_skip_verify)
            .field("connect_timeout", &self.connect_timeout)
            .field("query_timeout", &self.query_timeout)
            .finish()
    }
}

impl PgConfig {
    /// Parses and validates configuration JSON bytes.
    pub fn from_json(cfg_json: &[u8]) -> SdkResult<Self> {
        let raw: RawPgConfig = serde_json::from_slice(cfg_json).map_err(|err| {
            SdkError::invalid_argument(format!("invalid postgres connector config: {err}"))
        })?;

        if raw.host.trim().is_empty() {
            return Err(SdkError::invalid_argument("host must not be empty"));
        }
        if raw.port == 0 {
            return Err(SdkError::invalid_argument("port must be in 1..=65535"));
        }
        if raw.database.trim().is_empty() {
            return Err(SdkError::invalid_argument("database must not be empty"));
        }
        if raw.username.trim().is_empty() {
            return Err(SdkError::invalid_argument("username must not be empty"));
        }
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

        let ca_cert_pem = raw
            .ca_cert_pem
            .filter(|pem| !pem.trim().is_empty())
            .map(Zeroizing::new);

        Ok(Self {
            host: raw.host.trim().to_owned(),
            port: raw.port,
            database: raw.database,
            username: raw.username,
            password: Zeroizing::new(raw.password),
            dialect: raw.dialect,
            schemas: raw.schemas,
            include_tables: raw.include_tables,
            exclude_tables: raw.exclude_tables,
            batch_size: raw.batch_size,
            tls_mode: raw.tls_mode,
            ca_cert_pem,
            tls_insecure_skip_verify: raw.tls_insecure_skip_verify,
            connect_timeout: Duration::from_secs(raw.connect_timeout_secs),
            query_timeout: Duration::from_secs(raw.query_timeout_secs),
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

    /// Builds a sanitized, credential-free canonical URI for a table.
    #[must_use]
    pub fn format_table_uri(&self, schema: &str, table: &str) -> String {
        let uri_scheme = match self.dialect {
            PgDialectConfig::Redshift => "redshift",
            PgDialectConfig::Auto | PgDialectConfig::Postgres => "postgres",
        };
        let host_part = format_host_for_uri(&self.host);
        let base = format!("{uri_scheme}://{host_part}:{}", self.port);
        if let Ok(mut parsed) = Url::parse(&base) {
            if let Ok(mut segs) = parsed.path_segments_mut() {
                segs.push(&self.database).push(schema).push(table);
            }
            return sanitize_uri(parsed.as_str()).into_owned();
        }
        let raw = format!("{base}/{}/{}/{}", self.database, schema, table);
        sanitize_uri(&raw).into_owned()
    }

    /// Parses a `postgres://`, `postgresql://`, or `redshift://` table URI into a [`PgTableKey`].
    pub fn parse_table_uri(&self, uri: &str) -> SdkResult<PgTableKey> {
        let parsed = Url::parse(uri)
            .map_err(|err| SdkError::invalid_argument(format!("invalid URI: {err}")))?;
        let scheme = parsed.scheme();
        if !matches!(scheme, "postgres" | "postgresql" | "redshift") {
            return Err(SdkError::invalid_argument(format!(
                "unsupported URI scheme '{scheme}' for postgres connector"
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
        if segments.len() != 3 {
            return Err(SdkError::invalid_argument(
                "postgres URI must have exact path /<database>/<schema>/<table>",
            ));
        }
        let db = &segments[0];
        if db != &self.database {
            return Err(SdkError::invalid_argument(format!(
                "URI database '{db}' does not match configured database '{}'",
                self.database
            )));
        }
        Ok(PgTableKey {
            schema: segments[1].clone(),
            table: segments[2].clone(),
        })
    }

    /// Redacts secrets and connection-string passwords from an error message.
    #[must_use]
    pub fn sanitize_error(&self, message: &str) -> String {
        let mut sanitized = sanitize_connection_string(message).into_owned();
        if !self.password.is_empty() {
            sanitized = sanitized.replace(self.password.as_str(), "[REDACTED]");
        }
        if let Some(pem) = self.ca_cert_pem.as_ref() {
            sanitized = sanitized.replace(pem.as_str(), "[REDACTED]");
        }
        sanitized
    }
}

fn format_host_for_uri(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') && !host.ends_with(']') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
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
    fn parses_valid_config_and_redacts_secrets_in_debug() {
        let json = br#"{
            "host": "pg.internal",
            "database": "customers",
            "username": "scanner_ro",
            "password": "ultra-secret-password",
            "ca_cert_pem": "-----BEGIN CERTIFICATE-----\nSECRET\n-----END CERTIFICATE-----"
        }"#;
        let cfg = PgConfig::from_json(json).expect("valid config");
        assert_eq!(cfg.host, "pg.internal");
        assert_eq!(cfg.port, 5432);
        assert_eq!(cfg.batch_size, 500);
        assert_eq!(cfg.tls_mode, TlsMode::Prefer);
        assert!(!cfg.tls_insecure_skip_verify);

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("ultra-secret-password"));
        assert!(!dbg.contains("BEGIN CERTIFICATE"));
        assert!(dbg.contains("[REDACTED]"));

        let err_msg = cfg.sanitize_error("auth failed with ultra-secret-password");
        assert!(!err_msg.contains("ultra-secret-password"));
    }

    #[test]
    fn rejects_invalid_config_values() {
        assert!(PgConfig::from_json(br#"{"host":"","database":"db","username":"u"}"#).is_err());
        assert!(
            PgConfig::from_json(br#"{"host":"h","port":0,"database":"db","username":"u"}"#)
                .is_err()
        );
        assert!(
            PgConfig::from_json(br#"{"host":"h","database":"db","username":"u","batch_size":0}"#)
                .is_err()
        );
        assert!(
            PgConfig::from_json(
                br#"{"host":"h","database":"db","username":"u","unknown_field":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn formats_and_parses_table_uris_without_credentials() {
        let cfg = PgConfig::from_json(
            br#"{"host":"db.example.com","port":5432,"database":"app","username":"ro","password":"pw"}"#,
        )
        .expect("cfg");

        let uri = cfg.format_table_uri("public", "users");
        assert_eq!(uri, "postgres://db.example.com:5432/app/public/users");
        assert!(!uri.contains("pw"));
        assert!(!uri.contains("ro"));

        for scheme in ["postgres", "postgresql", "redshift"] {
            let parsed = cfg
                .parse_table_uri(&format!("{scheme}://db.example.com:5432/app/public/users"))
                .expect("parse uri");
            assert_eq!(
                parsed,
                PgTableKey {
                    schema: String::from("public"),
                    table: String::from("users"),
                }
            );
        }

        assert!(
            cfg.parse_table_uri("mysql://db.example.com:3306/app/users")
                .is_err()
        );
        assert!(
            cfg.parse_table_uri("postgres://db.example.com:5432/other_db/public/users")
                .is_err()
        );
        // Rejects extra trailing segments and malformed percent-encoding (e.g. %+1).
        assert!(
            cfg.parse_table_uri("postgres://db.example.com:5432/app/public/users/extra")
                .is_err()
        );
        assert!(
            cfg.parse_table_uri("postgres://db.example.com:5432/app/public/tbl%+1")
                .is_err()
        );

        // IPv6 host + special characters in schema/table roundtrip.
        let ipv6_cfg =
            PgConfig::from_json(br#"{"host":"::1","port":5432,"database":"app","username":"ro"}"#)
                .expect("ipv6 cfg");
        let special_uri = ipv6_cfg.format_table_uri("my schema", "tbl#1?x/y");
        assert!(special_uri.starts_with("postgres://[::1]:5432/app/"));
        let decoded = ipv6_cfg
            .parse_table_uri(&special_uri)
            .expect("decode special");
        assert_eq!(
            decoded,
            PgTableKey {
                schema: String::from("my schema"),
                table: String::from("tbl#1?x/y"),
            }
        );
    }
}
