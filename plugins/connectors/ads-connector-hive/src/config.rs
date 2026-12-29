//! Configuration, validation, URI formatting/parsing, and error sanitization for Apache `HiveServer2`.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use ads_connector_common::hierarchy::{validate_json_object_key, validate_selected_roots};
use ads_connector_common::tls::TlsConfig;
use ads_connector_common::uri::{
    format_host_for_uri, format_table_uri, parse_table_uri, sanitize_connection_string,
};
use ads_plugin_sdk::{SdkError, SdkResult};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Default `HiveServer2` binary TCP port.
pub const DEFAULT_PORT: u16 = 10_000;
/// Default Hive database name.
pub const DEFAULT_DATABASE: &str = "default";
/// Default Hive HTTP endpoint path.
pub const DEFAULT_HTTP_PATH: &str = "cliservice";
/// Default Hive username.
pub const DEFAULT_USERNAME: &str = "hive";
/// Default row batch size.
pub const DEFAULT_BATCH_SIZE: usize = 500;
/// Maximum permitted row batch size.
pub const MAX_BATCH_SIZE: usize = 10_000;
/// Default connection timeout in seconds.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Default query timeout in seconds.
pub const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 60;

/// `HiveServer2` transport mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HiveTransportMode {
    /// Binary TCP (or TLS) transport with SASL PLAIN or NOSASL.
    #[default]
    Binary,
    /// HTTP(S) Basic Auth transport posting Thrift binary payloads to `/cliservice`.
    Http,
}

/// `HiveServer2` binary transport authentication mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HiveAuthMode {
    /// SASL PLAIN (`\0username\0password`).
    #[default]
    Plain,
    /// Unauthenticated NOSASL mode.
    NoSasl,
}

/// Unique identifier for a discovered Hive table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HiveTableKey {
    /// Database name.
    pub database: String,
    /// Table name.
    pub table: String,
}

impl HiveTableKey {
    /// Encodes the table key into an opaque JSON string.
    pub fn to_opaque_key(&self) -> SdkResult<String> {
        serde_json::to_string(self)
            .map_err(|err| SdkError::invalid_argument(format!("failed to encode table key: {err}")))
    }

    /// Decodes an opaque JSON key back into a [`HiveTableKey`].
    pub fn from_opaque_key(raw: &str) -> SdkResult<Self> {
        let map = validate_json_object_key(raw, "opaque_key")?;
        if map.values().any(serde_json::Value::is_null) {
            return Err(SdkError::invalid_argument(
                "opaque_key must not contain null values",
            ));
        }
        let key: Self = serde_json::from_value(serde_json::Value::Object(map)).map_err(|err| {
            SdkError::invalid_argument(format!("invalid opaque table key: {err}"))
        })?;
        if key.database.is_empty() || key.table.is_empty() {
            return Err(SdkError::invalid_argument(
                "opaque table key must have non-empty database and table",
            ));
        }
        Ok(key)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHiveParentKey {
    database: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHiveSelectedRoot {
    #[serde(default)]
    database: Option<String>,
    #[serde(default)]
    table: Option<String>,
}

/// Subsumed and deduplicated `selected_roots` filter for Hive discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiveRootSelection {
    /// Whole configured database selected (subsumes any individual table selections).
    AllTables,
    /// Specific deduplicated table names selected within the configured database.
    Tables(BTreeSet<String>),
}

impl HiveRootSelection {
    /// Returns `true` if `table` is included in the selection.
    #[must_use]
    pub fn matches(&self, table: &str) -> bool {
        match self {
            Self::AllTables => true,
            Self::Tables(tables) => tables.contains(table),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHiveConfig {
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default = "default_database")]
    database: String,
    #[serde(default)]
    transport_mode: HiveTransportMode,
    #[serde(default = "default_http_path")]
    http_path: String,
    #[serde(default)]
    auth_mode: HiveAuthMode,
    #[serde(default = "default_username")]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    include_tables: Vec<String>,
    #[serde(default)]
    exclude_tables: Vec<String>,
    #[serde(default)]
    cursor_column: Option<String>,
    #[serde(default)]
    reveal_key_columns: Vec<String>,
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

const fn default_port() -> u16 {
    DEFAULT_PORT
}

fn default_database() -> String {
    String::from(DEFAULT_DATABASE)
}

fn default_http_path() -> String {
    String::from(DEFAULT_HTTP_PATH)
}

fn default_username() -> String {
    String::from(DEFAULT_USERNAME)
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

/// Validated runtime configuration for the Apache `HiveServer2` connector plugin.
#[derive(Clone)]
pub struct HiveConfig {
    /// Server hostname or IP.
    pub host: String,
    /// Server TCP port.
    pub port: u16,
    /// Target database name.
    pub database: String,
    /// Transport mode (`binary` or `http`).
    pub transport_mode: HiveTransportMode,
    /// HTTP endpoint path (default `cliservice`).
    pub http_path: String,
    /// Binary authentication mode (`plain` or `nosasl`).
    pub auth_mode: HiveAuthMode,
    /// Read-only Hive username.
    pub username: String,
    /// Secret password wrapped in [`Zeroizing`].
    pub password: Zeroizing<String>,
    /// Optional include table glob patterns (`database.table`).
    pub include_tables: Vec<String>,
    /// Optional exclude table glob patterns (`database.table`).
    pub exclude_tables: Vec<String>,
    /// Optional cursor column for keyset resume and Reveal.
    pub cursor_column: Option<String>,
    /// Optional reveal key columns.
    pub reveal_key_columns: Vec<String>,
    /// Row batch size (`1..=10_000`).
    pub batch_size: usize,
    /// Enable TLS encryption.
    pub tls_enabled: bool,
    /// Optional custom root CA PEM wrapped in [`Zeroizing`].
    pub ca_cert_pem: Option<Zeroizing<String>>,
    /// Explicit opt-in to skip TLS certificate verification.
    pub tls_insecure_skip_verify: bool,
    /// Connection timeout.
    pub connect_timeout: Duration,
    /// Per-query timeout.
    pub query_timeout: Duration,
}

impl fmt::Debug for HiveConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HiveConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("transport_mode", &self.transport_mode)
            .field("http_path", &self.http_path)
            .field("auth_mode", &self.auth_mode)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("include_tables", &self.include_tables)
            .field("exclude_tables", &self.exclude_tables)
            .field("cursor_column", &self.cursor_column)
            .field("reveal_key_columns", &self.reveal_key_columns)
            .field("batch_size", &self.batch_size)
            .field("tls_enabled", &self.tls_enabled)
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

impl HiveConfig {
    /// Parses and validates configuration JSON bytes.
    pub fn from_json(cfg_json: &[u8]) -> SdkResult<Self> {
        let raw: RawHiveConfig = serde_json::from_slice(cfg_json).map_err(|err| {
            SdkError::invalid_argument(format!("invalid hive connector config: {err}"))
        })?;

        let host = raw.host.trim();
        if host.is_empty() {
            return Err(SdkError::invalid_argument("host must not be empty"));
        }
        validate_host(host)?;
        let http_path = raw.http_path.trim_start_matches('/');
        validate_http_path(http_path)?;
        if raw.port == 0 {
            return Err(SdkError::invalid_argument("port must be in 1..=65535"));
        }
        if raw.database.trim().is_empty() {
            return Err(SdkError::invalid_argument("database must not be empty"));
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

        let cursor_column = raw
            .cursor_column
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty());
        let ca_cert_pem = raw
            .ca_cert_pem
            .filter(|pem| !pem.trim().is_empty())
            .map(Zeroizing::new);

        Ok(Self {
            host: host.to_owned(),
            port: raw.port,
            database: raw.database,
            transport_mode: raw.transport_mode,
            http_path: http_path.to_owned(),
            auth_mode: raw.auth_mode,
            username: raw.username,
            password: Zeroizing::new(raw.password),
            include_tables: raw.include_tables,
            exclude_tables: raw.exclude_tables,
            cursor_column,
            reveal_key_columns: raw.reveal_key_columns,
            batch_size: raw.batch_size,
            tls_enabled: raw.tls_enabled,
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

    /// Returns the HTTP(S) endpoint URL for `HiveTransportMode::Http`.
    #[must_use]
    pub fn http_endpoint_url(&self) -> String {
        let scheme = if self.tls_enabled { "https" } else { "http" };
        let host_part = format_host_for_uri(&self.host);
        format!("{scheme}://{host_part}:{}/{}", self.port, self.http_path)
    }

    /// Returns the effective reveal key columns (falling back to `cursor_column`).
    #[must_use]
    pub fn effective_reveal_columns(&self) -> Vec<String> {
        if !self.reveal_key_columns.is_empty() {
            return self.reveal_key_columns.clone();
        }
        self.cursor_column.iter().cloned().collect()
    }

    /// Builds a sanitized, credential-free canonical URI for a table.
    #[must_use]
    pub fn format_table_uri(&self, database: &str, table: &str) -> String {
        format_table_uri("hive2", &self.host, Some(self.port), &[database, table])
    }

    /// Parses a `hive://` or `hive2://` table URI into a [`HiveTableKey`].
    pub fn parse_table_uri(&self, uri: &str) -> SdkResult<HiveTableKey> {
        let [database, table] = parse_table_uri(
            uri,
            "hive",
            &["hive", "hive2"],
            "/<database>/<table>",
            Some(self.database.as_str()),
        )?;
        self.validate_database_access(&database, "uri")?;
        Ok(HiveTableKey { database, table })
    }

    /// Validates that `database` strictly matches `self.database`.
    pub fn validate_database_access(&self, database: &str, field_name: &str) -> SdkResult<()> {
        if database != self.database {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} database '{database}' does not match configured database '{}'",
                self.database
            )));
        }
        Ok(())
    }

    /// Validates a `list_children` `parent_key` (`None` or `{"database":"<cfg.database>"}`).
    pub fn parse_parent_key(&self, parent_key: Option<&str>) -> SdkResult<()> {
        let Some(pk) = parent_key else {
            return Ok(());
        };
        let map = validate_json_object_key(pk, "parent_key")?;
        if map.values().any(serde_json::Value::is_null) {
            return Err(SdkError::invalid_argument(
                "parent_key must not contain null values",
            ));
        }
        let parsed: RawHiveParentKey = serde_json::from_value(serde_json::Value::Object(map))
            .map_err(|err| {
                SdkError::invalid_argument(format!(
                    "hive parent_key must be a database key matching configured database: {err}"
                ))
            })?;
        self.validate_database_access(&parsed.database, "parent_key")
    }

    /// Validates, deduplicates, and subsumes `selected_roots` for `discover_v2`.
    pub fn parse_selected_roots(&self, roots: &[String]) -> SdkResult<HiveRootSelection> {
        let _ = validate_selected_roots(roots)?;
        let mut all_tables = false;
        let mut tables = BTreeSet::new();
        for root in roots {
            let map = validate_json_object_key(root, "selected_roots")?;
            if map.values().any(serde_json::Value::is_null) {
                return Err(SdkError::invalid_argument(
                    "selected_roots must not contain null values",
                ));
            }
            let parsed: RawHiveSelectedRoot =
                serde_json::from_value(serde_json::Value::Object(map)).map_err(|err| {
                    SdkError::invalid_argument(format!("invalid hive selected_roots entry: {err}"))
                })?;
            if let Some(ref db) = parsed.database {
                self.validate_database_access(db, "selected_roots")?;
            }
            match (parsed.database, parsed.table) {
                (Some(_), None) => {
                    all_tables = true;
                }
                (_, Some(table)) => {
                    if table.is_empty() {
                        return Err(SdkError::invalid_argument(
                            "selected_roots table must not be empty",
                        ));
                    }
                    tables.insert(table);
                }
                (None, None) => {
                    return Err(SdkError::invalid_argument(
                        "hive selected_roots entry must specify 'database' or 'table'",
                    ));
                }
            }
        }
        if all_tables {
            Ok(HiveRootSelection::AllTables)
        } else {
            Ok(HiveRootSelection::Tables(tables))
        }
    }

    /// Redacts secrets from an error message.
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

fn validate_host(host: &str) -> SdkResult<()> {
    if host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '@'))
    {
        return Err(SdkError::invalid_argument(
            "host must not contain URL delimiters (/, \\, ?, #, @), whitespace, or control characters",
        ));
    }
    Ok(())
}

fn validate_http_path(path: &str) -> SdkResult<()> {
    if path
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#'))
    {
        return Err(SdkError::invalid_argument(
            "http_path must not contain ?, #, whitespace, or control characters",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_config_and_redacts_secrets() {
        let json = br#"{
            "host": "hive.internal",
            "port": 10000,
            "database": "warehouse",
            "username": "scanner_ro",
            "password": "hive-secret-password",
            "cursor_column": "id",
            "ca_cert_pem": "-----BEGIN CERTIFICATE-----\nSECRET\n-----END CERTIFICATE-----"
        }"#;
        let cfg = HiveConfig::from_json(json).expect("valid config");
        assert_eq!(cfg.host, "hive.internal");
        assert_eq!(cfg.transport_mode, HiveTransportMode::Binary);
        assert_eq!(cfg.auth_mode, HiveAuthMode::Plain);
        assert_eq!(cfg.effective_reveal_columns(), vec![String::from("id")]);

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("hive-secret-password"));
        assert!(!dbg.contains("BEGIN CERTIFICATE"));
        assert!(dbg.contains("[REDACTED]"));

        let err = cfg.sanitize_error("SASL failed with hive-secret-password");
        assert!(!err.contains("hive-secret-password"));

        assert!(HiveConfig::from_json(br#"{"host":"hive.internal?bad=1"}"#).is_err());
        assert!(HiveConfig::from_json(br#"{"host":"hive.internal\\bad"}"#).is_err());
        assert!(HiveConfig::from_json(br#"{"host":"user@hive.internal"}"#).is_err());
        assert!(
            HiveConfig::from_json(br#"{"host":"hive.internal","http_path":"cliservice?x=1"}"#)
                .is_err()
        );
    }

    #[test]
    fn formats_and_parses_table_uris_without_credentials() {
        let cfg = HiveConfig::from_json(
            br#"{"host":"hive.example.com","port":10000,"database":"dw","username":"ro","password":"pw"}"#,
        )
        .expect("cfg");
        let uri = cfg.format_table_uri("dw", "orders");
        assert_eq!(uri, "hive2://hive.example.com:10000/dw/orders");
        assert!(!uri.contains("pw"));

        for scheme in ["hive", "hive2"] {
            let parsed = cfg
                .parse_table_uri(&format!("{scheme}://hive.example.com:10000/dw/orders"))
                .expect("parse");
            assert_eq!(
                parsed,
                HiveTableKey {
                    database: String::from("dw"),
                    table: String::from("orders"),
                }
            );
        }

        assert!(
            cfg.parse_table_uri("hive2://hive.example.com:10000/dw/tbl%+1")
                .is_err()
        );
        assert_eq!(
            cfg.parse_table_uri("hive2://hive.example.com:10000/other_db/orders")
                .expect_err("database outside configured database must be rejected")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );
    }
}
