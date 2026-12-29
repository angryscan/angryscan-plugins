//! Configuration, validation, URI formatting/parsing, and error sanitization for `ClickHouse`.

use std::collections::{BTreeMap, BTreeSet};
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

/// Default `ClickHouse` HTTP port.
pub const DEFAULT_PORT: u16 = 8123;
/// Default `ClickHouse` username.
pub const DEFAULT_USERNAME: &str = "default";
/// Default row batch size.
pub const DEFAULT_BATCH_SIZE: usize = 500;
/// Maximum permitted row batch size.
pub const MAX_BATCH_SIZE: usize = 10_000;
/// Default connection timeout in seconds.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Default query timeout in seconds.
pub const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 60;
/// Built-in `ClickHouse` system databases excluded from browsing, discovery, and reads.
pub const SYSTEM_DATABASES: &[&str] = &["system", "information_schema", "INFORMATION_SCHEMA"];

/// Returns `true` if `database` is a forbidden `ClickHouse` system database.
#[must_use]
pub fn is_system_database(database: &str) -> bool {
    SYSTEM_DATABASES.contains(&database)
}

/// Transport scheme for `ClickHouse` HTTP(S) interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClickHouseScheme {
    /// Plaintext HTTP.
    #[default]
    Http,
    /// TLS-encrypted HTTPS.
    Https,
}

impl ClickHouseScheme {
    /// Returns the URL scheme string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// Unique identifier for a `ClickHouse` database node in Connector ABI v1.5 `list_children`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClickHouseDatabaseKey {
    /// Database name.
    pub database: String,
}

impl ClickHouseDatabaseKey {
    /// Encodes the database key into a canonical opaque JSON string.
    pub fn to_opaque_key(&self) -> SdkResult<String> {
        serde_json::to_string(self).map_err(|err| {
            SdkError::invalid_argument(format!("failed to encode database key: {err}"))
        })
    }

    /// Decodes and strictly validates an opaque JSON key into a [`ClickHouseDatabaseKey`].
    pub fn from_opaque_key(raw: &str, field_name: &str) -> SdkResult<Self> {
        let map = validate_json_object_key(raw, field_name)?;
        if map.values().any(serde_json::Value::is_null) {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} must not contain null values"
            )));
        }
        let key: Self = serde_json::from_value(serde_json::Value::Object(map)).map_err(|err| {
            SdkError::invalid_argument(format!("invalid clickhouse database key: {err}"))
        })?;
        if key.database.is_empty() {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} database must not be empty"
            )));
        }
        Ok(key)
    }
}

/// Unique identifier for a discovered `ClickHouse` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClickHouseTableKey {
    /// Database name.
    pub database: String,
    /// Table name.
    pub table: String,
}

impl ClickHouseTableKey {
    /// Encodes the table key into an opaque JSON string.
    pub fn to_opaque_key(&self) -> SdkResult<String> {
        serde_json::to_string(self)
            .map_err(|err| SdkError::invalid_argument(format!("failed to encode table key: {err}")))
    }

    /// Decodes an opaque JSON key back into a [`ClickHouseTableKey`].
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
struct RawClickHouseSelectedRoot {
    database: String,
    #[serde(default)]
    table: Option<String>,
}

/// Subsumed and deduplicated `selected_roots` filter for `ClickHouse` discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClickHouseRootSelection {
    /// Whole databases selected (`{"database":"<db>"}`).
    pub databases: BTreeSet<String>,
    /// Specific `(database, table)` pairs selected, excluding tables subsumed by `databases`.
    pub tables: BTreeSet<(String, String)>,
}

impl ClickHouseRootSelection {
    /// Returns the deduplicated, sorted list of databases required for `system.tables` pushdown.
    #[must_use]
    pub fn target_databases(&self) -> Vec<String> {
        let mut dbs = self.databases.clone();
        for (db, _) in &self.tables {
            dbs.insert(db.clone());
        }
        dbs.into_iter().collect()
    }

    /// Returns `true` if `(database, table)` is included in this selection.
    #[must_use]
    pub fn matches(&self, database: &str, table: &str) -> bool {
        self.databases.contains(database)
            || self
                .tables
                .contains(&(database.to_owned(), table.to_owned()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClickHouseConfig {
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    scheme: ClickHouseScheme,
    #[serde(default = "default_username")]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    databases: Vec<String>,
    #[serde(default)]
    include_tables: Vec<String>,
    #[serde(default)]
    exclude_tables: Vec<String>,
    #[serde(default)]
    cursor_key_columns: Vec<String>,
    #[serde(default)]
    table_cursor_key_columns: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    reveal_key_columns: Vec<String>,
    #[serde(default)]
    table_reveal_key_columns: BTreeMap<String, Vec<String>>,
    #[serde(default = "default_batch_size")]
    batch_size: usize,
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

/// Validated runtime configuration for the `ClickHouse` connector plugin.
#[derive(Clone)]
pub struct ClickHouseConfig {
    /// Server hostname or IP.
    pub host: String,
    /// Server HTTP(S) port.
    pub port: u16,
    /// HTTP or HTTPS transport scheme.
    pub scheme: ClickHouseScheme,
    /// Read-only `ClickHouse` username.
    pub username: String,
    /// Secret password wrapped in [`Zeroizing`].
    pub password: Zeroizing<String>,
    /// Optional database allow-list.
    pub databases: Vec<String>,
    /// Optional include table glob patterns (`database.table`).
    pub include_tables: Vec<String>,
    /// Optional exclude table glob patterns (`database.table`).
    pub exclude_tables: Vec<String>,
    /// Optional global cursor key columns.
    pub cursor_key_columns: Vec<String>,
    /// Optional per-table cursor key columns (`database.table` -> columns).
    pub table_cursor_key_columns: BTreeMap<String, Vec<String>>,
    /// Optional global reveal key columns.
    pub reveal_key_columns: Vec<String>,
    /// Optional per-table reveal key columns (`database.table` -> columns).
    pub table_reveal_key_columns: BTreeMap<String, Vec<String>>,
    /// Row batch size (`1..=10_000`).
    pub batch_size: usize,
    /// Optional custom root CA PEM wrapped in [`Zeroizing`].
    pub ca_cert_pem: Option<Zeroizing<String>>,
    /// Explicit opt-in to skip TLS certificate verification.
    pub tls_insecure_skip_verify: bool,
    /// Connection timeout.
    pub connect_timeout: Duration,
    /// Per-query timeout.
    pub query_timeout: Duration,
}

impl fmt::Debug for ClickHouseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClickHouseConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("scheme", &self.scheme)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("databases", &self.databases)
            .field("include_tables", &self.include_tables)
            .field("exclude_tables", &self.exclude_tables)
            .field("cursor_key_columns", &self.cursor_key_columns)
            .field("table_cursor_key_columns", &self.table_cursor_key_columns)
            .field("reveal_key_columns", &self.reveal_key_columns)
            .field("table_reveal_key_columns", &self.table_reveal_key_columns)
            .field("batch_size", &self.batch_size)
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

impl ClickHouseConfig {
    /// Parses and validates configuration JSON bytes.
    pub fn from_json(cfg_json: &[u8]) -> SdkResult<Self> {
        let raw: RawClickHouseConfig = serde_json::from_slice(cfg_json).map_err(|err| {
            SdkError::invalid_argument(format!("invalid clickhouse connector config: {err}"))
        })?;

        let host = raw.host.trim();
        if host.is_empty() {
            return Err(SdkError::invalid_argument("host must not be empty"));
        }
        validate_host(host)?;
        if raw.port == 0 {
            return Err(SdkError::invalid_argument("port must be in 1..=65535"));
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
            host: host.to_owned(),
            port: raw.port,
            scheme: raw.scheme,
            username: raw.username,
            password: Zeroizing::new(raw.password),
            databases: raw.databases,
            include_tables: raw.include_tables,
            exclude_tables: raw.exclude_tables,
            cursor_key_columns: raw.cursor_key_columns,
            table_cursor_key_columns: raw.table_cursor_key_columns,
            reveal_key_columns: raw.reveal_key_columns,
            table_reveal_key_columns: raw.table_reveal_key_columns,
            batch_size: raw.batch_size,
            ca_cert_pem,
            tls_insecure_skip_verify: raw.tls_insecure_skip_verify,
            connect_timeout: Duration::from_secs(raw.connect_timeout_secs),
            query_timeout: Duration::from_secs(raw.query_timeout_secs),
        })
    }

    /// Returns the base HTTP(S) endpoint URL (without credentials).
    #[must_use]
    pub fn base_url(&self) -> String {
        let host_part = format_host_for_uri(&self.host);
        format!("{}://{host_part}:{}/", self.scheme.as_str(), self.port)
    }

    /// Builds a [`TlsConfig`] for `ads-connector-common::tls`.
    #[must_use]
    pub fn tls_config(&self) -> TlsConfig {
        TlsConfig {
            ca_cert_pem: self.ca_cert_pem.as_ref().map(|pem| pem.as_str().to_owned()),
            tls_insecure_skip_verify: self.tls_insecure_skip_verify,
        }
    }

    /// Returns configured cursor key columns for `database.table`, if any.
    #[must_use]
    pub fn cursor_keys_for(&self, database: &str, table: &str) -> &[String] {
        let qualified = format!("{database}.{table}");
        if let Some(cols) = self.table_cursor_key_columns.get(&qualified)
            && !cols.is_empty()
        {
            return cols.as_slice();
        }
        self.cursor_key_columns.as_slice()
    }

    /// Returns configured reveal key columns for `database.table` (falling back to cursor keys).
    #[must_use]
    pub fn reveal_keys_for(&self, database: &str, table: &str) -> &[String] {
        let qualified = format!("{database}.{table}");
        if let Some(cols) = self.table_reveal_key_columns.get(&qualified)
            && !cols.is_empty()
        {
            return cols.as_slice();
        }
        if !self.reveal_key_columns.is_empty() {
            return self.reveal_key_columns.as_slice();
        }
        self.cursor_keys_for(database, table)
    }

    /// Builds a sanitized, credential-free canonical URI for a table.
    #[must_use]
    pub fn format_table_uri(&self, database: &str, table: &str) -> String {
        format_table_uri(
            "clickhouse",
            &self.host,
            Some(self.port),
            &[database, table],
        )
    }

    /// Parses a `clickhouse://` or `ch://` table URI into a [`ClickHouseTableKey`].
    pub fn parse_table_uri(&self, uri: &str) -> SdkResult<ClickHouseTableKey> {
        let [database, table] = parse_table_uri(
            uri,
            "clickhouse",
            &["clickhouse", "ch"],
            "/<database>/<table>",
            None,
        )?;
        self.validate_database_access(&database, "uri")?;
        Ok(ClickHouseTableKey { database, table })
    }

    /// Validates that `database` is non-empty, non-system, and allowed by `self.databases`.
    pub fn validate_database_access(&self, database: &str, field_name: &str) -> SdkResult<()> {
        if database.is_empty() {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} database must not be empty"
            )));
        }
        if is_system_database(database) {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} cannot access system database '{database}'"
            )));
        }
        if !self.databases.is_empty() && !self.databases.iter().any(|allowed| allowed == database) {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} database '{database}' is outside configured databases allow-list"
            )));
        }
        Ok(())
    }

    /// Validates a `list_children` `parent_key` (`None` or `{"database":"<db>"}`).
    pub fn parse_parent_key(&self, parent_key: Option<&str>) -> SdkResult<Option<String>> {
        let Some(pk) = parent_key else {
            return Ok(None);
        };
        let key = ClickHouseDatabaseKey::from_opaque_key(pk, "parent_key")?;
        self.validate_database_access(&key.database, "parent_key")?;
        Ok(Some(key.database))
    }

    /// Validates, deduplicates, and subsumes `selected_roots` for `discover_v2`.
    pub fn parse_selected_roots(&self, roots: &[String]) -> SdkResult<ClickHouseRootSelection> {
        let _ = validate_selected_roots(roots)?;
        let mut databases = BTreeSet::new();
        let mut raw_tables = BTreeSet::new();
        for root in roots {
            let map = validate_json_object_key(root, "selected_roots")?;
            if map.values().any(serde_json::Value::is_null) {
                return Err(SdkError::invalid_argument(
                    "selected_roots must not contain null values",
                ));
            }
            let parsed: RawClickHouseSelectedRoot =
                serde_json::from_value(serde_json::Value::Object(map)).map_err(|err| {
                    SdkError::invalid_argument(format!(
                        "invalid clickhouse selected_roots entry: {err}"
                    ))
                })?;
            self.validate_database_access(&parsed.database, "selected_roots")?;
            match parsed.table {
                None => {
                    databases.insert(parsed.database);
                }
                Some(table) => {
                    if table.is_empty() {
                        return Err(SdkError::invalid_argument(
                            "selected_roots table must not be empty",
                        ));
                    }
                    raw_tables.insert((parsed.database, table));
                }
            }
        }
        let tables = raw_tables
            .into_iter()
            .filter(|(db, _)| !databases.contains(db))
            .collect();
        Ok(ClickHouseRootSelection { databases, tables })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_config_and_redacts_secrets_in_debug() {
        let json = br#"{
            "host": "ch.internal",
            "port": 8443,
            "scheme": "https",
            "username": "scanner_ro",
            "password": "ultra-secret-ch-password",
            "ca_cert_pem": "-----BEGIN CERTIFICATE-----\nSECRET\n-----END CERTIFICATE-----",
            "cursor_key_columns": ["id"],
            "table_reveal_key_columns": { "analytics.events": ["event_id"] }
        }"#;
        let cfg = ClickHouseConfig::from_json(json).expect("valid config");
        assert_eq!(cfg.host, "ch.internal");
        assert_eq!(cfg.port, 8443);
        assert_eq!(cfg.scheme, ClickHouseScheme::Https);
        assert_eq!(cfg.batch_size, DEFAULT_BATCH_SIZE);
        assert!(!cfg.tls_insecure_skip_verify);
        assert_eq!(cfg.cursor_keys_for("analytics", "events"), &["id"]);
        assert_eq!(cfg.reveal_keys_for("analytics", "events"), &["event_id"]);
        assert_eq!(cfg.reveal_keys_for("analytics", "other"), &["id"]);

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("ultra-secret-ch-password"));
        assert!(!dbg.contains("BEGIN CERTIFICATE"));
        assert!(dbg.contains("[REDACTED]"));

        let err_msg = cfg.sanitize_error("auth failed with ultra-secret-ch-password");
        assert!(!err_msg.contains("ultra-secret-ch-password"));
    }

    #[test]
    fn rejects_invalid_config_values() {
        assert!(ClickHouseConfig::from_json(br#"{"host":""}"#).is_err());
        assert!(ClickHouseConfig::from_json(br#"{"host":"ch.internal?readonly=0#"}"#).is_err());
        assert!(ClickHouseConfig::from_json(br#"{"host":"user@ch.internal"}"#).is_err());
        assert!(ClickHouseConfig::from_json(br#"{"host":"ch.internal/path"}"#).is_err());
        assert!(ClickHouseConfig::from_json(br#"{"host":"ch.internal\\path"}"#).is_err());
        assert!(ClickHouseConfig::from_json(br#"{"host":"h","port":0}"#).is_err());
        assert!(ClickHouseConfig::from_json(br#"{"host":"h","batch_size":0}"#).is_err());
        assert!(ClickHouseConfig::from_json(br#"{"host":"h","unknown_field":1}"#).is_err());
    }

    #[test]
    fn formats_and_parses_table_uris_without_credentials() {
        let cfg = ClickHouseConfig::from_json(
            br#"{"host":"ch.example.com","port":8123,"username":"ro","password":"pw"}"#,
        )
        .expect("cfg");

        let uri = cfg.format_table_uri("analytics", "events");
        assert_eq!(uri, "clickhouse://ch.example.com:8123/analytics/events");
        assert!(!uri.contains("pw"));
        assert!(!uri.contains("ro"));

        for scheme in ["clickhouse", "ch"] {
            let parsed = cfg
                .parse_table_uri(&format!("{scheme}://ch.example.com:8123/analytics/events"))
                .expect("parse uri");
            assert_eq!(
                parsed,
                ClickHouseTableKey {
                    database: String::from("analytics"),
                    table: String::from("events"),
                }
            );
        }

        assert!(
            cfg.parse_table_uri("postgres://ch.example.com:5432/analytics/events")
                .is_err()
        );
        assert!(
            cfg.parse_table_uri("clickhouse://ch.example.com:8123/analytics/events/extra")
                .is_err()
        );
        assert!(
            cfg.parse_table_uri("clickhouse://ch.example.com:8123/analytics/tbl%+1")
                .is_err()
        );

        // System databases and databases outside configured `databases` allow-list are rejected.
        for sys in ["system", "information_schema", "INFORMATION_SCHEMA"] {
            assert_eq!(
                cfg.parse_table_uri(&format!("clickhouse://ch.example.com:8123/{sys}/tables"))
                    .expect_err("system database URI must be rejected")
                    .status(),
                ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
            );
        }
        let scoped_cfg = ClickHouseConfig::from_json(
            br#"{"host":"ch.example.com","port":8123,"username":"ro","databases":["analytics"]}"#,
        )
        .expect("scoped cfg");
        assert!(
            scoped_cfg
                .parse_table_uri("clickhouse://ch.example.com:8123/analytics/events")
                .is_ok()
        );
        assert_eq!(
            scoped_cfg
                .parse_table_uri("clickhouse://ch.example.com:8123/other_db/events")
                .expect_err("database outside allow-list must be rejected")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );
    }
}
