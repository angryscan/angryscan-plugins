//! Configuration, validation, URI formatting/parsing, and error sanitization for MySQL/MariaDB.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use ads_connector_common::hierarchy::{validate_json_object_key, validate_selected_roots};
use ads_connector_common::tls::TlsConfig;
use ads_connector_common::uri::{format_table_uri, parse_table_uri, sanitize_connection_string};
use ads_plugin_sdk::{SdkError, SdkResult};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Default MySQL/MariaDB TCP port.
pub const DEFAULT_PORT: u16 = 3306;
/// Default row batch size.
pub const DEFAULT_BATCH_SIZE: usize = 500;
/// Maximum permitted row batch size.
pub const MAX_BATCH_SIZE: usize = 10_000;
/// Default connection timeout in seconds.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Default query timeout in seconds.
pub const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 60;

/// Transport encryption mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// Plaintext connection without TLS.
    Disable,
    /// Attempt TLS first, falling back to plaintext if unavailable.
    #[default]
    Prefer,
    /// Require TLS; fail if the server does not support TLS.
    Require,
}

/// Unique identifier for a discovered MySQL/MariaDB table or view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MySqlTableKey {
    /// Table or view name within the configured database.
    pub table: String,
}

impl MySqlTableKey {
    /// Encodes the table key into an opaque JSON string.
    pub fn to_opaque_key(&self) -> SdkResult<String> {
        serde_json::to_string(self)
            .map_err(|err| SdkError::invalid_argument(format!("failed to encode table key: {err}")))
    }

    /// Decodes an opaque JSON key back into a [`MySqlTableKey`].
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
        if key.table.is_empty() {
            return Err(SdkError::invalid_argument(
                "opaque table key must have a non-empty table name",
            ));
        }
        Ok(key)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMySqlParentKey {
    database: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMySqlSelectedRoot {
    #[serde(default)]
    database: Option<String>,
    #[serde(default)]
    table: Option<String>,
}

/// Subsumed and deduplicated `selected_roots` filter for MySQL/MariaDB discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MySqlRootSelection {
    /// Whole configured database selected (subsumes any individual table selections).
    AllTables,
    /// Specific deduplicated table names selected within the configured database.
    Tables(BTreeSet<String>),
}

impl MySqlRootSelection {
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
struct RawMySqlConfig {
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    database: String,
    username: String,
    #[serde(default)]
    password: String,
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

/// Validated runtime configuration for the MySQL/MariaDB connector plugin.
#[derive(Clone)]
pub struct MySqlConfig {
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

impl fmt::Debug for MySqlConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MySqlConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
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

impl MySqlConfig {
    /// Parses and validates configuration JSON bytes.
    pub fn from_json(cfg_json: &[u8]) -> SdkResult<Self> {
        let raw: RawMySqlConfig = serde_json::from_slice(cfg_json).map_err(|err| {
            SdkError::invalid_argument(format!("invalid mysql connector config: {err}"))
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
    pub fn format_table_uri(&self, table: &str) -> String {
        format_table_uri(
            "mysql",
            &self.host,
            Some(self.port),
            &[&self.database, table],
        )
    }

    /// Parses a `mysql://` or `mariadb://` table URI into a [`MySqlTableKey`].
    pub fn parse_table_uri(&self, uri: &str) -> SdkResult<MySqlTableKey> {
        let [_, table] = parse_table_uri(
            uri,
            "mysql",
            &["mysql", "mariadb"],
            "/<database>/<table>",
            Some(&self.database),
        )?;
        Ok(MySqlTableKey { table })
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
        let parsed: RawMySqlParentKey = serde_json::from_value(serde_json::Value::Object(map))
            .map_err(|err| {
                SdkError::invalid_argument(format!(
                    "mysql parent_key must be a database key matching configured database: {err}"
                ))
            })?;
        if parsed.database != self.database {
            return Err(SdkError::invalid_argument(format!(
                "parent_key database '{}' does not match configured database '{}'",
                parsed.database, self.database
            )));
        }
        Ok(())
    }

    /// Validates, deduplicates, and subsumes `selected_roots` for `discover_v2`.
    pub fn parse_selected_roots(&self, roots: &[String]) -> SdkResult<MySqlRootSelection> {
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
            let parsed: RawMySqlSelectedRoot =
                serde_json::from_value(serde_json::Value::Object(map)).map_err(|err| {
                    SdkError::invalid_argument(format!("invalid mysql selected_roots entry: {err}"))
                })?;
            if let Some(ref db) = parsed.database
                && db != &self.database
            {
                return Err(SdkError::invalid_argument(format!(
                    "selected_roots database '{db}' does not match configured database '{}'",
                    self.database
                )));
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
                        "mysql selected_roots entry must specify 'database' or 'table'",
                    ));
                }
            }
        }
        if all_tables {
            Ok(MySqlRootSelection::AllTables)
        } else {
            Ok(MySqlRootSelection::Tables(tables))
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_config_and_redacts_secrets() {
        let json = br#"{
            "host": "mysql.internal",
            "database": "billing",
            "username": "scanner_ro",
            "password": "my-secret-mysql-password"
        }"#;
        let cfg = MySqlConfig::from_json(json).expect("valid config");
        assert_eq!(cfg.port, 3306);
        assert_eq!(cfg.batch_size, 500);
        assert!(!cfg.tls_insecure_skip_verify);

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("my-secret-mysql-password"));
        assert!(dbg.contains("[REDACTED]"));

        let cleaned = cfg.sanitize_error("access denied using my-secret-mysql-password");
        assert!(!cleaned.contains("my-secret-mysql-password"));
    }

    #[test]
    fn formats_and_parses_mysql_and_mariadb_uris() {
        let cfg = MySqlConfig::from_json(
            br#"{"host":"db.local","port":3306,"database":"shop","username":"ro","password":"pw"}"#,
        )
        .expect("cfg");

        let uri = cfg.format_table_uri("orders");
        assert_eq!(uri, "mysql://db.local:3306/shop/orders");
        assert!(!uri.contains("pw"));

        for scheme in ["mysql", "mariadb"] {
            let key = cfg
                .parse_table_uri(&format!("{scheme}://db.local:3306/shop/orders"))
                .expect("parse");
            assert_eq!(
                key,
                MySqlTableKey {
                    table: String::from("orders"),
                }
            );
        }

        assert!(
            cfg.parse_table_uri("postgres://db.local:5432/shop/public/orders")
                .is_err()
        );
        assert!(
            cfg.parse_table_uri("mysql://db.local:3306/shop/orders/extra")
                .is_err()
        );
        assert!(
            cfg.parse_table_uri("mysql://db.local:3306/shop/orders%+1")
                .is_err()
        );

        let ipv6_cfg = MySqlConfig::from_json(
            br#"{"host":"::1","port":3306,"database":"shop","username":"ro"}"#,
        )
        .expect("ipv6 cfg");
        let special_uri = ipv6_cfg.format_table_uri("orders #1/2");
        assert!(special_uri.starts_with("mysql://[::1]:3306/shop/"));
        let decoded = ipv6_cfg.parse_table_uri(&special_uri).expect("decode");
        assert_eq!(
            decoded,
            MySqlTableKey {
                table: String::from("orders #1/2"),
            }
        );
    }

    #[test]
    fn rejects_invalid_config_values() {
        assert!(MySqlConfig::from_json(br#"{"host":"","database":"db","username":"u"}"#).is_err());
        assert!(
            MySqlConfig::from_json(br#"{"host":"h","port":0,"database":"db","username":"u"}"#)
                .is_err()
        );
        assert!(
            MySqlConfig::from_json(
                br#"{"host":"h","database":"db","username":"u","batch_size":0}"#
            )
            .is_err()
        );
        assert!(
            MySqlConfig::from_json(
                br#"{"host":"h","database":"db","username":"u","unknown_field":1}"#
            )
            .is_err()
        );
    }
}
