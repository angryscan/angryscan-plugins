//! Configuration, validation, URI formatting/parsing, and error sanitization for PostgreSQL.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use ads_connector_common::hierarchy::{validate_json_object_key, validate_selected_roots};
use ads_connector_common::tls::TlsConfig;
use ads_connector_common::uri::{format_table_uri, parse_table_uri, sanitize_connection_string};
use ads_plugin_sdk::{SdkError, SdkResult};
use serde::{Deserialize, Serialize};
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

/// Unique identifier for a PostgreSQL/Redshift schema node in Connector ABI v1.5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgSchemaKey {
    /// Schema name.
    pub schema: String,
}

impl PgSchemaKey {
    /// Encodes the schema key into a canonical opaque JSON string (`{"schema":"<name>"}`).
    pub fn to_opaque_key(&self) -> SdkResult<String> {
        if self.schema.is_empty() {
            return Err(SdkError::invalid_argument(
                "schema key must have a non-empty schema",
            ));
        }
        serde_json::to_string(self).map_err(|err| {
            SdkError::invalid_argument(format!("failed to encode schema key: {err}"))
        })
    }
}

/// Unique identifier for a discovered PostgreSQL/Redshift table or view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
        let map = validate_json_object_key(raw, "opaque_key")?;
        if map.values().any(serde_json::Value::is_null) {
            return Err(SdkError::invalid_argument(
                "opaque_key must not contain null values",
            ));
        }
        let key: Self = serde_json::from_value(serde_json::Value::Object(map)).map_err(|err| {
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

/// Returns `true` if `schema` is a built-in PostgreSQL system schema.
#[must_use]
pub fn is_pg_system_schema(schema: &str) -> bool {
    let lower = schema.to_ascii_lowercase();
    lower == "pg_catalog" || lower == "information_schema" || lower.starts_with("pg_toast")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPgHierarchyKey {
    #[serde(default)]
    database: Option<String>,
    schema: String,
    #[serde(default)]
    table: Option<String>,
}

/// Subsumed and deduplicated `selected_roots` filter for PostgreSQL/Redshift discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgRootSelection {
    /// Whole schemas selected for discovery.
    pub schemas: BTreeSet<String>,
    /// Specific `(schema, table)` pairs not already subsumed by `schemas`.
    pub tables: BTreeSet<(String, String)>,
}

impl PgRootSelection {
    /// Returns the sorted list of distinct schemas needed from the system catalog.
    #[must_use]
    pub fn target_schemas(&self) -> Vec<String> {
        let mut all = self.schemas.clone();
        for (schema, _) in &self.tables {
            all.insert(schema.clone());
        }
        all.into_iter().collect()
    }

    /// Returns `true` if `(schema, table)` is included in the selected roots.
    #[must_use]
    pub fn matches(&self, schema: &str, table: &str) -> bool {
        self.schemas.contains(schema)
            || self.tables.contains(&(schema.to_owned(), table.to_owned()))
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
        format_table_uri(
            uri_scheme,
            &self.host,
            Some(self.port),
            &[&self.database, schema, table],
        )
    }

    /// Parses a `postgres://`, `postgresql://`, or `redshift://` table URI into a [`PgTableKey`].
    pub fn parse_table_uri(&self, uri: &str) -> SdkResult<PgTableKey> {
        let [_, schema, table] = parse_table_uri(
            uri,
            "postgres",
            &["postgres", "postgresql", "redshift"],
            "/<database>/<schema>/<table>",
            Some(&self.database),
        )?;
        self.validate_schema_allowed(&schema, "uri")?;
        Ok(PgTableKey { schema, table })
    }

    /// Validates that `schema` is non-empty, non-system, and allowed by `self.schemas`.
    pub fn validate_schema_allowed(&self, schema: &str, field_name: &str) -> SdkResult<()> {
        if schema.is_empty() {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} schema must not be empty"
            )));
        }
        if is_pg_system_schema(schema) {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} must not reference system schema '{schema}'"
            )));
        }
        if !self.schemas.is_empty() && !self.schemas.iter().any(|s| s == schema) {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} schema '{schema}' is outside configured schemas"
            )));
        }
        Ok(())
    }

    fn parse_hierarchy_key(
        &self,
        raw: &str,
        field_name: &str,
    ) -> SdkResult<(String, Option<String>)> {
        let map = validate_json_object_key(raw, field_name)?;
        if map.values().any(serde_json::Value::is_null) {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} must not contain null values"
            )));
        }
        let parsed: RawPgHierarchyKey = serde_json::from_value(serde_json::Value::Object(map))
            .map_err(|err| {
                SdkError::invalid_argument(format!("invalid postgres {field_name}: {err}"))
            })?;
        if let Some(ref db) = parsed.database
            && db != &self.database
        {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} database '{db}' does not match configured database '{}'",
                self.database
            )));
        }
        self.validate_schema_allowed(&parsed.schema, field_name)?;
        if let Some(ref table) = parsed.table
            && table.is_empty()
        {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} table must not be empty"
            )));
        }
        Ok((parsed.schema, parsed.table))
    }

    /// Parses and validates a `list_children` `parent_key` (`None` = root schemas, `Some` = schema key).
    pub fn parse_parent_key(&self, parent_key: Option<&str>) -> SdkResult<Option<String>> {
        let Some(pk) = parent_key else {
            return Ok(None);
        };
        let (schema, table) = self.parse_hierarchy_key(pk, "parent_key")?;
        if table.is_some() {
            return Err(SdkError::invalid_argument(
                "postgres parent_key must reference a schema, not a table",
            ));
        }
        Ok(Some(schema))
    }

    /// Validates, deduplicates, and subsumes `selected_roots` for `discover_v2`.
    pub fn parse_selected_roots(&self, roots: &[String]) -> SdkResult<PgRootSelection> {
        let _ = validate_selected_roots(roots)?;
        let mut schemas = BTreeSet::new();
        let mut tables = BTreeSet::new();
        for root in roots {
            let (schema, table) = self.parse_hierarchy_key(root, "selected_roots")?;
            match table {
                Some(t) => {
                    tables.insert((schema, t));
                }
                None => {
                    schemas.insert(schema);
                }
            }
        }
        tables.retain(|(schema, _)| !schemas.contains(schema));
        Ok(PgRootSelection { schemas, tables })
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

        // System schemas and schemas outside configured `schemas` allow-list are rejected.
        for sys in ["pg_catalog", "information_schema", "pg_toast_123"] {
            assert_eq!(
                cfg.parse_table_uri(&format!("postgres://db.example.com:5432/app/{sys}/t"))
                    .expect_err("system schema URI must be rejected")
                    .status(),
                ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
            );
        }
        let scoped_cfg = PgConfig::from_json(
            br#"{"host":"db.example.com","port":5432,"database":"app","username":"ro","schemas":["hr"]}"#,
        )
        .expect("scoped cfg");
        assert!(
            scoped_cfg
                .parse_table_uri("postgres://db.example.com:5432/app/hr/employees")
                .is_ok()
        );
        assert_eq!(
            scoped_cfg
                .parse_table_uri("postgres://db.example.com:5432/app/finance/payroll")
                .expect_err("schema outside allow-list must be rejected")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );
    }
}
