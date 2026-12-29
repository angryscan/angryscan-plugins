//! Configuration, validation, URI formatting/parsing, and secret redaction for `MongoDB`.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use ads_connector_common::hierarchy::{validate_json_object_key, validate_selected_roots};
use ads_connector_common::uri::{
    format_table_uri, parse_table_uri, percent_decode_segment, sanitize_connection_string,
};
use ads_plugin_sdk::{SdkError, SdkResult};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Default row/document batch size.
pub const DEFAULT_BATCH_SIZE: usize = 500;
/// Maximum permitted batch size.
pub const MAX_BATCH_SIZE: usize = 10_000;
/// Default connection timeout in seconds.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Default query timeout in seconds.
pub const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 60;
/// Built-in `MongoDB` system databases excluded from browsing, discovery, and reads.
pub const SYSTEM_DATABASES: &[&str] = &["admin", "local", "config"];

/// Returns `true` if `database` is a forbidden `MongoDB` system database.
#[must_use]
pub fn is_system_database(database: &str) -> bool {
    SYSTEM_DATABASES.contains(&database)
}

/// Returns `true` if `collection` is a forbidden `MongoDB` system collection (`system.*`).
#[must_use]
pub fn is_system_collection(collection: &str) -> bool {
    collection.starts_with("system.")
}

/// Unique identifier for a `MongoDB` database node in Connector ABI v1.5 `list_children`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MongoDatabaseKey {
    /// Database name.
    pub database: String,
}

impl MongoDatabaseKey {
    /// Encodes the database key into a canonical opaque JSON string.
    pub fn to_opaque_key(&self) -> SdkResult<String> {
        serde_json::to_string(self).map_err(|err| {
            SdkError::invalid_argument(format!("failed to encode database key: {err}"))
        })
    }

    /// Decodes and strictly validates an opaque JSON key into a [`MongoDatabaseKey`].
    pub fn from_opaque_key(raw: &str, field_name: &str) -> SdkResult<Self> {
        let map = validate_json_object_key(raw, field_name)?;
        if map.values().any(serde_json::Value::is_null) {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} must not contain null values"
            )));
        }
        let key: Self = serde_json::from_value(serde_json::Value::Object(map)).map_err(|err| {
            SdkError::invalid_argument(format!("invalid mongodb database key: {err}"))
        })?;
        if key.database.is_empty() {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} database must not be empty"
            )));
        }
        Ok(key)
    }
}

/// Unique identifier for a discovered `MongoDB` collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
        let map = validate_json_object_key(raw, "opaque_key")?;
        if map.values().any(serde_json::Value::is_null) {
            return Err(SdkError::invalid_argument(
                "opaque_key must not contain null values",
            ));
        }
        let key: Self = serde_json::from_value(serde_json::Value::Object(map)).map_err(|err| {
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
struct RawMongoSelectedRoot {
    database: String,
    #[serde(default)]
    collection: Option<String>,
}

/// Subsumed and deduplicated `selected_roots` filter for `MongoDB` discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MongoRootSelection {
    /// Whole databases selected (`{"database":"<db>"}`).
    pub databases: BTreeSet<String>,
    /// Specific `(database, collection)` pairs selected, excluding collections subsumed by `databases`.
    pub collections: BTreeSet<(String, String)>,
}

impl MongoRootSelection {
    /// Returns the deduplicated, sorted list of databases required for branch pruning.
    #[must_use]
    pub fn target_databases(&self) -> Vec<String> {
        let mut dbs = self.databases.clone();
        for (db, _) in &self.collections {
            dbs.insert(db.clone());
        }
        dbs.into_iter().collect()
    }

    /// Returns `true` if `(database, collection)` is included in this selection.
    #[must_use]
    pub fn matches(&self, database: &str, collection: &str) -> bool {
        self.databases.contains(database)
            || self
                .collections
                .contains(&(database.to_owned(), collection.to_owned()))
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
        format_table_uri(
            &self.uri_scheme,
            &self.sanitized_authority,
            None,
            &[database, collection],
        )
    }

    /// Parses a `mongodb://` or `mongodb+srv://` collection URI into a [`MongoCollectionKey`].
    pub fn parse_collection_uri(&self, uri: &str) -> SdkResult<MongoCollectionKey> {
        let [database, collection] = parse_table_uri(
            uri,
            "mongodb",
            &["mongodb", "mongodb+srv"],
            "/<database>/<collection>",
            None,
        )?;
        self.validate_collection_access(&database, &collection, "uri")?;
        Ok(MongoCollectionKey {
            database,
            collection,
        })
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

    /// Validates that `(database, collection)` is non-system and within configured boundaries.
    pub fn validate_collection_access(
        &self,
        database: &str,
        collection: &str,
        field_name: &str,
    ) -> SdkResult<()> {
        self.validate_database_access(database, field_name)?;
        if collection.is_empty() {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} collection must not be empty"
            )));
        }
        if is_system_collection(collection) {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} cannot access system collection '{collection}'"
            )));
        }
        Ok(())
    }

    /// Validates a `list_children` `parent_key` (`None` or `{"database":"<db>"}`).
    pub fn parse_parent_key(&self, parent_key: Option<&str>) -> SdkResult<Option<String>> {
        let Some(pk) = parent_key else {
            return Ok(None);
        };
        let key = MongoDatabaseKey::from_opaque_key(pk, "parent_key")?;
        self.validate_database_access(&key.database, "parent_key")?;
        Ok(Some(key.database))
    }

    /// Validates, deduplicates, and subsumes `selected_roots` for `discover_v2`.
    pub fn parse_selected_roots(&self, roots: &[String]) -> SdkResult<MongoRootSelection> {
        let _ = validate_selected_roots(roots)?;
        let mut databases = BTreeSet::new();
        let mut raw_collections = BTreeSet::new();
        for root in roots {
            let map = validate_json_object_key(root, "selected_roots")?;
            if map.values().any(serde_json::Value::is_null) {
                return Err(SdkError::invalid_argument(
                    "selected_roots must not contain null values",
                ));
            }
            let parsed: RawMongoSelectedRoot =
                serde_json::from_value(serde_json::Value::Object(map)).map_err(|err| {
                    SdkError::invalid_argument(format!(
                        "invalid mongodb selected_roots entry: {err}"
                    ))
                })?;
            match parsed.collection {
                None => {
                    self.validate_database_access(&parsed.database, "selected_roots")?;
                    databases.insert(parsed.database);
                }
                Some(collection) => {
                    self.validate_collection_access(
                        &parsed.database,
                        &collection,
                        "selected_roots",
                    )?;
                    raw_collections.insert((parsed.database, collection));
                }
            }
        }
        let collections = raw_collections
            .into_iter()
            .filter(|(db, _)| !databases.contains(db))
            .collect();
        Ok(MongoRootSelection {
            databases,
            collections,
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

        // System databases, system.* collections, and databases outside allow-list are rejected.
        for sys_db in ["admin", "local", "config"] {
            assert_eq!(
                cfg.parse_collection_uri(&format!("mongodb://mongo.example.com/{sys_db}/users"))
                    .expect_err("system database URI must be rejected")
                    .status(),
                ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
            );
        }
        assert_eq!(
            cfg.parse_collection_uri("mongodb://mongo.example.com/app/system.users")
                .expect_err("system collection URI must be rejected")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );
        let scoped_cfg = MongoConfig::from_json(
            br#"{"connection_uri":"mongodb://mongo.example.com:27017/","databases":["app"]}"#,
        )
        .expect("scoped cfg");
        assert!(
            scoped_cfg
                .parse_collection_uri("mongodb://mongo.example.com:27017/app/customers")
                .is_ok()
        );
        assert_eq!(
            scoped_cfg
                .parse_collection_uri("mongodb://mongo.example.com:27017/other_db/customers")
                .expect_err("database outside allow-list must be rejected")
                .status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );
    }
}
