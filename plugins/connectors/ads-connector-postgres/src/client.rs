//! Async `tokio-postgres` + `tokio-postgres-rustls` (`ring`) read-only database client.

use std::sync::Arc;

use ads_connector_common::row_locator::TypedKeyValue;
use ads_connector_common::tls::build_rustls_client_config;
use ads_plugin_sdk::{SdkError, SdkResult};
use futures_util::TryStreamExt as _;
use tokio::sync::mpsc;
use tokio_postgres::config::SslMode;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, NoTls, Row};
use tokio_postgres_rustls::MakeRustlsConnect;
use tokio_util::sync::CancellationToken;

use crate::config::{PgConfig, PgDialectConfig, PgTableKey, TlsMode};
use crate::sql_gen::{
    PgKeyKind, ResolvedDialect, TableKind, build_ctid_batch_query, build_pk_batch_query,
    build_reveal_query, build_streaming_query, detect_dialect,
};

/// Discovered table metadata from `information_schema.tables`.
#[derive(Debug, Clone)]
pub struct DiscoveredTable {
    /// Schema name.
    pub schema: String,
    /// Table or view name.
    pub table: String,
    /// Table kind.
    pub kind: TableKind,
    /// Estimated byte size (`0` when unknown).
    pub estimated_bytes: u64,
}

/// Column definition for an opened table.
#[derive(Debug, Clone)]
pub struct ColumnMeta {
    /// Column name.
    pub name: String,
    /// Key kind for PK parameter binding.
    pub key_kind: PgKeyKind,
}

/// Metadata for an opened table.
#[derive(Debug, Clone)]
pub struct TableMetadata {
    /// Effective server dialect.
    pub dialect: ResolvedDialect,
    /// Table kind.
    pub kind: TableKind,
    /// Ordered columns.
    pub columns: Vec<ColumnMeta>,
    /// Primary key column names in ordinal order (empty if no PK).
    pub pk_columns: Vec<String>,
    /// Indices of PK columns inside `columns`.
    pub pk_column_indices: Vec<usize>,
}

/// Maps a PostgreSQL SQLSTATE code and sanitized message into an [`SdkError`].
#[must_use]
pub fn map_pg_sqlstate(sqlstate: &str, msg: String) -> SdkError {
    match sqlstate {
        "28000" | "28P01" => SdkError::auth_failed(msg),
        "42501" => SdkError::permission_denied(msg),
        "42P01" | "42703" => SdkError::not_found(msg),
        "57014" => SdkError::cancelled(msg),
        _ => SdkError::io(msg),
    }
}

/// Maps a `tokio_postgres::Error` to an `SdkError` with secret redaction.
#[must_use]
pub fn map_pg_error(cfg: &PgConfig, context: &str, err: &tokio_postgres::Error) -> SdkError {
    let raw_msg = format!("{context}: {err}");
    let msg = cfg.sanitize_error(&raw_msg);
    if let Some(code) = err.code() {
        return map_pg_sqlstate(code.code(), msg);
    }
    SdkError::io(msg)
}

/// Establishes a read-only PostgreSQL/Redshift connection using `rustls` + `ring`.
///
/// Only queries `SELECT version()` when `require_version` is `true` or `cfg.dialect == Auto`.
pub async fn connect_read_only(
    cfg: &PgConfig,
    require_version: bool,
) -> SdkResult<(Client, ResolvedDialect, Option<String>)> {
    let mut pg_cfg = tokio_postgres::Config::new();
    pg_cfg
        .host(&cfg.host)
        .port(cfg.port)
        .dbname(&cfg.database)
        .user(&cfg.username)
        .connect_timeout(cfg.connect_timeout);

    if !cfg.password.is_empty() {
        pg_cfg.password(cfg.password.as_str());
    }

    let client = match cfg.tls_mode {
        TlsMode::Disable => {
            pg_cfg.ssl_mode(SslMode::Disable);
            let (client, connection) =
                tokio::time::timeout(cfg.connect_timeout, pg_cfg.connect(NoTls))
                    .await
                    .map_err(|_| SdkError::io("postgres connection timed out"))?
                    .map_err(|err| map_pg_error(cfg, "postgres connect failed", &err))?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client
        }
        TlsMode::Prefer | TlsMode::Require => {
            pg_cfg.ssl_mode(match cfg.tls_mode {
                TlsMode::Require => SslMode::Require,
                _ => SslMode::Prefer,
            });
            let rustls_cfg = build_rustls_client_config(&cfg.tls_config())?;
            let connector = MakeRustlsConnect::new(Arc::unwrap_or_clone(rustls_cfg));
            let (client, connection) =
                tokio::time::timeout(cfg.connect_timeout, pg_cfg.connect(connector))
                    .await
                    .map_err(|_| SdkError::io("postgres TLS connection timed out"))?
                    .map_err(|err| map_pg_error(cfg, "postgres TLS connect failed", &err))?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client
        }
    };

    // Enforce session-level read-only default.
    tokio::time::timeout(
        cfg.query_timeout,
        client.batch_execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"),
    )
    .await
    .map_err(|_| SdkError::io("SET TRANSACTION READ ONLY timed out"))?
    .map_err(|err| map_pg_error(cfg, "failed to enforce read-only session", &err))?;

    let (dialect, version) = if require_version || cfg.dialect == PgDialectConfig::Auto {
        let version_row =
            tokio::time::timeout(cfg.query_timeout, client.query_one("SELECT version()", &[]))
                .await
                .map_err(|_| SdkError::io("SELECT version() timed out"))?
                .map_err(|err| map_pg_error(cfg, "failed to query server version", &err))?;

        let version: String = version_row
            .try_get(0)
            .map_err(|err| map_pg_error(cfg, "failed to read version string", &err))?;
        let dialect = detect_dialect(cfg.dialect, &version);
        (dialect, Some(version))
    } else {
        (detect_dialect(cfg.dialect, ""), None)
    };

    Ok((client, dialect, version))
}

/// Maximum number of scalar schema parameters pushed down into Redshift `IN ($1, ...)`.
pub const MAX_REDSHIFT_SCHEMA_PUSHDOWN_PARAMS: usize = 2000;

/// System catalog query listing all non-system schemas containing tables/views (no `COUNT(*)`).
pub const PG_LIST_SCHEMAS_ALL_SQL: &str = "SELECT DISTINCT table_schema \
     FROM information_schema.tables \
     WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
       AND table_schema NOT LIKE 'pg_toast%' \
     ORDER BY table_schema";

/// System catalog query listing non-system schemas filtered by `$1::text[]` on PostgreSQL (no `COUNT(*)`).
pub const PG_LIST_SCHEMAS_FILTERED_SQL: &str = "SELECT DISTINCT table_schema \
     FROM information_schema.tables \
     WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
       AND table_schema NOT LIKE 'pg_toast%' \
       AND table_schema::text = ANY($1::text[]) \
     ORDER BY table_schema";

fn pg_numbered_placeholders(count: usize) -> String {
    (1..=count)
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Builds the parameterized system catalog query for listing schemas on PostgreSQL or Redshift.
#[must_use]
pub fn pg_list_schemas_sql(dialect: ResolvedDialect, schema_count: usize) -> String {
    if schema_count == 0 {
        return PG_LIST_SCHEMAS_ALL_SQL.to_owned();
    }
    match dialect {
        ResolvedDialect::Postgres => PG_LIST_SCHEMAS_FILTERED_SQL.to_owned(),
        ResolvedDialect::Redshift => {
            if schema_count > MAX_REDSHIFT_SCHEMA_PUSHDOWN_PARAMS {
                return PG_LIST_SCHEMAS_ALL_SQL.to_owned();
            }
            let placeholders = pg_numbered_placeholders(schema_count);
            format!(
                "SELECT DISTINCT table_schema \
                 FROM information_schema.tables \
                 WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
                   AND table_schema NOT LIKE 'pg_toast%' \
                   AND table_schema IN ({placeholders}) \
                 ORDER BY table_schema"
            )
        }
    }
}

/// Builds the parameterized system catalog query for discovering tables/views on PostgreSQL or Redshift.
#[must_use]
pub fn pg_discover_tables_sql(dialect: ResolvedDialect, schema_count: usize) -> String {
    match dialect {
        ResolvedDialect::Postgres if schema_count == 0 => String::from(
            "SELECT t.table_schema, t.table_name, t.table_type, \
                    COALESCE(pg_catalog.pg_total_relation_size(c.oid), 0)::bigint AS est_bytes, \
                    c.relkind::text AS relkind \
             FROM information_schema.tables t \
             LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = t.table_schema \
             LEFT JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = t.table_name \
             WHERE t.table_schema NOT IN ('pg_catalog', 'information_schema') \
               AND t.table_schema NOT LIKE 'pg_toast%' \
             ORDER BY t.table_schema, t.table_name",
        ),
        ResolvedDialect::Postgres => String::from(
            "SELECT t.table_schema, t.table_name, t.table_type, \
                    COALESCE(pg_catalog.pg_total_relation_size(c.oid), 0)::bigint AS est_bytes, \
                    c.relkind::text AS relkind \
             FROM information_schema.tables t \
             LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = t.table_schema \
             LEFT JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = t.table_name \
             WHERE t.table_schema NOT IN ('pg_catalog', 'information_schema') \
               AND t.table_schema NOT LIKE 'pg_toast%' \
               AND t.table_schema::text = ANY($1::text[]) \
             ORDER BY t.table_schema, t.table_name",
        ),
        ResolvedDialect::Redshift
            if schema_count == 0 || schema_count > MAX_REDSHIFT_SCHEMA_PUSHDOWN_PARAMS =>
        {
            String::from(
                "SELECT table_schema, table_name, table_type, 0::bigint AS est_bytes, NULL::text AS relkind \
                 FROM information_schema.tables \
                 WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
                 ORDER BY table_schema, table_name",
            )
        }
        ResolvedDialect::Redshift => {
            let placeholders = pg_numbered_placeholders(schema_count);
            format!(
                "SELECT table_schema, table_name, table_type, 0::bigint AS est_bytes, NULL::text AS relkind \
                 FROM information_schema.tables \
                 WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
                   AND table_schema IN ({placeholders}) \
                 ORDER BY table_schema, table_name"
            )
        }
    }
}

/// Returns the parameterized system catalog query for listing tables in a single schema (`$1`).
#[must_use]
pub const fn pg_list_tables_in_schema_sql(dialect: ResolvedDialect) -> &'static str {
    match dialect {
        ResolvedDialect::Postgres => {
            "SELECT t.table_schema, t.table_name, t.table_type, \
                    COALESCE(pg_catalog.pg_total_relation_size(c.oid), 0)::bigint AS est_bytes, \
                    c.relkind::text AS relkind \
             FROM information_schema.tables t \
             LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = t.table_schema \
             LEFT JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = t.table_name \
             WHERE t.table_schema = $1 \
             ORDER BY t.table_name"
        }
        ResolvedDialect::Redshift => {
            "SELECT table_schema, table_name, table_type, 0::bigint AS est_bytes, NULL::text AS relkind \
             FROM information_schema.tables \
             WHERE table_schema = $1 \
             ORDER BY table_name"
        }
    }
}

fn parse_discovered_table_rows(cfg: &PgConfig, rows: Vec<Row>) -> SdkResult<Vec<DiscoveredTable>> {
    let mut tables = Vec::with_capacity(rows.len());
    for row in rows {
        let schema: String = row
            .try_get(0)
            .map_err(|err| map_pg_error(cfg, "read table_schema", &err))?;
        let table: String = row
            .try_get(1)
            .map_err(|err| map_pg_error(cfg, "read table_name", &err))?;
        let table_type: String = row
            .try_get(2)
            .map_err(|err| map_pg_error(cfg, "read table_type", &err))?;
        let est_bytes: i64 = row.try_get(3).unwrap_or(0);
        let relkind: Option<String> = row.try_get(4).unwrap_or(None);

        let kind = resolve_discovered_table_kind(&table_type, relkind.as_deref());

        tables.push(DiscoveredTable {
            schema,
            table,
            kind,
            estimated_bytes: u64::try_from(est_bytes).unwrap_or(0),
        });
    }
    Ok(tables)
}

/// Lists non-system schemas containing tables/views (pushing down `cfg.schemas` when non-empty).
pub async fn list_schemas(cfg: &PgConfig) -> SdkResult<Vec<String>> {
    let (client, dialect, _version) = connect_read_only(cfg, false).await?;

    let rows = if cfg.schemas.is_empty() {
        tokio::time::timeout(
            cfg.query_timeout,
            client.query(PG_LIST_SCHEMAS_ALL_SQL, &[]),
        )
        .await
        .map_err(|_| SdkError::io("schema listing timed out"))?
        .map_err(|err| map_pg_error(cfg, "schema listing query failed", &err))?
    } else {
        let sql = pg_list_schemas_sql(dialect, cfg.schemas.len());
        match dialect {
            ResolvedDialect::Postgres => {
                let schemas: &[String] = &cfg.schemas;
                tokio::time::timeout(cfg.query_timeout, client.query(&sql, &[&schemas]))
                    .await
                    .map_err(|_| SdkError::io("schema listing timed out"))?
                    .map_err(|err| map_pg_error(cfg, "schema listing query failed", &err))?
            }
            ResolvedDialect::Redshift
                if cfg.schemas.len() <= MAX_REDSHIFT_SCHEMA_PUSHDOWN_PARAMS =>
            {
                let param_refs: Vec<&(dyn ToSql + Sync)> = cfg
                    .schemas
                    .iter()
                    .map(|s| s as &(dyn ToSql + Sync))
                    .collect();
                tokio::time::timeout(cfg.query_timeout, client.query(&sql, &param_refs))
                    .await
                    .map_err(|_| SdkError::io("schema listing timed out"))?
                    .map_err(|err| map_pg_error(cfg, "schema listing query failed", &err))?
            }
            ResolvedDialect::Redshift => {
                tokio::time::timeout(cfg.query_timeout, client.query(&sql, &[]))
                    .await
                    .map_err(|_| SdkError::io("schema listing timed out"))?
                    .map_err(|err| map_pg_error(cfg, "schema listing query failed", &err))?
            }
        }
    };

    let mut schemas = Vec::with_capacity(rows.len());
    for row in rows {
        let schema: String = row
            .try_get(0)
            .map_err(|err| map_pg_error(cfg, "read table_schema", &err))?;
        schemas.push(schema);
    }
    Ok(schemas)
}

/// Lists tables and views in a single schema using parameterized `WHERE table_schema = $1`.
pub async fn list_tables_in_schema(
    cfg: &PgConfig,
    schema: &str,
) -> SdkResult<Vec<DiscoveredTable>> {
    let (client, dialect, _version) = connect_read_only(cfg, false).await?;
    let sql = pg_list_tables_in_schema_sql(dialect);
    let rows = tokio::time::timeout(cfg.query_timeout, client.query(sql, &[&schema]))
        .await
        .map_err(|_| SdkError::io("schema table listing timed out"))?
        .map_err(|err| map_pg_error(cfg, "schema table listing query failed", &err))?;
    parse_discovered_table_rows(cfg, rows)
}

/// Discovers user tables and views, optionally restricted to `schemas`
/// (`ANY($1::text[])` on PostgreSQL, scalar `IN ($1, ...)` on Redshift).
pub async fn discover_tables_in_schemas(
    cfg: &PgConfig,
    schemas: Option<&[String]>,
) -> SdkResult<Vec<DiscoveredTable>> {
    let (client, dialect, _version) = connect_read_only(cfg, false).await?;

    let rows = match schemas {
        Some(schema_list) if !schema_list.is_empty() => {
            let sql = pg_discover_tables_sql(dialect, schema_list.len());
            match dialect {
                ResolvedDialect::Postgres => {
                    tokio::time::timeout(cfg.query_timeout, client.query(&sql, &[&schema_list]))
                        .await
                        .map_err(|_| SdkError::io("table discovery timed out"))?
                        .map_err(|err| map_pg_error(cfg, "table discovery query failed", &err))?
                }
                ResolvedDialect::Redshift
                    if schema_list.len() <= MAX_REDSHIFT_SCHEMA_PUSHDOWN_PARAMS =>
                {
                    let param_refs: Vec<&(dyn ToSql + Sync)> = schema_list
                        .iter()
                        .map(|s| s as &(dyn ToSql + Sync))
                        .collect();
                    tokio::time::timeout(cfg.query_timeout, client.query(&sql, &param_refs))
                        .await
                        .map_err(|_| SdkError::io("table discovery timed out"))?
                        .map_err(|err| map_pg_error(cfg, "table discovery query failed", &err))?
                }
                ResolvedDialect::Redshift => {
                    tokio::time::timeout(cfg.query_timeout, client.query(&sql, &[]))
                        .await
                        .map_err(|_| SdkError::io("table discovery timed out"))?
                        .map_err(|err| map_pg_error(cfg, "table discovery query failed", &err))?
                }
            }
        }
        _ => {
            let sql = pg_discover_tables_sql(dialect, 0);
            tokio::time::timeout(cfg.query_timeout, client.query(&sql, &[]))
                .await
                .map_err(|_| SdkError::io("table discovery timed out"))?
                .map_err(|err| map_pg_error(cfg, "table discovery query failed", &err))?
        }
    };

    parse_discovered_table_rows(cfg, rows)
}

/// Discovers user tables and views in the configured database.
pub async fn discover_tables(cfg: &PgConfig) -> SdkResult<Vec<DiscoveredTable>> {
    discover_tables_in_schemas(cfg, None).await
}

/// Resolves [`TableKind`] for a discovered row, preferring `pg_class.relkind` when present.
#[must_use]
pub fn resolve_discovered_table_kind(table_type: &str, relkind: Option<&str>) -> TableKind {
    relkind.map_or_else(
        || TableKind::from_info_schema_type(table_type),
        TableKind::from_pg_relkind,
    )
}

async fn query_table_kind(
    client: &Client,
    cfg: &PgConfig,
    dialect: ResolvedDialect,
    schema: &str,
    table: &str,
) -> SdkResult<TableKind> {
    if dialect == ResolvedDialect::Postgres {
        let relkind_row = tokio::time::timeout(
            cfg.query_timeout,
            client.query_opt(
                "SELECT c.relkind::text \
                 FROM pg_catalog.pg_class c \
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = $1 AND c.relname = $2",
                &[&schema, &table],
            ),
        )
        .await
        .map_err(|_| SdkError::io("pg_class relkind query timed out"))?
        .map_err(|err| map_pg_error(cfg, "pg_class relkind query failed", &err))?;

        let Some(relkind_row) = relkind_row else {
            return Err(SdkError::not_found(format!(
                "table '{schema}.{table}' not found"
            )));
        };
        let relkind: String = relkind_row
            .try_get(0)
            .map_err(|err| map_pg_error(cfg, "read relkind", &err))?;
        return Ok(TableKind::from_pg_relkind(&relkind));
    }

    let type_row = tokio::time::timeout(
        cfg.query_timeout,
        client.query_opt(
            "SELECT table_type FROM information_schema.tables \
             WHERE table_schema = $1 AND table_name = $2",
            &[&schema, &table],
        ),
    )
    .await
    .map_err(|_| SdkError::io("table metadata query timed out"))?
    .map_err(|err| map_pg_error(cfg, "table metadata query failed", &err))?;

    let Some(type_row) = type_row else {
        return Err(SdkError::not_found(format!(
            "table '{schema}.{table}' not found"
        )));
    };
    let table_type: String = type_row
        .try_get(0)
        .map_err(|err| map_pg_error(cfg, "read table_type", &err))?;
    Ok(TableKind::from_info_schema_type(&table_type))
}

/// Inspects columns, table kind, and primary key columns for a single table.
pub async fn inspect_table(
    client: &Client,
    cfg: &PgConfig,
    dialect: ResolvedDialect,
    schema: &str,
    table: &str,
) -> SdkResult<TableMetadata> {
    let kind = query_table_kind(client, cfg, dialect, schema, table).await?;

    let col_rows = tokio::time::timeout(
        cfg.query_timeout,
        client.query(
            "SELECT column_name, udt_name FROM information_schema.columns \
             WHERE table_schema = $1 AND table_name = $2 \
             ORDER BY ordinal_position",
            &[&schema, &table],
        ),
    )
    .await
    .map_err(|_| SdkError::io("column metadata query timed out"))?
    .map_err(|err| map_pg_error(cfg, "column metadata query failed", &err))?;

    if col_rows.is_empty() {
        return Err(SdkError::not_found(format!(
            "table '{schema}.{table}' has no readable columns"
        )));
    }

    let mut columns = Vec::with_capacity(col_rows.len());
    for row in col_rows {
        let name: String = row
            .try_get(0)
            .map_err(|err| map_pg_error(cfg, "read column_name", &err))?;
        let udt_name: String = row.try_get(1).unwrap_or_default();
        columns.push(ColumnMeta {
            name,
            key_kind: PgKeyKind::from_pg_type(&udt_name),
        });
    }

    let pk_rows = tokio::time::timeout(
        cfg.query_timeout,
        client.query(
            "SELECT kcu.column_name \
             FROM information_schema.table_constraints tc \
             JOIN information_schema.key_column_usage kcu \
               ON tc.constraint_name = kcu.constraint_name \
              AND tc.table_schema = kcu.table_schema \
              AND tc.table_name = kcu.table_name \
             WHERE tc.constraint_type = 'PRIMARY KEY' \
               AND tc.table_schema = $1 \
               AND tc.table_name = $2 \
             ORDER BY kcu.ordinal_position",
            &[&schema, &table],
        ),
    )
    .await
    .map_err(|_| SdkError::io("primary key metadata query timed out"))?
    .map_err(|err| map_pg_error(cfg, "primary key metadata query failed", &err))?;

    let mut pk_columns = Vec::with_capacity(pk_rows.len());
    let mut pk_column_indices = Vec::with_capacity(pk_rows.len());
    for row in pk_rows {
        let pk_name: String = row
            .try_get(0)
            .map_err(|err| map_pg_error(cfg, "read pk column_name", &err))?;
        if let Some(idx) = columns.iter().position(|c| c.name == pk_name) {
            pk_columns.push(pk_name);
            pk_column_indices.push(idx);
        }
    }

    Ok(TableMetadata {
        dialect,
        kind,
        columns,
        pk_columns,
        pk_column_indices,
    })
}

/// Owned boxed SQL parameter for dynamic `tokio-postgres` binding.
enum OwnedPgParam {
    Int(i64),
    Text(String),
    Bytes(Vec<u8>),
}

impl OwnedPgParam {
    fn from_key_value(value: &TypedKeyValue) -> Self {
        match value {
            TypedKeyValue::Int(v) => Self::Int(*v),
            TypedKeyValue::Uint(v) => Self::Text(v.to_string()),
            TypedKeyValue::String(s)
            | TypedKeyValue::Uuid(s)
            | TypedKeyValue::Ctid(s)
            | TypedKeyValue::ExtendedJson(s) => Self::Text(s.clone()),
            TypedKeyValue::Bytes(b) => Self::Bytes(b.clone()),
        }
    }

    fn as_to_sql(&self) -> &(dyn ToSql + Sync) {
        match self {
            Self::Int(v) => v,
            Self::Text(s) => s,
            Self::Bytes(b) => b,
        }
    }
}

/// Executes a primary-key keyset batch query inside a `READ ONLY` transaction.
pub async fn fetch_pk_batch(
    client: &mut Client,
    cfg: &PgConfig,
    table_key: &PgTableKey,
    columns: &[String],
    pk_columns: &[String],
    cursor_values: Option<&[TypedKeyValue]>,
    limit: u64,
) -> SdkResult<Vec<Vec<Option<String>>>> {
    let sql = build_pk_batch_query(
        &table_key.schema,
        &table_key.table,
        columns,
        pk_columns,
        cursor_values,
    )?;
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

    let mut owned_params = Vec::with_capacity(cursor_values.map_or(1, |v| v.len() + 1));
    if let Some(vals) = cursor_values {
        for val in vals {
            owned_params.push(OwnedPgParam::from_key_value(val));
        }
    }
    owned_params.push(OwnedPgParam::Int(limit_i64));
    let param_refs: Vec<&(dyn ToSql + Sync)> =
        owned_params.iter().map(OwnedPgParam::as_to_sql).collect();

    let rows = execute_read_only_query(client, cfg, &sql, &param_refs).await?;
    extract_text_rows(&rows, columns.len(), cfg)
}

/// Executes a `ctid` keyset batch query inside a `READ ONLY` transaction.
///
/// Returns `(ctid_text, column_values)` for each row.
pub async fn fetch_ctid_batch(
    client: &mut Client,
    cfg: &PgConfig,
    schema: &str,
    table: &str,
    columns: &[String],
    last_ctid: Option<&str>,
    limit: u64,
) -> SdkResult<Vec<(String, Vec<Option<String>>)>> {
    let sql = build_ctid_batch_query(schema, table, columns, last_ctid.is_some())?;
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

    let mut owned_params = Vec::with_capacity(2);
    if let Some(ctid) = last_ctid {
        owned_params.push(OwnedPgParam::Text(ctid.to_owned()));
    }
    owned_params.push(OwnedPgParam::Int(limit_i64));
    let param_refs: Vec<&(dyn ToSql + Sync)> =
        owned_params.iter().map(OwnedPgParam::as_to_sql).collect();

    let rows = execute_read_only_query(client, cfg, &sql, &param_refs).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let ctid: String = row
            .try_get(0)
            .map_err(|err| map_pg_error(cfg, "read ctid", &err))?;
        let mut vals = Vec::with_capacity(columns.len());
        for idx in 0..columns.len() {
            let v: Option<String> = row
                .try_get(idx + 1)
                .map_err(|err| map_pg_error(cfg, "read column value", &err))?;
            vals.push(v);
        }
        out.push((ctid, vals));
    }
    Ok(out)
}

/// Starts a background streaming task for tables without a PK or `ctid` (Redshift / views).
#[allow(clippy::too_many_arguments)]
pub fn spawn_streaming_reader(
    client: Client,
    cfg: PgConfig,
    schema: &str,
    table: &str,
    columns: &[String],
    fast_scan_limit: Option<u64>,
    channel_capacity: usize,
    cancel_token: CancellationToken,
) -> SdkResult<mpsc::Receiver<SdkResult<Vec<Option<String>>>>> {
    let sql = build_streaming_query(schema, table, columns, fast_scan_limit)?;
    let col_count = columns.len();
    let (tx, rx) = mpsc::channel(channel_capacity.max(1));

    tokio::spawn(async move {
        let empty_params: [&(dyn ToSql + Sync); 0] = [];
        let stream_res = tokio::select! {
            biased;
            () = cancel_token.cancelled() => return,
            () = tx.closed() => return,
            res = tokio::time::timeout(cfg.query_timeout, client.query_raw(&sql, empty_params)) => res,
        };

        let mut stream = match stream_res {
            Ok(Ok(s)) => Box::pin(s),
            Ok(Err(err)) => {
                let _ = tx
                    .send(Err(map_pg_error(&cfg, "streaming query failed", &err)))
                    .await;
                return;
            }
            Err(_) => {
                let _ = tx
                    .send(Err(SdkError::io("streaming query timed out")))
                    .await;
                return;
            }
        };

        loop {
            let next = tokio::select! {
                biased;
                () = cancel_token.cancelled() => return,
                () = tx.closed() => return,
                res = tokio::time::timeout(cfg.query_timeout, stream.try_next()) => res,
            };
            match next {
                Ok(Ok(Some(row))) => {
                    let mut vals = Vec::with_capacity(col_count);
                    for idx in 0..col_count {
                        match row.try_get::<_, Option<String>>(idx) {
                            Ok(v) => vals.push(v),
                            Err(err) => {
                                let _ = tx
                                    .send(Err(map_pg_error(
                                        &cfg,
                                        "read streamed column value",
                                        &err,
                                    )))
                                    .await;
                                return;
                            }
                        }
                    }
                    let sent = tokio::select! {
                        biased;
                        () = cancel_token.cancelled() => return,
                        res = tx.send(Ok(vals)) => res,
                    };
                    if sent.is_err() {
                        return;
                    }
                }
                Ok(Ok(None)) => return,
                Ok(Err(err)) => {
                    let _ = tx
                        .send(Err(map_pg_error(&cfg, "stream row failed", &err)))
                        .await;
                    return;
                }
                Err(_) => {
                    let _ = tx
                        .send(Err(SdkError::io("streaming row fetch timed out")))
                        .await;
                    return;
                }
            }
        }
    });

    Ok(rx)
}

/// Fetches a single cell value for `fetch_locator_slice` inside a `READ ONLY` transaction.
pub async fn fetch_reveal_value(
    cfg: &PgConfig,
    schema: Option<&str>,
    table: &str,
    column: &str,
    keys: &[(String, TypedKeyValue)],
) -> SdkResult<Option<String>> {
    let sql = build_reveal_query(schema, table, column, keys)?;
    let (mut client, _dialect, _version) = connect_read_only(cfg, false).await?;

    let owned_params: Vec<OwnedPgParam> = keys
        .iter()
        .map(|(_, val)| OwnedPgParam::from_key_value(val))
        .collect();
    let param_refs: Vec<&(dyn ToSql + Sync)> =
        owned_params.iter().map(OwnedPgParam::as_to_sql).collect();

    let rows = execute_read_only_query(&mut client, cfg, &sql, &param_refs).await?;
    let Some(row) = rows.into_iter().next() else {
        return Err(SdkError::not_found("target row not found for locator"));
    };
    row.try_get::<_, Option<String>>(0)
        .map_err(|err| map_pg_error(cfg, "read reveal cell value", &err))
}

async fn execute_read_only_query(
    client: &mut Client,
    cfg: &PgConfig,
    sql: &str,
    params: &[&(dyn ToSql + Sync)],
) -> SdkResult<Vec<Row>> {
    let tx = tokio::time::timeout(
        cfg.query_timeout,
        client.build_transaction().read_only(true).start(),
    )
    .await
    .map_err(|_| SdkError::io("BEGIN TRANSACTION READ ONLY timed out"))?
    .map_err(|err| map_pg_error(cfg, "BEGIN TRANSACTION READ ONLY failed", &err))?;

    let rows = tokio::time::timeout(cfg.query_timeout, tx.query(sql, params))
        .await
        .map_err(|_| SdkError::io("postgres query timed out"))?
        .map_err(|err| map_pg_error(cfg, "postgres query failed", &err))?;

    let _ = tokio::time::timeout(cfg.query_timeout, tx.commit()).await;
    Ok(rows)
}

fn extract_text_rows(
    rows: &[Row],
    col_count: usize,
    cfg: &PgConfig,
) -> SdkResult<Vec<Vec<Option<String>>>> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut vals = Vec::with_capacity(col_count);
        for idx in 0..col_count {
            let v: Option<String> = row
                .try_get(idx)
                .map_err(|err| map_pg_error(cfg, "read column text value", &err))?;
            vals.push(v);
        }
        out.push(vals);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use ads_plugin_sdk::error::{
        ADS_ERR_AUTH_FAILED, ADS_ERR_CANCELLED, ADS_ERR_IO, ADS_ERR_NOT_FOUND,
        ADS_ERR_PERMISSION_DENIED,
    };

    use super::*;

    #[test]
    fn maps_pg_sqlstates_and_redacts_secrets() {
        assert_eq!(
            map_pg_sqlstate("28P01", String::from("bad pw")).status(),
            ADS_ERR_AUTH_FAILED
        );
        assert_eq!(
            map_pg_sqlstate("28000", String::from("auth")).status(),
            ADS_ERR_AUTH_FAILED
        );
        assert_eq!(
            map_pg_sqlstate("42501", String::from("denied")).status(),
            ADS_ERR_PERMISSION_DENIED
        );
        assert_eq!(
            map_pg_sqlstate("42P01", String::from("missing table")).status(),
            ADS_ERR_NOT_FOUND
        );
        assert_eq!(
            map_pg_sqlstate("42703", String::from("missing col")).status(),
            ADS_ERR_NOT_FOUND
        );
        assert_eq!(
            map_pg_sqlstate("57014", String::from("cancelled")).status(),
            ADS_ERR_CANCELLED
        );
        assert_eq!(
            map_pg_sqlstate("08006", String::from("conn reset")).status(),
            ADS_ERR_IO
        );

        let cfg = PgConfig::from_json(
            br#"{"host":"127.0.0.1","database":"db","username":"ro","password":"pg-secret-pw"}"#,
        )
        .expect("cfg");
        // Verify map_pg_error sanitizes secrets from errors produced by tokio-postgres.
        let pg_err = "host=127.0.0.1 port=notaport"
            .parse::<tokio_postgres::Config>()
            .expect_err("invalid port");
        let sdk_err = map_pg_error(&cfg, "connect with pg-secret-pw", &pg_err);
        assert_eq!(sdk_err.status(), ADS_ERR_IO);
        assert!(!format!("{sdk_err:?}").contains("pg-secret-pw"));
    }

    #[test]
    fn resolves_discovered_table_kind_from_relkind_or_info_schema() {
        assert_eq!(
            resolve_discovered_table_kind("BASE TABLE", Some("p")),
            TableKind::PartitionedTable
        );
        assert_eq!(
            resolve_discovered_table_kind("BASE TABLE", Some("r")),
            TableKind::BaseTable
        );
        assert_eq!(
            resolve_discovered_table_kind("BASE TABLE", None),
            TableKind::BaseTable
        );
        assert_eq!(resolve_discovered_table_kind("VIEW", None), TableKind::View);
    }
}
