//! Async `tiberius-ng` (`tds80` + `rustls-no-provider` with `ring`) read-only SQL Server client.

use ads_connector_common::row_locator::TypedKeyValue;
use ads_connector_common::tls::build_rustls_client_config;
use ads_plugin_sdk::{SdkError, SdkResult};
use futures_util::TryStreamExt as _;
use tiberius::{AuthMethod, Client, Config, EncryptionLevel, Query, QueryItem, Row};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt as _};
use tokio_util::sync::CancellationToken;

use crate::config::{MssqlConfig, MssqlTableKey, TlsMode};
use crate::sql_gen::{
    MssqlColDisplay, MssqlKeyKind, build_pk_batch_query, build_reveal_query, build_streaming_query,
};

/// Active `tiberius-ng` client over Tokio TCP stream.
pub type MssqlClient = Client<Compat<TcpStream>>;

/// Discovered table metadata from `information_schema.tables`.
#[derive(Debug, Clone)]
pub struct DiscoveredTable {
    /// Schema name.
    pub schema: String,
    /// Table or view name.
    pub table: String,
    /// Estimated byte size (`0` when unknown).
    pub estimated_bytes: u64,
}

/// Column definition for an opened SQL Server table.
#[derive(Debug, Clone)]
pub struct ColumnMeta {
    /// Column name.
    pub name: String,
    /// Key kind for PK parameter binding.
    pub key_kind: MssqlKeyKind,
    /// Projection expression style for `SELECT`.
    pub display: MssqlColDisplay,
}

/// Metadata for an opened SQL Server table.
#[derive(Debug, Clone)]
pub struct TableMetadata {
    /// Ordered columns.
    pub columns: Vec<ColumnMeta>,
    /// Primary key column names in ordinal order (empty if no PK).
    pub pk_columns: Vec<String>,
    /// Indices of PK columns inside `columns`.
    pub pk_column_indices: Vec<usize>,
}

/// Maps a SQL Server error number and sanitized message into an [`SdkError`].
#[must_use]
pub fn map_mssql_server_code(code: u32, msg: String) -> SdkError {
    match code {
        18456 | 18452 | 18487 | 18488 => SdkError::auth_failed(msg),
        229 | 230 | 262 | 297 => SdkError::permission_denied(msg),
        208 | 207 => SdkError::not_found(msg),
        _ => SdkError::io(msg),
    }
}

/// Maps a `tiberius::error::Error` into an `SdkError` with secret redaction.
#[must_use]
pub fn map_mssql_error(cfg: &MssqlConfig, context: &str, err: &tiberius::error::Error) -> SdkError {
    let raw_msg = format!("{context}: {err}");
    let msg = cfg.sanitize_error(&raw_msg);
    if let tiberius::error::Error::Server(token) = err {
        return map_mssql_server_code(token.code(), msg);
    }
    SdkError::io(msg)
}

/// Ensures the workspace `ring` crypto provider is installed for `rustls` before `tiberius-ng`
/// initiates a TLS handshake.
fn ensure_ring_crypto_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Establishes a read-only SQL Server connection using `tiberius-ng` + `rustls` (`ring`).
pub async fn connect_read_only(cfg: &MssqlConfig) -> SdkResult<MssqlClient> {
    let mut tiberius_cfg = Config::new();
    tiberius_cfg.host(&cfg.host);
    tiberius_cfg.port(cfg.port);
    tiberius_cfg.database(&cfg.database);
    tiberius_cfg.authentication(AuthMethod::sql_server(&cfg.username, cfg.password.as_str()));
    tiberius_cfg.readonly(true);

    // `tiberius-ng` 0.14.0 only exposes file-based `trust_cert_ca(path)` (no in-memory PEM or
    // `rustls::ClientConfig` setter), so a short-lived temp file is created ONLY when TLS is
    // enabled and a custom `ca_cert_pem` is configured.
    let _ca_tempfile = match cfg.tls_mode {
        TlsMode::Disable => {
            tiberius_cfg.encryption(EncryptionLevel::NotSupported);
            None
        }
        TlsMode::Prefer | TlsMode::Require => {
            ensure_ring_crypto_provider();
            // Validate custom CA PEM through the unified rustls+ring validator up front.
            let _rustls_cfg = build_rustls_client_config(&cfg.tls_config())?;
            tiberius_cfg.encryption(match cfg.tls_mode {
                TlsMode::Require => EncryptionLevel::Required,
                _ => EncryptionLevel::On,
            });
            if cfg.tls_insecure_skip_verify {
                tiberius_cfg.trust_cert();
                None
            } else if let Some(pem) = cfg.ca_cert_pem.as_ref() {
                let mut tmp = tempfile::Builder::new()
                    .prefix("ads-mssql-ca-")
                    .suffix(".pem")
                    .tempfile()
                    .map_err(|err| SdkError::io(format!("failed to create temp CA file: {err}")))?;
                std::io::Write::write_all(&mut tmp, pem.as_bytes())
                    .map_err(|err| SdkError::io(format!("failed to write temp CA file: {err}")))?;
                tiberius_cfg.trust_cert_ca(tmp.path().to_string_lossy());
                Some(tmp)
            } else {
                None
            }
        }
    };

    let addr = tiberius_cfg.get_addr();
    let tcp = tokio::time::timeout(cfg.connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| SdkError::io("mssql TCP connect timed out"))?
        .map_err(|err| {
            SdkError::io(cfg.sanitize_error(&format!("mssql TCP connect failed: {err}")))
        })?;
    let _ = tcp.set_nodelay(true);

    let client = Box::pin(tokio::time::timeout(
        cfg.connect_timeout,
        Client::connect(tiberius_cfg, tcp.compat_write()),
    ))
    .await
    .map_err(|_| SdkError::io("mssql TDS handshake timed out"))?
    .map_err(|err| map_mssql_error(cfg, "mssql connect failed", &err))?;

    Ok(client)
}

/// Queries `SELECT CAST(@@VERSION AS NVARCHAR(MAX))` on an active client (used only by `test_connection`).
pub async fn fetch_server_version(
    client: &mut MssqlClient,
    cfg: &MssqlConfig,
) -> SdkResult<String> {
    let row = tokio::time::timeout(cfg.query_timeout, async {
        let stream = client
            .simple_query("SELECT CAST(@@VERSION AS NVARCHAR(MAX))")
            .await?;
        stream.into_row().await
    })
    .await
    .map_err(|_| SdkError::io("SELECT @@VERSION timed out"))?
    .map_err(|err| map_mssql_error(cfg, "SELECT @@VERSION failed", &err))?;

    Ok(row
        .and_then(|r| r.get::<&str, _>(0).map(str::to_owned))
        .unwrap_or_else(|| String::from("unknown")))
}

/// Maximum number of schema parameters pushed down into SQL Server `IN (@P1, ...)`
/// (stays safely below the 2100 RPC parameter limit).
pub const MAX_MSSQL_SCHEMA_PUSHDOWN_PARAMS: usize = 2000;

/// System catalog query listing non-system schemas containing tables/views (no `COUNT(*)`).
pub const MSSQL_LIST_SCHEMAS_SQL: &str = "SELECT DISTINCT CAST(TABLE_SCHEMA AS NVARCHAR(256)) AS schema_name \
     FROM INFORMATION_SCHEMA.TABLES \
     WHERE TABLE_SCHEMA NOT IN ('sys', 'INFORMATION_SCHEMA') \
     ORDER BY schema_name";

/// Parameterized system catalog query listing tables/views in a single schema (`@P1`, no `COUNT(*)`).
pub const MSSQL_LIST_TABLES_IN_SCHEMA_SQL: &str = "SELECT CAST(TABLE_SCHEMA AS NVARCHAR(256)), CAST(TABLE_NAME AS NVARCHAR(256)) \
     FROM INFORMATION_SCHEMA.TABLES \
     WHERE TABLE_SCHEMA = @P1 \
     ORDER BY TABLE_NAME";

/// Builds the parameterized system catalog query for discovering SQL Server tables/views.
#[must_use]
pub fn build_discover_tables_sql(schema_count: usize) -> String {
    if schema_count == 0 {
        return String::from(
            "SELECT CAST(TABLE_SCHEMA AS NVARCHAR(256)), CAST(TABLE_NAME AS NVARCHAR(256)) \
             FROM INFORMATION_SCHEMA.TABLES \
             WHERE TABLE_SCHEMA NOT IN ('sys', 'INFORMATION_SCHEMA') \
             ORDER BY TABLE_SCHEMA, TABLE_NAME",
        );
    }
    let placeholders = (1..=schema_count)
        .map(|i| format!("@P{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "SELECT CAST(TABLE_SCHEMA AS NVARCHAR(256)), CAST(TABLE_NAME AS NVARCHAR(256)) \
         FROM INFORMATION_SCHEMA.TABLES \
         WHERE TABLE_SCHEMA NOT IN ('sys', 'INFORMATION_SCHEMA') \
           AND TABLE_SCHEMA IN ({placeholders}) \
         ORDER BY TABLE_SCHEMA, TABLE_NAME"
    )
}

fn parse_discovered_table_rows(rows: Vec<Row>) -> Vec<DiscoveredTable> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let schema = row.get::<&str, _>(0).unwrap_or_default().to_owned();
        let table = row.get::<&str, _>(1).unwrap_or_default().to_owned();
        if !schema.is_empty() && !table.is_empty() {
            out.push(DiscoveredTable {
                schema,
                table,
                estimated_bytes: 0,
            });
        }
    }
    out
}

/// Lists non-system schemas containing tables/views in the configured SQL Server database.
pub async fn list_schemas(cfg: &MssqlConfig) -> SdkResult<Vec<String>> {
    let mut client = Box::pin(connect_read_only(cfg)).await?;
    let rows = tokio::time::timeout(cfg.query_timeout, async {
        let stream = client.simple_query(MSSQL_LIST_SCHEMAS_SQL).await?;
        stream.into_first_result().await
    })
    .await
    .map_err(|_| SdkError::io("mssql schema listing timed out"))?
    .map_err(|err| map_mssql_error(cfg, "mssql schema listing failed", &err))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let schema = row.get::<&str, _>(0).unwrap_or_default().to_owned();
        if !schema.is_empty() {
            out.push(schema);
        }
    }
    Ok(out)
}

/// Lists tables and views in a single SQL Server schema using parameterized `@P1`.
pub async fn list_tables_in_schema(
    cfg: &MssqlConfig,
    schema: &str,
) -> SdkResult<Vec<DiscoveredTable>> {
    let mut client = Box::pin(connect_read_only(cfg)).await?;
    let rows = tokio::time::timeout(cfg.query_timeout, async {
        let mut q = Query::new(MSSQL_LIST_TABLES_IN_SCHEMA_SQL);
        q.bind(schema);
        let stream = q.query(&mut client).await?;
        stream.into_first_result().await
    })
    .await
    .map_err(|_| SdkError::io("mssql schema table listing timed out"))?
    .map_err(|err| map_mssql_error(cfg, "mssql schema table listing failed", &err))?;

    Ok(parse_discovered_table_rows(rows))
}

/// Discovers user tables and views in the configured SQL Server database, optionally restricted
/// to `schemas` via parameterized `TABLE_SCHEMA IN (@P1, ...)`.
pub async fn discover_tables_in_schemas(
    cfg: &MssqlConfig,
    schemas: Option<&[String]>,
) -> SdkResult<Vec<DiscoveredTable>> {
    let mut client = Box::pin(connect_read_only(cfg)).await?;
    let rows = match schemas {
        Some(schema_list)
            if !schema_list.is_empty() && schema_list.len() <= MAX_MSSQL_SCHEMA_PUSHDOWN_PARAMS =>
        {
            let sql = build_discover_tables_sql(schema_list.len());
            tokio::time::timeout(cfg.query_timeout, async {
                let mut q = Query::new(sql);
                for schema in schema_list {
                    q.bind(schema.as_str());
                }
                let stream = q.query(&mut client).await?;
                stream.into_first_result().await
            })
            .await
            .map_err(|_| SdkError::io("mssql table discovery timed out"))?
            .map_err(|err| map_mssql_error(cfg, "mssql table discovery failed", &err))?
        }
        _ => {
            let sql = build_discover_tables_sql(0);
            tokio::time::timeout(cfg.query_timeout, async {
                let stream = client.simple_query(sql).await?;
                stream.into_first_result().await
            })
            .await
            .map_err(|_| SdkError::io("mssql table discovery timed out"))?
            .map_err(|err| map_mssql_error(cfg, "mssql table discovery failed", &err))?
        }
    };

    Ok(parse_discovered_table_rows(rows))
}

/// Discovers user tables and views in the configured SQL Server database.
pub async fn discover_tables(cfg: &MssqlConfig) -> SdkResult<Vec<DiscoveredTable>> {
    discover_tables_in_schemas(cfg, None).await
}

/// Inspects columns and primary key metadata for a single SQL Server table.
pub async fn inspect_table(
    client: &mut MssqlClient,
    cfg: &MssqlConfig,
    schema: &str,
    table: &str,
) -> SdkResult<TableMetadata> {
    let col_rows = tokio::time::timeout(cfg.query_timeout, async {
        let mut q = Query::new(
            "SELECT CAST(COLUMN_NAME AS NVARCHAR(256)), CAST(DATA_TYPE AS NVARCHAR(128)) \
             FROM INFORMATION_SCHEMA.COLUMNS \
             WHERE TABLE_SCHEMA = @P1 AND TABLE_NAME = @P2 \
             ORDER BY ORDINAL_POSITION",
        );
        q.bind(schema);
        q.bind(table);
        let stream = q.query(client).await?;
        stream.into_first_result().await
    })
    .await
    .map_err(|_| SdkError::io("mssql column metadata timed out"))?
    .map_err(|err| map_mssql_error(cfg, "mssql column metadata failed", &err))?;

    if col_rows.is_empty() {
        return Err(SdkError::not_found(format!(
            "table '{schema}.{table}' not found or has no readable columns"
        )));
    }

    let mut columns = Vec::with_capacity(col_rows.len());
    for row in col_rows {
        let name = row.get::<&str, _>(0).unwrap_or_default().to_owned();
        let data_type = row.get::<&str, _>(1).unwrap_or_default();
        columns.push(ColumnMeta {
            name,
            key_kind: MssqlKeyKind::from_mssql_type(data_type),
            display: MssqlColDisplay::from_mssql_type(data_type),
        });
    }

    let pk_rows = tokio::time::timeout(cfg.query_timeout, async {
        let mut q = Query::new(
            "SELECT CAST(kcu.COLUMN_NAME AS NVARCHAR(256)) \
             FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc \
             JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE kcu \
               ON tc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME \
              AND tc.TABLE_SCHEMA = kcu.TABLE_SCHEMA \
              AND tc.TABLE_NAME = kcu.TABLE_NAME \
             WHERE tc.CONSTRAINT_TYPE = 'PRIMARY KEY' \
               AND tc.TABLE_SCHEMA = @P1 \
               AND tc.TABLE_NAME = @P2 \
             ORDER BY kcu.ORDINAL_POSITION",
        );
        q.bind(schema);
        q.bind(table);
        let stream = q.query(client).await?;
        stream.into_first_result().await
    })
    .await
    .map_err(|_| SdkError::io("mssql primary key metadata timed out"))?
    .map_err(|err| map_mssql_error(cfg, "mssql primary key metadata failed", &err))?;

    let mut pk_columns = Vec::with_capacity(pk_rows.len());
    let mut pk_column_indices = Vec::with_capacity(pk_rows.len());
    for row in pk_rows {
        let pk_name = row.get::<&str, _>(0).unwrap_or_default().to_owned();
        if let Some(idx) = columns.iter().position(|c| c.name == pk_name) {
            pk_columns.push(pk_name);
            pk_column_indices.push(idx);
        }
    }

    Ok(TableMetadata {
        columns,
        pk_columns,
        pk_column_indices,
    })
}

fn bind_typed_key<'a>(query: &mut Query<'a>, val: &'a TypedKeyValue) {
    match val {
        TypedKeyValue::Int(v) => query.bind(*v),
        TypedKeyValue::Uint(v) => {
            if let Ok(as_i64) = i64::try_from(*v) {
                query.bind(as_i64);
            } else {
                query.bind(v.to_string());
            }
        }
        TypedKeyValue::String(s)
        | TypedKeyValue::Uuid(s)
        | TypedKeyValue::Ctid(s)
        | TypedKeyValue::ExtendedJson(s) => query.bind(s.as_str()),
        TypedKeyValue::Bytes(b) => query.bind(b.as_slice()),
    }
}

fn extract_nvarchar_row(row: &Row, col_count: usize) -> Vec<Option<String>> {
    let mut out = Vec::with_capacity(col_count);
    for idx in 0..col_count {
        out.push(row.get::<&str, _>(idx).map(str::to_owned));
    }
    out
}

/// Fetches a disjunctive primary-key keyset batch from SQL Server.
pub async fn fetch_pk_batch(
    client: &mut MssqlClient,
    cfg: &MssqlConfig,
    table_key: &MssqlTableKey,
    columns: &[(String, MssqlColDisplay)],
    pk_columns: &[String],
    cursor_values: Option<&[TypedKeyValue]>,
    limit: u64,
) -> SdkResult<Vec<Vec<Option<String>>>> {
    let sql = build_pk_batch_query(
        &table_key.schema,
        &table_key.table,
        columns,
        pk_columns,
        cursor_values.is_some(),
    )?;
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

    let rows = tokio::time::timeout(cfg.query_timeout, async {
        let mut q = Query::new(sql);
        if let Some(vals) = cursor_values {
            for v in vals {
                bind_typed_key(&mut q, v);
            }
        }
        q.bind(limit_i64);
        let stream = q.query(client).await?;
        stream.into_first_result().await
    })
    .await
    .map_err(|_| SdkError::io("mssql keyset query timed out"))?
    .map_err(|err| map_mssql_error(cfg, "mssql keyset query failed", &err))?;

    Ok(rows
        .iter()
        .map(|row| extract_nvarchar_row(row, columns.len()))
        .collect())
}

/// Starts a background streaming task for SQL Server tables/views without a primary key.
#[allow(clippy::too_many_arguments)]
pub fn spawn_streaming_reader(
    mut client: MssqlClient,
    cfg: MssqlConfig,
    schema: &str,
    table: &str,
    columns: &[(String, MssqlColDisplay)],
    fast_scan_limit: Option<u64>,
    channel_capacity: usize,
    cancel_token: CancellationToken,
) -> SdkResult<mpsc::Receiver<SdkResult<Vec<Option<String>>>>> {
    let sql = build_streaming_query(schema, table, columns, fast_scan_limit.is_some())?;
    let col_count = columns.len();
    let (tx, rx) = mpsc::channel(channel_capacity.max(1));

    tokio::spawn(async move {
        let mut q = Query::new(sql);
        if let Some(limit) = fast_scan_limit {
            q.bind(i64::try_from(limit).unwrap_or(i64::MAX));
        }

        let stream_res = tokio::select! {
            biased;
            () = cancel_token.cancelled() => return,
            () = tx.closed() => return,
            res = tokio::time::timeout(cfg.query_timeout, q.query(&mut client)) => res,
        };
        let mut stream = match stream_res {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                let _ = tx
                    .send(Err(map_mssql_error(
                        &cfg,
                        "mssql streaming query failed",
                        &err,
                    )))
                    .await;
                return;
            }
            Err(_) => {
                let _ = tx
                    .send(Err(SdkError::io("mssql streaming query timed out")))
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
                Ok(Ok(Some(QueryItem::Row(row)))) => {
                    let vals = extract_nvarchar_row(&row, col_count);
                    let sent = tokio::select! {
                        biased;
                        () = cancel_token.cancelled() => return,
                        res = tx.send(Ok(vals)) => res,
                    };
                    if sent.is_err() {
                        return;
                    }
                }
                Ok(Ok(Some(QueryItem::Metadata(_)))) => {}
                Ok(Ok(None)) => return,
                Ok(Err(err)) => {
                    let _ = tx
                        .send(Err(map_mssql_error(&cfg, "mssql stream row failed", &err)))
                        .await;
                    return;
                }
                Err(_) => {
                    let _ = tx
                        .send(Err(SdkError::io("mssql stream row fetch timed out")))
                        .await;
                    return;
                }
            }
        }
    });

    Ok(rx)
}

/// Fetches a single cell value for `fetch_locator_slice` over a read-only SQL Server connection.
pub async fn fetch_reveal_value(
    cfg: &MssqlConfig,
    schema: Option<&str>,
    table: &str,
    column: &str,
    keys: &[(String, TypedKeyValue)],
) -> SdkResult<Option<String>> {
    if keys.is_empty() {
        return Err(SdkError::invalid_argument(
            "reveal locator must contain at least one key",
        ));
    }
    let mut client = Box::pin(connect_read_only(cfg)).await?;

    let meta_row = tokio::time::timeout(cfg.query_timeout, async {
        let q = if let Some(s) = schema {
            let mut q = Query::new(
                "SELECT CAST(DATA_TYPE AS NVARCHAR(128)) \
                 FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE TABLE_SCHEMA = @P1 AND TABLE_NAME = @P2 AND COLUMN_NAME = @P3",
            );
            q.bind(s);
            q.bind(table);
            q.bind(column);
            q
        } else {
            let mut q = Query::new(
                "SELECT CAST(DATA_TYPE AS NVARCHAR(128)) \
                 FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE TABLE_SCHEMA = SCHEMA_NAME() AND TABLE_NAME = @P1 AND COLUMN_NAME = @P2",
            );
            q.bind(table);
            q.bind(column);
            q
        };
        let stream = q.query(&mut client).await?;
        stream.into_row().await
    })
    .await
    .map_err(|_| SdkError::io("mssql reveal column metadata timed out"))?
    .map_err(|err| map_mssql_error(cfg, "mssql reveal column metadata failed", &err))?;

    let Some(meta_row) = meta_row else {
        return Err(SdkError::not_found(format!(
            "column '{column}' not found in table '{table}'"
        )));
    };
    let data_type = meta_row.get::<&str, _>(0).unwrap_or_default();
    let col_display = MssqlColDisplay::from_mssql_type(data_type);
    let sql = build_reveal_query(schema, table, column, col_display, keys)?;

    let row = tokio::time::timeout(cfg.query_timeout, async {
        let mut q = Query::new(sql);
        for (_, val) in keys {
            bind_typed_key(&mut q, val);
        }
        let stream = q.query(&mut client).await?;
        stream.into_row().await
    })
    .await
    .map_err(|_| SdkError::io("mssql reveal query timed out"))?
    .map_err(|err| map_mssql_error(cfg, "mssql reveal query failed", &err))?;

    let Some(row) = row else {
        return Err(SdkError::not_found("target row not found for locator"));
    };
    Ok(row.get::<&str, _>(0).map(str::to_owned))
}

#[cfg(test)]
mod tests {
    use ads_plugin_sdk::error::{
        ADS_ERR_AUTH_FAILED, ADS_ERR_IO, ADS_ERR_NOT_FOUND, ADS_ERR_PERMISSION_DENIED,
    };

    use super::*;

    #[test]
    fn maps_mssql_error_codes_and_redacts_secrets() {
        assert_eq!(
            map_mssql_server_code(18456, String::from("login failed")).status(),
            ADS_ERR_AUTH_FAILED
        );
        assert_eq!(
            map_mssql_server_code(229, String::from("SELECT denied")).status(),
            ADS_ERR_PERMISSION_DENIED
        );
        assert_eq!(
            map_mssql_server_code(208, String::from("invalid object name")).status(),
            ADS_ERR_NOT_FOUND
        );
        assert_eq!(
            map_mssql_server_code(50000, String::from("other")).status(),
            ADS_ERR_IO
        );

        let cfg = MssqlConfig::from_json(
            br#"{"host":"127.0.0.1","database":"erp","username":"ro","password":"mssql-secret-pw"}"#,
        )
        .expect("cfg");
        let io_err = tiberius::error::Error::Io {
            kind: std::io::ErrorKind::ConnectionRefused,
            message: String::from("refused with mssql-secret-pw"),
        };
        let mapped = map_mssql_error(&cfg, "connect", &io_err);
        assert_eq!(mapped.status(), ADS_ERR_IO);
        assert!(!format!("{mapped:?}").contains("mssql-secret-pw"));
    }
}
