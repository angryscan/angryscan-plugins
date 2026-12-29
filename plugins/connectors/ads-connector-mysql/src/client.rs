//! Async `mysql_async` (`default-rustls-ring`) read-only database client.

use ads_connector_common::row_locator::TypedKeyValue;
use ads_connector_common::tls::build_rustls_client_config;
use ads_plugin_sdk::{SdkError, SdkResult};
use futures_util::TryStreamExt as _;
use mysql_async::prelude::*;
use mysql_async::{Conn, DriverError, OptsBuilder, Params, Row, SslOpts, Value};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::{MySqlConfig, TlsMode};
use crate::sql_gen::{
    MySqlKeyKind, build_pk_batch_query, build_reveal_query, build_streaming_query,
};

/// Discovered table metadata from `information_schema.tables`.
#[derive(Debug, Clone)]
pub struct DiscoveredTable {
    /// Table or view name.
    pub table: String,
    /// Estimated byte size (`0` when unknown).
    pub estimated_bytes: u64,
}

/// Column definition for an opened MySQL/MariaDB table.
#[derive(Debug, Clone)]
pub struct ColumnMeta {
    /// Column name.
    pub name: String,
    /// Key kind for PK parameter binding.
    pub key_kind: MySqlKeyKind,
}

/// Metadata for an opened table.
#[derive(Debug, Clone)]
pub struct TableMetadata {
    /// Ordered columns.
    pub columns: Vec<ColumnMeta>,
    /// Primary key column names in ordinal order (empty if no PK).
    pub pk_columns: Vec<String>,
    /// Indices of PK columns inside `columns`.
    pub pk_column_indices: Vec<usize>,
}

/// Maps a MySQL/MariaDB server error code and sanitized message into an [`SdkError`].
#[must_use]
pub fn map_mysql_server_code(code: u16, msg: String) -> SdkError {
    match code {
        1045 | 1044 | 1698 => SdkError::auth_failed(msg),
        1142 | 1143 | 1227 => SdkError::permission_denied(msg),
        1146 | 1054 => SdkError::not_found(msg),
        _ => SdkError::io(msg),
    }
}

/// Maps a `mysql_async::Error` into an `SdkError` with secret redaction.
#[must_use]
pub fn map_mysql_error(cfg: &MySqlConfig, context: &str, err: &mysql_async::Error) -> SdkError {
    let raw_msg = format!("{context}: {err}");
    let msg = cfg.sanitize_error(&raw_msg);
    if let mysql_async::Error::Server(server_err) = err {
        return map_mysql_server_code(server_err.code, msg);
    }
    SdkError::io(msg)
}

fn build_ssl_opts(cfg: &MySqlConfig) -> SdkResult<SslOpts> {
    // Validate custom CA PEM through the unified rustls+ring validator first.
    let _ = build_rustls_client_config(&cfg.tls_config())?;
    let mut ssl = SslOpts::default()
        .with_danger_accept_invalid_certs(cfg.tls_insecure_skip_verify)
        .with_danger_skip_domain_validation(cfg.tls_insecure_skip_verify);
    if let Some(pem) = cfg.ca_cert_pem.as_deref() {
        ssl = ssl.with_root_certs(vec![pem.as_bytes().to_vec().into()]);
    }
    Ok(ssl)
}

fn build_opts(cfg: &MySqlConfig, ssl_opts: Option<SslOpts>) -> OptsBuilder {
    let mut builder = OptsBuilder::default()
        .ip_or_hostname(cfg.host.clone())
        .tcp_port(cfg.port)
        .db_name(Some(cfg.database.clone()))
        .user(Some(cfg.username.clone()))
        .ssl_opts(ssl_opts);
    if !cfg.password.is_empty() {
        builder = builder.pass(Some(cfg.password.as_str().to_owned()));
    }
    builder
}

/// Returns `true` only when `tls_mode == Prefer`, no custom `ca_cert_pem` was configured, and
/// the server explicitly reported no SSL capability (`DriverError::NoClientSslFlagFromServer`).
#[must_use]
pub fn should_fallback_to_plaintext(cfg: &MySqlConfig, err: &mysql_async::Error) -> bool {
    cfg.tls_mode == TlsMode::Prefer
        && cfg.ca_cert_pem.is_none()
        && matches!(
            err,
            mysql_async::Error::Driver(DriverError::NoClientSslFlagFromServer)
        )
}

/// Establishes a read-only MySQL/MariaDB connection using `rustls` + `ring`.
pub async fn connect_read_only(cfg: &MySqlConfig) -> SdkResult<Conn> {
    let mut conn = match cfg.tls_mode {
        TlsMode::Disable => {
            let opts = build_opts(cfg, None);
            tokio::time::timeout(cfg.connect_timeout, Conn::new(opts))
                .await
                .map_err(|_| SdkError::io("mysql connection timed out"))?
                .map_err(|err| map_mysql_error(cfg, "mysql connect failed", &err))?
        }
        TlsMode::Require => {
            let ssl = build_ssl_opts(cfg)?;
            let opts = build_opts(cfg, Some(ssl));
            tokio::time::timeout(cfg.connect_timeout, Conn::new(opts))
                .await
                .map_err(|_| SdkError::io("mysql TLS connection timed out"))?
                .map_err(|err| map_mysql_error(cfg, "mysql TLS connect failed", &err))?
        }
        TlsMode::Prefer => {
            let ssl = build_ssl_opts(cfg)?;
            let tls_opts = build_opts(cfg, Some(ssl));
            match tokio::time::timeout(cfg.connect_timeout, Conn::new(tls_opts)).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(ref err)) if should_fallback_to_plaintext(cfg, err) => {
                    let plain_opts = build_opts(cfg, None);
                    tokio::time::timeout(cfg.connect_timeout, Conn::new(plain_opts))
                        .await
                        .map_err(|_| SdkError::io("mysql plaintext fallback timed out"))?
                        .map_err(|err| {
                            map_mysql_error(cfg, "mysql plaintext fallback failed", &err)
                        })?
                }
                Ok(Err(err)) => return Err(map_mysql_error(cfg, "mysql TLS connect failed", &err)),
                Err(_) => return Err(SdkError::io("mysql connection timed out")),
            }
        }
    };

    tokio::time::timeout(
        cfg.query_timeout,
        conn.query_drop("SET SESSION TRANSACTION READ ONLY"),
    )
    .await
    .map_err(|_| SdkError::io("SET SESSION TRANSACTION READ ONLY timed out"))?
    .map_err(|err| map_mysql_error(cfg, "failed to enforce read-only session", &err))?;

    Ok(conn)
}

/// Queries `SELECT VERSION()` on an active connection (used only by `test_connection`).
pub async fn fetch_server_version(conn: &mut Conn, cfg: &MySqlConfig) -> SdkResult<String> {
    let version = tokio::time::timeout(
        cfg.query_timeout,
        conn.query_first::<String, _>("SELECT VERSION()"),
    )
    .await
    .map_err(|_| SdkError::io("SELECT VERSION() timed out"))?
    .map_err(|err| map_mysql_error(cfg, "SELECT VERSION() failed", &err))?
    .unwrap_or_else(|| String::from("unknown"));
    Ok(version)
}

/// System catalog query listing all tables/views in `DATABASE()` (no `COUNT(*)`).
pub const MYSQL_DISCOVER_TABLES_SQL: &str = "SELECT table_name, \
        CAST(COALESCE(data_length, 0) + COALESCE(index_length, 0) AS UNSIGNED) \
 FROM information_schema.tables \
 WHERE table_schema = DATABASE() \
 ORDER BY table_name";

/// Builds the parameterized system catalog query for discovering MySQL/MariaDB tables.
#[must_use]
pub fn build_discover_tables_sql(table_count: usize) -> String {
    if table_count == 0 {
        return MYSQL_DISCOVER_TABLES_SQL.to_owned();
    }
    let placeholders = vec!["?"; table_count].join(", ");
    format!(
        "SELECT table_name, \
                CAST(COALESCE(data_length, 0) + COALESCE(index_length, 0) AS UNSIGNED) \
         FROM information_schema.tables \
         WHERE table_schema = DATABASE() AND table_name IN ({placeholders}) \
         ORDER BY table_name"
    )
}

/// Discovers tables and views in the configured MySQL/MariaDB database, optionally filtered
/// to a parameterized list of table names.
pub async fn discover_tables_filtered(
    cfg: &MySqlConfig,
    tables: Option<&[String]>,
) -> SdkResult<Vec<DiscoveredTable>> {
    let mut conn = connect_read_only(cfg).await?;
    let rows: Vec<(String, u64)> = match tables {
        Some(names) if !names.is_empty() => {
            let sql = build_discover_tables_sql(names.len());
            let params: Vec<Value> = names
                .iter()
                .map(|name| Value::Bytes(name.as_bytes().to_vec()))
                .collect();
            tokio::time::timeout(
                cfg.query_timeout,
                conn.exec(sql, Params::Positional(params)),
            )
            .await
            .map_err(|_| SdkError::io("mysql table discovery timed out"))?
            .map_err(|err| map_mysql_error(cfg, "mysql table discovery failed", &err))?
        }
        _ => tokio::time::timeout(cfg.query_timeout, conn.query(MYSQL_DISCOVER_TABLES_SQL))
            .await
            .map_err(|_| SdkError::io("mysql table discovery timed out"))?
            .map_err(|err| map_mysql_error(cfg, "mysql table discovery failed", &err))?,
    };

    Ok(rows
        .into_iter()
        .map(|(table, estimated_bytes)| DiscoveredTable {
            table,
            estimated_bytes,
        })
        .collect())
}

/// Discovers tables and views in the configured MySQL/MariaDB database.
pub async fn discover_tables(cfg: &MySqlConfig) -> SdkResult<Vec<DiscoveredTable>> {
    discover_tables_filtered(cfg, None).await
}

/// Inspects columns and primary key metadata for a single MySQL/MariaDB table.
pub async fn inspect_table(
    conn: &mut Conn,
    cfg: &MySqlConfig,
    table: &str,
) -> SdkResult<TableMetadata> {
    let col_rows: Vec<(String, String, String)> = tokio::time::timeout(
        cfg.query_timeout,
        conn.exec(
            "SELECT column_name, data_type, column_type \
             FROM information_schema.columns \
             WHERE table_schema = DATABASE() AND table_name = ? \
             ORDER BY ordinal_position",
            (table,),
        ),
    )
    .await
    .map_err(|_| SdkError::io("mysql column metadata timed out"))?
    .map_err(|err| map_mysql_error(cfg, "mysql column metadata failed", &err))?;

    if col_rows.is_empty() {
        return Err(SdkError::not_found(format!(
            "table '{table}' not found or has no readable columns"
        )));
    }

    let columns: Vec<ColumnMeta> = col_rows
        .into_iter()
        .map(|(name, data_type, column_type)| ColumnMeta {
            name,
            key_kind: MySqlKeyKind::from_mysql_type(&data_type, &column_type),
        })
        .collect();

    let pk_rows: Vec<String> = tokio::time::timeout(
        cfg.query_timeout,
        conn.exec(
            "SELECT column_name \
             FROM information_schema.key_column_usage \
             WHERE table_schema = DATABASE() \
               AND table_name = ? \
               AND constraint_name = 'PRIMARY' \
             ORDER BY ordinal_position",
            (table,),
        ),
    )
    .await
    .map_err(|_| SdkError::io("mysql primary key metadata timed out"))?
    .map_err(|err| map_mysql_error(cfg, "mysql primary key metadata failed", &err))?;

    let mut pk_columns = Vec::with_capacity(pk_rows.len());
    let mut pk_column_indices = Vec::with_capacity(pk_rows.len());
    for pk_name in pk_rows {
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

fn typed_key_to_mysql_value(val: &TypedKeyValue) -> Value {
    match val {
        TypedKeyValue::Int(v) => Value::Int(*v),
        TypedKeyValue::Uint(v) => Value::UInt(*v),
        TypedKeyValue::String(s)
        | TypedKeyValue::Uuid(s)
        | TypedKeyValue::Ctid(s)
        | TypedKeyValue::ExtendedJson(s) => Value::Bytes(s.as_bytes().to_vec()),
        TypedKeyValue::Bytes(b) => Value::Bytes(b.clone()),
    }
}

fn mysql_row_to_strings(row: &Row, col_count: usize) -> Vec<Option<String>> {
    let mut out = Vec::with_capacity(col_count);
    for idx in 0..col_count {
        let cell = match row.as_ref(idx) {
            None | Some(Value::NULL) => None,
            Some(Value::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
            Some(Value::Int(v)) => Some(v.to_string()),
            Some(Value::UInt(v)) => Some(v.to_string()),
            Some(Value::Float(v)) => Some(v.to_string()),
            Some(Value::Double(v)) => Some(v.to_string()),
            Some(other) => Some(other.as_sql(true)),
        };
        out.push(cell);
    }
    out
}

/// Fetches a primary-key keyset batch from MySQL/MariaDB.
pub async fn fetch_pk_batch(
    conn: &mut Conn,
    cfg: &MySqlConfig,
    table: &str,
    columns: &[(String, MySqlKeyKind)],
    pk_columns: &[String],
    cursor_values: Option<&[TypedKeyValue]>,
    limit: u64,
) -> SdkResult<Vec<Vec<Option<String>>>> {
    let sql = build_pk_batch_query(table, columns, pk_columns, cursor_values.is_some())?;
    let mut params = Vec::with_capacity(cursor_values.map_or(1, |v| v.len() + 1));
    if let Some(vals) = cursor_values {
        for v in vals {
            params.push(typed_key_to_mysql_value(v));
        }
    }
    params.push(Value::UInt(limit));

    let rows: Vec<Row> = tokio::time::timeout(
        cfg.query_timeout,
        conn.exec(sql, Params::Positional(params)),
    )
    .await
    .map_err(|_| SdkError::io("mysql keyset query timed out"))?
    .map_err(|err| map_mysql_error(cfg, "mysql keyset query failed", &err))?;

    Ok(rows
        .iter()
        .map(|row| mysql_row_to_strings(row, columns.len()))
        .collect())
}

/// Starts a background `query_iter` streaming task for tables without a primary key.
pub fn spawn_streaming_reader(
    mut conn: Conn,
    cfg: MySqlConfig,
    table: &str,
    columns: &[(String, MySqlKeyKind)],
    fast_scan_limit: Option<u64>,
    channel_capacity: usize,
    cancel_token: CancellationToken,
) -> SdkResult<mpsc::Receiver<SdkResult<Vec<Option<String>>>>> {
    let sql = build_streaming_query(table, columns, fast_scan_limit)?;
    let col_count = columns.len();
    let (tx, rx) = mpsc::channel(channel_capacity.max(1));

    tokio::spawn(async move {
        let iter_res = tokio::select! {
            biased;
            () = cancel_token.cancelled() => return,
            () = tx.closed() => return,
            res = tokio::time::timeout(cfg.query_timeout, conn.query_iter(sql)) => res,
        };
        let mut result_set = match iter_res {
            Ok(Ok(rs)) => rs,
            Ok(Err(err)) => {
                let _ = tx
                    .send(Err(map_mysql_error(
                        &cfg,
                        "mysql streaming query failed",
                        &err,
                    )))
                    .await;
                return;
            }
            Err(_) => {
                let _ = tx
                    .send(Err(SdkError::io("mysql streaming query timed out")))
                    .await;
                return;
            }
        };

        let stream_open = tokio::select! {
            biased;
            () = cancel_token.cancelled() => return,
            () = tx.closed() => return,
            res = tokio::time::timeout(cfg.query_timeout, result_set.stream::<Row>()) => res,
        };
        let mut stream = match stream_open {
            Ok(Ok(Some(stream))) => stream,
            Ok(Ok(None)) => return,
            Ok(Err(err)) => {
                let _ = tx
                    .send(Err(map_mysql_error(&cfg, "mysql stream open failed", &err)))
                    .await;
                return;
            }
            Err(_) => {
                let _ = tx
                    .send(Err(SdkError::io("mysql stream open timed out")))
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
                    let vals = mysql_row_to_strings(&row, col_count);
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
                        .send(Err(map_mysql_error(
                            &cfg,
                            "mysql stream iteration failed",
                            &err,
                        )))
                        .await;
                    return;
                }
                Err(_) => {
                    let _ = tx
                        .send(Err(SdkError::io("mysql stream row fetch timed out")))
                        .await;
                    return;
                }
            }
        }
    });

    Ok(rx)
}

/// Fetches a single cell value for `fetch_locator_slice` over a read-only session.
pub async fn fetch_reveal_value(
    cfg: &MySqlConfig,
    table: &str,
    column: &str,
    keys: &[(String, TypedKeyValue)],
) -> SdkResult<Option<String>> {
    if keys.is_empty() {
        return Err(SdkError::invalid_argument(
            "reveal locator must contain at least one key",
        ));
    }
    let mut conn = connect_read_only(cfg).await?;

    let col_meta: Option<(String, String)> = tokio::time::timeout(
        cfg.query_timeout,
        conn.exec_first(
            "SELECT data_type, column_type \
             FROM information_schema.columns \
             WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?",
            (table, column),
        ),
    )
    .await
    .map_err(|_| SdkError::io("mysql reveal column metadata timed out"))?
    .map_err(|err| map_mysql_error(cfg, "mysql reveal column metadata failed", &err))?;

    let Some((data_type, column_type)) = col_meta else {
        return Err(SdkError::not_found(format!(
            "column '{column}' not found in table '{table}'"
        )));
    };
    let col_kind = MySqlKeyKind::from_mysql_type(&data_type, &column_type);
    let sql = build_reveal_query(table, column, col_kind, keys)?;

    let params: Vec<Value> = keys
        .iter()
        .map(|(_, val)| typed_key_to_mysql_value(val))
        .collect();

    let row: Option<Row> = tokio::time::timeout(
        cfg.query_timeout,
        conn.exec_first(sql, Params::Positional(params)),
    )
    .await
    .map_err(|_| SdkError::io("mysql reveal query timed out"))?
    .map_err(|err| map_mysql_error(cfg, "mysql reveal query failed", &err))?;

    let Some(row) = row else {
        return Err(SdkError::not_found("target row not found for locator"));
    };
    let mut vals = mysql_row_to_strings(&row, 1);
    Ok(vals.pop().flatten())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_fallback_only_allowed_on_no_ssl_flag_without_custom_ca() {
        let prefer_cfg = MySqlConfig::from_json(
            br#"{"host":"127.0.0.1","database":"db","username":"ro","tls_mode":"prefer"}"#,
        )
        .expect("cfg");
        assert!(should_fallback_to_plaintext(
            &prefer_cfg,
            &mysql_async::Error::Driver(DriverError::NoClientSslFlagFromServer),
        ));
        assert!(!should_fallback_to_plaintext(
            &prefer_cfg,
            &mysql_async::Error::Driver(DriverError::ConnectionClosed),
        ));

        // Explicit custom CA must disable silent plaintext downgrade.
        let ca_cfg = MySqlConfig::from_json(
            br#"{"host":"127.0.0.1","database":"db","username":"ro","tls_mode":"prefer","ca_cert_pem":"-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----"}"#,
        )
        .expect("ca cfg");
        assert!(!should_fallback_to_plaintext(
            &ca_cfg,
            &mysql_async::Error::Driver(DriverError::NoClientSslFlagFromServer),
        ));

        // Require mode never falls back.
        let req_cfg = MySqlConfig::from_json(
            br#"{"host":"127.0.0.1","database":"db","username":"ro","tls_mode":"require"}"#,
        )
        .expect("req cfg");
        assert!(!should_fallback_to_plaintext(
            &req_cfg,
            &mysql_async::Error::Driver(DriverError::NoClientSslFlagFromServer),
        ));
    }

    #[test]
    fn maps_mysql_errors_and_redacts_secrets() {
        use ads_plugin_sdk::error::{
            ADS_ERR_AUTH_FAILED, ADS_ERR_IO, ADS_ERR_NOT_FOUND, ADS_ERR_PERMISSION_DENIED,
        };

        let cfg = MySqlConfig::from_json(
            br#"{"host":"127.0.0.1","database":"db","username":"ro","password":"mysql-secret-pw"}"#,
        )
        .expect("cfg");

        let auth_err = mysql_async::Error::Server(mysql_async::ServerError {
            code: 1045,
            message: String::from("Access denied for user with mysql-secret-pw"),
            state: String::from("28000"),
        });
        let mapped_auth = map_mysql_error(&cfg, "connect", &auth_err);
        assert_eq!(mapped_auth.status(), ADS_ERR_AUTH_FAILED);
        assert!(!format!("{mapped_auth:?}").contains("mysql-secret-pw"));

        let perm_err = mysql_async::Error::Server(mysql_async::ServerError {
            code: 1142,
            message: String::from("SELECT command denied"),
            state: String::from("42000"),
        });
        assert_eq!(
            map_mysql_error(&cfg, "query", &perm_err).status(),
            ADS_ERR_PERMISSION_DENIED
        );

        let missing_err = mysql_async::Error::Server(mysql_async::ServerError {
            code: 1146,
            message: String::from("Table does not exist"),
            state: String::from("42S02"),
        });
        assert_eq!(
            map_mysql_error(&cfg, "query", &missing_err).status(),
            ADS_ERR_NOT_FOUND
        );

        let drv_err = mysql_async::Error::Driver(DriverError::ConnectionClosed);
        assert_eq!(
            map_mysql_error(&cfg, "io with mysql-secret-pw", &drv_err).status(),
            ADS_ERR_IO
        );
    }
}
