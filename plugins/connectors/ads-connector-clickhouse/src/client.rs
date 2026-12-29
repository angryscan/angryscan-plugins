//! `ClickHouse` HTTP(S) client with mandatory `readonly=1` enforcement and bounded streaming.

use ads_connector_common::retry::{RetryPolicy, is_transient_status, run_with_retry};
use ads_connector_common::tls::build_reqwest_client;
use ads_plugin_sdk::{SdkError, SdkResult};
use reqwest::Client;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::ClickHouseConfig;
use crate::sql_gen::{
    ChKeyKind, build_describe_columns_query, build_discover_tables_query,
    build_list_databases_query, parse_json_compact_row,
};

/// Maximum response body size for non-streaming queries (`ping`, `discover`, `describe`, `reveal`, keyset).
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum permitted single line length when streaming `JSONCompactEachRow`.
pub const MAX_STREAM_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum HTTP error response body bytes retained in streaming error diagnostics.
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Metadata for a discovered `ClickHouse` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredTable {
    /// Database name.
    pub database: String,
    /// Table name.
    pub table: String,
    /// Optional estimated size in bytes.
    pub total_bytes: Option<u64>,
}

/// Column descriptor for an inspected `ClickHouse` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnInfo {
    /// Column name.
    pub name: String,
    /// Logical key kind for cursor/reveal encoding.
    pub key_kind: ChKeyKind,
}

/// HTTP(S) client for read-only `ClickHouse` queries.
#[derive(Debug, Clone)]
pub struct ClickHouseClient {
    config: ClickHouseConfig,
    http: Client,
    endpoint: String,
}

impl ClickHouseClient {
    /// Constructs a new `ClickHouse` HTTP(S) client using `ads-connector-common::tls`.
    pub fn new(config: &ClickHouseConfig) -> SdkResult<Self> {
        let http = build_reqwest_client(config.query_timeout, &config.tls_config(), false)?;
        let mut parsed = Url::parse(&config.base_url()).map_err(|err| {
            SdkError::invalid_argument(
                config.sanitize_error(&format!("invalid ClickHouse endpoint URL: {err}")),
            )
        })?;
        parsed.set_fragment(None);
        parsed.set_query(None);
        parsed.query_pairs_mut().append_pair("readonly", "1");

        let has_readonly = parsed
            .query_pairs()
            .any(|(k, v)| k == "readonly" && v == "1");
        if !has_readonly || parsed.fragment().is_some() {
            return Err(SdkError::invalid_argument(
                "ClickHouse endpoint URL failed readonly=1 invariant check",
            ));
        }

        Ok(Self {
            config: config.clone(),
            http,
            endpoint: parsed.into(),
        })
    }

    /// Executes a raw read-only SQL query (`readonly=1` is ALWAYS attached) with bounded response size.
    pub async fn execute_readonly_query<C: Fn() -> bool>(
        &self,
        sql: &str,
        check_cancelled: C,
    ) -> SdkResult<String> {
        let policy = RetryPolicy {
            max_retries: 2,
            timeout: self.config.query_timeout,
            ..RetryPolicy::default()
        };

        run_with_retry(
            &policy,
            |_attempt| {
                let sql = sql.to_owned();
                async move { self.send_once_bounded(&sql).await }
            },
            |err| err.status() == ads_plugin_sdk::error::ADS_ERR_IO,
            check_cancelled,
        )
        .await
    }

    fn build_post(&self, sql: String) -> reqwest::RequestBuilder {
        let mut req = self
            .http
            .post(&self.endpoint)
            .header("X-ClickHouse-User", self.config.username.as_str())
            .body(sql);
        if !self.config.password.is_empty() {
            req = req.header("X-ClickHouse-Key", self.config.password.as_str());
        }
        req
    }

    async fn send_once_bounded(&self, sql: &str) -> SdkResult<String> {
        let mut resp = self
            .build_post(sql.to_owned())
            .send()
            .await
            .map_err(|err| {
                SdkError::io(
                    self.config
                        .sanitize_error(&format!("ClickHouse HTTP request failed: {err}")),
                )
            })?;

        let status = resp.status();
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            SdkError::io(self.config.sanitize_error(&format!(
                "failed to read ClickHouse HTTP response body: {err}"
            )))
        })? {
            if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(SdkError::resource_limit(format!(
                    "ClickHouse HTTP response exceeds MAX_RESPONSE_BYTES ({MAX_RESPONSE_BYTES})"
                )));
            }
            buf.extend_from_slice(&chunk);
        }

        let body = String::from_utf8(buf)
            .map_err(|_| SdkError::io("ClickHouse HTTP response body is not valid UTF-8"))?;

        if status.is_success() {
            return Ok(body);
        }

        Err(self.map_http_error(status.as_u16(), body.trim()))
    }

    fn map_http_error(&self, code: u16, body: &str) -> SdkError {
        let clean_body = self.config.sanitize_error(body);
        if code == 401 || code == 403 {
            return SdkError::auth_failed(format!(
                "ClickHouse authentication/authorization failed (HTTP {code}): {clean_body}"
            ));
        }
        if is_transient_status(code) {
            return SdkError::io(format!("ClickHouse transient HTTP {code}: {clean_body}"));
        }
        SdkError::invalid_argument(format!(
            "ClickHouse query failed (HTTP {code}): {clean_body}"
        ))
    }

    /// Spawns a background task that streams `FORMAT JSONCompactEachRow` line-by-line into a bounded channel.
    #[must_use]
    pub fn spawn_streaming_reader(
        &self,
        sql: String,
        expected_cols: usize,
        channel_capacity: usize,
        cancel_token: CancellationToken,
    ) -> mpsc::Receiver<SdkResult<Vec<Option<String>>>> {
        let (tx, rx) = mpsc::channel(channel_capacity.max(1));
        let client = self.clone();

        tokio::spawn(async move {
            let result = client
                .stream_compact_rows_to_channel(sql, expected_cols, &tx, &cancel_token)
                .await;
            if let Err(err) = result {
                let _ = tx.send(Err(err)).await;
            }
        });

        rx
    }

    async fn stream_compact_rows_to_channel(
        &self,
        sql: String,
        expected_cols: usize,
        tx: &mpsc::Sender<SdkResult<Vec<Option<String>>>>,
        cancel_token: &CancellationToken,
    ) -> SdkResult<()> {
        let mut resp = tokio::select! {
            biased;
            () = cancel_token.cancelled() => return Ok(()),
            res = self.build_post(sql).send() => res.map_err(|err| {
                SdkError::io(self.config.sanitize_error(&format!(
                    "ClickHouse streaming HTTP request failed: {err}"
                )))
            })?,
        };

        let status = resp.status();
        if !status.is_success() {
            let mut err_buf = Vec::new();
            while let Ok(Some(chunk)) = resp.chunk().await {
                let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(err_buf.len());
                if remaining == 0 {
                    break;
                }
                let take = chunk.len().min(remaining);
                err_buf.extend_from_slice(&chunk[..take]);
            }
            let body = String::from_utf8_lossy(&err_buf);
            return Err(self.map_http_error(status.as_u16(), body.trim()));
        }

        let mut line_buf: Vec<u8> = Vec::new();
        loop {
            let maybe_chunk = tokio::select! {
                biased;
                () = cancel_token.cancelled() => return Ok(()),
                chunk_res = resp.chunk() => chunk_res.map_err(|err| {
                    SdkError::io(self.config.sanitize_error(&format!(
                        "ClickHouse streaming read failed: {err}"
                    )))
                })?,
            };

            let Some(chunk) = maybe_chunk else {
                break;
            };

            for &byte in chunk.as_ref() {
                if byte == b'\n' {
                    if !emit_parsed_line(&mut line_buf, expected_cols, tx, cancel_token).await? {
                        return Ok(());
                    }
                } else {
                    if line_buf.len() >= MAX_STREAM_LINE_BYTES {
                        return Err(SdkError::resource_limit(format!(
                            "ClickHouse JSONCompactEachRow line exceeds MAX_STREAM_LINE_BYTES ({MAX_STREAM_LINE_BYTES})"
                        )));
                    }
                    line_buf.push(byte);
                }
            }
        }

        if !line_buf.is_empty() {
            let _ = emit_parsed_line(&mut line_buf, expected_cols, tx, cancel_token).await?;
        }
        Ok(())
    }

    /// Executes `SELECT version()` with `readonly=1`.
    pub async fn ping<C: Fn() -> bool>(&self, check_cancelled: C) -> SdkResult<String> {
        let body = self
            .execute_readonly_query("SELECT version() FORMAT TabSeparated", check_cancelled)
            .await?;
        Ok(body.trim().to_owned())
    }

    /// Lists non-system databases from `system.databases` with `readonly=1`.
    pub async fn list_databases<C: Fn() -> bool>(
        &self,
        check_cancelled: C,
    ) -> SdkResult<Vec<String>> {
        let sql = build_list_databases_query(&self.config.databases)?;
        let rows = self.query_compact_rows(&sql, 1, check_cancelled).await?;
        let mut databases = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(name) = row[0].clone() {
                databases.push(name);
            }
        }
        Ok(databases)
    }

    /// Discovers non-system tables with `readonly=1`.
    pub async fn discover_tables<C: Fn() -> bool>(
        &self,
        check_cancelled: C,
    ) -> SdkResult<Vec<DiscoveredTable>> {
        self.discover_tables_for_databases(&self.config.databases, check_cancelled)
            .await
    }

    /// Discovers non-system tables restricted to `databases` (or all non-system DBs if empty).
    pub async fn discover_tables_for_databases<C: Fn() -> bool>(
        &self,
        databases: &[String],
        check_cancelled: C,
    ) -> SdkResult<Vec<DiscoveredTable>> {
        let sql = build_discover_tables_query(databases)?;
        let rows = self.query_compact_rows(&sql, 3, check_cancelled).await?;
        let mut tables = Vec::with_capacity(rows.len());
        for row in rows {
            let Some(database) = row[0].clone() else {
                continue;
            };
            let Some(table) = row[1].clone() else {
                continue;
            };
            let total_bytes = row[2].as_deref().and_then(|s| s.parse::<u64>().ok());
            tables.push(DiscoveredTable {
                database,
                table,
                total_bytes,
            });
        }
        Ok(tables)
    }

    /// Inspects columns of `database.table` with `readonly=1`.
    pub async fn describe_columns<C: Fn() -> bool>(
        &self,
        database: &str,
        table: &str,
        check_cancelled: C,
    ) -> SdkResult<Vec<ColumnInfo>> {
        let sql = build_describe_columns_query(database, table)?;
        let rows = self.query_compact_rows(&sql, 2, check_cancelled).await?;
        let mut cols = Vec::with_capacity(rows.len());
        for row in rows {
            let Some(name) = row[0].clone() else {
                continue;
            };
            let ch_type = row[1].as_deref().unwrap_or("String");
            cols.push(ColumnInfo {
                name,
                key_kind: ChKeyKind::from_ch_type(ch_type),
            });
        }
        if cols.is_empty() {
            return Err(SdkError::not_found(format!(
                "ClickHouse table '{database}.{table}' not found or has no columns"
            )));
        }
        Ok(cols)
    }

    /// Executes a `FORMAT JSONCompactEachRow` query and parses all lines.
    pub async fn query_compact_rows<C: Fn() -> bool>(
        &self,
        sql: &str,
        expected_cols: usize,
        check_cancelled: C,
    ) -> SdkResult<Vec<Vec<Option<String>>>> {
        let body = self.execute_readonly_query(sql, check_cancelled).await?;
        let mut rows = Vec::new();
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            rows.push(parse_json_compact_row(trimmed, expected_cols)?);
        }
        Ok(rows)
    }
}

async fn emit_parsed_line(
    line_buf: &mut Vec<u8>,
    expected_cols: usize,
    tx: &mpsc::Sender<SdkResult<Vec<Option<String>>>>,
    cancel_token: &CancellationToken,
) -> SdkResult<bool> {
    let raw_bytes = std::mem::take(line_buf);
    let line = String::from_utf8(raw_bytes)
        .map_err(|_| SdkError::io("ClickHouse streaming line is not valid UTF-8"))?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(true);
    }
    let parsed = parse_json_compact_row(trimmed, expected_cols)?;
    tokio::select! {
        biased;
        () = cancel_token.cancelled() => Ok(false),
        send_res = tx.send(Ok(parsed)) => Ok(send_res.is_ok()),
    }
}
