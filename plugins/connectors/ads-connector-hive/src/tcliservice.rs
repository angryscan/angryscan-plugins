//! Pure-Rust Apache `HiveServer2` `TCLIService` (v7–v11) client over binary TCP/TLS (`SASL PLAIN`/`NOSASL`) and HTTP Basic.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use ads_connector_common::tls::{build_reqwest_client, build_rustls_client_config};
use ads_plugin_sdk::{SdkError, SdkResult};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use crate::config::{HiveAuthMode, HiveConfig, HiveTransportMode};
use crate::thrift::{
    MAX_THRIFT_FRAME_BYTES, MAX_THRIFT_ITEMS, MAX_THRIFT_SKIP_DEPTH, MAX_THRIFT_STRING_BYTES,
    MSG_TYPE_CALL, MSG_TYPE_EXCEPTION, MSG_TYPE_REPLY, SASL_STATUS_BAD, SASL_STATUS_COMPLETE,
    SASL_STATUS_ERROR, SASL_STATUS_OK, SASL_STATUS_START, T_BOOL, T_BYTE, T_DOUBLE, T_I16, T_I32,
    T_I64, T_LIST, T_MAP, T_SET, T_STOP, T_STRING, T_STRUCT, ThriftReader, ThriftWriter, VERSION_1,
    encode_sasl_frame, encode_sasl_plain_payload, encode_thrift_frame,
};

/// `HiveServer2` protocol version V8 (supported by `HiveServer2` v7–v11).
pub const PROTOCOL_VERSION_V8: i32 = 7;

const STATUS_SUCCESS: i32 = 0;
const STATUS_SUCCESS_WITH_INFO: i32 = 1;

const OP_STATE_INITIALIZED: i32 = 0;
const OP_STATE_RUNNING: i32 = 1;
const OP_STATE_FINISHED: i32 = 2;
const OP_STATE_PENDING: i32 = 7;

const FETCH_NEXT: i32 = 0;
const MAX_PREALLOC_ITEMS: usize = 1_024;
const STREAM_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Opaque Thrift handle identifier (`guid` + `secret`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleId {
    /// 16-byte handle GUID.
    pub guid: Vec<u8>,
    /// 16-byte handle secret.
    pub secret: Vec<u8>,
}

/// Discovered Hive table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredHiveTable {
    /// Database (schema) name.
    pub database: String,
    /// Table name.
    pub table: String,
}

/// Column metadata from `GetColumns`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiveColumnInfo {
    /// Column name.
    pub name: String,
    /// Hive SQL type name (e.g. `INT`, `BIGINT`, `STRING`).
    pub type_name: String,
}

/// Logical key type inferred from Hive column type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HiveKeyKind {
    /// Signed integer (`TINYINT`, `SMALLINT`, `INT`, `BIGINT`).
    Int,
    /// String/text key.
    String,
}

impl HiveKeyKind {
    /// Infers [`HiveKeyKind`] from a Hive SQL type name.
    #[must_use]
    pub fn from_hive_type(type_name: &str) -> Self {
        match type_name.trim().to_ascii_uppercase().as_str() {
            "TINYINT" | "SMALLINT" | "INT" | "INTEGER" | "BIGINT" => Self::Int,
            _ => Self::String,
        }
    }
}

enum BinaryStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for BinaryStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for BinaryStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

enum HiveTransport {
    Binary {
        stream: BinaryStream,
        framed: bool,
    },
    Http {
        client: reqwest::Client,
        endpoint: String,
        auth_header: Zeroizing<String>,
    },
}

/// Active `HiveServer2` `TCLIService` client with an open session.
pub struct HiveClient {
    config: HiveConfig,
    transport: HiveTransport,
    session_handle: Option<HandleId>,
    seq_id: i32,
}

impl fmt::Debug for HiveClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HiveClient")
            .field("config", &self.config)
            .field("has_session", &self.session_handle.is_some())
            .field("seq_id", &self.seq_id)
            .finish_non_exhaustive()
    }
}

impl HiveClient {
    /// Connects to `HiveServer2` and opens a `TCLIService` session.
    pub async fn connect_and_open_session(config: &HiveConfig) -> SdkResult<(Self, i32)> {
        let transport = match config.transport_mode {
            HiveTransportMode::Binary => connect_binary_transport(config).await?,
            HiveTransportMode::Http => connect_http_transport(config)?,
        };
        let mut client = Self {
            config: config.clone(),
            transport,
            session_handle: None,
            seq_id: 0,
        };
        let (session_handle, server_proto) = client.open_session().await?;
        client.session_handle = Some(session_handle);
        Ok((client, server_proto))
    }

    fn next_seq(&mut self) -> i32 {
        self.seq_id = self.seq_id.wrapping_add(1);
        self.seq_id
    }

    async fn rpc_call(&mut self, request_bytes: &[u8]) -> SdkResult<Vec<u8>> {
        let timeout = self.config.query_timeout;
        let config_ref = &self.config;
        match &mut self.transport {
            HiveTransport::Binary { stream, framed } => {
                let is_framed = *framed;
                tokio::time::timeout(timeout, async move {
                    if is_framed {
                        let frame = Zeroizing::new(encode_thrift_frame(request_bytes)?);
                        stream.write_all(&frame).await.map_err(|err| {
                            SdkError::io(
                                config_ref
                                    .sanitize_error(&format!("Hive binary write failed: {err}")),
                            )
                        })?;
                        stream.flush().await.map_err(|err| {
                            SdkError::io(
                                config_ref
                                    .sanitize_error(&format!("Hive binary flush failed: {err}")),
                            )
                        })?;
                        read_length_prefixed_frame(stream).await
                    } else {
                        stream.write_all(request_bytes).await.map_err(|err| {
                            SdkError::io(
                                config_ref
                                    .sanitize_error(&format!("Hive NOSASL write failed: {err}")),
                            )
                        })?;
                        stream.flush().await.map_err(|err| {
                            SdkError::io(
                                config_ref
                                    .sanitize_error(&format!("Hive NOSASL flush failed: {err}")),
                            )
                        })?;
                        read_unframed_thrift_message(stream).await
                    }
                })
                .await
                .map_err(|_| SdkError::io("HiveServer2 RPC timed out"))?
            }
            HiveTransport::Http {
                client,
                endpoint,
                auth_header,
            } => {
                let resp = tokio::time::timeout(
                    timeout,
                    client
                        .post(endpoint.as_str())
                        .header("Authorization", auth_header.as_str())
                        .header("Content-Type", "application/x-thrift")
                        .body(request_bytes.to_vec())
                        .send(),
                )
                .await
                .map_err(|_| SdkError::io("HiveServer2 HTTP RPC timed out"))?
                .map_err(|err| {
                    SdkError::io(
                        config_ref
                            .sanitize_error(&format!("HiveServer2 HTTP request failed: {err}")),
                    )
                })?;

                let status = resp.status();
                let bytes = resp.bytes().await.map_err(|err| {
                    SdkError::io(config_ref.sanitize_error(&format!(
                        "failed to read HiveServer2 HTTP response: {err}"
                    )))
                })?;

                if status.as_u16() == 401 || status.as_u16() == 403 {
                    return Err(SdkError::auth_failed(format!(
                        "HiveServer2 HTTP authentication failed (HTTP {})",
                        status.as_u16()
                    )));
                }
                if !status.is_success() {
                    return Err(SdkError::io(format!(
                        "HiveServer2 HTTP RPC failed with status {}",
                        status.as_u16()
                    )));
                }
                if bytes.len() > MAX_THRIFT_FRAME_BYTES {
                    return Err(SdkError::resource_limit(
                        "HiveServer2 HTTP Thrift response exceeds MAX_THRIFT_FRAME_BYTES",
                    ));
                }
                Ok(bytes.to_vec())
            }
        }
    }

    async fn open_session(&mut self) -> SdkResult<(HandleId, i32)> {
        let seq = self.next_seq();
        let mut w = ThriftWriter::new();
        w.write_message_begin("OpenSession", MSG_TYPE_CALL, seq);
        w.write_field_begin(T_STRUCT, 1);
        w.write_field_begin(T_I32, 1);
        w.write_i32(PROTOCOL_VERSION_V8);
        if !self.config.username.is_empty() {
            w.write_field_begin(T_STRING, 2);
            w.write_string(&self.config.username);
        }
        if !self.config.password.is_empty() {
            w.write_field_begin(T_STRING, 3);
            w.write_string(&self.config.password);
        }
        w.write_field_stop(); // TOpenSessionReq
        w.write_field_stop(); // args

        let req_bytes = Zeroizing::new(w.into_bytes());
        let reply = self.rpc_call(&req_bytes).await?;
        let mut r = ThriftReader::new(&reply);
        read_reply_envelope(&mut r, "OpenSession", seq)?;

        let mut status_ok = false;
        let mut status_msg = None;
        let mut server_proto = PROTOCOL_VERSION_V8;
        let mut session_handle = None;

        while let Some((ft, fid)) = r.read_field_begin()? {
            if fid == 0 && ft == T_STRUCT {
                while let Some((rf_t, rf_id)) = r.read_field_begin()? {
                    match (rf_id, rf_t) {
                        (1, T_STRUCT) => {
                            let (ok, msg) = read_tstatus(&mut r)?;
                            status_ok = ok;
                            status_msg = msg;
                        }
                        (2, T_I32) => server_proto = r.read_i32()?,
                        (3, T_STRUCT) => session_handle = Some(read_session_handle(&mut r)?),
                        _ => r.skip(rf_t, 0)?,
                    }
                }
            } else {
                r.skip(ft, 0)?;
            }
        }

        if !status_ok {
            return Err(SdkError::auth_failed(self.config.sanitize_error(
                status_msg.as_deref().unwrap_or("OpenSession rejected"),
            )));
        }
        let handle = session_handle
            .ok_or_else(|| SdkError::io("OpenSession response missing sessionHandle"))?;
        Ok((handle, server_proto))
    }

    /// Closes the active `HiveServer2` session cleanly.
    pub async fn close_session(&mut self) -> SdkResult<()> {
        let Some(handle) = self.session_handle.take() else {
            return Ok(());
        };
        let seq = self.next_seq();
        let mut w = ThriftWriter::new();
        w.write_message_begin("CloseSession", MSG_TYPE_CALL, seq);
        w.write_field_begin(T_STRUCT, 1);
        write_session_handle_field(&mut w, 1, &handle);
        w.write_field_stop();
        w.write_field_stop();

        let reply = self.rpc_call(&w.into_bytes()).await?;
        let mut r = ThriftReader::new(&reply);
        read_reply_envelope(&mut r, "CloseSession", seq)?;
        consume_status_only_reply(&mut r, &self.config)
    }

    /// Lists tables in `database` via `GetTables` + `FetchResults`.
    pub async fn get_tables(&mut self, database: &str) -> SdkResult<Vec<DiscoveredHiveTable>> {
        let session = self.require_session()?;
        let seq = self.next_seq();
        let escaped_db = escape_like_pattern(database);
        let mut w = ThriftWriter::new();
        w.write_message_begin("GetTables", MSG_TYPE_CALL, seq);
        w.write_field_begin(T_STRUCT, 1);
        write_session_handle_field(&mut w, 1, &session);
        w.write_field_begin(T_STRING, 3);
        w.write_string(&escaped_db);
        w.write_field_begin(T_STRING, 4);
        w.write_string("%");
        w.write_field_stop();
        w.write_field_stop();

        let reply = self.rpc_call(&w.into_bytes()).await?;
        let op = parse_operation_handle_reply(&reply, "GetTables", seq, &self.config)?;
        let rows_res = self.fetch_all_rows(&op, 1000).await;
        let _ = self.close_operation(&op).await;
        let rows = rows_res?;

        let mut tables = Vec::new();
        for row in rows {
            // Standard GetTables columns: 0=CAT, 1=TABLE_SCHEM, 2=TABLE_NAME, 3=TABLE_TYPE
            let db = row
                .get(1)
                .and_then(Clone::clone)
                .unwrap_or_else(|| database.to_owned());
            if db != database {
                continue;
            }
            if let Some(table) = row.get(2).and_then(Clone::clone)
                && !table.is_empty()
            {
                tables.push(DiscoveredHiveTable {
                    database: db,
                    table,
                });
            }
        }
        Ok(tables)
    }

    /// Lists columns of `database.table` via `GetColumns` + `FetchResults`.
    pub async fn get_columns(
        &mut self,
        database: &str,
        table: &str,
    ) -> SdkResult<Vec<HiveColumnInfo>> {
        let session = self.require_session()?;
        let seq = self.next_seq();
        let escaped_db = escape_like_pattern(database);
        let escaped_tbl = escape_like_pattern(table);
        let mut w = ThriftWriter::new();
        w.write_message_begin("GetColumns", MSG_TYPE_CALL, seq);
        w.write_field_begin(T_STRUCT, 1);
        write_session_handle_field(&mut w, 1, &session);
        w.write_field_begin(T_STRING, 3);
        w.write_string(&escaped_db);
        w.write_field_begin(T_STRING, 4);
        w.write_string(&escaped_tbl);
        w.write_field_stop();
        w.write_field_stop();

        let reply = self.rpc_call(&w.into_bytes()).await?;
        let op = parse_operation_handle_reply(&reply, "GetColumns", seq, &self.config)?;
        let rows_res = self.fetch_all_rows(&op, 1000).await;
        let _ = self.close_operation(&op).await;
        let rows = rows_res?;

        let mut cols = Vec::new();
        for row in rows {
            // Standard GetColumns: 1=TABLE_SCHEM, 2=TABLE_NAME, 3=COLUMN_NAME, 5=TYPE_NAME
            if let Some(row_db) = row.get(1).and_then(Option::as_deref)
                && row_db != database
            {
                continue;
            }
            if let Some(row_tbl) = row.get(2).and_then(Option::as_deref)
                && row_tbl != table
            {
                continue;
            }
            if let Some(name) = row.get(3).and_then(Clone::clone)
                && !name.is_empty()
            {
                let type_name = row
                    .get(5)
                    .and_then(Clone::clone)
                    .unwrap_or_else(|| String::from("STRING"));
                cols.push(HiveColumnInfo { name, type_name });
            }
        }
        if cols.is_empty() {
            return Err(SdkError::not_found(format!(
                "Hive table '{database}.{table}' not found or has no columns"
            )));
        }
        Ok(cols)
    }

    /// Executes a read-only Hive SQL statement and polls `GetOperationStatus` until finished.
    pub async fn execute_statement(&mut self, sql: &str) -> SdkResult<HandleId> {
        let session = self.require_session()?;
        let seq = self.next_seq();
        let mut w = ThriftWriter::new();
        w.write_message_begin("ExecuteStatement", MSG_TYPE_CALL, seq);
        w.write_field_begin(T_STRUCT, 1);
        write_session_handle_field(&mut w, 1, &session);
        w.write_field_begin(T_STRING, 2);
        w.write_string(sql);
        w.write_field_begin(T_BOOL, 4);
        w.write_bool(false);
        w.write_field_stop();
        w.write_field_stop();

        let reply = self.rpc_call(&w.into_bytes()).await?;
        let op = parse_operation_handle_reply(&reply, "ExecuteStatement", seq, &self.config)?;
        if let Err(err) = self.wait_operation_finished(&op).await {
            let _ = self.close_operation(&op).await;
            return Err(err);
        }
        Ok(op)
    }

    /// Polls `GetOperationStatus` until the operation reaches `FINISHED`, bounded by `query_timeout`.
    pub async fn wait_operation_finished(&mut self, op: &HandleId) -> SdkResult<()> {
        let deadline = tokio::time::Instant::now() + self.config.query_timeout;
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(SdkError::io(
                    "HiveServer2 operation exceeded query_timeout waiting for completion",
                ));
            }

            let seq = self.next_seq();
            let mut w = ThriftWriter::new();
            w.write_message_begin("GetOperationStatus", MSG_TYPE_CALL, seq);
            w.write_field_begin(T_STRUCT, 1);
            write_operation_handle_field(&mut w, 1, op);
            w.write_field_stop();
            w.write_field_stop();

            let reply = self.rpc_call(&w.into_bytes()).await?;
            let mut r = ThriftReader::new(&reply);
            read_reply_envelope(&mut r, "GetOperationStatus", seq)?;

            let mut status_ok = false;
            let mut status_msg = None;
            let mut op_state: Option<i32> = None;
            let mut op_err = None;

            while let Some((ft, fid)) = r.read_field_begin()? {
                if fid == 0 && ft == T_STRUCT {
                    while let Some((rf_t, rf_id)) = r.read_field_begin()? {
                        match (rf_id, rf_t) {
                            (1, T_STRUCT) => {
                                let (ok, msg) = read_tstatus(&mut r)?;
                                status_ok = ok;
                                status_msg = msg;
                            }
                            (2, T_I32) => op_state = Some(r.read_i32()?),
                            (7, T_STRING) => op_err = Some(r.read_string()?),
                            _ => r.skip(rf_t, 0)?,
                        }
                    }
                } else {
                    r.skip(ft, 0)?;
                }
            }

            if !status_ok {
                return Err(SdkError::io(self.config.sanitize_error(
                    status_msg.as_deref().unwrap_or("GetOperationStatus failed"),
                )));
            }

            let state = op_state.ok_or_else(|| {
                SdkError::io("GetOperationStatus response missing operationState")
            })?;

            match state {
                OP_STATE_FINISHED => return Ok(()),
                OP_STATE_INITIALIZED | OP_STATE_RUNNING | OP_STATE_PENDING => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Err(SdkError::io(
                            "HiveServer2 operation exceeded query_timeout waiting for completion",
                        ));
                    }
                    let sleep_for = std::time::Duration::from_millis(50)
                        .min(deadline.saturating_duration_since(now));
                    tokio::time::sleep(sleep_for).await;
                }
                other => {
                    let detail = op_err.unwrap_or_else(|| format!("operation state {other}"));
                    return Err(SdkError::io(self.config.sanitize_error(&detail)));
                }
            }
        }
    }

    /// Fetches up to `max_rows` rows from an open operation handle.
    pub async fn fetch_results(
        &mut self,
        op: &HandleId,
        max_rows: i64,
    ) -> SdkResult<(Vec<Vec<Option<String>>>, bool)> {
        let seq = self.next_seq();
        let mut w = ThriftWriter::new();
        w.write_message_begin("FetchResults", MSG_TYPE_CALL, seq);
        w.write_field_begin(T_STRUCT, 1);
        write_operation_handle_field(&mut w, 1, op);
        w.write_field_begin(T_I32, 2);
        w.write_i32(FETCH_NEXT);
        w.write_field_begin(T_I64, 3);
        w.write_i64(max_rows);
        w.write_field_stop();
        w.write_field_stop();

        let reply = self.rpc_call(&w.into_bytes()).await?;
        let mut r = ThriftReader::new(&reply);
        read_reply_envelope(&mut r, "FetchResults", seq)?;

        let mut status_ok = false;
        let mut status_msg = None;
        let mut has_more = false;
        let mut rows = Vec::new();

        while let Some((ft, fid)) = r.read_field_begin()? {
            if fid == 0 && ft == T_STRUCT {
                while let Some((rf_t, rf_id)) = r.read_field_begin()? {
                    match (rf_id, rf_t) {
                        (1, T_STRUCT) => {
                            let (ok, msg) = read_tstatus(&mut r)?;
                            status_ok = ok;
                            status_msg = msg;
                        }
                        (2, T_BOOL) => has_more = r.read_bool()?,
                        (3, T_STRUCT) => rows = read_trowset(&mut r)?,
                        _ => r.skip(rf_t, 0)?,
                    }
                }
            } else {
                r.skip(ft, 0)?;
            }
        }

        if !status_ok {
            return Err(SdkError::io(self.config.sanitize_error(
                status_msg.as_deref().unwrap_or("FetchResults failed"),
            )));
        }
        Ok((rows, has_more))
    }

    async fn fetch_all_rows(
        &mut self,
        op: &HandleId,
        batch_size: i64,
    ) -> SdkResult<Vec<Vec<Option<String>>>> {
        let mut all = Vec::new();
        loop {
            // Canonical HiveServer2 EOF is an empty row batch (`hasMoreRows` is unreliable per HIVE-12282).
            let (batch, _has_more) = self.fetch_results(op, batch_size).await?;
            if batch.is_empty() {
                break;
            }
            all.extend(batch);
        }
        Ok(all)
    }

    /// Closes an open operation handle.
    pub async fn close_operation(&mut self, op: &HandleId) -> SdkResult<()> {
        let seq = self.next_seq();
        let mut w = ThriftWriter::new();
        w.write_message_begin("CloseOperation", MSG_TYPE_CALL, seq);
        w.write_field_begin(T_STRUCT, 1);
        write_operation_handle_field(&mut w, 1, op);
        w.write_field_stop();
        w.write_field_stop();

        let reply = self.rpc_call(&w.into_bytes()).await?;
        let mut r = ThriftReader::new(&reply);
        read_reply_envelope(&mut r, "CloseOperation", seq)?;
        consume_status_only_reply(&mut r, &self.config)
    }

    fn require_session(&self) -> SdkResult<HandleId> {
        self.session_handle
            .clone()
            .ok_or_else(|| SdkError::io("HiveServer2 session is not open"))
    }
}

fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

async fn connect_binary_transport(config: &HiveConfig) -> SdkResult<HiveTransport> {
    let addr = format!("{}:{}", config.host, config.port);
    let tcp = tokio::time::timeout(config.connect_timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| SdkError::io("HiveServer2 TCP connect timed out"))?
        .map_err(|err| {
            SdkError::io(config.sanitize_error(&format!(
                "failed to connect to HiveServer2 at {addr}: {err}"
            )))
        })?;

    let mut stream = if config.tls_enabled {
        let tls_cfg = build_rustls_client_config(&config.tls_config())?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(config.host.clone()).map_err(|_| {
            SdkError::invalid_argument(format!("invalid TLS server name '{}'", config.host))
        })?;
        let tls_stream =
            tokio::time::timeout(config.connect_timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| SdkError::io("HiveServer2 TLS handshake timed out"))?
                .map_err(|err| {
                    SdkError::io(
                        config.sanitize_error(&format!("HiveServer2 TLS handshake failed: {err}")),
                    )
                })?;
        BinaryStream::Tls(Box::new(tls_stream))
    } else {
        BinaryStream::Plain(tcp)
    };

    match config.auth_mode {
        HiveAuthMode::Plain => {
            perform_sasl_plain_handshake(&mut stream, config).await?;
            Ok(HiveTransport::Binary {
                stream,
                framed: true,
            })
        }
        HiveAuthMode::NoSasl => Ok(HiveTransport::Binary {
            stream,
            framed: false,
        }),
    }
}

async fn perform_sasl_plain_handshake(
    stream: &mut BinaryStream,
    config: &HiveConfig,
) -> SdkResult<()> {
    let start_frame = encode_sasl_frame(SASL_STATUS_START, b"PLAIN");
    let plain_payload = encode_sasl_plain_payload(&config.username, &config.password);
    let ok_frame = Zeroizing::new(encode_sasl_frame(SASL_STATUS_OK, &plain_payload));

    tokio::time::timeout(config.connect_timeout, async {
        stream.write_all(&start_frame).await.map_err(|err| {
            SdkError::io(config.sanitize_error(&format!("SASL START write failed: {err}")))
        })?;
        stream.write_all(&ok_frame).await.map_err(|err| {
            SdkError::io(config.sanitize_error(&format!("SASL PLAIN write failed: {err}")))
        })?;
        stream.flush().await.map_err(|err| {
            SdkError::io(config.sanitize_error(&format!("SASL flush failed: {err}")))
        })?;

        let mut header = [0_u8; 5];
        stream.read_exact(&mut header).await.map_err(|err| {
            SdkError::auth_failed(
                config.sanitize_error(&format!("SASL response read failed: {err}")),
            )
        })?;
        let status = header[0];
        let payload_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if payload_len > 64 * 1024 {
            return Err(SdkError::resource_limit(
                "SASL response payload exceeds 64 KiB limit",
            ));
        }
        let mut resp_payload = vec![0_u8; payload_len];
        if payload_len > 0 {
            stream.read_exact(&mut resp_payload).await.map_err(|err| {
                SdkError::auth_failed(
                    config.sanitize_error(&format!("SASL payload read failed: {err}")),
                )
            })?;
        }

        match status {
            SASL_STATUS_COMPLETE => Ok(()),
            SASL_STATUS_BAD | SASL_STATUS_ERROR => Err(SdkError::auth_failed(
                "HiveServer2 SASL PLAIN authentication rejected",
            )),
            other => Err(SdkError::auth_failed(format!(
                "unexpected HiveServer2 SASL status byte: {other}"
            ))),
        }
    })
    .await
    .map_err(|_| SdkError::io("HiveServer2 SASL PLAIN handshake timed out"))?
}

fn connect_http_transport(config: &HiveConfig) -> SdkResult<HiveTransport> {
    let client = build_reqwest_client(config.query_timeout, &config.tls_config(), false)?;
    let creds = Zeroizing::new(format!("{}:{}", config.username, config.password.as_str()));
    let auth_header = Zeroizing::new(format!("Basic {}", STANDARD.encode(creds.as_bytes())));
    Ok(HiveTransport::Http {
        client,
        endpoint: config.http_endpoint_url(),
        auth_header,
    })
}

async fn read_length_prefixed_frame(stream: &mut BinaryStream) -> SdkResult<Vec<u8>> {
    let mut len_buf = [0_u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|err| SdkError::io(format!("failed to read Thrift frame length: {err}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_THRIFT_FRAME_BYTES {
        return Err(SdkError::resource_limit(format!(
            "invalid Thrift frame length: {len} (max {MAX_THRIFT_FRAME_BYTES})"
        )));
    }
    let mut payload = vec![0_u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|err| SdkError::io(format!("failed to read Thrift frame payload: {err}")))?;
    Ok(payload)
}

/// Reads a single unframed `TBinaryProtocol` message (NOSASL mode) in a single `O(N)` pass,
/// returning protocol or resource-limit errors immediately without rescanning from byte 0.
async fn read_unframed_thrift_message<R: AsyncRead + Unpin + Send>(
    stream: &mut R,
) -> SdkResult<Vec<u8>> {
    let mut out = Vec::with_capacity(256);

    let first_i32 = read_and_append_i32(stream, &mut out).await?;
    if first_i32 < 0 {
        let raw = u32::from_be_bytes(first_i32.to_be_bytes());
        let version = raw & 0xffff_0000;
        if version != VERSION_1 {
            return Err(SdkError::io(format!(
                "unsupported Thrift binary protocol version: 0x{version:08x}"
            )));
        }
        let name_len = read_and_append_len(stream, &mut out, MAX_THRIFT_STRING_BYTES).await?;
        read_and_append_exact(stream, &mut out, name_len).await?;
        // seq_id (i32)
        read_and_append_exact(stream, &mut out, 4).await?;
    } else {
        let name_len = usize::try_from(first_i32)
            .map_err(|_| SdkError::io("negative Thrift message name length"))?;
        if name_len > MAX_THRIFT_STRING_BYTES {
            return Err(SdkError::resource_limit(
                "Thrift message name exceeds MAX_THRIFT_STRING_BYTES",
            ));
        }
        read_and_append_exact(stream, &mut out, name_len).await?;
        // msg_type (1 byte) + seq_id (4 bytes)
        read_and_append_exact(stream, &mut out, 5).await?;
    }

    stream_read_thrift_value(stream, &mut out, T_STRUCT, 0).await?;
    Ok(out)
}

async fn read_and_append_exact<R: AsyncRead + Unpin>(
    stream: &mut R,
    out: &mut Vec<u8>,
    n: usize,
) -> SdkResult<()> {
    let target_len = out
        .len()
        .checked_add(n)
        .ok_or_else(|| SdkError::resource_limit("NOSASL Thrift message length overflow"))?;
    if target_len > MAX_THRIFT_FRAME_BYTES {
        return Err(SdkError::resource_limit(
            "NOSASL Thrift response exceeds MAX_THRIFT_FRAME_BYTES",
        ));
    }

    let mut remaining = n;
    let mut chunk = vec![0_u8; remaining.min(STREAM_READ_CHUNK_BYTES)];
    while remaining > 0 {
        let to_read = remaining.min(chunk.len());
        let read_n = stream
            .read(&mut chunk[..to_read])
            .await
            .map_err(|err| SdkError::io(format!("error reading NOSASL Thrift response: {err}")))?;
        if read_n == 0 {
            return Err(SdkError::io(format!(
                "unexpected EOF reading NOSASL Thrift response: {remaining} bytes remaining"
            )));
        }
        out.extend_from_slice(&chunk[..read_n]);
        remaining -= read_n;
    }
    Ok(())
}

async fn read_and_append_u8<R: AsyncRead + Unpin>(
    stream: &mut R,
    out: &mut Vec<u8>,
) -> SdkResult<u8> {
    read_and_append_exact(stream, out, 1).await?;
    Ok(out[out.len() - 1])
}

async fn read_and_append_i32<R: AsyncRead + Unpin>(
    stream: &mut R,
    out: &mut Vec<u8>,
) -> SdkResult<i32> {
    read_and_append_exact(stream, out, 4).await?;
    let s = &out[out.len() - 4..];
    Ok(i32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

async fn read_and_append_len<R: AsyncRead + Unpin>(
    stream: &mut R,
    out: &mut Vec<u8>,
    max_len: usize,
) -> SdkResult<usize> {
    let raw = read_and_append_i32(stream, out).await?;
    if raw < 0 {
        return Err(SdkError::io(format!("negative Thrift length: {raw}")));
    }
    let len = usize::try_from(raw).map_err(|_| SdkError::io("Thrift length overflows usize"))?;
    if len > max_len {
        return Err(SdkError::resource_limit(format!(
            "Thrift length exceeds limit ({len} > {max_len})"
        )));
    }
    Ok(len)
}

fn stream_read_thrift_value<'a, R: AsyncRead + Unpin + Send>(
    stream: &'a mut R,
    out: &'a mut Vec<u8>,
    field_type: u8,
    depth: usize,
) -> Pin<Box<dyn Future<Output = SdkResult<()>> + Send + 'a>> {
    Box::pin(async move {
        if depth >= MAX_THRIFT_SKIP_DEPTH {
            return Err(SdkError::resource_limit(format!(
                "Thrift nesting exceeded MAX_THRIFT_SKIP_DEPTH ({MAX_THRIFT_SKIP_DEPTH})"
            )));
        }
        match field_type {
            T_BOOL | T_BYTE => read_and_append_exact(stream, out, 1).await,
            T_I16 => read_and_append_exact(stream, out, 2).await,
            T_I32 => read_and_append_exact(stream, out, 4).await,
            T_I64 | T_DOUBLE => read_and_append_exact(stream, out, 8).await,
            T_STRING => {
                let len = read_and_append_len(stream, out, MAX_THRIFT_STRING_BYTES).await?;
                read_and_append_exact(stream, out, len).await
            }
            T_STRUCT => {
                loop {
                    let ft = read_and_append_u8(stream, out).await?;
                    if ft == T_STOP {
                        break;
                    }
                    // field_id (i16)
                    read_and_append_exact(stream, out, 2).await?;
                    stream_read_thrift_value(stream, out, ft, depth + 1).await?;
                }
                Ok(())
            }
            T_LIST | T_SET => {
                let elem_type = read_and_append_u8(stream, out).await?;
                let count = read_and_append_len(stream, out, MAX_THRIFT_ITEMS).await?;
                for _ in 0..count {
                    stream_read_thrift_value(stream, out, elem_type, depth + 1).await?;
                }
                Ok(())
            }
            T_MAP => {
                let key_type = read_and_append_u8(stream, out).await?;
                let val_type = read_and_append_u8(stream, out).await?;
                let count = read_and_append_len(stream, out, MAX_THRIFT_ITEMS).await?;
                for _ in 0..count {
                    stream_read_thrift_value(stream, out, key_type, depth + 1).await?;
                    stream_read_thrift_value(stream, out, val_type, depth + 1).await?;
                }
                Ok(())
            }
            other => Err(SdkError::io(format!(
                "unknown Thrift field type tag: {other}"
            ))),
        }
    })
}

fn write_handle_id(w: &mut ThriftWriter, handle: &HandleId) {
    w.write_field_begin(T_STRING, 1);
    w.write_bytes(&handle.guid);
    w.write_field_begin(T_STRING, 2);
    w.write_bytes(&handle.secret);
    w.write_field_stop();
}

fn write_session_handle_field(w: &mut ThriftWriter, field_id: i16, handle: &HandleId) {
    w.write_field_begin(T_STRUCT, field_id);
    w.write_field_begin(T_STRUCT, 1);
    write_handle_id(w, handle);
    w.write_field_stop();
}

fn write_operation_handle_field(w: &mut ThriftWriter, field_id: i16, handle: &HandleId) {
    w.write_field_begin(T_STRUCT, field_id);
    w.write_field_begin(T_STRUCT, 1);
    write_handle_id(w, handle);
    w.write_field_begin(T_I32, 2);
    w.write_i32(0);
    w.write_field_begin(T_BOOL, 3);
    w.write_bool(true);
    w.write_field_stop();
}

fn read_reply_envelope(
    r: &mut ThriftReader<'_>,
    expected_method: &str,
    expected_seq: i32,
) -> SdkResult<()> {
    let (name, msg_type, seq) = r.read_message_begin()?;
    if seq != expected_seq {
        return Err(SdkError::io(format!(
            "Thrift reply seq_id mismatch for {expected_method}: expected {expected_seq}, got {seq}"
        )));
    }
    if !name.is_empty() && name != expected_method {
        return Err(SdkError::io(format!(
            "Thrift reply method mismatch: expected {expected_method}, got {name}"
        )));
    }
    if msg_type == MSG_TYPE_EXCEPTION {
        let mut msg = String::from("Thrift TApplicationException");
        while let Some((ft, fid)) = r.read_field_begin()? {
            if fid == 1 && ft == T_STRING {
                msg = r.read_string()?;
            } else {
                r.skip(ft, 0)?;
            }
        }
        return Err(SdkError::io(format!("{expected_method} exception: {msg}")));
    }
    if msg_type != MSG_TYPE_REPLY {
        return Err(SdkError::io(format!(
            "unexpected Thrift message type {msg_type} for {expected_method}"
        )));
    }
    Ok(())
}

fn read_tstatus(r: &mut ThriftReader<'_>) -> SdkResult<(bool, Option<String>)> {
    let mut code = STATUS_SUCCESS;
    let mut err_msg = None;
    while let Some((ft, fid)) = r.read_field_begin()? {
        match (fid, ft) {
            (1, T_I32) => code = r.read_i32()?,
            (4, T_STRING) => err_msg = Some(r.read_string()?),
            _ => r.skip(ft, 0)?,
        }
    }
    let ok = code == STATUS_SUCCESS || code == STATUS_SUCCESS_WITH_INFO;
    Ok((ok, err_msg))
}

fn read_handle_id(r: &mut ThriftReader<'_>) -> SdkResult<HandleId> {
    let mut guid = Vec::new();
    let mut secret = Vec::new();
    while let Some((ft, fid)) = r.read_field_begin()? {
        match (fid, ft) {
            (1, T_STRING) => guid = r.read_bytes()?,
            (2, T_STRING) => secret = r.read_bytes()?,
            _ => r.skip(ft, 0)?,
        }
    }
    Ok(HandleId { guid, secret })
}

fn read_session_handle(r: &mut ThriftReader<'_>) -> SdkResult<HandleId> {
    let mut id = None;
    while let Some((ft, fid)) = r.read_field_begin()? {
        if fid == 1 && ft == T_STRUCT {
            id = Some(read_handle_id(r)?);
        } else {
            r.skip(ft, 0)?;
        }
    }
    id.ok_or_else(|| SdkError::io("TSessionHandle missing sessionId"))
}

fn read_operation_handle(r: &mut ThriftReader<'_>) -> SdkResult<HandleId> {
    let mut id = None;
    while let Some((ft, fid)) = r.read_field_begin()? {
        if fid == 1 && ft == T_STRUCT {
            id = Some(read_handle_id(r)?);
        } else {
            r.skip(ft, 0)?;
        }
    }
    id.ok_or_else(|| SdkError::io("TOperationHandle missing operationId"))
}

fn consume_status_only_reply(r: &mut ThriftReader<'_>, config: &HiveConfig) -> SdkResult<()> {
    let mut status_ok = true;
    let mut status_msg = None;
    while let Some((ft, fid)) = r.read_field_begin()? {
        if fid == 0 && ft == T_STRUCT {
            while let Some((rf_t, rf_id)) = r.read_field_begin()? {
                if rf_id == 1 && rf_t == T_STRUCT {
                    let (ok, msg) = read_tstatus(r)?;
                    status_ok = ok;
                    status_msg = msg;
                } else {
                    r.skip(rf_t, 0)?;
                }
            }
        } else {
            r.skip(ft, 0)?;
        }
    }
    if !status_ok {
        return Err(SdkError::io(config.sanitize_error(
            status_msg.as_deref().unwrap_or("HiveServer2 RPC error"),
        )));
    }
    Ok(())
}

fn parse_operation_handle_reply(
    reply: &[u8],
    method: &str,
    expected_seq: i32,
    config: &HiveConfig,
) -> SdkResult<HandleId> {
    let mut r = ThriftReader::new(reply);
    read_reply_envelope(&mut r, method, expected_seq)?;

    let mut status_ok = false;
    let mut status_msg = None;
    let mut op_handle = None;

    while let Some((ft, fid)) = r.read_field_begin()? {
        if fid == 0 && ft == T_STRUCT {
            while let Some((rf_t, rf_id)) = r.read_field_begin()? {
                match (rf_id, rf_t) {
                    (1, T_STRUCT) => {
                        let (ok, msg) = read_tstatus(&mut r)?;
                        status_ok = ok;
                        status_msg = msg;
                    }
                    (2, T_STRUCT) => op_handle = Some(read_operation_handle(&mut r)?),
                    _ => r.skip(rf_t, 0)?,
                }
            }
        } else {
            r.skip(ft, 0)?;
        }
    }

    if !status_ok {
        return Err(SdkError::io(
            config.sanitize_error(
                status_msg
                    .as_deref()
                    .unwrap_or("HiveServer2 operation failed"),
            ),
        ));
    }
    op_handle.ok_or_else(|| SdkError::io(format!("{method} response missing operationHandle")))
}

fn read_trowset(r: &mut ThriftReader<'_>) -> SdkResult<Vec<Vec<Option<String>>>> {
    let mut row_oriented: Vec<Vec<Option<String>>> = Vec::new();
    let mut columns: Vec<Vec<Option<String>>> = Vec::new();

    while let Some((ft, fid)) = r.read_field_begin()? {
        match (fid, ft) {
            (2, T_LIST) => {
                let (_elem, count) = r.read_list_begin()?;
                for _ in 0..count {
                    row_oriented.push(read_trow(r)?);
                }
            }
            (3, T_LIST) => {
                let (_elem, count) = r.read_list_begin()?;
                for _ in 0..count {
                    columns.push(read_tcolumn(r)?);
                }
            }
            _ => r.skip(ft, 0)?,
        }
    }

    if !columns.is_empty() {
        let num_rows = columns.first().map_or(0, Vec::len);
        let num_cols = columns.len();
        let mut transposed = Vec::with_capacity(num_rows);
        for row_idx in 0..num_rows {
            let mut row = Vec::with_capacity(num_cols);
            for col in &columns {
                row.push(col.get(row_idx).cloned().flatten());
            }
            transposed.push(row);
        }
        return Ok(transposed);
    }

    Ok(row_oriented)
}

fn read_trow(r: &mut ThriftReader<'_>) -> SdkResult<Vec<Option<String>>> {
    let mut vals = Vec::new();
    while let Some((ft, fid)) = r.read_field_begin()? {
        if fid == 1 && ft == T_LIST {
            let (_elem, count) = r.read_list_begin()?;
            for _ in 0..count {
                vals.push(read_tcolumn_value(r)?);
            }
        } else {
            r.skip(ft, 0)?;
        }
    }
    Ok(vals)
}

fn read_tcolumn_value(r: &mut ThriftReader<'_>) -> SdkResult<Option<String>> {
    let mut out = None;
    while let Some((ft, fid)) = r.read_field_begin()? {
        if ft == T_STRUCT {
            let mut cell: Option<String> = None;
            while let Some((vf_t, vf_id)) = r.read_field_begin()? {
                if vf_id == 1 {
                    cell = Some(match fid {
                        1 => r.read_bool()?.to_string(),
                        2 => r.read_byte()?.to_string(),
                        3 => r.read_i16()?.to_string(),
                        4 => r.read_i32()?.to_string(),
                        5 => r.read_i64()?.to_string(),
                        6 => r.read_double()?.to_string(),
                        7 => r.read_string()?,
                        _ => {
                            r.skip(vf_t, 0)?;
                            String::new()
                        }
                    });
                } else {
                    r.skip(vf_t, 0)?;
                }
            }
            out = cell;
        } else {
            r.skip(ft, 0)?;
        }
    }
    Ok(out)
}

fn read_tcolumn(r: &mut ThriftReader<'_>) -> SdkResult<Vec<Option<String>>> {
    let mut col_vals = Vec::new();
    while let Some((ft, fid)) = r.read_field_begin()? {
        if ft == T_STRUCT {
            if !(1..=8).contains(&fid) {
                r.skip(ft, 0)?;
                continue;
            }
            let mut raw_values: Vec<String> = Vec::new();
            let mut nulls: Vec<u8> = Vec::new();
            while let Some((cf_t, cf_id)) = r.read_field_begin()? {
                match (cf_id, cf_t) {
                    (1, T_LIST) => {
                        let (elem_type, len) = r.read_list_begin()?;
                        raw_values.reserve(len.min(MAX_PREALLOC_ITEMS));
                        for _ in 0..len {
                            let s = match fid {
                                1 => r.read_bool()?.to_string(),
                                2 => r.read_byte()?.to_string(),
                                3 => r.read_i16()?.to_string(),
                                4 => r.read_i32()?.to_string(),
                                5 => r.read_i64()?.to_string(),
                                6 => r.read_double()?.to_string(),
                                7 => r.read_string()?,
                                8 => String::from_utf8_lossy(&r.read_bytes()?).into_owned(),
                                _ => {
                                    r.skip(elem_type, 0)?;
                                    String::new()
                                }
                            };
                            raw_values.push(s);
                        }
                    }
                    (2, T_STRING) => nulls = r.read_bytes()?,
                    _ => r.skip(cf_t, 0)?,
                }
            }
            col_vals = raw_values
                .into_iter()
                .enumerate()
                .map(|(i, val)| {
                    let is_null = nulls
                        .get(i / 8)
                        .is_some_and(|byte| (byte & (1_u8 << (i % 8))) != 0);
                    (!is_null).then_some(val)
                })
                .collect();
        } else {
            r.skip(ft, 0)?;
        }
    }
    Ok(col_vals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unframed_reader_rejects_bad_thrift_version_immediately() {
        let mut bad = std::io::Cursor::new(vec![0xff, 0x00, 0x00, 0x01, 0x00, 0x00]);
        let err = read_unframed_thrift_message(&mut bad)
            .await
            .expect_err("must reject bad version");
        assert!(format!("{err:?}").contains("unsupported Thrift binary protocol version"));
    }

    #[tokio::test]
    async fn unframed_reader_does_not_preallocate_untrusted_string_length_on_eof() {
        let mut w = ThriftWriter::new();
        w.write_message_begin("OpenSession", MSG_TYPE_REPLY, 1);
        w.write_field_begin(T_STRING, 1);
        // Claim 16 MiB string payload but send only 4 bytes before EOF.
        w.write_i32(16_000_000);
        let mut bytes = w.into_bytes();
        bytes.extend_from_slice(b"tiny");
        let mut cursor = std::io::Cursor::new(bytes);
        let err = read_unframed_thrift_message(&mut cursor)
            .await
            .expect_err("must return EOF without allocating 16 MiB");
        assert!(format!("{err:?}").contains("unexpected EOF"));
    }

    #[test]
    fn escapes_like_wildcards_in_metadata_queries() {
        assert_eq!(escape_like_pattern("user_data%1\\x"), r"user\_data\%1\\x");
    }
}
