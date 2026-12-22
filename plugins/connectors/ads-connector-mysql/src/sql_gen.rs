//! Pure SQL generation, pagination mode selection, cursor validation, and locator parsing for MySQL.

use std::fmt::Write as _;

use ads_connector_common::row_locator::{TypedKeyValue, decode_row_locator};
use ads_connector_common::sql::{SqlDialect, limit_clause, quote_ident, quote_table};
use ads_connector_common::uri::{decode_cursor, encode_cursor};
use ads_plugin_sdk::{SdkError, SdkResult};
use ads_types::LocatorSegment;
use serde::{Deserialize, Serialize};

/// Current wire version of [`MySqlCursor`].
pub const MYSQL_CURSOR_VERSION: u8 = 1;

/// Pagination mode for a MySQL/MariaDB table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MySqlPaginationMode {
    /// Primary-key tuple keyset pagination (`WHERE (`pk1`, `pk2`) > (?, ?) ORDER BY ... LIMIT ?`).
    PrimaryKey(Vec<String>),
    /// Unkeyed streaming fallback (`query_iter`, `cursor = None`).
    Streaming,
}

/// Selects keyset pagination if a primary key with supported key types is present, otherwise streaming.
#[must_use]
pub fn select_pagination_mode(
    pk_columns: &[String],
    pk_kinds: &[MySqlKeyKind],
) -> MySqlPaginationMode {
    let all_supported = !pk_columns.is_empty()
        && pk_columns.len() == pk_kinds.len()
        && pk_kinds.iter().all(|k| *k != MySqlKeyKind::Unsupported);
    if all_supported {
        MySqlPaginationMode::PrimaryKey(pk_columns.to_vec())
    } else {
        MySqlPaginationMode::Streaming
    }
}

/// Logical key type inferred from `information_schema.columns.data_type` / `column_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MySqlKeyKind {
    /// Signed integer (`tinyint`, `smallint`, `mediumint`, `int`, `bigint`).
    Int,
    /// Unsigned integer (`... unsigned`).
    Uint,
    /// Binary (`binary`, `varbinary`, `blob`); projected via `HEX(...)` to avoid UTF-8 loss.
    Bytes,
    /// String or deterministic ISO temporal key (`varchar`, `char`, `date`, `datetime`, etc.).
    Text,
    /// Unsupported PK column type (e.g. `json`, `geometry`, `bit`).
    Unsupported,
}

impl MySqlKeyKind {
    /// Infers [`MySqlKeyKind`] from MySQL `data_type` and `column_type`.
    #[must_use]
    pub fn from_mysql_type(data_type: &str, column_type: &str) -> Self {
        let dt = data_type.to_ascii_lowercase();
        let ct = column_type.to_ascii_lowercase();
        match dt.as_str() {
            "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint" => {
                if ct.contains("unsigned") {
                    Self::Uint
                } else {
                    Self::Int
                }
            }
            "binary" | "varbinary" | "tinyblob" | "blob" | "mediumblob" | "longblob" => Self::Bytes,
            "json" | "geometry" | "point" | "linestring" | "polygon" | "multipoint"
            | "multilinestring" | "multipolygon" | "geometrycollection" | "bit" => {
                Self::Unsupported
            }
            _ => Self::Text,
        }
    }

    /// Returns `true` if `value` has the expected [`TypedKeyValue`] variant for this key kind.
    #[must_use]
    pub const fn matches_typed_value(self, value: &TypedKeyValue) -> bool {
        matches!(
            (self, value),
            (Self::Int, TypedKeyValue::Int(_))
                | (Self::Uint, TypedKeyValue::Uint(_))
                | (Self::Bytes, TypedKeyValue::Bytes(_))
                | (Self::Text, TypedKeyValue::String(_))
        )
    }

    /// Parses a projected string representation into a [`TypedKeyValue`].
    ///
    /// Binary columns are projected with `HEX(...)` and decoded losslessly back into raw bytes.
    pub fn parse_text_value(self, raw: &str) -> SdkResult<TypedKeyValue> {
        match self {
            Self::Int => raw
                .parse::<i64>()
                .map(TypedKeyValue::Int)
                .map_err(|err| SdkError::io(format!("invalid signed integer PK '{raw}': {err}"))),
            Self::Uint => raw
                .parse::<u64>()
                .map(TypedKeyValue::Uint)
                .map_err(|err| SdkError::io(format!("invalid unsigned integer PK '{raw}': {err}"))),
            Self::Bytes => decode_hex_bytes(raw).map(TypedKeyValue::Bytes),
            Self::Text => Ok(TypedKeyValue::String(raw.to_owned())),
            Self::Unsupported => Err(SdkError::unsupported(
                "unsupported primary key type for mysql keyset pagination",
            )),
        }
    }
}

fn decode_hex_bytes(hex_str: &str) -> SdkResult<Vec<u8>> {
    if hex_str.len() % 2 != 0 {
        return Err(SdkError::io("odd-length hex binary literal"));
    }
    let mut out = Vec::with_capacity(hex_str.len() / 2);
    for pair in hex_str.as_bytes().chunks_exact(2) {
        let s =
            std::str::from_utf8(pair).map_err(|_| SdkError::io("non-UTF-8 hex binary literal"))?;
        let val = u8::from_str_radix(s, 16)
            .map_err(|err| SdkError::io(format!("invalid hex binary literal: {err}")))?;
        out.push(val);
    }
    Ok(out)
}

/// Formats a column projection expression for MySQL/MariaDB `SELECT` lists.
///
/// Binary columns use `HEX(...)` so non-UTF-8 bytes (such as `BINARY(16)` UUIDs) round-trip
/// without `U+FFFD` replacement loss.
pub fn select_col_expr(col_name: &str, kind: MySqlKeyKind) -> SdkResult<String> {
    let q = quote_ident(SqlDialect::MySql, col_name)?;
    match kind {
        MySqlKeyKind::Bytes => Ok(format!("HEX({q})")),
        _ => Ok(format!("CAST({q} AS CHAR)")),
    }
}

/// Serializable checkpoint cursor for MySQL/MariaDB keyset pagination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MySqlCursor {
    /// Format version (`MYSQL_CURSOR_VERSION`).
    pub v: u8,
    /// Database name.
    pub database: String,
    /// Table name.
    pub table: String,
    /// Primary key columns in ordinal order.
    pub columns: Vec<String>,
    /// Key values of the last emitted row.
    pub values: Vec<TypedKeyValue>,
}

impl MySqlCursor {
    /// Encodes this cursor into an opaque URL-safe base64 token.
    pub fn encode(&self) -> SdkResult<String> {
        encode_cursor(self)
    }

    /// Decodes and validates a resume cursor against the current table metadata.
    pub fn decode_and_validate(
        raw: &str,
        database: &str,
        table: &str,
        mode: &MySqlPaginationMode,
        pk_kinds: &[MySqlKeyKind],
    ) -> SdkResult<Self> {
        let cursor: Self = decode_cursor(raw)?;
        if cursor.v != MYSQL_CURSOR_VERSION {
            return Err(SdkError::cursor_invalid(format!(
                "unsupported mysql cursor version: {}",
                cursor.v
            )));
        }
        if cursor.database != database || cursor.table != table {
            return Err(SdkError::cursor_invalid(
                "cursor target table does not match opened table",
            ));
        }
        match mode {
            MySqlPaginationMode::PrimaryKey(pk_cols) => {
                if cursor.columns != *pk_cols
                    || cursor.values.len() != pk_cols.len()
                    || pk_kinds.len() != pk_cols.len()
                {
                    return Err(SdkError::cursor_invalid(
                        "cursor primary key columns do not match current table schema",
                    ));
                }
                for (val, kind) in cursor.values.iter().zip(pk_kinds) {
                    if !kind.matches_typed_value(val) {
                        return Err(SdkError::cursor_invalid(
                            "cursor primary key value type does not match current column type",
                        ));
                    }
                }
            }
            MySqlPaginationMode::Streaming => {
                return Err(SdkError::cursor_invalid(
                    "cursor resume is not supported for tables without a primary key",
                ));
            }
        }
        Ok(cursor)
    }
}

/// Builds a MySQL primary-key tuple keyset `SELECT` query with `?` bound parameters.
pub fn build_pk_batch_query(
    table: &str,
    columns: &[(String, MySqlKeyKind)],
    pk_columns: &[String],
    has_cursor: bool,
) -> SdkResult<String> {
    if columns.is_empty() {
        return Err(SdkError::invalid_argument(
            "table must have at least one column",
        ));
    }
    if pk_columns.is_empty() {
        return Err(SdkError::invalid_argument(
            "primary key columns must not be empty",
        ));
    }
    let quoted_table = quote_table(SqlDialect::MySql, None, table)?;
    let mut select_list = Vec::with_capacity(columns.len());
    for (col, kind) in columns {
        select_list.push(select_col_expr(col, *kind)?);
    }

    let mut quoted_pks = Vec::with_capacity(pk_columns.len());
    for pk in pk_columns {
        quoted_pks.push(quote_ident(SqlDialect::MySql, pk)?);
    }
    let pk_tuple = quoted_pks.join(", ");

    let mut sql = format!("SELECT {} FROM {quoted_table}", select_list.join(", "));
    if has_cursor {
        let placeholders = vec!["?"; pk_columns.len()].join(", ");
        let _ = write!(sql, " WHERE ({pk_tuple}) > ({placeholders})");
    }
    let _ = write!(sql, " ORDER BY {pk_tuple} LIMIT ?");
    Ok(sql)
}

/// Builds a streaming `SELECT` query for MySQL tables/views without a primary key.
pub fn build_streaming_query(
    table: &str,
    columns: &[(String, MySqlKeyKind)],
    fast_scan_limit: Option<u64>,
) -> SdkResult<String> {
    if columns.is_empty() {
        return Err(SdkError::invalid_argument(
            "table must have at least one column",
        ));
    }
    let quoted_table = quote_table(SqlDialect::MySql, None, table)?;
    let mut select_list = Vec::with_capacity(columns.len());
    for (col, kind) in columns {
        select_list.push(select_col_expr(col, *kind)?);
    }
    let mut sql = format!("SELECT {} FROM {quoted_table}", select_list.join(", "));
    if let Some(limit) = fast_scan_limit {
        let _ = write!(sql, " {}", limit_clause(SqlDialect::MySql, limit));
    }
    Ok(sql)
}

/// Builds a parameterized Reveal query using [`select_col_expr`] for `fetch_locator_slice`.
pub fn build_reveal_query(
    table: &str,
    column: &str,
    col_kind: MySqlKeyKind,
    keys: &[(String, TypedKeyValue)],
) -> SdkResult<String> {
    if keys.is_empty() {
        return Err(SdkError::invalid_argument(
            "reveal locator must contain at least one key",
        ));
    }
    let quoted_table = quote_table(SqlDialect::MySql, None, table)?;
    let col_expr = select_col_expr(column, col_kind)?;

    let mut predicates = Vec::with_capacity(keys.len());
    for (key_col, _) in keys {
        let qk = quote_ident(SqlDialect::MySql, key_col)?;
        predicates.push(format!("{qk} = ?"));
    }
    Ok(format!(
        "SELECT {col_expr} FROM {quoted_table} WHERE {} LIMIT 1",
        predicates.join(" AND ")
    ))
}

/// Parsed Reveal target extracted from `segments_json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevealTarget {
    /// Table name.
    pub table: String,
    /// Column name.
    pub column: String,
    /// Decoded key pairs for the `WHERE` predicate.
    pub keys: Vec<(String, TypedKeyValue)>,
    /// Optional UTF-8 byte range slice within the cell value.
    pub byte_range: Option<(u64, u64)>,
}

/// Parses `segments_json` (`Vec<LocatorSegment>`) into a [`RevealTarget`].
pub fn parse_reveal_segments(segments_json: &[u8]) -> SdkResult<RevealTarget> {
    let segments: Vec<LocatorSegment> = serde_json::from_slice(segments_json).map_err(|err| {
        SdkError::invalid_argument(format!("invalid locator segments JSON: {err}"))
    })?;

    let mut target: Option<RevealTarget> = None;
    let mut trailing_span: Option<(u64, u64)> = None;

    for seg in segments {
        match seg {
            LocatorSegment::DbRecord {
                table,
                row_locator,
                column,
                byte_range,
                ..
            } => {
                let keys = decode_row_locator(&row_locator)?;
                target = Some(RevealTarget {
                    table,
                    column,
                    keys,
                    byte_range,
                });
            }
            LocatorSegment::Utf8Span { start, end } => {
                trailing_span = Some((start, end));
            }
            _ => {}
        }
    }

    let mut resolved = target.ok_or_else(|| {
        SdkError::invalid_argument("locator segments must contain a DbRecord segment")
    })?;
    if resolved.byte_range.is_none() {
        resolved.byte_range = trailing_span;
    }
    Ok(resolved)
}

/// Applies an optional `[start, end)` byte range to a UTF-8 cell value.
pub fn slice_utf8_bytes(value: &str, byte_range: Option<(u64, u64)>) -> SdkResult<&[u8]> {
    let bytes = value.as_bytes();
    match byte_range {
        None => Ok(bytes),
        Some((start, end)) => {
            let start_usize = usize::try_from(start)
                .map_err(|_| SdkError::invalid_argument("byte_range start overflows usize"))?;
            let end_usize = usize::try_from(end)
                .map_err(|_| SdkError::invalid_argument("byte_range end overflows usize"))?;
            if start_usize > end_usize || end_usize > bytes.len() {
                return Err(SdkError::invalid_argument(format!(
                    "byte_range [{start}, {end}) out of bounds for {} bytes",
                    bytes.len()
                )));
            }
            if !value.is_char_boundary(start_usize) || !value.is_char_boundary(end_usize) {
                return Err(SdkError::invalid_argument(format!(
                    "byte_range [{start}, {end}) does not fall on UTF-8 character boundaries"
                )));
            }
            Ok(&bytes[start_usize..end_usize])
        }
    }
}

#[cfg(test)]
mod tests {
    use ads_connector_common::row_locator::encode_row_locator;

    use super::*;

    #[test]
    fn builds_backtick_quoted_keyset_streaming_and_reveal_queries() {
        let pk_sql = build_pk_batch_query(
            "users`tbl",
            &[
                (String::from("id"), MySqlKeyKind::Bytes),
                (String::from("email"), MySqlKeyKind::Text),
            ],
            &[String::from("id"), String::from("tenant")],
            true,
        )
        .expect("pk sql");
        assert_eq!(
            pk_sql,
            "SELECT HEX(`id`), CAST(`email` AS CHAR) FROM `users``tbl` WHERE (`id`, `tenant`) > (?, ?) ORDER BY `id`, `tenant` LIMIT ?"
        );

        let stream_sql = build_streaming_query(
            "audit_log",
            &[(String::from("msg"), MySqlKeyKind::Text)],
            Some(50),
        )
        .expect("stream");
        assert_eq!(
            stream_sql,
            "SELECT CAST(`msg` AS CHAR) FROM `audit_log` LIMIT 50"
        );

        let reveal_keys = [
            (String::from("id"), TypedKeyValue::Uint(42)),
            (
                String::from("region"),
                TypedKeyValue::String(String::from("eu")),
            ),
        ];
        let reveal_sql =
            build_reveal_query("users", "phone", MySqlKeyKind::Text, &reveal_keys).expect("reveal");
        assert_eq!(
            reveal_sql,
            "SELECT CAST(`phone` AS CHAR) FROM `users` WHERE `id` = ? AND `region` = ? LIMIT 1"
        );

        let binary_reveal_sql = build_reveal_query(
            "users",
            "uuid_bin",
            MySqlKeyKind::from_mysql_type("binary", "binary(16)"),
            &reveal_keys,
        )
        .expect("binary reveal");
        assert_eq!(
            binary_reveal_sql,
            "SELECT HEX(`uuid_bin`) FROM `users` WHERE `id` = ? AND `region` = ? LIMIT 1"
        );

        let blob_reveal_sql = build_reveal_query(
            "users",
            "raw_doc",
            MySqlKeyKind::from_mysql_type("blob", "blob"),
            &reveal_keys,
        )
        .expect("blob reveal");
        assert_eq!(
            blob_reveal_sql,
            "SELECT HEX(`raw_doc`) FROM `users` WHERE `id` = ? AND `region` = ? LIMIT 1"
        );
    }

    #[test]
    fn validates_cursor_and_rejects_mismatched_pk_or_table() {
        let mode = MySqlPaginationMode::PrimaryKey(vec![String::from("id")]);
        let pk_kinds = vec![MySqlKeyKind::Uint];
        let cursor = MySqlCursor {
            v: MYSQL_CURSOR_VERSION,
            database: String::from("shop"),
            table: String::from("orders"),
            columns: vec![String::from("id")],
            values: vec![TypedKeyValue::Uint(100)],
        };
        let encoded = cursor.encode().expect("encode");
        let decoded =
            MySqlCursor::decode_and_validate(&encoded, "shop", "orders", &mode, &pk_kinds)
                .expect("valid cursor");
        assert_eq!(decoded, cursor);

        let err = MySqlCursor::decode_and_validate(&encoded, "shop", "other", &mode, &pk_kinds)
            .expect_err("table mismatch");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        let err = MySqlCursor::decode_and_validate(
            &encoded,
            "shop",
            "orders",
            &mode,
            &[MySqlKeyKind::Text],
        )
        .expect_err("pk type mismatch");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        let err = MySqlCursor::decode_and_validate(
            &encoded,
            "shop",
            "orders",
            &MySqlPaginationMode::PrimaryKey(vec![String::from("id"), String::from("sub_id")]),
            &[MySqlKeyKind::Uint, MySqlKeyKind::Int],
        )
        .expect_err("pk changed");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        let err = MySqlCursor::decode_and_validate(
            &encoded,
            "shop",
            "orders",
            &MySqlPaginationMode::Streaming,
            &[],
        )
        .expect_err("streaming");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);
    }

    #[test]
    fn decodes_binary_hex_pk_without_utf8_corruption() {
        let uuid_hex = "DEADBEEF80FF00112233445566778899";
        let parsed = MySqlKeyKind::Bytes
            .parse_text_value(uuid_hex)
            .expect("decode hex");
        assert_eq!(
            parsed,
            TypedKeyValue::Bytes(vec![
                0xde, 0xad, 0xbe, 0xef, 0x80, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                0x88, 0x99
            ])
        );
        assert!(MySqlKeyKind::Bytes.parse_text_value("ABC").is_err());
        assert_eq!(
            select_pagination_mode(&[String::from("j")], &[MySqlKeyKind::Unsupported]),
            MySqlPaginationMode::Streaming
        );
    }

    #[test]
    fn parses_reveal_segments_and_slices_bytes() {
        let row_locator =
            encode_row_locator(&[(String::from("id"), TypedKeyValue::Int(5))]).expect("locator");
        let segments = vec![
            LocatorSegment::DbRecord {
                schema: None,
                table: String::from("customers"),
                row_locator,
                column: String::from("notes"),
                byte_range: None,
            },
            LocatorSegment::Utf8Span { start: 1, end: 4 },
        ];
        let json = serde_json::to_vec(&segments).expect("json");
        let target = parse_reveal_segments(&json).expect("parse");
        assert_eq!(target.table, "customers");
        assert_eq!(target.byte_range, Some((1, 4)));
        assert_eq!(
            slice_utf8_bytes("abcdef", target.byte_range).expect("slice"),
            b"bcd"
        );
        assert!(slice_utf8_bytes("Привет", Some((0, 1))).is_err());
    }
}
