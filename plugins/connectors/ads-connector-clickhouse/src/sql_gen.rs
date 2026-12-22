//! Pure `ClickHouse` SQL generation, literal escaping, cursor validation, `JSONCompactEachRow` parsing, and locator parsing.

use std::fmt::Write as _;

use ads_connector_common::row_locator::{TypedKeyValue, decode_row_locator};
use ads_connector_common::sql::{SqlDialect, limit_clause, quote_ident, quote_table};
use ads_connector_common::uri::{decode_cursor, encode_cursor};
use ads_plugin_sdk::{SdkError, SdkResult};
use ads_types::LocatorSegment;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Current wire version of [`ChCursor`].
pub const CH_CURSOR_VERSION: u8 = 1;

/// Serializable checkpoint cursor returned in `ConnectorRowBatchV2::cursor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChCursor {
    /// Format version (`CH_CURSOR_VERSION`).
    pub v: u8,
    /// Target database name.
    pub database: String,
    /// Target table name.
    pub table: String,
    /// Key column names in ordinal order.
    pub columns: Vec<String>,
    /// Key values of the last emitted row.
    pub values: Vec<TypedKeyValue>,
}

impl ChCursor {
    /// Encodes this cursor into an opaque URL-safe base64 token.
    pub fn encode(&self) -> SdkResult<String> {
        encode_cursor(self)
    }

    /// Decodes and validates a resume cursor against the opened table and key columns.
    pub fn decode_and_validate(
        raw: &str,
        database: &str,
        table: &str,
        expected_columns: &[String],
    ) -> SdkResult<Self> {
        let cursor: Self = decode_cursor(raw)?;
        if cursor.v != CH_CURSOR_VERSION {
            return Err(SdkError::cursor_invalid(format!(
                "unsupported clickhouse cursor version: {}",
                cursor.v
            )));
        }
        if expected_columns.is_empty() {
            return Err(SdkError::cursor_invalid(
                "cursor resume requires configured cursor_key_columns for this table",
            ));
        }
        if cursor.database != database || cursor.table != table {
            return Err(SdkError::cursor_invalid(
                "cursor target database/table does not match opened table",
            ));
        }
        if cursor.columns != expected_columns || cursor.values.len() != expected_columns.len() {
            return Err(SdkError::cursor_invalid(
                "cursor key columns do not match configured cursor_key_columns",
            ));
        }
        Ok(cursor)
    }
}

/// Logical key type inferred from `ClickHouse` column type for keyset pagination and Reveal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChKeyKind {
    /// Signed integer (`Int8..Int64`).
    Int,
    /// Unsigned integer (`UInt8..UInt64`).
    Uint,
    /// UUID (`UUID`).
    Uuid,
    /// String or text-representable key (`String`, `FixedString`, `LowCardinality(String)`, etc.).
    String,
}

impl ChKeyKind {
    /// Infers [`ChKeyKind`] from a `ClickHouse` column type string.
    #[must_use]
    pub fn from_ch_type(ch_type: &str) -> Self {
        let trimmed = ch_type.trim();
        let inner = strip_wrapper_type(trimmed);
        match inner {
            "Int8" | "Int16" | "Int32" | "Int64" => Self::Int,
            "UInt8" | "UInt16" | "UInt32" | "UInt64" => Self::Uint,
            "UUID" => Self::Uuid,
            _ => Self::String,
        }
    }

    /// Parses a cell string value into a [`TypedKeyValue`].
    pub fn parse_text_value(self, raw: &str) -> SdkResult<TypedKeyValue> {
        match self {
            Self::Int => raw
                .parse::<i64>()
                .map(TypedKeyValue::Int)
                .map_err(|err| SdkError::io(format!("invalid ClickHouse Int key '{raw}': {err}"))),
            Self::Uint => raw
                .parse::<u64>()
                .map(TypedKeyValue::Uint)
                .map_err(|err| SdkError::io(format!("invalid ClickHouse UInt key '{raw}': {err}"))),
            Self::Uuid => {
                validate_uuid_chars(raw)?;
                Ok(TypedKeyValue::Uuid(raw.to_owned()))
            }
            Self::String => Ok(TypedKeyValue::String(raw.to_owned())),
        }
    }
}

fn strip_wrapper_type(mut t: &str) -> &str {
    loop {
        if let Some(rest) = t
            .strip_prefix("Nullable(")
            .and_then(|s| s.strip_suffix(')'))
        {
            t = rest.trim();
        } else if let Some(rest) = t
            .strip_prefix("LowCardinality(")
            .and_then(|s| s.strip_suffix(')'))
        {
            t = rest.trim();
        } else {
            return t;
        }
    }
}

fn validate_uuid_chars(raw: &str) -> SdkResult<()> {
    let bytes = raw.as_bytes();
    let valid = bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, &b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    if !valid {
        return Err(SdkError::invalid_argument(
            "invalid UUID literal for ClickHouse query (expected 8-4-4-4-12 canonical UUID)",
        ));
    }
    Ok(())
}

/// Escapes a `ClickHouse` string literal (`\` and `'`), rejecting NUL bytes.
pub fn escape_ch_string_literal(value: &str) -> SdkResult<String> {
    if value.contains('\0') {
        return Err(SdkError::invalid_argument(
            "ClickHouse string literal must not contain NUL bytes",
        ));
    }
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('\'');
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str(r"\\"),
            '\'' => escaped.push_str(r"\'"),
            other => escaped.push(other),
        }
    }
    escaped.push('\'');
    Ok(escaped)
}

/// Formats a [`TypedKeyValue`] into a safe `ClickHouse` SQL literal.
pub fn format_ch_literal(value: &TypedKeyValue) -> SdkResult<String> {
    match value {
        TypedKeyValue::Int(v) => Ok(v.to_string()),
        TypedKeyValue::Uint(v) => Ok(v.to_string()),
        TypedKeyValue::String(s) => escape_ch_string_literal(s),
        TypedKeyValue::Uuid(u) => {
            validate_uuid_chars(u)?;
            Ok(format!("toUUID('{u}')"))
        }
        TypedKeyValue::Bytes(b) => Ok(format!("unhex('{}')", hex::encode(b))),
        TypedKeyValue::Ctid(_) | TypedKeyValue::ExtendedJson(_) => Err(SdkError::invalid_argument(
            "unsupported key value type for ClickHouse query",
        )),
    }
}

/// Builds the `system.tables` discovery query.
pub fn build_discover_tables_query(databases: &[String]) -> SdkResult<String> {
    let mut sql = String::from(
        "SELECT database, name, total_bytes FROM system.tables \
         WHERE database NOT IN ('system', 'information_schema', 'INFORMATION_SCHEMA')",
    );
    if !databases.is_empty() {
        let mut escaped = Vec::with_capacity(databases.len());
        for db in databases {
            escaped.push(escape_ch_string_literal(db)?);
        }
        let _ = write!(sql, " AND database IN ({})", escaped.join(", "));
    }
    sql.push_str(" ORDER BY database, name FORMAT JSONCompactEachRow");
    Ok(sql)
}

/// Builds the `system.columns` introspection query for a table.
pub fn build_describe_columns_query(database: &str, table: &str) -> SdkResult<String> {
    let db_lit = escape_ch_string_literal(database)?;
    let tbl_lit = escape_ch_string_literal(table)?;
    Ok(format!(
        "SELECT name, type FROM system.columns \
         WHERE database = {db_lit} AND table = {tbl_lit} \
         ORDER BY position FORMAT JSONCompactEachRow"
    ))
}

/// Builds a `SELECT ... FORMAT JSONCompactEachRow` query for streaming or keyset pagination.
pub fn build_select_query(
    database: &str,
    table: &str,
    columns: &[String],
    cursor_columns: &[String],
    cursor_values: Option<&[TypedKeyValue]>,
    limit: Option<u64>,
) -> SdkResult<String> {
    if columns.is_empty() {
        return Err(SdkError::invalid_argument(
            "table must have at least one column",
        ));
    }
    let quoted_table = quote_table(SqlDialect::ClickHouse, Some(database), table)?;
    let mut select_list = Vec::with_capacity(columns.len());
    for col in columns {
        select_list.push(quote_ident(SqlDialect::ClickHouse, col)?);
    }

    let mut sql = format!("SELECT {} FROM {quoted_table}", select_list.join(", "));

    if !cursor_columns.is_empty() {
        let mut quoted_keys = Vec::with_capacity(cursor_columns.len());
        for key_col in cursor_columns {
            quoted_keys.push(quote_ident(SqlDialect::ClickHouse, key_col)?);
        }
        if let Some(vals) = cursor_values {
            if vals.len() != cursor_columns.len() {
                return Err(SdkError::cursor_invalid(
                    "cursor values length does not match cursor_key_columns",
                ));
            }
            let mut lits = Vec::with_capacity(vals.len());
            for v in vals {
                lits.push(format_ch_literal(v)?);
            }
            if quoted_keys.len() == 1 {
                let _ = write!(sql, " WHERE {} > {}", quoted_keys[0], lits[0]);
            } else {
                let _ = write!(
                    sql,
                    " WHERE ({}) > ({})",
                    quoted_keys.join(", "),
                    lits.join(", ")
                );
            }
        }
        let _ = write!(sql, " ORDER BY {}", quoted_keys.join(", "));
    }

    if let Some(max_rows) = limit {
        let _ = write!(sql, " {}", limit_clause(SqlDialect::ClickHouse, max_rows));
    }

    sql.push_str(" FORMAT JSONCompactEachRow");
    Ok(sql)
}

/// Builds a `SELECT toString(<col>) FROM <db>.<table> WHERE ... LIMIT 1 FORMAT JSONCompactEachRow` query.
pub fn build_reveal_query(
    database: &str,
    table: &str,
    column: &str,
    keys: &[(String, TypedKeyValue)],
) -> SdkResult<String> {
    if keys.is_empty() {
        return Err(SdkError::invalid_argument(
            "reveal locator must contain at least one key",
        ));
    }
    let quoted_table = quote_table(SqlDialect::ClickHouse, Some(database), table)?;
    let quoted_col = quote_ident(SqlDialect::ClickHouse, column)?;

    let mut predicates = Vec::with_capacity(keys.len());
    for (key_col, key_val) in keys {
        let quoted_key = quote_ident(SqlDialect::ClickHouse, key_col)?;
        let lit = format_ch_literal(key_val)?;
        predicates.push(format!("{quoted_key} = {lit}"));
    }

    Ok(format!(
        "SELECT toString({quoted_col}) FROM {quoted_table} WHERE {} LIMIT 1 FORMAT JSONCompactEachRow",
        predicates.join(" AND ")
    ))
}

/// Parses a single `JSONCompactEachRow` line into column string values (`null` -> `None`).
pub fn parse_json_compact_row(line: &str, expected_cols: usize) -> SdkResult<Vec<Option<String>>> {
    let parsed: Value = serde_json::from_str(line).map_err(|err| {
        SdkError::io(format!(
            "failed to parse ClickHouse JSONCompactEachRow line: {err}"
        ))
    })?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| SdkError::io("expected JSON array in ClickHouse JSONCompactEachRow line"))?;
    if arr.len() != expected_cols {
        return Err(SdkError::io(format!(
            "ClickHouse row column count mismatch: expected {expected_cols}, got {}",
            arr.len()
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for cell in arr {
        let value = match cell {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            Value::Array(_) | Value::Object(_) => Some(cell.to_string()),
        };
        out.push(value);
    }
    Ok(out)
}

/// Parsed Reveal target extracted from `segments_json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevealTarget {
    /// Database name (`schema` in `LocatorSegment::DbRecord`).
    pub database: String,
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
                schema,
                table,
                row_locator,
                column,
                byte_range,
            } => {
                let database = schema.ok_or_else(|| {
                    SdkError::invalid_argument(
                        "ClickHouse DbRecord locator must include database in schema field",
                    )
                })?;
                let keys = decode_row_locator(&row_locator)?;
                target = Some(RevealTarget {
                    database,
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
    use super::*;

    #[test]
    fn escapes_clickhouse_string_literals_and_rejects_nul() {
        assert_eq!(escape_ch_string_literal("hello").unwrap(), "'hello'");
        assert_eq!(escape_ch_string_literal(r"a'b\c").unwrap(), r"'a\'b\\c'");
        assert!(escape_ch_string_literal("bad\0str").is_err());

        assert!(
            format_ch_literal(&TypedKeyValue::Uuid(String::from(
                "550e8400-e29b-41d4-a716-446655440000"
            )))
            .is_ok()
        );
        assert!(format_ch_literal(&TypedKeyValue::Uuid(String::from("---"))).is_err());
        assert!(format_ch_literal(&TypedKeyValue::Uuid(String::from("not-a-uuid"))).is_err());
    }

    #[test]
    fn parses_json_compact_each_row_with_nulls_numbers_strings_and_arrays() {
        let line = r#"[42,"alice@example.com",null,true,[1,2],{"k":"v"}]"#;
        let row = parse_json_compact_row(line, 6).expect("parse row");
        assert_eq!(
            row,
            vec![
                Some(String::from("42")),
                Some(String::from("alice@example.com")),
                None,
                Some(String::from("true")),
                Some(String::from("[1,2]")),
                Some(String::from(r#"{"k":"v"}"#)),
            ]
        );
        assert!(parse_json_compact_row(line, 5).is_err());
    }

    #[test]
    fn builds_keyset_and_streaming_queries_with_limit_pushdown() {
        let cols = vec![String::from("id"), String::from("email")];
        let stream_sql = build_select_query("analytics", "users", &cols, &[], None, Some(10))
            .expect("stream sql");
        assert!(stream_sql.contains(r#"FROM "analytics"."users""#));
        assert!(stream_sql.contains("LIMIT 10"));
        assert!(stream_sql.ends_with("FORMAT JSONCompactEachRow"));

        let keyset_sql = build_select_query(
            "analytics",
            "users",
            &cols,
            &[String::from("id")],
            Some(&[TypedKeyValue::Int(100)]),
            Some(50),
        )
        .expect("keyset sql");
        assert!(keyset_sql.contains(r#"WHERE "id" > 100"#));
        assert!(keyset_sql.contains(r#"ORDER BY "id""#));
        assert!(keyset_sql.contains("LIMIT 50"));
    }

    #[test]
    fn validates_cursor_and_rejects_mismatch() {
        let cursor = ChCursor {
            v: CH_CURSOR_VERSION,
            database: String::from("analytics"),
            table: String::from("users"),
            columns: vec![String::from("id")],
            values: vec![TypedKeyValue::Int(42)],
        };
        let encoded = cursor.encode().expect("encode");
        let decoded =
            ChCursor::decode_and_validate(&encoded, "analytics", "users", &[String::from("id")])
                .expect("decode");
        assert_eq!(decoded, cursor);

        // Column mismatch -> cursor_invalid
        let err = ChCursor::decode_and_validate(
            &encoded,
            "analytics",
            "users",
            &[String::from("other_id")],
        )
        .expect_err("column mismatch");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);
    }

    #[test]
    fn builds_reveal_query_with_escaped_keys() {
        let sql = build_reveal_query(
            "analytics",
            "users",
            "email",
            &[
                (String::from("id"), TypedKeyValue::Int(7)),
                (
                    String::from("tag"),
                    TypedKeyValue::String(String::from("a'b\\c")),
                ),
            ],
        )
        .expect("reveal sql");
        assert_eq!(
            sql,
            r#"SELECT toString("email") FROM "analytics"."users" WHERE "id" = 7 AND "tag" = 'a\'b\\c' LIMIT 1 FORMAT JSONCompactEachRow"#
        );
    }
}
