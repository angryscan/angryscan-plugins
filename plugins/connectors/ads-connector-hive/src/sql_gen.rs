//! Pure Hive SQL generation, literal escaping, cursor validation, and Reveal locator parsing.

use std::fmt::Write as _;

use ads_connector_common::row_locator::{TypedKeyValue, decode_row_locator};
use ads_connector_common::sql::{SqlDialect, limit_clause, quote_ident, quote_table};
use ads_connector_common::uri::{decode_cursor, encode_cursor};
use ads_plugin_sdk::{SdkError, SdkResult};
use ads_types::LocatorSegment;
use serde::{Deserialize, Serialize};

/// Current wire version of [`HiveCursor`].
pub const HIVE_CURSOR_VERSION: u8 = 1;

/// Serializable checkpoint cursor for Hive keyset pagination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiveCursor {
    /// Format version (`HIVE_CURSOR_VERSION`).
    pub v: u8,
    /// Target database name.
    pub database: String,
    /// Target table name.
    pub table: String,
    /// Cursor column name.
    pub column: String,
    /// Last seen cursor column value.
    pub value: TypedKeyValue,
}

impl HiveCursor {
    /// Encodes this cursor into an opaque URL-safe base64 token.
    pub fn encode(&self) -> SdkResult<String> {
        encode_cursor(self)
    }

    /// Decodes and validates a resume cursor against the opened table and cursor column.
    pub fn decode_and_validate(
        raw: &str,
        database: &str,
        table: &str,
        expected_column: Option<&str>,
    ) -> SdkResult<Self> {
        let cursor: Self = decode_cursor(raw)?;
        if cursor.v != HIVE_CURSOR_VERSION {
            return Err(SdkError::cursor_invalid(format!(
                "unsupported hive cursor version: {}",
                cursor.v
            )));
        }
        let Some(expected_col) = expected_column else {
            return Err(SdkError::cursor_invalid(
                "cursor resume requires configured cursor_column",
            ));
        };
        if cursor.database != database || cursor.table != table || cursor.column != expected_col {
            return Err(SdkError::cursor_invalid(
                "hive cursor does not match opened database, table, or cursor_column",
            ));
        }
        Ok(cursor)
    }
}

/// Escapes a Hive string literal (`\` and `'`), rejecting NUL bytes.
pub fn escape_hive_string_literal(value: &str) -> SdkResult<String> {
    if value.contains('\0') {
        return Err(SdkError::invalid_argument(
            "Hive string literal must not contain NUL bytes",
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

/// Formats a [`TypedKeyValue`] into a safe Hive SQL literal.
pub fn format_hive_literal(value: &TypedKeyValue) -> SdkResult<String> {
    match value {
        TypedKeyValue::Int(v) => Ok(v.to_string()),
        TypedKeyValue::Uint(v) => Ok(v.to_string()),
        TypedKeyValue::String(s) | TypedKeyValue::Uuid(s) => escape_hive_string_literal(s),
        TypedKeyValue::Bytes(_) | TypedKeyValue::Ctid(_) | TypedKeyValue::ExtendedJson(_) => Err(
            SdkError::invalid_argument("unsupported key value type for Hive SQL literal"),
        ),
    }
}

/// Builds a Hive `SELECT` query with optional keyset cursor and `LIMIT` pushdown.
pub fn build_select_query(
    database: &str,
    table: &str,
    columns: &[String],
    cursor_column: Option<&str>,
    cursor_value: Option<&TypedKeyValue>,
    limit: Option<u64>,
) -> SdkResult<String> {
    if columns.is_empty() {
        return Err(SdkError::invalid_argument(
            "table must have at least one column",
        ));
    }
    let quoted_table = quote_table(SqlDialect::Hive, Some(database), table)?;
    let mut select_list = Vec::with_capacity(columns.len());
    for col in columns {
        select_list.push(quote_ident(SqlDialect::Hive, col)?);
    }

    let mut sql = format!("SELECT {} FROM {quoted_table}", select_list.join(", "));
    if let Some(cur_col) = cursor_column {
        let quoted_cur = quote_ident(SqlDialect::Hive, cur_col)?;
        if let Some(val) = cursor_value {
            let lit = format_hive_literal(val)?;
            let _ = write!(sql, " WHERE {quoted_cur} > {lit}");
        }
        let _ = write!(sql, " ORDER BY {quoted_cur}");
    }
    if let Some(max_rows) = limit {
        let _ = write!(sql, " {}", limit_clause(SqlDialect::Hive, max_rows));
    }
    Ok(sql)
}

/// Builds a Hive Reveal query (`SELECT CAST(...) AS STRING ... LIMIT 1`).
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
    let quoted_table = quote_table(SqlDialect::Hive, Some(database), table)?;
    let quoted_col = quote_ident(SqlDialect::Hive, column)?;
    let mut predicates = Vec::with_capacity(keys.len());
    for (k_col, k_val) in keys {
        let qk = quote_ident(SqlDialect::Hive, k_col)?;
        let lit = format_hive_literal(k_val)?;
        predicates.push(format!("{qk} = {lit}"));
    }
    Ok(format!(
        "SELECT CAST({quoted_col} AS STRING) FROM {quoted_table} WHERE {} LIMIT 1",
        predicates.join(" AND ")
    ))
}

/// Parsed Reveal target extracted from `segments_json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevealTarget {
    /// Database name.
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
                        "Hive DbRecord locator must include database in schema field",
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
    fn escapes_hive_string_literals_and_rejects_nul() {
        assert_eq!(escape_hive_string_literal("ok").unwrap(), "'ok'");
        assert_eq!(
            escape_hive_string_literal(r"o'reilly\1").unwrap(),
            r"'o\'reilly\\1'"
        );
        assert!(escape_hive_string_literal("bad\0val").is_err());
    }

    #[test]
    fn builds_hive_select_and_reveal_queries() {
        let cols = vec![String::from("id"), String::from("email")];
        let sql = build_select_query(
            "dw",
            "users",
            &cols,
            Some("id"),
            Some(&TypedKeyValue::Int(10)),
            Some(50),
        )
        .expect("select sql");
        assert!(sql.contains("FROM `dw`.`users`"));
        assert!(sql.contains("WHERE `id` > 10"));
        assert!(sql.contains("ORDER BY `id`"));
        assert!(sql.contains("LIMIT 50"));

        let rev = build_reveal_query(
            "dw",
            "users",
            "email",
            &[(String::from("id"), TypedKeyValue::Int(10))],
        )
        .expect("reveal sql");
        assert_eq!(
            rev,
            "SELECT CAST(`email` AS STRING) FROM `dw`.`users` WHERE `id` = 10 LIMIT 1"
        );
    }
}
