//! Pure T-SQL generation (disjunctive PK keyset, `TOP` `FastScan` pushdown, Reveal),
//! cursor validation, and locator parsing for Microsoft SQL Server.

use std::fmt::Write as _;

use ads_connector_common::row_locator::{TypedKeyValue, decode_row_locator};
use ads_connector_common::sql::{SqlDialect, quote_ident, quote_table};
use ads_connector_common::uri::{decode_cursor, encode_cursor};
use ads_plugin_sdk::{SdkError, SdkResult};
use ads_types::LocatorSegment;
use serde::{Deserialize, Serialize};

/// Current wire version of [`MssqlCursor`].
pub const MSSQL_CURSOR_VERSION: u8 = 1;

/// Pagination mode for a SQL Server table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MssqlPaginationMode {
    /// Disjunctive primary-key keyset pagination.
    PrimaryKey(Vec<String>),
    /// Unkeyed streaming fallback (`cursor = None`).
    Streaming,
}

/// Selects keyset pagination if a primary key with supported key types is present, otherwise streaming.
#[must_use]
pub fn select_pagination_mode(
    pk_columns: &[String],
    pk_kinds: &[MssqlKeyKind],
) -> MssqlPaginationMode {
    let all_supported = !pk_columns.is_empty()
        && pk_columns.len() == pk_kinds.len()
        && pk_kinds.iter().all(|k| *k != MssqlKeyKind::Unsupported);
    if all_supported {
        MssqlPaginationMode::PrimaryKey(pk_columns.to_vec())
    } else {
        MssqlPaginationMode::Streaming
    }
}

/// Column projection style for T-SQL `SELECT` expressions so binary, `image`, and temporal
/// columns serialize deterministically without locale-dependent truncation or SQL Server error 529.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssqlColDisplay {
    /// Standard `CAST([col] AS NVARCHAR(MAX))`.
    Default,
    /// `binary`/`varbinary`: `CONVERT(NVARCHAR(MAX), [col], 2)` (uppercase hex without `0x`).
    Binary,
    /// `image`: `CONVERT(NVARCHAR(MAX), CAST([col] AS VARBINARY(MAX)), 2)` (avoids error 529).
    Image,
    /// `date`: `CONVERT(NVARCHAR(MAX), [col], 23)` (`yyyy-mm-dd`).
    Date,
    /// `datetime`/`datetime2`/`smalldatetime`: `CONVERT(NVARCHAR(MAX), [col], 126)`
    /// (`LANGUAGE`/`DATEFORMAT`-independent ISO-8601 `yyyy-mm-ddThh:mi:ss.mmm...`).
    DateTime,
    /// `datetimeoffset`: `CONVERT(NVARCHAR(MAX), [col], 127)` (ISO-8601 with timezone).
    DateTimeOffset,
}

impl MssqlColDisplay {
    /// Infers [`MssqlColDisplay`] from `information_schema.columns.data_type`.
    #[must_use]
    pub fn from_mssql_type(data_type: &str) -> Self {
        match data_type.to_ascii_lowercase().as_str() {
            "binary" | "varbinary" | "rowversion" | "timestamp" => Self::Binary,
            "image" => Self::Image,
            "date" => Self::Date,
            "datetime" | "datetime2" | "smalldatetime" => Self::DateTime,
            "datetimeoffset" => Self::DateTimeOffset,
            _ => Self::Default,
        }
    }
}

/// Logical key type inferred from `information_schema.columns.data_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MssqlKeyKind {
    /// Signed integer (`tinyint`, `smallint`, `int`, `bigint`).
    Int,
    /// Binary (`binary`, `varbinary`, `rowversion`, `timestamp`), projected as hex via `CONVERT(..., 2)`.
    Bytes,
    /// GUID (`uniqueidentifier`).
    Uuid,
    /// String or deterministic ISO temporal key (`varchar`, `nvarchar`, `date`, `datetime2`, etc.).
    Text,
    /// Unsupported PK column type (`image`, `text`, `ntext`, `xml`, `sql_variant`, spatial).
    Unsupported,
}

impl MssqlKeyKind {
    /// Infers [`MssqlKeyKind`] from T-SQL `data_type`.
    #[must_use]
    pub fn from_mssql_type(data_type: &str) -> Self {
        match data_type.to_ascii_lowercase().as_str() {
            "tinyint" | "smallint" | "int" | "bigint" => Self::Int,
            "uniqueidentifier" => Self::Uuid,
            "binary" | "varbinary" | "rowversion" | "timestamp" => Self::Bytes,
            "image" | "text" | "ntext" | "xml" | "sql_variant" | "geometry" | "geography"
            | "hierarchyid" => Self::Unsupported,
            _ => Self::Text,
        }
    }

    /// Returns `true` if `value` has the expected [`TypedKeyValue`] variant for this key kind.
    #[must_use]
    pub const fn matches_typed_value(self, value: &TypedKeyValue) -> bool {
        matches!(
            (self, value),
            (Self::Int, TypedKeyValue::Int(_))
                | (Self::Uuid, TypedKeyValue::Uuid(_))
                | (Self::Bytes, TypedKeyValue::Bytes(_))
                | (Self::Text, TypedKeyValue::String(_))
        )
    }

    /// Parses a projected string cell representation into a [`TypedKeyValue`].
    pub fn parse_text_value(self, raw: &str) -> SdkResult<TypedKeyValue> {
        match self {
            Self::Int => raw
                .parse::<i64>()
                .map(TypedKeyValue::Int)
                .map_err(|err| SdkError::io(format!("invalid integer PK '{raw}': {err}"))),
            Self::Uuid => Ok(TypedKeyValue::Uuid(raw.to_owned())),
            Self::Bytes => decode_hex_bytes(raw).map(TypedKeyValue::Bytes),
            Self::Text => Ok(TypedKeyValue::String(raw.to_owned())),
            Self::Unsupported => Err(SdkError::unsupported(
                "unsupported primary key type for mssql keyset pagination",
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

/// Formats a T-SQL column projection expression for `SELECT` lists.
pub fn select_col_expr(col_name: &str, display: MssqlColDisplay) -> SdkResult<String> {
    let q = quote_ident(SqlDialect::Mssql, col_name)?;
    let expr = match display {
        MssqlColDisplay::Default => format!("CAST({q} AS NVARCHAR(MAX))"),
        MssqlColDisplay::Binary => format!("CONVERT(NVARCHAR(MAX), {q}, 2)"),
        MssqlColDisplay::Image => format!("CONVERT(NVARCHAR(MAX), CAST({q} AS VARBINARY(MAX)), 2)"),
        MssqlColDisplay::Date => format!("CONVERT(NVARCHAR(MAX), {q}, 23)"),
        MssqlColDisplay::DateTime => format!("CONVERT(NVARCHAR(MAX), {q}, 126)"),
        MssqlColDisplay::DateTimeOffset => format!("CONVERT(NVARCHAR(MAX), {q}, 127)"),
    };
    Ok(expr)
}

/// Serializable checkpoint cursor for SQL Server disjunctive PK keyset pagination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MssqlCursor {
    /// Format version (`MSSQL_CURSOR_VERSION`).
    pub v: u8,
    /// Database name.
    pub database: String,
    /// Schema name.
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Primary key column names in ordinal order.
    pub columns: Vec<String>,
    /// Key values of the last emitted row.
    pub values: Vec<TypedKeyValue>,
}

impl MssqlCursor {
    /// Encodes this cursor into an opaque URL-safe base64 token.
    pub fn encode(&self) -> SdkResult<String> {
        encode_cursor(self)
    }

    /// Decodes and validates a resume cursor against the current table metadata.
    pub fn decode_and_validate(
        raw: &str,
        database: &str,
        schema: &str,
        table: &str,
        mode: &MssqlPaginationMode,
        pk_kinds: &[MssqlKeyKind],
    ) -> SdkResult<Self> {
        let cursor: Self = decode_cursor(raw)?;
        if cursor.v != MSSQL_CURSOR_VERSION {
            return Err(SdkError::cursor_invalid(format!(
                "unsupported mssql cursor version: {}",
                cursor.v
            )));
        }
        if cursor.database != database || cursor.schema != schema || cursor.table != table {
            return Err(SdkError::cursor_invalid(
                "cursor target table does not match opened table",
            ));
        }
        match mode {
            MssqlPaginationMode::PrimaryKey(pk_cols) => {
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
            MssqlPaginationMode::Streaming => {
                return Err(SdkError::cursor_invalid(
                    "cursor resume is not supported for tables without a primary key",
                ));
            }
        }
        Ok(cursor)
    }
}

/// Builds a disjunctive T-SQL keyset predicate for composite primary keys:
///
/// `([pk1] > @P1) OR ([pk1] = @P1 AND [pk2] > @P2) OR ...`
///
/// Parameter `@P1..=@Pk` are reused across disjuncts so callers bind exactly `pk_columns.len()`
/// key parameters.
pub fn build_disjunctive_keyset_predicate(pk_columns: &[String]) -> SdkResult<String> {
    if pk_columns.is_empty() {
        return Err(SdkError::invalid_argument(
            "primary key columns must not be empty",
        ));
    }
    let mut quoted = Vec::with_capacity(pk_columns.len());
    for pk in pk_columns {
        quoted.push(quote_ident(SqlDialect::Mssql, pk)?);
    }

    let mut disjuncts = Vec::with_capacity(quoted.len());
    for i in 0..quoted.len() {
        let mut conjuncts = Vec::with_capacity(i + 1);
        for (j, col) in quoted.iter().enumerate().take(i) {
            conjuncts.push(format!("{col} = @P{}", j + 1));
        }
        conjuncts.push(format!("{} > @P{}", quoted[i], i + 1));
        disjuncts.push(format!("({})", conjuncts.join(" AND ")));
    }
    Ok(disjuncts.join(" OR "))
}

/// Builds a T-SQL disjunctive PK keyset batch query:
///
/// `SELECT CAST([c1] AS NVARCHAR(MAX)), ... FROM [schema].[table]
///  [WHERE (<disjunctive predicate>)]
///  ORDER BY [pk1], [pk2] OFFSET 0 ROWS FETCH NEXT @PN ROWS ONLY`
pub fn build_pk_batch_query(
    schema: &str,
    table: &str,
    columns: &[(String, MssqlColDisplay)],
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
    let quoted_table = quote_table(SqlDialect::Mssql, Some(schema), table)?;
    let mut select_list = Vec::with_capacity(columns.len());
    for (col, display) in columns {
        select_list.push(select_col_expr(col, *display)?);
    }

    let mut quoted_pks = Vec::with_capacity(pk_columns.len());
    for pk in pk_columns {
        quoted_pks.push(quote_ident(SqlDialect::Mssql, pk)?);
    }
    let order_by = quoted_pks.join(", ");

    let mut sql = format!("SELECT {} FROM {quoted_table}", select_list.join(", "));
    let limit_param_idx = if has_cursor {
        let predicate = build_disjunctive_keyset_predicate(pk_columns)?;
        let _ = write!(sql, " WHERE {predicate}");
        pk_columns.len() + 1
    } else {
        1
    };
    let _ = write!(
        sql,
        " ORDER BY {order_by} OFFSET 0 ROWS FETCH NEXT @P{limit_param_idx} ROWS ONLY"
    );
    Ok(sql)
}

/// Builds a T-SQL streaming query for tables/views without a PK, pushing down `SELECT TOP (@P1)`
/// when `has_fast_scan_limit` is `true`.
pub fn build_streaming_query(
    schema: &str,
    table: &str,
    columns: &[(String, MssqlColDisplay)],
    has_fast_scan_limit: bool,
) -> SdkResult<String> {
    if columns.is_empty() {
        return Err(SdkError::invalid_argument(
            "table must have at least one column",
        ));
    }
    let quoted_table = quote_table(SqlDialect::Mssql, Some(schema), table)?;
    let mut select_list = Vec::with_capacity(columns.len());
    for (col, display) in columns {
        select_list.push(select_col_expr(col, *display)?);
    }
    let top_clause = if has_fast_scan_limit {
        "TOP (@P1) "
    } else {
        ""
    };
    Ok(format!(
        "SELECT {top_clause}{} FROM {quoted_table}",
        select_list.join(", ")
    ))
}

/// Builds a parameterized T-SQL Reveal query (`SELECT TOP (1) <select_col_expr>`).
pub fn build_reveal_query(
    schema: Option<&str>,
    table: &str,
    column: &str,
    col_display: MssqlColDisplay,
    keys: &[(String, TypedKeyValue)],
) -> SdkResult<String> {
    if keys.is_empty() {
        return Err(SdkError::invalid_argument(
            "reveal locator must contain at least one key",
        ));
    }
    let quoted_table = quote_table(SqlDialect::Mssql, schema, table)?;
    let col_expr = select_col_expr(column, col_display)?;

    let mut predicates = Vec::with_capacity(keys.len());
    for (idx, (key_col, _)) in keys.iter().enumerate() {
        let qk = quote_ident(SqlDialect::Mssql, key_col)?;
        predicates.push(format!("{qk} = @P{}", idx + 1));
    }
    Ok(format!(
        "SELECT TOP (1) {col_expr} FROM {quoted_table} WHERE {}",
        predicates.join(" AND ")
    ))
}

/// Parsed Reveal target extracted from `segments_json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevealTarget {
    /// Optional schema name.
    pub schema: Option<String>,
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
                let keys = decode_row_locator(&row_locator)?;
                target = Some(RevealTarget {
                    schema,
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
    fn builds_disjunctive_pk_keyset_top_streaming_and_reveal_queries() {
        let pk_sql = build_pk_batch_query(
            "dbo",
            "sales]1",
            &[
                (String::from("tenant_id"), MssqlColDisplay::Default),
                (String::from("id"), MssqlColDisplay::Binary),
                (String::from("created_at"), MssqlColDisplay::DateTime),
            ],
            &[String::from("tenant_id"), String::from("id")],
            true,
        )
        .expect("pk query");
        assert_eq!(
            pk_sql,
            "SELECT CAST([tenant_id] AS NVARCHAR(MAX)), CONVERT(NVARCHAR(MAX), [id], 2), CONVERT(NVARCHAR(MAX), [created_at], 126) FROM [dbo].[sales]]1] WHERE ([tenant_id] > @P1) OR ([tenant_id] = @P1 AND [id] > @P2) ORDER BY [tenant_id], [id] OFFSET 0 ROWS FETCH NEXT @P3 ROWS ONLY"
        );

        // 3-column composite PK disjunctive predicate.
        let composite_sql = build_pk_batch_query(
            "dbo",
            "events",
            &[
                (String::from("a"), MssqlColDisplay::Default),
                (String::from("b"), MssqlColDisplay::Default),
                (String::from("c"), MssqlColDisplay::Default),
            ],
            &[String::from("a"), String::from("b"), String::from("c")],
            true,
        )
        .expect("3-col pk");
        assert!(composite_sql.contains(
            "WHERE ([a] > @P1) OR ([a] = @P1 AND [b] > @P2) OR ([a] = @P1 AND [b] = @P2 AND [c] > @P3) ORDER BY [a], [b], [c] OFFSET 0 ROWS FETCH NEXT @P4 ROWS ONLY"
        ));

        let first_page_sql = build_pk_batch_query(
            "dbo",
            "users",
            &[(String::from("id"), MssqlColDisplay::Default)],
            &[String::from("id")],
            false,
        )
        .expect("first page");
        assert_eq!(
            first_page_sql,
            "SELECT CAST([id] AS NVARCHAR(MAX)) FROM [dbo].[users] ORDER BY [id] OFFSET 0 ROWS FETCH NEXT @P1 ROWS ONLY"
        );

        let top_sql = build_streaming_query(
            "dbo",
            "audit",
            &[
                (String::from("msg"), MssqlColDisplay::Default),
                (String::from("img"), MssqlColDisplay::Image),
                (String::from("ts"), MssqlColDisplay::DateTimeOffset),
            ],
            true,
        )
        .expect("top streaming");
        assert_eq!(
            top_sql,
            "SELECT TOP (@P1) CAST([msg] AS NVARCHAR(MAX)), CONVERT(NVARCHAR(MAX), CAST([img] AS VARBINARY(MAX)), 2), CONVERT(NVARCHAR(MAX), [ts], 127) FROM [dbo].[audit]"
        );

        let reveal_keys = [
            (String::from("tenant_id"), TypedKeyValue::Int(1)),
            (String::from("id"), TypedKeyValue::Int(42)),
        ];
        let reveal_sql = build_reveal_query(
            Some("dbo"),
            "users",
            "ssn",
            MssqlColDisplay::Default,
            &reveal_keys,
        )
        .expect("reveal");
        assert_eq!(
            reveal_sql,
            "SELECT TOP (1) CAST([ssn] AS NVARCHAR(MAX)) FROM [dbo].[users] WHERE [tenant_id] = @P1 AND [id] = @P2"
        );
    }

    #[test]
    fn builds_reveal_query_using_select_col_expr_for_special_types() {
        let reveal_keys = [
            (String::from("tenant_id"), TypedKeyValue::Int(1)),
            (String::from("id"), TypedKeyValue::Int(42)),
        ];

        assert_eq!(
            build_reveal_query(
                Some("dbo"),
                "docs",
                "img",
                MssqlColDisplay::from_mssql_type("image"),
                &reveal_keys,
            )
            .expect("image reveal"),
            "SELECT TOP (1) CONVERT(NVARCHAR(MAX), CAST([img] AS VARBINARY(MAX)), 2) FROM [dbo].[docs] WHERE [tenant_id] = @P1 AND [id] = @P2"
        );
        assert_eq!(
            build_reveal_query(
                Some("dbo"),
                "docs",
                "payload",
                MssqlColDisplay::from_mssql_type("varbinary"),
                &reveal_keys,
            )
            .expect("binary reveal"),
            "SELECT TOP (1) CONVERT(NVARCHAR(MAX), [payload], 2) FROM [dbo].[docs] WHERE [tenant_id] = @P1 AND [id] = @P2"
        );
        assert_eq!(
            build_reveal_query(
                Some("dbo"),
                "docs",
                "birth_date",
                MssqlColDisplay::from_mssql_type("date"),
                &reveal_keys,
            )
            .expect("date reveal"),
            "SELECT TOP (1) CONVERT(NVARCHAR(MAX), [birth_date], 23) FROM [dbo].[docs] WHERE [tenant_id] = @P1 AND [id] = @P2"
        );
        assert_eq!(
            build_reveal_query(
                Some("dbo"),
                "docs",
                "created_at",
                MssqlColDisplay::from_mssql_type("datetime2"),
                &reveal_keys,
            )
            .expect("datetime reveal"),
            "SELECT TOP (1) CONVERT(NVARCHAR(MAX), [created_at], 126) FROM [dbo].[docs] WHERE [tenant_id] = @P1 AND [id] = @P2"
        );
        assert_eq!(
            build_reveal_query(
                Some("dbo"),
                "docs",
                "updated_at",
                MssqlColDisplay::from_mssql_type("datetimeoffset"),
                &reveal_keys,
            )
            .expect("datetimeoffset reveal"),
            "SELECT TOP (1) CONVERT(NVARCHAR(MAX), [updated_at], 127) FROM [dbo].[docs] WHERE [tenant_id] = @P1 AND [id] = @P2"
        );
    }

    #[test]
    fn validates_cursor_and_rejects_mismatched_pk_or_table() {
        let mode =
            MssqlPaginationMode::PrimaryKey(vec![String::from("tenant"), String::from("id")]);
        let pk_kinds = vec![MssqlKeyKind::Int, MssqlKeyKind::Int];
        let cursor = MssqlCursor {
            v: MSSQL_CURSOR_VERSION,
            database: String::from("erp"),
            schema: String::from("dbo"),
            table: String::from("orders"),
            columns: vec![String::from("tenant"), String::from("id")],
            values: vec![TypedKeyValue::Int(1), TypedKeyValue::Int(200)],
        };
        let encoded = cursor.encode().expect("encode");
        let decoded =
            MssqlCursor::decode_and_validate(&encoded, "erp", "dbo", "orders", &mode, &pk_kinds)
                .expect("valid cursor");
        assert_eq!(decoded, cursor);

        let err =
            MssqlCursor::decode_and_validate(&encoded, "erp", "sales", "orders", &mode, &pk_kinds)
                .expect_err("schema mismatch");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        let err = MssqlCursor::decode_and_validate(
            &encoded,
            "erp",
            "dbo",
            "orders",
            &mode,
            &[MssqlKeyKind::Int, MssqlKeyKind::Uuid],
        )
        .expect_err("pk type mismatch");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        let err = MssqlCursor::decode_and_validate(
            &encoded,
            "erp",
            "dbo",
            "orders",
            &MssqlPaginationMode::PrimaryKey(vec![String::from("id")]),
            &[MssqlKeyKind::Int],
        )
        .expect_err("pk changed");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        let err = MssqlCursor::decode_and_validate(
            &encoded,
            "erp",
            "dbo",
            "orders",
            &MssqlPaginationMode::Streaming,
            &[],
        )
        .expect_err("streaming");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);
    }

    #[test]
    fn decodes_binary_hex_pk_and_rejects_unsupported_pk_types() {
        assert_eq!(
            MssqlKeyKind::Bytes
                .parse_text_value("DEADBEEF00FF")
                .expect("hex"),
            TypedKeyValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0xff])
        );
        assert!(MssqlKeyKind::Bytes.parse_text_value("ABC").is_err());
        assert_eq!(
            MssqlKeyKind::from_mssql_type("image"),
            MssqlKeyKind::Unsupported
        );
        assert_eq!(
            MssqlKeyKind::from_mssql_type("rowversion"),
            MssqlKeyKind::Bytes
        );
        assert_eq!(
            MssqlKeyKind::from_mssql_type("timestamp"),
            MssqlKeyKind::Bytes
        );
        assert_eq!(
            MssqlColDisplay::from_mssql_type("rowversion"),
            MssqlColDisplay::Binary
        );
        assert_eq!(
            MssqlColDisplay::from_mssql_type("timestamp"),
            MssqlColDisplay::Binary
        );
        assert_eq!(
            select_pagination_mode(&[String::from("img")], &[MssqlKeyKind::Unsupported]),
            MssqlPaginationMode::Streaming
        );
    }

    #[test]
    fn parses_reveal_segments_and_slices_utf8() {
        let row_locator =
            encode_row_locator(&[(String::from("id"), TypedKeyValue::Int(9))]).expect("locator");
        let segments = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("dbo")),
            table: String::from("users"),
            row_locator,
            column: String::from("email"),
            byte_range: Some((0, 3)),
        }];
        let json = serde_json::to_vec(&segments).expect("json");
        let target = parse_reveal_segments(&json).expect("parse");
        assert_eq!(target.schema.as_deref(), Some("dbo"));
        assert_eq!(target.table, "users");
        assert_eq!(
            slice_utf8_bytes("bob@example.com", target.byte_range).expect("slice"),
            b"bob"
        );
        assert!(slice_utf8_bytes("Привет", Some((0, 1))).is_err());
    }
}
