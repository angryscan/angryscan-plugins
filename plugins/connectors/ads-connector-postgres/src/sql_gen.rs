//! Pure SQL generation, dialect detection, pagination strategy, cursor validation, and locator parsing.

use std::fmt::Write as _;

use ads_connector_common::row_locator::{TypedKeyValue, decode_row_locator};
use ads_connector_common::sql::{SqlDialect, limit_clause, quote_ident, quote_table};
use ads_connector_common::uri::{decode_cursor, encode_cursor};
use ads_plugin_sdk::{SdkError, SdkResult};
use ads_types::LocatorSegment;
use serde::{Deserialize, Serialize};

use crate::config::PgDialectConfig;

/// Current wire version of [`PgCursor`].
pub const PG_CURSOR_VERSION: u8 = 1;

/// Effective SQL dialect resolved at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedDialect {
    /// Standard PostgreSQL (`ctid` supported on base tables).
    Postgres,
    /// Amazon Redshift (`ctid` keyset unsupported; streaming fallback without PK).
    Redshift,
}

/// Detects whether a server is PostgreSQL or Amazon Redshift.
#[must_use]
pub fn detect_dialect(configured: PgDialectConfig, server_version: &str) -> ResolvedDialect {
    match configured {
        PgDialectConfig::Postgres => ResolvedDialect::Postgres,
        PgDialectConfig::Redshift => ResolvedDialect::Redshift,
        PgDialectConfig::Auto => {
            if server_version.to_ascii_lowercase().contains("redshift") {
                ResolvedDialect::Redshift
            } else {
                ResolvedDialect::Postgres
            }
        }
    }
}

/// Kind of relational object discovered in PostgreSQL/Redshift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableKind {
    /// Regular heap base table (`relkind = 'r'`).
    BaseTable,
    /// Partitioned table (`relkind = 'p'`; `ctid` is NOT unique across partitions).
    PartitionedTable,
    /// View (`relkind = 'v'`).
    View,
    /// Foreign table (`relkind = 'f'`).
    ForeignTable,
    /// Materialized view (`relkind = 'm'`).
    MaterializedView,
}

impl TableKind {
    /// Converts `information_schema.tables.table_type` into [`TableKind`].
    #[must_use]
    pub fn from_info_schema_type(table_type: &str) -> Self {
        match table_type.to_ascii_uppercase().as_str() {
            "BASE TABLE" => Self::BaseTable,
            "FOREIGN" | "FOREIGN TABLE" => Self::ForeignTable,
            "MATERIALIZED VIEW" => Self::MaterializedView,
            _ => Self::View,
        }
    }

    /// Converts `pg_catalog.pg_class.relkind` into [`TableKind`].
    #[must_use]
    pub fn from_pg_relkind(relkind: &str) -> Self {
        match relkind.trim() {
            "r" => Self::BaseTable,
            "p" => Self::PartitionedTable,
            "f" => Self::ForeignTable,
            "m" => Self::MaterializedView,
            _ => Self::View,
        }
    }
}

/// Selected pagination strategy for a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaginationMode {
    /// Primary-key tuple keyset pagination (`WHERE (pk1, pk2) > ($1, $2)`).
    PrimaryKey(Vec<String>),
    /// PostgreSQL physical `ctid` keyset pagination (`WHERE ctid > ($1::text)::tid`).
    Ctid,
    /// Unkeyed streaming fallback (`cursor = None`).
    Streaming,
}

/// Selects the optimal pagination mode for a table given its dialect, kind, primary key columns,
/// and primary key column types.
///
/// Falls back from `PrimaryKey` to `Ctid` (on PostgreSQL heap `relkind = 'r'`) or `Streaming`
/// whenever any PK column has an unsupported keyset type (e.g., `date`, `timestamp`, `numeric`,
/// custom `enum`) so tuple comparisons never fail with SQLSTATE `42883`.
#[must_use]
pub fn select_pagination_mode(
    dialect: ResolvedDialect,
    kind: TableKind,
    pk_columns: &[String],
    pk_kinds: &[PgKeyKind],
) -> PaginationMode {
    let all_pk_supported = !pk_columns.is_empty()
        && pk_columns.len() == pk_kinds.len()
        && pk_kinds.iter().all(|k| *k != PgKeyKind::Unsupported);
    if all_pk_supported {
        return PaginationMode::PrimaryKey(pk_columns.to_vec());
    }
    if dialect == ResolvedDialect::Postgres && kind == TableKind::BaseTable {
        return PaginationMode::Ctid;
    }
    PaginationMode::Streaming
}

/// Wire-level cursor mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PgCursorMode {
    /// Primary-key tuple keyset.
    PrimaryKey,
    /// PostgreSQL `ctid` keyset.
    Ctid,
}

/// Serializable checkpoint cursor returned in `ConnectorRowBatchV2::cursor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgCursor {
    /// Format version (`PG_CURSOR_VERSION`).
    pub v: u8,
    /// Target database name.
    pub database: String,
    /// Schema name.
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Pagination mode.
    pub mode: PgCursorMode,
    /// Key column names in ordinal order.
    pub columns: Vec<String>,
    /// Key values of the last emitted row.
    pub values: Vec<TypedKeyValue>,
}

impl PgCursor {
    /// Encodes this cursor into an opaque URL-safe base64 token.
    pub fn encode(&self) -> SdkResult<String> {
        encode_cursor(self)
    }

    /// Decodes and validates a resume cursor against the current table schema and pagination mode.
    pub fn decode_and_validate(
        raw: &str,
        database: &str,
        schema: &str,
        table: &str,
        mode: &PaginationMode,
        pk_kinds: &[PgKeyKind],
    ) -> SdkResult<Self> {
        let cursor: Self = decode_cursor(raw)?;
        if cursor.v != PG_CURSOR_VERSION {
            return Err(SdkError::cursor_invalid(format!(
                "unsupported postgres cursor version: {}",
                cursor.v
            )));
        }
        if cursor.database != database || cursor.schema != schema || cursor.table != table {
            return Err(SdkError::cursor_invalid(
                "cursor target database/table does not match opened table",
            ));
        }
        match mode {
            PaginationMode::PrimaryKey(pk_cols) => {
                if cursor.mode != PgCursorMode::PrimaryKey
                    || cursor.columns != *pk_cols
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
            PaginationMode::Ctid => {
                if cursor.mode != PgCursorMode::Ctid
                    || cursor.columns.as_slice() != ["ctid"]
                    || !matches!(cursor.values.as_slice(), [TypedKeyValue::Ctid(_)])
                {
                    return Err(SdkError::cursor_invalid(
                        "cursor is not a valid ctid checkpoint for this table",
                    ));
                }
            }
            PaginationMode::Streaming => {
                return Err(SdkError::cursor_invalid(
                    "cursor resume is not supported for non-keyset streaming tables",
                ));
            }
        }
        Ok(cursor)
    }
}

/// Formats a PostgreSQL typed parameter placeholder (`$1::bigint`, `($1::text)::uuid`, etc.).
#[must_use]
pub fn pg_param_placeholder(index_1_based: usize, value: &TypedKeyValue) -> String {
    match value {
        TypedKeyValue::Int(_) => format!("${index_1_based}::bigint"),
        TypedKeyValue::Uint(_) => format!("(${index_1_based}::text)::oid"),
        TypedKeyValue::String(_) | TypedKeyValue::ExtendedJson(_) => {
            format!("${index_1_based}::text")
        }
        TypedKeyValue::Bytes(_) => format!("${index_1_based}::bytea"),
        TypedKeyValue::Uuid(_) => format!("(${index_1_based}::text)::uuid"),
        TypedKeyValue::Ctid(_) => format!("(${index_1_based}::text)::tid"),
    }
}

/// Logical key type inferred from PostgreSQL column metadata for keyset binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgKeyKind {
    /// Signed integer (`int2`, `int4`, `int8`, `smallint`, `integer`, `bigint`).
    Int,
    /// Object identifier (`oid`).
    Uint,
    /// UUID (`uuid`).
    Uuid,
    /// Binary (`bytea`).
    Bytes,
    /// Text-family key (`text`, `varchar`, `bpchar`, `name`, `char`, `character varying`, `citext`).
    Text,
    /// Any other PostgreSQL type (e.g. `date`, `timestamp`, `numeric`, custom `enum`) that
    /// cannot safely compare against `$N::text` without SQLSTATE `42883`.
    Unsupported,
}

impl PgKeyKind {
    /// Infers [`PgKeyKind`] from `information_schema.columns.udt_name` / `data_type`.
    #[must_use]
    pub fn from_pg_type(udt_name: &str) -> Self {
        match udt_name.to_ascii_lowercase().as_str() {
            "int2" | "int4" | "int8" | "smallint" | "integer" | "bigint" => Self::Int,
            "oid" => Self::Uint,
            "uuid" => Self::Uuid,
            "bytea" => Self::Bytes,
            "text" | "varchar" | "bpchar" | "name" | "char" | "character varying" | "character"
            | "citext" => Self::Text,
            _ => Self::Unsupported,
        }
    }

    /// Returns `true` if `value` has the expected [`TypedKeyValue`] variant for this key kind.
    #[must_use]
    pub const fn matches_typed_value(self, value: &TypedKeyValue) -> bool {
        matches!(
            (self, value),
            (Self::Int, TypedKeyValue::Int(_))
                | (Self::Uint, TypedKeyValue::Uint(_))
                | (Self::Uuid, TypedKeyValue::Uuid(_))
                | (Self::Bytes, TypedKeyValue::Bytes(_))
                | (Self::Text, TypedKeyValue::String(_))
        )
    }

    /// Parses a PostgreSQL `::text` cell representation into a [`TypedKeyValue`].
    pub fn parse_text_value(self, raw: &str) -> SdkResult<TypedKeyValue> {
        match self {
            Self::Int => raw
                .parse::<i64>()
                .map(TypedKeyValue::Int)
                .map_err(|err| SdkError::io(format!("invalid integer PK value '{raw}': {err}"))),
            Self::Uint => raw
                .parse::<u64>()
                .map(TypedKeyValue::Uint)
                .map_err(|err| SdkError::io(format!("invalid oid PK value '{raw}': {err}"))),
            Self::Uuid => Ok(TypedKeyValue::Uuid(raw.to_owned())),
            Self::Bytes => {
                if let Some(hex_str) = raw.strip_prefix("\\x") {
                    let bytes = decode_hex_bytes(hex_str)?;
                    Ok(TypedKeyValue::Bytes(bytes))
                } else {
                    Ok(TypedKeyValue::Bytes(raw.as_bytes().to_vec()))
                }
            }
            Self::Text => Ok(TypedKeyValue::String(raw.to_owned())),
            Self::Unsupported => Err(SdkError::unsupported(
                "unsupported primary key type for keyset pagination",
            )),
        }
    }
}

fn decode_hex_bytes(hex_str: &str) -> SdkResult<Vec<u8>> {
    if hex_str.len() % 2 != 0 {
        return Err(SdkError::io("odd-length hex bytea literal"));
    }
    let mut out = Vec::with_capacity(hex_str.len() / 2);
    let bytes = hex_str.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let s =
            std::str::from_utf8(pair).map_err(|_| SdkError::io("non-UTF-8 hex bytea literal"))?;
        let val = u8::from_str_radix(s, 16)
            .map_err(|err| SdkError::io(format!("invalid hex bytea literal: {err}")))?;
        out.push(val);
    }
    Ok(out)
}

/// Builds a primary-key tuple keyset `SELECT` query.
///
/// Projects every column cast to `::text` for uniform UTF-8 scanning while binding keyset
/// parameters with their typed PostgreSQL casts.
pub fn build_pk_batch_query(
    schema: &str,
    table: &str,
    columns: &[String],
    pk_columns: &[String],
    cursor_values: Option<&[TypedKeyValue]>,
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
    if let Some(vals) = cursor_values
        && vals.len() != pk_columns.len()
    {
        return Err(SdkError::cursor_invalid(
            "cursor key count does not match primary key column count",
        ));
    }

    let quoted_table = quote_table(SqlDialect::Postgres, Some(schema), table)?;
    let mut select_list = Vec::with_capacity(columns.len());
    for col in columns {
        let q = quote_ident(SqlDialect::Postgres, col)?;
        select_list.push(format!("{q}::text"));
    }

    let mut quoted_pks = Vec::with_capacity(pk_columns.len());
    for pk in pk_columns {
        quoted_pks.push(quote_ident(SqlDialect::Postgres, pk)?);
    }
    let pk_tuple = quoted_pks.join(", ");

    let mut sql = format!("SELECT {} FROM {quoted_table}", select_list.join(", "));
    let limit_param_idx = if let Some(vals) = cursor_values {
        let placeholders: Vec<String> = vals
            .iter()
            .enumerate()
            .map(|(i, val)| pg_param_placeholder(i + 1, val))
            .collect();
        let _ = write!(sql, " WHERE ({pk_tuple}) > ({})", placeholders.join(", "));
        vals.len() + 1
    } else {
        1
    };

    let _ = write!(sql, " ORDER BY {pk_tuple} LIMIT ${limit_param_idx}::bigint");
    Ok(sql)
}

/// Builds a PostgreSQL `ctid` keyset `SELECT` query for heap tables without a primary key.
pub fn build_ctid_batch_query(
    schema: &str,
    table: &str,
    columns: &[String],
    has_cursor: bool,
) -> SdkResult<String> {
    if columns.is_empty() {
        return Err(SdkError::invalid_argument(
            "table must have at least one column",
        ));
    }
    let quoted_table = quote_table(SqlDialect::Postgres, Some(schema), table)?;
    let mut select_list = Vec::with_capacity(columns.len() + 1);
    select_list.push(String::from("ctid::text"));
    for col in columns {
        let q = quote_ident(SqlDialect::Postgres, col)?;
        select_list.push(format!("{q}::text"));
    }

    let mut sql = format!("SELECT {} FROM {quoted_table}", select_list.join(", "));
    if has_cursor {
        sql.push_str(" WHERE ctid > ($1::text)::tid ORDER BY ctid LIMIT $2::bigint");
    } else {
        sql.push_str(" ORDER BY ctid LIMIT $1::bigint");
    }
    Ok(sql)
}

/// Builds a streaming `SELECT` query for tables/views/Redshift without a keyset column.
pub fn build_streaming_query(
    schema: &str,
    table: &str,
    columns: &[String],
    fast_scan_limit: Option<u64>,
) -> SdkResult<String> {
    if columns.is_empty() {
        return Err(SdkError::invalid_argument(
            "table must have at least one column",
        ));
    }
    let quoted_table = quote_table(SqlDialect::Postgres, Some(schema), table)?;
    let mut select_list = Vec::with_capacity(columns.len());
    for col in columns {
        let q = quote_ident(SqlDialect::Postgres, col)?;
        select_list.push(format!("{q}::text"));
    }
    let mut sql = format!("SELECT {} FROM {quoted_table}", select_list.join(", "));
    if let Some(limit) = fast_scan_limit {
        let _ = write!(sql, " {}", limit_clause(SqlDialect::Postgres, limit));
    }
    Ok(sql)
}

/// Builds a parameterized `READ ONLY` Reveal `SELECT` query for `fetch_locator_slice`.
pub fn build_reveal_query(
    schema: Option<&str>,
    table: &str,
    column: &str,
    keys: &[(String, TypedKeyValue)],
) -> SdkResult<String> {
    if keys.is_empty() {
        return Err(SdkError::invalid_argument(
            "reveal locator must contain at least one key",
        ));
    }
    let quoted_table = quote_table(SqlDialect::Postgres, schema, table)?;
    let quoted_col = quote_ident(SqlDialect::Postgres, column)?;

    let mut predicates = Vec::with_capacity(keys.len());
    for (idx, (key_col, key_val)) in keys.iter().enumerate() {
        let placeholder = pg_param_placeholder(idx + 1, key_val);
        if matches!(key_val, TypedKeyValue::Ctid(_)) && key_col == "ctid" {
            predicates.push(format!("ctid = {placeholder}"));
        } else {
            let quoted_key = quote_ident(SqlDialect::Postgres, key_col)?;
            predicates.push(format!("{quoted_key} = {placeholder}"));
        }
    }

    Ok(format!(
        "SELECT {quoted_col}::text FROM {quoted_table} WHERE {} LIMIT 1",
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
    fn detects_postgres_and_redshift_dialects() {
        assert_eq!(
            detect_dialect(
                PgDialectConfig::Auto,
                "PostgreSQL 16.4 on x86_64-pc-linux-gnu"
            ),
            ResolvedDialect::Postgres
        );
        assert_eq!(
            detect_dialect(
                PgDialectConfig::Auto,
                "PostgreSQL 8.0.2 on i686-pc-linux-gnu, Redshift 1.0.70000"
            ),
            ResolvedDialect::Redshift
        );
        assert_eq!(
            detect_dialect(PgDialectConfig::Redshift, "PostgreSQL 16.4"),
            ResolvedDialect::Redshift
        );
        assert_eq!(
            detect_dialect(PgDialectConfig::Postgres, "Redshift 1.0"),
            ResolvedDialect::Postgres
        );
    }

    #[test]
    fn selects_pagination_mode_for_pk_ctid_partitioned_unsupported_pk_and_streaming() {
        let pk = vec![String::from("id")];
        let int_kinds = vec![PgKeyKind::Int];
        assert_eq!(
            select_pagination_mode(
                ResolvedDialect::Postgres,
                TableKind::BaseTable,
                &pk,
                &int_kinds,
            ),
            PaginationMode::PrimaryKey(pk.clone())
        );
        assert_eq!(
            select_pagination_mode(
                ResolvedDialect::Redshift,
                TableKind::BaseTable,
                &pk,
                &int_kinds,
            ),
            PaginationMode::PrimaryKey(pk.clone())
        );
        // Unsupported PK type (e.g. date/numeric/enum) falls back safely to ctid on PG heap
        // or Streaming on Redshift/partitioned tables.
        assert_eq!(PgKeyKind::from_pg_type("date"), PgKeyKind::Unsupported);
        assert_eq!(
            PgKeyKind::from_pg_type("timestamptz"),
            PgKeyKind::Unsupported
        );
        assert_eq!(PgKeyKind::from_pg_type("numeric"), PgKeyKind::Unsupported);
        assert_eq!(
            select_pagination_mode(
                ResolvedDialect::Postgres,
                TableKind::BaseTable,
                &pk,
                &[PgKeyKind::Unsupported],
            ),
            PaginationMode::Ctid
        );
        assert_eq!(
            select_pagination_mode(
                ResolvedDialect::Postgres,
                TableKind::PartitionedTable,
                &pk,
                &[PgKeyKind::Unsupported],
            ),
            PaginationMode::Streaming
        );
        // PG heap without PK -> ctid; partitioned table without PK -> Streaming.
        assert_eq!(TableKind::from_pg_relkind("r"), TableKind::BaseTable);
        assert_eq!(TableKind::from_pg_relkind("p"), TableKind::PartitionedTable);
        assert_eq!(
            select_pagination_mode(ResolvedDialect::Postgres, TableKind::BaseTable, &[], &[]),
            PaginationMode::Ctid
        );
        assert_eq!(
            select_pagination_mode(
                ResolvedDialect::Postgres,
                TableKind::PartitionedTable,
                &[],
                &[],
            ),
            PaginationMode::Streaming
        );
        assert_eq!(
            select_pagination_mode(ResolvedDialect::Postgres, TableKind::View, &[], &[]),
            PaginationMode::Streaming
        );
        assert_eq!(
            select_pagination_mode(ResolvedDialect::Postgres, TableKind::ForeignTable, &[], &[]),
            PaginationMode::Streaming
        );
        assert_eq!(
            select_pagination_mode(ResolvedDialect::Redshift, TableKind::BaseTable, &[], &[]),
            PaginationMode::Streaming
        );
    }

    #[test]
    fn builds_quoted_pk_ctid_streaming_and_reveal_queries() {
        let pk_sql = build_pk_batch_query(
            "public",
            "users",
            &[String::from("id"), String::from("email")],
            &[String::from("id"), String::from("tenant")],
            Some(&[
                TypedKeyValue::Int(42),
                TypedKeyValue::String(String::from("acme")),
            ]),
        )
        .expect("pk query");
        assert_eq!(
            pk_sql,
            r#"SELECT "id"::text, "email"::text FROM "public"."users" WHERE ("id", "tenant") > ($1::bigint, $2::text) ORDER BY "id", "tenant" LIMIT $3::bigint"#
        );

        let ctid_sql =
            build_ctid_batch_query("public", r#"odd"table"#, &[String::from("note")], true)
                .expect("ctid query");
        assert_eq!(
            ctid_sql,
            r#"SELECT ctid::text, "note"::text FROM "public"."odd""table" WHERE ctid > ($1::text)::tid ORDER BY ctid LIMIT $2::bigint"#
        );

        let stream_sql = build_streaming_query(
            "analytics",
            "events_view",
            &[String::from("payload")],
            Some(250),
        )
        .expect("stream query");
        assert_eq!(
            stream_sql,
            r#"SELECT "payload"::text FROM "analytics"."events_view" LIMIT 250"#
        );

        let reveal_sql = build_reveal_query(
            Some("public"),
            "users",
            "ssn",
            &[(String::from("id"), TypedKeyValue::Int(99))],
        )
        .expect("reveal query");
        assert_eq!(
            reveal_sql,
            r#"SELECT "ssn"::text FROM "public"."users" WHERE "id" = $1::bigint LIMIT 1"#
        );

        let reveal_ctid_sql = build_reveal_query(
            Some("public"),
            "logs",
            "body",
            &[(
                String::from("ctid"),
                TypedKeyValue::Ctid(String::from("(0,4)")),
            )],
        )
        .expect("reveal ctid");
        assert_eq!(
            reveal_ctid_sql,
            r#"SELECT "body"::text FROM "public"."logs" WHERE ctid = ($1::text)::tid LIMIT 1"#
        );
    }

    #[test]
    fn cursor_roundtrip_and_schema_mismatch_returns_cursor_invalid() {
        let mode = PaginationMode::PrimaryKey(vec![String::from("id"), String::from("k")]);
        let pk_kinds = vec![PgKeyKind::Int, PgKeyKind::Text];
        let cursor = PgCursor {
            v: PG_CURSOR_VERSION,
            database: String::from("app"),
            schema: String::from("public"),
            table: String::from("users"),
            mode: PgCursorMode::PrimaryKey,
            columns: vec![String::from("id"), String::from("k")],
            values: vec![
                TypedKeyValue::Int(10),
                TypedKeyValue::String(String::from("abc")),
            ],
        };
        let token = cursor.encode().expect("encode");
        let decoded =
            PgCursor::decode_and_validate(&token, "app", "public", "users", &mode, &pk_kinds)
                .expect("valid cursor");
        assert_eq!(decoded, cursor);

        // Database mismatch
        let err =
            PgCursor::decode_and_validate(&token, "other_db", "public", "users", &mode, &pk_kinds)
                .expect_err("database mismatch");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        // Table mismatch
        let err =
            PgCursor::decode_and_validate(&token, "app", "public", "orders", &mode, &pk_kinds)
                .expect_err("table mismatch");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        // Changed PK column type (same name, different type)
        let altered_kinds = vec![PgKeyKind::Uuid, PgKeyKind::Text];
        let err =
            PgCursor::decode_and_validate(&token, "app", "public", "users", &mode, &altered_kinds)
                .expect_err("pk type mismatch");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        // Changed PK columns
        let altered_mode = PaginationMode::PrimaryKey(vec![String::from("id")]);
        let err = PgCursor::decode_and_validate(
            &token,
            "app",
            "public",
            "users",
            &altered_mode,
            &[PgKeyKind::Int],
        )
        .expect_err("pk mismatch");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        // Mode switched to Streaming
        let err = PgCursor::decode_and_validate(
            &token,
            "app",
            "public",
            "users",
            &PaginationMode::Streaming,
            &[],
        )
        .expect_err("streaming mismatch");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);

        // Ctid cursor roundtrip & invalidation
        let ctid_cursor = PgCursor {
            v: PG_CURSOR_VERSION,
            database: String::from("app"),
            schema: String::from("public"),
            table: String::from("logs"),
            mode: PgCursorMode::Ctid,
            columns: vec![String::from("ctid")],
            values: vec![TypedKeyValue::Ctid(String::from("(0,17)"))],
        };
        let ctid_token = ctid_cursor.encode().expect("encode ctid");
        let decoded_ctid = PgCursor::decode_and_validate(
            &ctid_token,
            "app",
            "public",
            "logs",
            &PaginationMode::Ctid,
            &[],
        )
        .expect("valid ctid");
        assert_eq!(decoded_ctid, ctid_cursor);
    }

    #[test]
    fn parses_text_values_including_hex_bytea() {
        assert_eq!(
            PgKeyKind::Int.parse_text_value("-42").expect("int"),
            TypedKeyValue::Int(-42)
        );
        assert_eq!(
            PgKeyKind::Uint.parse_text_value("16384").expect("oid"),
            TypedKeyValue::Uint(16384)
        );
        assert_eq!(
            PgKeyKind::Bytes
                .parse_text_value("\\xdeadbeef")
                .expect("bytea"),
            TypedKeyValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef])
        );
        assert!(PgKeyKind::Bytes.parse_text_value("\\xabc").is_err());
        assert!(
            PgKeyKind::Unsupported
                .parse_text_value("2026-01-01")
                .is_err()
        );
    }

    #[test]
    fn parses_reveal_segments_and_slices_utf8() {
        let row_locator = encode_row_locator(&[(String::from("id"), TypedKeyValue::Int(7))])
            .expect("encode locator");
        let segments = vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("users"),
            row_locator,
            column: String::from("email"),
            byte_range: Some((0, 5)),
        }];
        let json = serde_json::to_vec(&segments).expect("json");
        let target = parse_reveal_segments(&json).expect("parse reveal");
        assert_eq!(target.schema.as_deref(), Some("public"));
        assert_eq!(target.table, "users");
        assert_eq!(target.column, "email");
        assert_eq!(
            slice_utf8_bytes("alice@example.com", target.byte_range).expect("slice"),
            b"alice"
        );
        assert!(slice_utf8_bytes("hi", Some((0, 10))).is_err());
        // Rejects slicing inside a multi-byte UTF-8 character ("П" is 2 bytes).
        assert_eq!(
            slice_utf8_bytes("Привет", Some((0, 4))).expect("valid utf8 boundary"),
            "Пр".as_bytes()
        );
        assert!(slice_utf8_bytes("Привет", Some((0, 1))).is_err());
        assert!(slice_utf8_bytes("Привет", Some((1, 4))).is_err());
    }
}
