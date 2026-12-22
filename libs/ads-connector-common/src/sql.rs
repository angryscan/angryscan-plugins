//! SQL identifier quoting and row-limit clause helpers across supported dialects.

use ads_plugin_sdk::SdkError;

/// SQL dialects supported by Angry Data Scanner database connectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    /// PostgreSQL (`"ident"`, `LIMIT N`).
    Postgres,
    /// MySQL / MariaDB (`` `ident` ``, `LIMIT N`).
    MySql,
    /// Microsoft SQL Server (`[ident]`, `TOP (N)`).
    Mssql,
    /// `ClickHouse` (`"ident"`, `LIMIT N`).
    ClickHouse,
    /// Apache Hive / Spark SQL (`` `ident` ``, `LIMIT N`).
    Hive,
}

/// Safely quotes a single SQL identifier for `dialect`, rejecting empty strings and NUL bytes.
pub fn quote_ident(dialect: SqlDialect, ident: &str) -> Result<String, SdkError> {
    if ident.is_empty() {
        return Err(SdkError::invalid_argument(
            "SQL identifier must not be empty",
        ));
    }
    if ident.contains('\0') {
        return Err(SdkError::invalid_argument(
            "SQL identifier must not contain NUL bytes",
        ));
    }

    let quoted = match dialect {
        SqlDialect::Postgres => {
            format!("\"{}\"", ident.replace('"', "\"\""))
        }
        SqlDialect::ClickHouse => {
            // ClickHouse interprets `\` as an escape inside double-quoted identifiers.
            format!("\"{}\"", ident.replace('\\', "\\\\").replace('"', "\"\""))
        }
        SqlDialect::MySql | SqlDialect::Hive => {
            format!("`{}`", ident.replace('`', "``"))
        }
        SqlDialect::Mssql => {
            format!("[{}]", ident.replace(']', "]]"))
        }
    };
    Ok(quoted)
}

/// Safely quotes an optional schema and table name for `dialect`.
pub fn quote_table(
    dialect: SqlDialect,
    schema: Option<&str>,
    table: &str,
) -> Result<String, SdkError> {
    let quoted_table = quote_ident(dialect, table)?;
    match schema {
        Some(schema_name) => {
            let quoted_schema = quote_ident(dialect, schema_name)?;
            Ok(format!("{quoted_schema}.{quoted_table}"))
        }
        None => Ok(quoted_table),
    }
}

/// Formats a row-limit clause for `dialect` (`TOP (N)` for MSSQL, `LIMIT N` otherwise).
#[must_use]
pub fn limit_clause(dialect: SqlDialect, max_rows: u64) -> String {
    match dialect {
        SqlDialect::Mssql => format!("TOP ({max_rows})"),
        SqlDialect::Postgres | SqlDialect::MySql | SqlDialect::ClickHouse | SqlDialect::Hive => {
            format!("LIMIT {max_rows}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_identifiers_and_escapes_injection_attempts_for_all_dialects() {
        assert_eq!(
            quote_ident(SqlDialect::Postgres, r#"users"; DROP TABLE x; --"#).unwrap(),
            r#""users""; DROP TABLE x; --""#
        );
        assert_eq!(
            quote_ident(SqlDialect::ClickHouse, r#"events"2026"#).unwrap(),
            r#""events""2026""#
        );
        assert_eq!(
            quote_ident(SqlDialect::ClickHouse, r#"users\"; DROP TABLE x; --"#).unwrap(),
            r#""users\\""; DROP TABLE x; --""#
        );
        assert_eq!(
            quote_ident(SqlDialect::ClickHouse, r"users\").unwrap(),
            r#""users\\""#
        );
        assert_eq!(
            quote_ident(SqlDialect::MySql, "users`; DROP TABLE x; --").unwrap(),
            "`users``; DROP TABLE x; --`"
        );
        assert_eq!(
            quote_ident(SqlDialect::Hive, "tbl`name").unwrap(),
            "`tbl``name`"
        );
        assert_eq!(
            quote_ident(SqlDialect::Mssql, "users]; DROP TABLE x; --").unwrap(),
            "[users]]; DROP TABLE x; --]"
        );
    }

    #[test]
    fn rejects_empty_and_nul_identifiers() {
        for dialect in [
            SqlDialect::Postgres,
            SqlDialect::MySql,
            SqlDialect::Mssql,
            SqlDialect::ClickHouse,
            SqlDialect::Hive,
        ] {
            assert!(quote_ident(dialect, "").is_err());
            assert!(quote_ident(dialect, "bad\0name").is_err());
            assert!(quote_table(dialect, Some(""), "users").is_err());
            assert!(quote_table(dialect, Some("public"), "bad\0table").is_err());
        }
    }

    #[test]
    fn quotes_schema_and_table_and_formats_limits() {
        assert_eq!(
            quote_table(SqlDialect::Postgres, Some("public"), "customers").unwrap(),
            r#""public"."customers""#
        );
        assert_eq!(
            quote_table(SqlDialect::MySql, None, "orders").unwrap(),
            "`orders`"
        );
        assert_eq!(
            quote_table(SqlDialect::Mssql, Some("dbo"), "sales]1").unwrap(),
            "[dbo].[sales]]1]"
        );
        assert_eq!(limit_clause(SqlDialect::Postgres, 100), "LIMIT 100");
        assert_eq!(limit_clause(SqlDialect::MySql, 50), "LIMIT 50");
        assert_eq!(limit_clause(SqlDialect::ClickHouse, 25), "LIMIT 25");
        assert_eq!(limit_clause(SqlDialect::Hive, 10), "LIMIT 10");
        assert_eq!(limit_clause(SqlDialect::Mssql, 100), "TOP (100)");
    }
}
