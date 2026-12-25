//! URI sanitization re-exports, query/fragment stripping, table/path helpers, and opaque cursor encoding.

use ads_plugin_sdk::SdkError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use ads_types::{sanitize_connection_string, sanitize_uri};

/// Maximum permitted encoded byte length of an opaque pagination cursor.
pub const MAX_CURSOR_BYTES: usize = 64 * 1024;

/// Formats a host string for embedding in a URI authority, wrapping bare IPv6 literals in `[...]`.
#[must_use]
pub fn format_host_for_uri(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') && !host.ends_with(']') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Percent-decodes a URI segment or path (`%XX` hex escapes) into a valid UTF-8 string.
pub fn percent_decode_segment(raw: &str) -> Result<String, SdkError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(SdkError::invalid_argument(
                    "invalid percent-encoding in URI",
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| SdkError::invalid_argument("invalid percent-encoding in URI"))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| SdkError::invalid_argument("invalid percent-encoding in URI"))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| SdkError::invalid_argument("URI path segment is not valid UTF-8"))
}

/// Builds a sanitized, credential-free canonical table/collection URI from `scheme`,
/// `host_or_authority`, optional `port` (when `Some`, bare IPv6 hosts are bracketed via
/// [`format_host_for_uri`]), and path `segments`.
#[must_use]
pub fn format_table_uri(
    scheme: &str,
    host_or_authority: &str,
    port: Option<u16>,
    segments: &[&str],
) -> String {
    let base = match port {
        Some(p) => format!("{scheme}://{}:{p}", format_host_for_uri(host_or_authority)),
        None => format!("{scheme}://{host_or_authority}"),
    };
    if let Ok(mut parsed) = url::Url::parse(&base) {
        if let Ok(mut segs) = parsed.path_segments_mut() {
            for seg in segments {
                segs.push(seg);
            }
        }
        return sanitize_uri(parsed.as_str()).into_owned();
    }
    let joined = segments.join("/");
    let raw = if joined.is_empty() {
        base
    } else {
        format!("{base}/{joined}")
    };
    sanitize_uri(&raw).into_owned()
}

/// Parses and validates a `N`-segment tabular/collection URI, checking scheme allowlist,
/// percent-decoding non-empty path segments, enforcing exact segment count `N`, and optionally
/// verifying that segment `0` matches `expected_database`.
pub fn parse_table_uri<const N: usize>(
    uri: &str,
    connector_name: &str,
    allowed_schemes: &[&str],
    expected_path: &str,
    expected_database: Option<&str>,
) -> Result<[String; N], SdkError> {
    let parsed = url::Url::parse(uri)
        .map_err(|err| SdkError::invalid_argument(format!("invalid URI: {err}")))?;
    let scheme = parsed.scheme();
    if !allowed_schemes.contains(&scheme) {
        return Err(SdkError::invalid_argument(format!(
            "unsupported URI scheme '{scheme}' for {connector_name} connector"
        )));
    }
    let segments: Vec<String> = parsed
        .path_segments()
        .map(|iter| {
            iter.filter(|s| !s.is_empty())
                .map(percent_decode_segment)
                .collect::<Result<Vec<_>, SdkError>>()
        })
        .transpose()?
        .unwrap_or_default();
    if segments.len() != N {
        return Err(SdkError::invalid_argument(format!(
            "{connector_name} URI must have exact path {expected_path}"
        )));
    }
    if let Some(expected_db) = expected_database
        && let Some(db) = segments.first()
        && db != expected_db
    {
        return Err(SdkError::invalid_argument(format!(
            "URI database '{db}' does not match configured database '{expected_db}'"
        )));
    }
    segments.try_into().map_err(|_| {
        SdkError::invalid_argument(format!(
            "{connector_name} URI must have exact path {expected_path}"
        ))
    })
}

/// Extracts the trailing `/`-delimited file name from an object path or key, ignoring trailing slashes.
#[must_use]
pub fn extract_file_name(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    let name = trimmed.rsplit('/').next()?;
    (!name.is_empty()).then_some(name)
}

/// Extracts a lowercase file extension (without the leading `.`) from `file_name`.
#[must_use]
pub fn extract_extension(file_name: &str) -> Option<String> {
    let (_, ext) = file_name.rsplit_once('.')?;
    if ext.is_empty() || ext.contains('/') {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Strips the query string (`?...`) and fragment (`#...`) from a URI.
#[must_use]
pub fn strip_query_fragment(uri: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(uri) {
        parsed.set_query(None);
        parsed.set_fragment(None);
        return parsed.into();
    }
    let cutoff = uri.find(['?', '#']).unwrap_or(uri.len());
    uri[..cutoff].to_owned()
}

/// Encodes a serializable cursor into a compact URL-safe base64 token.
pub fn encode_cursor<T: Serialize>(cursor: &T) -> Result<String, SdkError> {
    let json = serde_json::to_vec(cursor)
        .map_err(|err| SdkError::invalid_argument(format!("failed to serialize cursor: {err}")))?;
    let encoded = URL_SAFE_NO_PAD.encode(&json);
    if encoded.len() > MAX_CURSOR_BYTES {
        return Err(SdkError::resource_limit(format!(
            "encoded cursor exceeds maximum size ({} > {MAX_CURSOR_BYTES} bytes)",
            encoded.len()
        )));
    }
    Ok(encoded)
}

/// Decodes a URL-safe base64 cursor token back into `T`.
pub fn decode_cursor<T: DeserializeOwned>(encoded: &str) -> Result<T, SdkError> {
    if encoded.is_empty() {
        return Err(SdkError::cursor_invalid("cursor must not be empty"));
    }
    if encoded.len() > MAX_CURSOR_BYTES {
        return Err(SdkError::cursor_invalid(format!(
            "cursor exceeds maximum size ({} > {MAX_CURSOR_BYTES} bytes)",
            encoded.len()
        )));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|err| SdkError::cursor_invalid(format!("invalid cursor base64: {err}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|err| SdkError::cursor_invalid(format!("invalid cursor JSON: {err}")))
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleCursor {
        page: u32,
        last_key: String,
    }

    #[test]
    fn reexports_sanitize_uri_and_connection_string() {
        let cleaned = sanitize_uri("https://user:s3cr3t@example.com/path?token=abc");
        assert!(!cleaned.contains("s3cr3t"));
        assert!(!cleaned.contains("token=abc"));

        let conn = sanitize_connection_string("host=db.local password=topsecret user=scanner");
        assert!(!conn.contains("topsecret"));
    }

    #[test]
    fn strips_query_and_fragment() {
        assert_eq!(
            strip_query_fragment("https://example.com/a/b?foo=1&bar=2#section"),
            "https://example.com/a/b"
        );
        assert_eq!(
            strip_query_fragment("s3://bucket/prefix/obj?versionId=123#frag"),
            "s3://bucket/prefix/obj"
        );
        assert_eq!(strip_query_fragment("relative/path?x=1#y"), "relative/path");
    }

    #[test]
    fn encodes_and_decodes_cursor_and_rejects_corrupt_input() {
        let cursor = SampleCursor {
            page: 3,
            last_key: String::from("dir/file.txt"),
        };
        let token = encode_cursor(&cursor).expect("encode cursor");
        let decoded: SampleCursor = decode_cursor(&token).expect("decode cursor");
        assert_eq!(decoded, cursor);

        assert!(decode_cursor::<SampleCursor>("").is_err());
        assert!(decode_cursor::<SampleCursor>("***invalid***").is_err());
    }

    #[test]
    fn formats_hosts_and_percent_decodes_segments() {
        assert_eq!(format_host_for_uri("db.example.com"), "db.example.com");
        assert_eq!(format_host_for_uri("127.0.0.1"), "127.0.0.1");
        assert_eq!(format_host_for_uri("::1"), "[::1]");
        assert_eq!(format_host_for_uri("[::1]"), "[::1]");

        assert_eq!(
            percent_decode_segment("hello%20world%2F1%232").expect("decode valid"),
            "hello world/1#2"
        );
        assert_eq!(
            percent_decode_segment("%D0%9F%D1%80").expect("decode utf8"),
            "Пр"
        );
        assert!(percent_decode_segment("bad%").is_err());
        assert!(percent_decode_segment("bad%2").is_err());
        assert!(percent_decode_segment("bad%ZZ").is_err());
        assert!(percent_decode_segment("bad%+1").is_err());
        assert!(percent_decode_segment("%FF").is_err());
    }

    #[test]
    fn formats_and_parses_table_uris_for_two_and_three_segments() {
        let ch_uri = format_table_uri(
            "clickhouse",
            "::1",
            Some(8123),
            &["analytics", "events #1/2"],
        );
        assert_eq!(
            ch_uri,
            "clickhouse://[::1]:8123/analytics/events%20%231%2F2"
        );

        let [db, tbl] = parse_table_uri(
            &ch_uri,
            "clickhouse",
            &["clickhouse", "ch"],
            "/<database>/<table>",
            None,
        )
        .expect("parse 2-segment URI");
        assert_eq!(db, "analytics");
        assert_eq!(tbl, "events #1/2");

        let mongo_uri = format_table_uri(
            "mongodb+srv",
            "cluster0.example.mongodb.net",
            None,
            &["app", "users"],
        );
        assert_eq!(
            mongo_uri,
            "mongodb+srv://cluster0.example.mongodb.net/app/users"
        );

        let pg_uri = format_table_uri(
            "postgres",
            "db.example.com",
            Some(5432),
            &["app", "my schema", "tbl#1?x/y"],
        );
        let [parsed_db, schema, table] = parse_table_uri(
            &pg_uri,
            "postgres",
            &["postgres", "postgresql", "redshift"],
            "/<database>/<schema>/<table>",
            Some("app"),
        )
        .expect("parse 3-segment URI");
        assert_eq!(parsed_db, "app");
        assert_eq!(schema, "my schema");
        assert_eq!(table, "tbl#1?x/y");

        // Rejects wrong scheme, wrong segment count, wrong database, and invalid percent escape.
        let scheme_err = parse_table_uri::<2>(
            "mysql://ch.local:8123/analytics/events",
            "clickhouse",
            &["clickhouse", "ch"],
            "/<database>/<table>",
            None,
        )
        .expect_err("wrong scheme");
        assert!(
            format!("{scheme_err:?}")
                .contains("unsupported URI scheme 'mysql' for clickhouse connector")
        );

        let seg_err = parse_table_uri::<3>(
            "postgres://db.local:5432/app/public/users/extra",
            "postgres",
            &["postgres"],
            "/<database>/<schema>/<table>",
            Some("app"),
        )
        .expect_err("extra segment");
        assert!(
            format!("{seg_err:?}")
                .contains("postgres URI must have exact path /<database>/<schema>/<table>")
        );

        let db_err = parse_table_uri::<3>(
            "postgres://db.local:5432/other_db/public/users",
            "postgres",
            &["postgres"],
            "/<database>/<schema>/<table>",
            Some("app"),
        )
        .expect_err("database mismatch");
        assert!(
            format!("{db_err:?}")
                .contains("URI database 'other_db' does not match configured database 'app'")
        );

        assert!(
            parse_table_uri::<2>(
                "clickhouse://ch.local:8123/analytics/tbl%+1",
                "clickhouse",
                &["clickhouse"],
                "/<database>/<table>",
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn extracts_file_name_and_lowercase_extension() {
        assert_eq!(
            extract_file_name("docs/2026/Report.PDF"),
            Some("Report.PDF")
        );
        assert_eq!(extract_file_name("docs/dir/"), Some("dir"));
        assert_eq!(extract_file_name("/"), None);
        assert_eq!(extract_file_name(""), None);

        assert_eq!(extract_extension("Report.PDF").as_deref(), Some("pdf"));
        assert_eq!(extract_extension("archive.tar.GZ").as_deref(), Some("gz"));
        assert_eq!(extract_extension("README"), None);
        assert_eq!(extract_extension("trailing."), None);
        assert_eq!(extract_extension("dir.with.dot/noext"), None);
    }
}
