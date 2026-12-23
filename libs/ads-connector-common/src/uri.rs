//! URI sanitization re-exports, query/fragment stripping, and opaque cursor encoding.

use ads_plugin_sdk::SdkError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use ads_types::{sanitize_connection_string, sanitize_uri};

/// Maximum permitted encoded byte length of an opaque pagination cursor.
pub const MAX_CURSOR_BYTES: usize = 64 * 1024;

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
}
