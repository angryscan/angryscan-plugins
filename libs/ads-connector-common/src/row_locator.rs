//! Deterministic opaque codec and Reveal segment helpers for `DbRecord.row_locator`.

use ads_plugin_sdk::SdkError;
use ads_types::LocatorSegment;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

/// Current wire format version for encoded row locators.
pub const ROW_LOCATOR_VERSION: u8 = 1;
/// Maximum permitted encoded byte length of a row locator string.
pub const MAX_ROW_LOCATOR_BYTES: usize = 16 * 1024;

/// Typed primary-key / tuple-locator value embedded inside a `DbRecord.row_locator`.
///
/// Must never contain secrets or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", content = "v", rename_all = "snake_case")]
pub enum TypedKeyValue {
    /// Signed 64-bit integer key.
    Int(i64),
    /// Unsigned 64-bit integer key.
    Uint(u64),
    /// UTF-8 string key.
    String(String),
    /// Raw binary key bytes (serialized compactly as URL-safe base64).
    #[serde(with = "bytes_base64")]
    Bytes(Vec<u8>),
    /// Canonical UUID string key.
    Uuid(String),
    /// PostgreSQL physical tuple identifier (`(page,offset)`).
    Ctid(String),
    /// MongoDB Extended JSON key representation (e.g. `ObjectId`).
    ExtendedJson(String),
}

mod bytes_base64 {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Serialize)]
struct RowLocatorEnvelope<'a> {
    v: u8,
    k: &'a [(String, TypedKeyValue)],
}

#[derive(Debug, Deserialize)]
struct RowLocatorEnvelopeOwned {
    v: u8,
    k: Vec<(String, TypedKeyValue)>,
}

/// Encodes `(column_name, TypedKeyValue)` pairs into a compact, deterministic opaque locator.
pub fn encode_row_locator(keys: &[(String, TypedKeyValue)]) -> Result<String, SdkError> {
    if keys.is_empty() {
        return Err(SdkError::invalid_argument(
            "row_locator must contain at least one key pair",
        ));
    }
    let envelope = RowLocatorEnvelope {
        v: ROW_LOCATOR_VERSION,
        k: keys,
    };
    let json = serde_json::to_vec(&envelope).map_err(|err| {
        SdkError::invalid_argument(format!("failed to encode row_locator: {err}"))
    })?;
    if json.len() > MAX_ROW_LOCATOR_BYTES {
        return Err(SdkError::resource_limit(format!(
            "row_locator payload exceeds maximum size ({} > {MAX_ROW_LOCATOR_BYTES} bytes)",
            json.len()
        )));
    }
    let encoded = URL_SAFE_NO_PAD.encode(&json);
    if encoded.len() > MAX_ROW_LOCATOR_BYTES {
        return Err(SdkError::resource_limit(format!(
            "encoded row_locator exceeds maximum size ({} > {MAX_ROW_LOCATOR_BYTES} bytes)",
            encoded.len()
        )));
    }
    Ok(encoded)
}

/// Decodes an opaque row locator string back into its `(column_name, TypedKeyValue)` pairs.
pub fn decode_row_locator(encoded: &str) -> Result<Vec<(String, TypedKeyValue)>, SdkError> {
    if encoded.is_empty() {
        return Err(SdkError::invalid_argument("row_locator must not be empty"));
    }
    if encoded.len() > MAX_ROW_LOCATOR_BYTES {
        return Err(SdkError::invalid_argument(format!(
            "row_locator exceeds maximum size ({} > {MAX_ROW_LOCATOR_BYTES} bytes)",
            encoded.len()
        )));
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|err| {
        SdkError::invalid_argument(format!("invalid row_locator base64 encoding: {err}"))
    })?;
    let envelope: RowLocatorEnvelopeOwned = serde_json::from_slice(&bytes).map_err(|err| {
        SdkError::invalid_argument(format!("invalid row_locator JSON payload: {err}"))
    })?;
    if envelope.v != ROW_LOCATOR_VERSION {
        return Err(SdkError::invalid_argument(format!(
            "unsupported row_locator version: {}",
            envelope.v
        )));
    }
    if envelope.k.is_empty() {
        return Err(SdkError::invalid_argument(
            "decoded row_locator contains no key pairs",
        ));
    }
    Ok(envelope.k)
}

/// Parsed `DbRecord` Reveal target extracted from `segments_json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevealTarget {
    /// Optional schema / database name (`schema` in `LocatorSegment::DbRecord`).
    pub schema: Option<String>,
    /// Table or collection name.
    pub table: String,
    /// Column or field path name.
    pub column: String,
    /// Decoded key pairs for the lookup predicate.
    pub keys: Vec<(String, TypedKeyValue)>,
    /// Optional UTF-8 byte range slice within the cell value.
    pub byte_range: Option<(u64, u64)>,
}

/// Parses `segments_json` (`Vec<LocatorSegment>`) into a [`RevealTarget`].
///
/// When `required_schema_connector` is `Some(label)`, every `DbRecord` segment must carry a
/// non-`None` `schema` field.
pub fn parse_reveal_segments(
    segments_json: &[u8],
    required_schema_connector: Option<&str>,
) -> Result<RevealTarget, SdkError> {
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
                if let Some(connector_label) = required_schema_connector
                    && schema.is_none()
                {
                    return Err(SdkError::invalid_argument(format!(
                        "{connector_label} DbRecord locator must include database in schema field"
                    )));
                }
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

/// Applies an optional `[start, end)` byte range to a UTF-8 cell value, verifying bounds and
/// UTF-8 character boundaries.
pub fn slice_utf8_bytes(value: &str, byte_range: Option<(u64, u64)>) -> Result<&[u8], SdkError> {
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
    fn roundtrips_all_typed_key_variants_deterministically() {
        let keys = vec![
            (String::from("id"), TypedKeyValue::Int(-42)),
            (String::from("seq"), TypedKeyValue::Uint(9_001)),
            (
                String::from("slug"),
                TypedKeyValue::String(String::from("acct-01")),
            ),
            (
                String::from("raw"),
                TypedKeyValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
            ),
            (
                String::from("uuid"),
                TypedKeyValue::Uuid(String::from("550e8400-e29b-41d4-a716-446655440000")),
            ),
            (
                String::from("ctid"),
                TypedKeyValue::Ctid(String::from("(0,17)")),
            ),
            (
                String::from("_id"),
                TypedKeyValue::ExtendedJson(String::from(r#"{"$oid":"507f1f77bcf86cd799439011"}"#)),
            ),
        ];

        let encoded1 = encode_row_locator(&keys).expect("encode");
        let encoded2 = encode_row_locator(&keys).expect("deterministic encode");
        assert_eq!(encoded1, encoded2);
        assert!(!encoded1.contains('='));

        let decoded = decode_row_locator(&encoded1).expect("decode");
        assert_eq!(decoded, keys);
    }

    #[test]
    fn rejects_empty_and_corrupt_locators() {
        assert!(encode_row_locator(&[]).is_err());
        assert!(decode_row_locator("").is_err());
        assert!(decode_row_locator("!!!not-base64!!!").is_err());
        // Valid base64 of invalid JSON
        assert!(decode_row_locator("bm90LWpzb24").is_err());
        // Oversized payload on decode
        let huge = "a".repeat(MAX_ROW_LOCATOR_BYTES + 1);
        assert!(decode_row_locator(&huge).is_err());
        // Unsupported version (v = 2)
        let wrong_version = URL_SAFE_NO_PAD.encode(br#"{"v":2,"k":[["id",{"t":"int","v":1}]]}"#);
        assert!(decode_row_locator(&wrong_version).is_err());
        // Empty key array (k = [])
        let empty_keys = URL_SAFE_NO_PAD.encode(br#"{"v":1,"k":[]}"#);
        assert!(decode_row_locator(&empty_keys).is_err());
        // Oversized payload on encode
        let huge_val = vec![(
            String::from("blob"),
            TypedKeyValue::String("x".repeat(MAX_ROW_LOCATOR_BYTES)),
        )];
        assert!(encode_row_locator(&huge_val).is_err());
    }

    #[test]
    fn parses_reveal_segments_with_optional_and_required_schema_and_trailing_span() {
        let row_locator =
            encode_row_locator(&[(String::from("id"), TypedKeyValue::Int(7))]).expect("locator");
        let segments = vec![
            LocatorSegment::DbRecord {
                schema: None,
                table: String::from("customers"),
                row_locator: row_locator.clone(),
                column: String::from("notes"),
                byte_range: None,
            },
            LocatorSegment::Utf8Span { start: 1, end: 4 },
        ];
        let json = serde_json::to_vec(&segments).expect("json");

        let optional = parse_reveal_segments(&json, None).expect("optional schema");
        assert_eq!(optional.schema, None);
        assert_eq!(optional.table, "customers");
        assert_eq!(optional.column, "notes");
        assert_eq!(optional.byte_range, Some((1, 4)));

        let err = parse_reveal_segments(&json, Some("ClickHouse")).expect_err("missing schema");
        assert!(
            format!("{err:?}")
                .contains("ClickHouse DbRecord locator must include database in schema field")
        );

        let with_schema = serde_json::to_vec(&vec![
            LocatorSegment::DbRecord {
                schema: Some(String::from("analytics")),
                table: String::from("events"),
                row_locator,
                column: String::from("email"),
                byte_range: Some((0, 5)),
            },
            LocatorSegment::Utf8Span { start: 1, end: 3 },
        ])
        .expect("json");
        let required =
            parse_reveal_segments(&with_schema, Some("ClickHouse")).expect("required schema");
        assert_eq!(required.schema.as_deref(), Some("analytics"));
        // Explicit DbRecord byte_range takes precedence over trailing Utf8Span.
        assert_eq!(required.byte_range, Some((0, 5)));

        assert!(parse_reveal_segments(b"not-json", None).is_err());
        assert!(parse_reveal_segments(b"[]", None).is_err());
    }

    #[test]
    fn slices_utf8_bytes_with_bounds_and_char_boundary_checks() {
        assert_eq!(slice_utf8_bytes("alice", None).expect("full"), b"alice");
        assert_eq!(
            slice_utf8_bytes("alice@example.com", Some((0, 5))).expect("prefix"),
            b"alice"
        );
        assert_eq!(
            slice_utf8_bytes("Привет", Some((0, 4))).expect("utf8 boundary"),
            "Пр".as_bytes()
        );
        assert!(slice_utf8_bytes("hi", Some((0, 10))).is_err());
        assert!(slice_utf8_bytes("hi", Some((2, 1))).is_err());
        assert!(slice_utf8_bytes("Привет", Some((0, 1))).is_err());
        assert!(slice_utf8_bytes("Привет", Some((1, 4))).is_err());
    }
}
