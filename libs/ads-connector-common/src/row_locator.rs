//! Deterministic opaque codec for `DbRecord.row_locator`.

use ads_plugin_sdk::SdkError;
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
}
