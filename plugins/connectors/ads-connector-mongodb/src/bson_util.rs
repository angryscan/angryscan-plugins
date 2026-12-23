//! BSON dot-path flattening, Extended JSON `_id` cursor codec, projection builder, and Reveal locator parsing.

use ads_connector_common::row_locator::{TypedKeyValue, decode_row_locator};
use ads_connector_common::uri::{decode_cursor, encode_cursor};
use ads_plugin_sdk::{SdkError, SdkResult};
use ads_types::LocatorSegment;
use mongodb::bson::{Bson, Document, doc};
use serde::{Deserialize, Serialize};

/// Current wire version of [`MongoCursor`].
pub const MONGO_CURSOR_VERSION: u8 = 1;
/// Maximum BSON nesting depth during dot-path flattening.
pub const MAX_BSON_DEPTH: usize = 32;
/// Maximum number of flattened `(field_path, text_value)` pairs emitted per document.
pub const MAX_FLATTENED_FIELDS: usize = 4_096;

/// Serializable `_id` keyset checkpoint cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MongoCursor {
    /// Format version (`MONGO_CURSOR_VERSION`).
    pub v: u8,
    /// Target database name.
    pub database: String,
    /// Target collection name.
    pub collection: String,
    /// Canonical Extended JSON representation of the last seen `_id`.
    pub last_id_extjson: String,
}

impl MongoCursor {
    /// Encodes this cursor into an opaque URL-safe base64 token.
    pub fn encode(&self) -> SdkResult<String> {
        encode_cursor(self)
    }

    /// Decodes and validates a resume cursor, returning the parsed BSON `_id`.
    pub fn decode_and_validate(raw: &str, database: &str, collection: &str) -> SdkResult<Bson> {
        let cursor: Self = decode_cursor(raw)?;
        if cursor.v != MONGO_CURSOR_VERSION {
            return Err(SdkError::cursor_invalid(format!(
                "unsupported mongodb cursor version: {}",
                cursor.v
            )));
        }
        if cursor.database != database || cursor.collection != collection {
            return Err(SdkError::cursor_invalid(
                "cursor target database/collection does not match opened collection",
            ));
        }
        extjson_to_bson_id(&cursor.last_id_extjson)
            .map_err(|err| SdkError::cursor_invalid(format!("invalid _id in cursor: {err}")))
    }
}

/// Encodes a BSON `_id` value into canonical Extended JSON string.
pub fn bson_id_to_extjson(id: &Bson) -> SdkResult<String> {
    let ext = id.clone().into_canonical_extjson();
    serde_json::to_string(&ext).map_err(|err| {
        SdkError::invalid_argument(format!("failed to serialize _id Extended JSON: {err}"))
    })
}

/// Decodes a canonical Extended JSON string back into a BSON `_id` value.
pub fn extjson_to_bson_id(raw: &str) -> SdkResult<Bson> {
    if raw.trim().is_empty() {
        return Err(SdkError::invalid_argument(
            "_id Extended JSON must not be empty",
        ));
    }
    serde_json::from_str::<Bson>(raw).map_err(|err| {
        SdkError::invalid_argument(format!("invalid _id Extended JSON payload: {err}"))
    })
}

/// Recursively flattens a BSON document into `(dot_path, text_value)` pairs with depth and field limits.
#[must_use]
pub fn flatten_document(doc: &Document) -> Vec<(String, String)> {
    let mut out = Vec::new();
    flatten_doc_inner(doc, "", 0, &mut out);
    out
}

fn flatten_doc_inner(doc: &Document, prefix: &str, depth: usize, out: &mut Vec<(String, String)>) {
    if depth >= MAX_BSON_DEPTH || out.len() >= MAX_FLATTENED_FIELDS {
        return;
    }
    for (key, value) in doc {
        if out.len() >= MAX_FLATTENED_FIELDS {
            return;
        }
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        flatten_bson_value(value, &path, depth + 1, out);
    }
}

fn flatten_bson_value(value: &Bson, path: &str, depth: usize, out: &mut Vec<(String, String)>) {
    if depth > MAX_BSON_DEPTH || out.len() >= MAX_FLATTENED_FIELDS {
        return;
    }
    match value {
        Bson::Document(nested) => flatten_doc_inner(nested, path, depth, out),
        Bson::Array(items) => {
            if depth >= MAX_BSON_DEPTH {
                return;
            }
            for (idx, item) in items.iter().enumerate() {
                if out.len() >= MAX_FLATTENED_FIELDS {
                    return;
                }
                let item_path = format!("{path}.{idx}");
                flatten_bson_value(item, &item_path, depth + 1, out);
            }
        }
        Bson::Null | Bson::Undefined | Bson::MinKey | Bson::MaxKey => {}
        Bson::String(s) => out.push((path.to_owned(), s.clone())),
        Bson::Int32(n) => out.push((path.to_owned(), n.to_string())),
        Bson::Int64(n) => out.push((path.to_owned(), n.to_string())),
        Bson::Double(n) => out.push((path.to_owned(), n.to_string())),
        Bson::Boolean(b) => out.push((path.to_owned(), b.to_string())),
        Bson::ObjectId(oid) => out.push((path.to_owned(), oid.to_hex())),
        Bson::DateTime(dt) => out.push((path.to_owned(), dt.to_string())),
        Bson::Decimal128(d) => out.push((path.to_owned(), d.to_string())),
        other => {
            if let Ok(ext) = serde_json::to_string(&other.clone().into_relaxed_extjson()) {
                out.push((path.to_owned(), ext));
            }
        }
    }
}

/// Builds an optional `MongoDB` projection document for a flattened dot-path.
///
/// Projects the prefix up to the first all-ASCII-digit segment so both array indices
/// (`items.0.phone` -> `{"items": 1}`) and numeric object keys (`years.2025.secret` -> `{"years": 1}`)
/// are preserved intact. Returns `Ok(None)` when the top-level key itself is all digits (e.g. `"0"`).
pub fn build_projection_for_dot_path(dot_path: &str) -> SdkResult<Option<Document>> {
    if dot_path.trim().is_empty() {
        return Err(SdkError::invalid_argument(
            "projection field path must not be empty",
        ));
    }
    let mut prefix = Vec::new();
    for seg in dot_path.split('.') {
        if seg.is_empty() {
            continue;
        }
        if seg.bytes().all(|b| b.is_ascii_digit()) {
            break;
        }
        prefix.push(seg);
    }
    if prefix.is_empty() {
        return Ok(None);
    }
    let proj_key = prefix.join(".");
    Ok(Some(doc! { proj_key: 1 }))
}

/// Extracts the flattened string value for `dot_path` from a retrieved document.
#[must_use]
pub fn extract_flattened_field(doc: &Document, dot_path: &str) -> Option<String> {
    flatten_document(doc)
        .into_iter()
        .find(|(k, _)| k == dot_path)
        .map(|(_, v)| v)
}

/// Parsed Reveal target extracted from `segments_json`.
#[derive(Debug, Clone, PartialEq)]
pub struct RevealTarget {
    /// Database name.
    pub database: String,
    /// Collection name.
    pub collection: String,
    /// Flattened dot-path field name.
    pub field_path: String,
    /// Decoded BSON `_id`.
    pub document_id: Bson,
    /// Optional UTF-8 byte range slice within the field value.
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
                        "MongoDB DbRecord locator must include database in schema field",
                    )
                })?;
                let keys = decode_row_locator(&row_locator)?;
                let (_, id_val) = keys.into_iter().find(|(k, _)| k == "_id").ok_or_else(|| {
                    SdkError::invalid_argument("MongoDB row_locator must contain '_id'")
                })?;
                let document_id = match id_val {
                    TypedKeyValue::ExtendedJson(raw) => extjson_to_bson_id(&raw)?,
                    TypedKeyValue::String(s) => Bson::String(s),
                    TypedKeyValue::Int(i) => Bson::Int64(i),
                    _ => {
                        return Err(SdkError::invalid_argument(
                            "unsupported MongoDB _id key representation in row_locator",
                        ));
                    }
                };
                target = Some(RevealTarget {
                    database,
                    collection: table,
                    field_path: column,
                    document_id,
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

/// Applies an optional `[start, end)` byte range to a UTF-8 field value.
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
    use mongodb::bson::{Binary, doc, oid::ObjectId, spec::BinarySubtype};

    use super::*;

    #[test]
    fn flattens_nested_documents_and_arrays_with_depth_limit() {
        let doc = doc! {
            "user": {
                "email": "alice@example.com",
                "age": 31_i32,
                "active": true,
                "empty": Bson::Null,
            },
            "items": [
                { "phone": "+1-555-0100" },
                { "phone": "+1-555-0101" }
            ]
        };
        let flat = flatten_document(&doc);
        assert!(flat.contains(&(
            String::from("user.email"),
            String::from("alice@example.com")
        )));
        assert!(flat.contains(&(String::from("user.age"), String::from("31"))));
        assert!(flat.contains(&(String::from("user.active"), String::from("true"))));
        assert!(flat.contains(&(String::from("items.0.phone"), String::from("+1-555-0100"))));
        assert!(flat.contains(&(String::from("items.1.phone"), String::from("+1-555-0101"))));
        assert!(!flat.iter().any(|(k, _)| k == "user.empty"));

        // Depth limit protection: 40 nested documents must not panic or recurse infinitely.
        let mut deep = doc! { "leaf": "secret" };
        for _ in 0..40 {
            deep = doc! { "n": deep };
        }
        let deep_flat = flatten_document(&deep);
        assert_eq!(deep_flat.len(), 0);
    }

    #[test]
    fn roundtrips_extended_json_cursors_for_all_id_types() {
        let oid = ObjectId::parse_str("507f1f77bcf86cd799439011").expect("oid");
        let uuid_bin = Binary {
            subtype: BinarySubtype::Uuid,
            bytes: vec![1; 16],
        };
        let raw_bin = Binary {
            subtype: BinarySubtype::Generic,
            bytes: vec![0xde, 0xad, 0xbe, 0xef],
        };

        for id in [
            Bson::ObjectId(oid),
            Bson::String(String::from("user-42")),
            Bson::Int32(123),
            Bson::Int64(9_000_000_000),
            Bson::Binary(raw_bin),
            Bson::Binary(uuid_bin),
        ] {
            let ext = bson_id_to_extjson(&id).expect("to extjson");
            let cursor = MongoCursor {
                v: MONGO_CURSOR_VERSION,
                database: String::from("app"),
                collection: String::from("users"),
                last_id_extjson: ext,
            };
            let token = cursor.encode().expect("encode");
            let decoded = MongoCursor::decode_and_validate(&token, "app", "users").expect("decode");
            assert_eq!(decoded, id);
        }

        let err = MongoCursor::decode_and_validate("bad-token", "app", "users")
            .expect_err("invalid cursor");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_CURSOR_INVALID);
    }

    #[test]
    fn builds_projection_and_extracts_nested_array_and_numeric_object_keys() {
        let proj = build_projection_for_dot_path("items.0.phone")
            .expect("proj")
            .expect("some proj");
        assert_eq!(proj.get_i32("items").ok(), Some(1));

        let numeric_obj_proj = build_projection_for_dot_path("years.2025.secret")
            .expect("numeric obj proj")
            .expect("some numeric obj proj");
        assert_eq!(numeric_obj_proj.get_i32("years").ok(), Some(1));

        assert_eq!(
            build_projection_for_dot_path("0").expect("top-level numeric key"),
            None
        );

        let doc = doc! {
            "_id": "doc-1",
            "items": [
                { "phone": "+1-555-0100" },
                { "phone": "+1-555-0101" }
            ],
            "years": {
                "2025": { "secret": "s3cr3t" }
            },
            "0": "zero-val"
        };
        assert_eq!(
            extract_flattened_field(&doc, "items.1.phone").as_deref(),
            Some("+1-555-0101")
        );
        assert_eq!(
            extract_flattened_field(&doc, "years.2025.secret").as_deref(),
            Some("s3cr3t")
        );
        assert_eq!(
            extract_flattened_field(&doc, "0").as_deref(),
            Some("zero-val")
        );
    }
}
