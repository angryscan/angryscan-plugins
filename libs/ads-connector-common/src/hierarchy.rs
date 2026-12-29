//! Shared Connector ABI v1.5 hierarchy browsing, `selected_roots` validation,
//! path prefix subsumption, and keyset pagination helpers.

use std::fmt::{self, Write as _};
use std::io;

use ads_plugin_sdk::{
    ConnectorCallCancel, ConnectorChildEntry, ConnectorListPage, ConnectorListRequest, SdkError,
    SdkResult,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::{self, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

/// Maximum number of `selected_roots` entries permitted by Connector ABI v1.5.
pub const MAX_SELECTED_ROOTS: usize = 256;
/// Maximum serialized JSON byte length of `selected_roots_json`.
pub const MAX_SELECTED_ROOTS_JSON_BYTES: usize = 64 * 1024;
/// Default page size used when `ConnectorListRequest::page_size` is `0`.
pub const DEFAULT_LIST_PAGE_SIZE: u32 = 200;
/// Maximum page size permitted for `list_children`.
pub const MAX_LIST_PAGE_SIZE: u32 = 1000;
/// Maximum encoded byte length of a `list_children` cursor.
pub const MAX_LIST_CURSOR_BYTES: usize = 4096;

const LIST_CURSOR_VERSION: u8 = 1;
const MAX_PERCENT_DECODE_ITERATIONS: usize = 16;

const FORBIDDEN_JSON_KEYS: &[&str] = &[
    "endpoint",
    "endpoints",
    "host",
    "hostname",
    "hosts",
    "port",
    "url",
    "urls",
    "base_url",
    "seed_urls",
    "server",
    "auth",
    "username",
    "user",
    "password",
    "passwd",
    "secret",
    "secrets",
    "token",
    "access_key",
    "secret_key",
    "api_key",
    "connection_string",
    "dsn",
    "credentials",
];

/// Validated view of a [`ConnectorListRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedListRequest<'a> {
    /// Optional validated parent key (`None` means root level).
    pub parent_key: Option<&'a str>,
    /// Optional normalized prefix filter (`Some("")` is normalized to `None`).
    pub prefix_filter: Option<&'a str>,
    /// Optional bounded pagination cursor.
    pub cursor: Option<&'a str>,
    /// Normalized page size in `1..=MAX_LIST_PAGE_SIZE`.
    pub page_size: usize,
}

#[derive(Debug, Serialize)]
struct ListCursorEnvelope<'a, T: Serialize> {
    v: u8,
    ctx: &'a str,
    state: &'a T,
}

#[derive(Debug, Deserialize)]
struct ListCursorEnvelopeOwned<T> {
    v: u8,
    ctx: String,
    state: T,
}

#[derive(Debug, Serialize, Deserialize)]
struct KeysetCursorState {
    after_key: String,
}

/// Parses and strictly validates a JSON array of `selected_roots` keys.
pub fn parse_selected_roots_json(raw_json: &str) -> SdkResult<Vec<String>> {
    if raw_json.len() > MAX_SELECTED_ROOTS_JSON_BYTES {
        return Err(SdkError::invalid_argument(format!(
            "selected_roots_json exceeds maximum size ({} > {MAX_SELECTED_ROOTS_JSON_BYTES} bytes)",
            raw_json.len()
        )));
    }
    let roots: Vec<String> = serde_json::from_str(raw_json).map_err(|_| {
        SdkError::invalid_argument("selected_roots_json must be a JSON array of strings")
    })?;
    check_selected_roots_count(&roots)?;
    for root in &roots {
        validate_opaque_key(root, "selected_roots")?;
    }
    Ok(roots)
}

/// Validates an already-decoded slice of `selected_roots` keys against size, count, and key rules.
pub fn validate_selected_roots(roots: &[String]) -> SdkResult<Vec<String>> {
    check_selected_roots_limits(roots)?;
    for root in roots {
        validate_opaque_key(root, "selected_roots")?;
    }
    Ok(roots.to_vec())
}

fn check_selected_roots_count(roots: &[String]) -> SdkResult<()> {
    if roots.len() > MAX_SELECTED_ROOTS {
        return Err(SdkError::invalid_argument(format!(
            "selected_roots exceeds maximum count ({} > {MAX_SELECTED_ROOTS})",
            roots.len()
        )));
    }
    Ok(())
}

struct BoundedByteCounter {
    written: usize,
    limit: usize,
}

impl io::Write for BoundedByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len());
        if next > self.limit {
            return Err(io::Error::other("byte limit exceeded"));
        }
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_selected_roots_limits(roots: &[String]) -> SdkResult<()> {
    check_selected_roots_count(roots)?;
    let mut counter = BoundedByteCounter {
        written: 0,
        limit: MAX_SELECTED_ROOTS_JSON_BYTES,
    };
    serde_json::to_writer(&mut counter, roots).map_err(|_| {
        SdkError::invalid_argument(format!(
            "selected_roots serialized JSON exceeds maximum size ({MAX_SELECTED_ROOTS_JSON_BYTES} bytes)"
        ))
    })?;
    Ok(())
}

/// Validates an opaque Connector ABI v1.5 key (either a JSON object key or a path key).
pub fn validate_opaque_key(key: &str, field_name: &str) -> SdkResult<()> {
    let trimmed = key.trim();
    if trimmed.starts_with('{')
        && matches!(
            serde_json::from_str::<serde_json::Value>(trimmed),
            Ok(serde_json::Value::Object(_))
        )
    {
        let _ = validate_json_object_key(key, field_name)?;
        Ok(())
    } else {
        validate_path_key(key, field_name)
    }
}

/// JSON value wrapper that rejects duplicate object keys at every nesting level.
struct StrictJsonValue(serde_json::Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictJsonVisitor;

        impl<'de> Visitor<'de> for StrictJsonVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Bool(value)))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Number(value.into())))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Number(value.into())))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(serde_json::Value::Number)
                    .map(StrictJsonValue)
                    .ok_or_else(|| de::Error::custom("non-finite JSON number"))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::String(value.to_owned())))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::String(value)))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Null))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<StrictJsonValue>()? {
                    items.push(item.0);
                }
                Ok(StrictJsonValue(serde_json::Value::Array(items)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut map = serde_json::Map::new();
                while let Some((k, v)) = access.next_entry::<String, StrictJsonValue>()? {
                    if map.contains_key(&k) {
                        return Err(de::Error::custom("duplicate JSON object key"));
                    }
                    map.insert(k, v.0);
                }
                Ok(StrictJsonValue(serde_json::Value::Object(map)))
            }
        }

        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

/// Validates a structured JSON object key used by database connectors.
pub fn validate_json_object_key(
    key: &str,
    field_name: &str,
) -> SdkResult<serde_json::Map<String, serde_json::Value>> {
    if key.is_empty() {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} must not be empty"
        )));
    }
    if contains_control_chars(key) {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} must not contain NUL, CR, or LF characters"
        )));
    }
    if key != key.trim() {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} JSON object key must not have leading or trailing whitespace"
        )));
    }
    let StrictJsonValue(value) = serde_json::from_str(key).map_err(|_| {
        SdkError::invalid_argument(format!("{field_name} must be a valid JSON object"))
    })?;
    let serde_json::Value::Object(map) = value else {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} must be a JSON object"
        )));
    };
    validate_json_map(&map, field_name)?;
    Ok(map)
}

fn validate_json_map(
    map: &serde_json::Map<String, serde_json::Value>,
    field_name: &str,
) -> SdkResult<()> {
    for (k, v) in map {
        if contains_control_chars(k) {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} JSON key must not contain NUL, CR, or LF characters"
            )));
        }
        if k.contains("://") {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} JSON key must not contain a URI scheme"
            )));
        }
        let lower = k.to_ascii_lowercase();
        if FORBIDDEN_JSON_KEYS.contains(&lower.as_str()) {
            return Err(SdkError::invalid_argument(format!(
                "{field_name} JSON key contains forbidden field"
            )));
        }
        validate_json_value(v, field_name)?;
    }
    Ok(())
}

fn validate_json_value(value: &serde_json::Value, field_name: &str) -> SdkResult<()> {
    match value {
        serde_json::Value::String(s) => {
            if contains_control_chars(s) {
                return Err(SdkError::invalid_argument(format!(
                    "{field_name} JSON string value must not contain NUL, CR, or LF characters"
                )));
            }
            if s.contains("://") {
                return Err(SdkError::invalid_argument(format!(
                    "{field_name} JSON string value must not contain a URI scheme"
                )));
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                validate_json_value(item, field_name)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => validate_json_map(map, field_name),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            Ok(())
        }
    }
}

/// Validates a relative POSIX path key used by path-based connectors (`SMB`/`S3`/`WebDAV`).
pub fn validate_path_key(key: &str, field_name: &str) -> SdkResult<()> {
    if key.is_empty() || key.trim().is_empty() {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} must not be empty or whitespace-only"
        )));
    }

    let mut current = key.to_owned();
    for _ in 0..=MAX_PERCENT_DECODE_ITERATIONS {
        validate_path_key_iteration(&current, field_name)?;
        let (decoded, changed) = percent_decode_once(&current, field_name)?;
        if !changed {
            return Ok(());
        }
        current = decoded;
    }

    Err(SdkError::invalid_argument(format!(
        "{field_name} contains excessive nested percent-encoding"
    )))
}

fn validate_path_key_iteration(candidate: &str, field_name: &str) -> SdkResult<()> {
    if contains_control_chars(candidate) {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} must not contain NUL, CR, or LF characters"
        )));
    }
    let trimmed = candidate.trim();
    if trimmed.starts_with('{')
        && matches!(
            serde_json::from_str::<serde_json::Value>(trimmed),
            Ok(serde_json::Value::Object(_))
        )
    {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} path key must not be a JSON object"
        )));
    }
    if candidate.contains('\\') {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} must not contain backslashes"
        )));
    }
    if candidate.contains("//") {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} must not contain '//'"
        )));
    }
    let trimmed_drive = candidate.trim_start_matches(|c: char| c == '/' || c.is_whitespace());
    let drive_bytes = trimmed_drive.as_bytes();
    if drive_bytes.len() >= 2 && drive_bytes[0].is_ascii_alphabetic() && drive_bytes[1] == b':' {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} must not contain a Windows drive prefix"
        )));
    }
    if candidate.contains("://") {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} must not contain a URI scheme"
        )));
    }
    if candidate.split('/').any(|seg| seg == "..") {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} must not contain '..' path traversal segments"
        )));
    }
    if contains_forbidden_percent_escape(candidate) {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} contains forbidden percent-encoded sequence"
        )));
    }
    Ok(())
}

fn contains_control_chars(s: &str) -> bool {
    s.contains(['\0', '\r', '\n'])
}

fn contains_forbidden_percent_escape(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' {
            let pair = [
                bytes[i + 1].to_ascii_lowercase(),
                bytes[i + 2].to_ascii_lowercase(),
            ];
            if matches!(
                pair,
                [b'2', b'e' | b'f'] | [b'5', b'c'] | [b'0', b'0' | b'a' | b'd']
            ) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn percent_decode_once(input: &str, field_name: &str) -> SdkResult<(String, bool)> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            changed = true;
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    if !changed {
        return Ok((String::new(), false));
    }
    let decoded = String::from_utf8(out).map_err(|_| {
        SdkError::invalid_argument(format!(
            "{field_name} percent-decoded bytes are not valid UTF-8"
        ))
    })?;
    Ok((decoded, true))
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Normalizes a relative POSIX path by stripping leading and trailing `/` characters.
#[must_use]
pub fn normalize_relative_path(path: &str) -> String {
    path.trim_matches('/').to_owned()
}

/// Checks whether `candidate_path` lies within `root_prefix` on a strict `/` segment boundary.
#[must_use]
pub fn is_within_path_prefix(
    root_prefix: &str,
    candidate_path: &str,
    case_insensitive: bool,
) -> bool {
    let root = normalize_relative_path(root_prefix);
    if root.is_empty() {
        return true;
    }
    let candidate = normalize_relative_path(candidate_path);
    if case_insensitive {
        let root_lc = root.to_lowercase();
        let cand_lc = candidate.to_lowercase();
        cand_lc == root_lc
            || (cand_lc.starts_with(&root_lc)
                && cand_lc.as_bytes().get(root_lc.len()) == Some(&b'/'))
    } else {
        candidate == root
            || (candidate.starts_with(&root) && candidate.as_bytes().get(root.len()) == Some(&b'/'))
    }
}

/// Validates a path key, verifies it does not escape `root_prefix` (if non-empty),
/// and returns its normalized relative POSIX path.
pub fn validate_scoped_path_key(
    root_prefix: Option<&str>,
    key: &str,
    case_insensitive: bool,
    field_name: &str,
) -> SdkResult<String> {
    validate_path_key(key, field_name)?;
    if let Some(prefix) = root_prefix
        && !is_within_path_prefix(prefix, key, case_insensitive)
    {
        return Err(SdkError::invalid_argument(format!(
            "{field_name} escapes configured root prefix"
        )));
    }
    Ok(normalize_relative_path(key))
}

/// Validates, deduplicates, and subsumes path roots on strict `/` segment boundaries.
///
/// Returns normalized relative POSIX paths (without leading/trailing `/`) in deterministic order.
/// Note: `"/"` normalizes to `""` (meaning the entire root is selected); this empty-string marker
/// is intended for [`matches_any_selected_root`] / [`is_within_path_prefix`] and must not be
/// re-passed into [`validate_selected_roots`] or [`validate_path_key`].
pub fn subsume_path_roots(roots: &[String], case_insensitive: bool) -> SdkResult<Vec<String>> {
    subsume_scoped_path_roots(None, roots, case_insensitive)
}

/// Deduplicates and subsumes already-normalized relative POSIX path roots
/// on strict `/` segment boundaries, returning them in deterministic order.
#[must_use]
pub fn subsume_normalized_path_roots(
    normalized: Vec<String>,
    case_insensitive: bool,
) -> Vec<String> {
    let mut keyed: Vec<(usize, String, String)> = normalized
        .into_iter()
        .map(|norm| {
            let cmp_key = if case_insensitive {
                norm.to_lowercase()
            } else {
                norm.clone()
            };
            let depth = path_segment_count(&norm);
            (depth, cmp_key, norm)
        })
        .collect();

    // Stable sort ensures ancestors always precede descendants and earlier input wins on case-insensitive ties.
    keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut kept: Vec<String> = Vec::with_capacity(keyed.len());
    for (_, _, candidate) in keyed {
        if !kept
            .iter()
            .any(|existing| is_within_path_prefix(existing, &candidate, case_insensitive))
        {
            kept.push(candidate);
        }
    }
    kept
}

/// Validates, scopes against `root_prefix`, deduplicates, and subsumes path roots
/// on strict `/` segment boundaries.
///
/// Returns normalized relative POSIX paths (without leading/trailing `/`) in deterministic order.
/// Note: `"/"` normalizes to `""` (meaning the entire root is selected); this empty-string marker
/// is intended for [`matches_any_selected_root`] / [`is_within_path_prefix`] and must not be
/// re-passed into [`validate_selected_roots`] or [`validate_path_key`].
pub fn subsume_scoped_path_roots(
    root_prefix: Option<&str>,
    roots: &[String],
    case_insensitive: bool,
) -> SdkResult<Vec<String>> {
    check_selected_roots_limits(roots)?;
    let mut normalized = Vec::with_capacity(roots.len());
    for root in roots {
        let norm = validate_scoped_path_key(root_prefix, root, case_insensitive, "selected_roots")?;
        normalized.push(norm);
    }
    Ok(subsume_normalized_path_roots(normalized, case_insensitive))
}

fn path_segment_count(normalized: &str) -> usize {
    if normalized.is_empty() {
        0
    } else {
        normalized.split('/').count()
    }
}

/// Returns `true` if `selected_roots` is empty or `candidate_path` falls within any selected root.
#[must_use]
pub fn matches_any_selected_root(
    selected_roots: &[String],
    candidate_path: &str,
    case_insensitive: bool,
) -> bool {
    selected_roots.is_empty()
        || selected_roots
            .iter()
            .any(|root| is_within_path_prefix(root, candidate_path, case_insensitive))
}

/// Normalizes a `list_children` page size (`0 => 200`, `1..=1000 => n`, `> 1000 => InvalidArgument`).
pub fn normalize_page_size(page_size: u32) -> SdkResult<usize> {
    if page_size == 0 {
        return Ok(DEFAULT_LIST_PAGE_SIZE as usize);
    }
    if page_size > MAX_LIST_PAGE_SIZE {
        return Err(SdkError::invalid_argument(format!(
            "page_size {page_size} exceeds maximum {MAX_LIST_PAGE_SIZE}"
        )));
    }
    Ok(page_size as usize)
}

/// Validates a [`ConnectorListRequest`] and returns a [`ValidatedListRequest`].
pub fn validate_list_request<'a>(
    req: &ConnectorListRequest<'a>,
) -> SdkResult<ValidatedListRequest<'a>> {
    let parent_key = match req.parent_key {
        Some(pk) => {
            validate_opaque_key(pk, "parent_key")?;
            Some(pk)
        }
        None => None,
    };

    let prefix_filter = match req.prefix_filter {
        Some("") | None => None,
        Some(pf) => {
            if contains_control_chars(pf) {
                return Err(SdkError::invalid_argument(
                    "prefix_filter must not contain NUL, CR, or LF characters",
                ));
            }
            if pf.len() > MAX_LIST_CURSOR_BYTES {
                return Err(SdkError::invalid_argument(format!(
                    "prefix_filter exceeds maximum size ({} > {MAX_LIST_CURSOR_BYTES} bytes)",
                    pf.len()
                )));
            }
            Some(pf)
        }
    };

    let cursor = match req.cursor {
        None => None,
        Some(c) if c.is_empty() || c.len() > MAX_LIST_CURSOR_BYTES => {
            return Err(SdkError::cursor_invalid(
                "list_children cursor is empty or exceeds maximum size",
            ));
        }
        Some(c) => Some(c),
    };

    let page_size = normalize_page_size(req.page_size)?;

    Ok(ValidatedListRequest {
        parent_key,
        prefix_filter,
        cursor,
        page_size,
    })
}

/// Encodes a `list_children` pagination cursor bound to `(parent_key, prefix_filter)`.
pub fn encode_list_cursor<T: Serialize>(
    parent_key: Option<&str>,
    prefix_filter: Option<&str>,
    state: &T,
) -> SdkResult<String> {
    let ctx = context_fingerprint(parent_key, prefix_filter);
    let envelope = ListCursorEnvelope {
        v: LIST_CURSOR_VERSION,
        ctx: &ctx,
        state,
    };
    let json = serde_json::to_vec(&envelope).map_err(|_| {
        SdkError::invalid_argument("failed to serialize list_children cursor state")
    })?;
    let encoded = URL_SAFE_NO_PAD.encode(&json);
    if encoded.len() > MAX_LIST_CURSOR_BYTES {
        return Err(SdkError::resource_limit(format!(
            "encoded list_children cursor exceeds maximum size ({} > {MAX_LIST_CURSOR_BYTES} bytes)",
            encoded.len()
        )));
    }
    Ok(encoded)
}

/// Decodes and verifies a `list_children` pagination cursor against `(expected_parent_key, expected_prefix_filter)`.
pub fn decode_list_cursor<T: DeserializeOwned>(
    cursor: &str,
    expected_parent_key: Option<&str>,
    expected_prefix_filter: Option<&str>,
) -> SdkResult<T> {
    if cursor.is_empty() || cursor.len() > MAX_LIST_CURSOR_BYTES {
        return Err(SdkError::cursor_invalid(
            "list_children cursor is empty or exceeds maximum size",
        ));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| SdkError::cursor_invalid("invalid list_children cursor encoding"))?;
    let envelope: ListCursorEnvelopeOwned<T> = serde_json::from_slice(&bytes)
        .map_err(|_| SdkError::cursor_invalid("invalid list_children cursor payload"))?;
    if envelope.v != LIST_CURSOR_VERSION {
        return Err(SdkError::cursor_invalid(format!(
            "unsupported list_children cursor version: {}",
            envelope.v
        )));
    }
    let expected_ctx = context_fingerprint(expected_parent_key, expected_prefix_filter);
    if envelope.ctx != expected_ctx {
        return Err(SdkError::cursor_invalid(
            "list_children cursor does not match request parent_key/prefix_filter",
        ));
    }
    Ok(envelope.state)
}

/// Paginates `entries` with deterministic keyset pagination, prefix filtering, and cancellation checks.
pub fn paginate_entries(
    entries: Vec<ConnectorChildEntry>,
    req: &ConnectorListRequest<'_>,
    cancel: &ConnectorCallCancel<'_>,
    case_insensitive_prefix: bool,
) -> SdkResult<ConnectorListPage> {
    paginate_entries_with_cancel(
        entries,
        req,
        || cancel.is_cancelled(),
        case_insensitive_prefix,
    )
}

/// Validates and decodes an optional keyset pagination cursor from a [`ValidatedListRequest`].
///
/// Call this before performing any remote/network listing so malformed or mismatched cursors
/// fail fast with `ADS_ERR_CURSOR_INVALID` without issuing backend calls.
pub fn validate_keyset_cursor(validated: &ValidatedListRequest<'_>) -> SdkResult<Option<String>> {
    validated
        .cursor
        .map(|c| {
            decode_list_cursor::<KeysetCursorState>(
                c,
                validated.parent_key,
                validated.prefix_filter,
            )
            .map(|s| s.after_key)
        })
        .transpose()
}

/// Paginates `entries` with a custom cancellation predicate (useful for unit tests and async bridges).
pub fn paginate_entries_with_cancel(
    entries: Vec<ConnectorChildEntry>,
    req: &ConnectorListRequest<'_>,
    is_cancelled: impl Fn() -> bool,
    case_insensitive_prefix: bool,
) -> SdkResult<ConnectorListPage> {
    if is_cancelled() {
        return Err(SdkError::cancelled("list_children cancelled"));
    }

    let validated = validate_list_request(req)?;
    let after_key = validate_keyset_cursor(&validated)?;

    let prefix_lc = validated.prefix_filter.and_then(|pf| {
        if case_insensitive_prefix {
            Some(pf.to_lowercase())
        } else {
            None
        }
    });

    let mut filtered = Vec::with_capacity(entries.len());
    for entry in entries {
        if is_cancelled() {
            return Err(SdkError::cancelled("list_children cancelled"));
        }
        let matches = match (validated.prefix_filter, prefix_lc.as_deref()) {
            (None, _) => true,
            (Some(_), Some(pf_lc)) => entry.display_name.to_lowercase().starts_with(pf_lc),
            (Some(pf), None) => entry.display_name.starts_with(pf),
        };
        if matches {
            filtered.push(entry);
        }
    }

    filtered.sort_by(|a, b| {
        a.opaque_key
            .cmp(&b.opaque_key)
            .then_with(|| a.display_name.cmp(&b.display_name))
    });
    filtered.dedup_by(|a, b| a.opaque_key == b.opaque_key);

    if is_cancelled() {
        return Err(SdkError::cancelled("list_children cancelled"));
    }

    let start_idx = match after_key.as_deref() {
        Some(after) => filtered.partition_point(|e| e.opaque_key.as_str() <= after),
        None => 0,
    };

    let remaining = filtered.len().saturating_sub(start_idx);
    let truncated = remaining > validated.page_size;
    let take_count = remaining.min(validated.page_size);

    let page_entries: Vec<ConnectorChildEntry> = filtered
        .into_iter()
        .skip(start_idx)
        .take(take_count)
        .collect();

    if is_cancelled() {
        return Err(SdkError::cancelled("list_children cancelled"));
    }

    let next_cursor = if truncated {
        let last_key = page_entries
            .last()
            .map(|e| e.opaque_key.clone())
            .unwrap_or_default();
        Some(encode_list_cursor(
            validated.parent_key,
            validated.prefix_filter,
            &KeysetCursorState {
                after_key: last_key,
            },
        )?)
    } else {
        None
    };

    Ok(ConnectorListPage {
        entries: page_entries,
        next_cursor,
        truncated,
    })
}

fn context_fingerprint(parent_key: Option<&str>, prefix_filter: Option<&str>) -> String {
    let norm_prefix = prefix_filter.filter(|s| !s.is_empty());
    let mut buf =
        Vec::with_capacity(18 + parent_key.map_or(0, str::len) + norm_prefix.map_or(0, str::len));
    append_opt_str(&mut buf, parent_key);
    append_opt_str(&mut buf, norm_prefix);
    sha256_hex(&buf)
}

fn append_opt_str(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => buf.push(0),
        Some(s) => {
            buf.push(1);
            let len = u64::try_from(s.len()).unwrap_or(u64::MAX);
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
    }
}

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Compact, pure-Rust FIPS 180-4 SHA-256 returning a 64-character lowercase hex digest.
fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = u64::try_from(data.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        sha256_compress(&mut state, chunk);
    }

    let mut hex = String::with_capacity(64);
    for word in state {
        let _ = write!(hex, "{word:08x}");
    }
    hex
}

fn sha256_compress(state: &mut [u32; 8], chunk: &[u8]) {
    let mut schedule = [0u32; 64];
    for (i, word) in chunk.chunks_exact(4).enumerate() {
        schedule[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
    }
    for i in 16..64 {
        let s0 = schedule[i - 15].rotate_right(7)
            ^ schedule[i - 15].rotate_right(18)
            ^ (schedule[i - 15] >> 3);
        let s1 = schedule[i - 2].rotate_right(17)
            ^ schedule[i - 2].rotate_right(19)
            ^ (schedule[i - 2] >> 10);
        schedule[i] = schedule[i - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[i - 7])
            .wrapping_add(s1);
    }

    let [
        mut wa,
        mut wb,
        mut wc,
        mut wd,
        mut we,
        mut wf,
        mut wg,
        mut wh,
    ] = *state;
    for i in 0..64 {
        let s1 = we.rotate_right(6) ^ we.rotate_right(11) ^ we.rotate_right(25);
        let ch = (we & wf) ^ ((!we) & wg);
        let temp1 = wh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(schedule[i]);
        let s0 = wa.rotate_right(2) ^ wa.rotate_right(13) ^ wa.rotate_right(22);
        let maj = (wa & wb) ^ (wa & wc) ^ (wb & wc);
        let temp2 = s0.wrapping_add(maj);

        wh = wg;
        wg = wf;
        wf = we;
        we = wd.wrapping_add(temp1);
        wd = wc;
        wc = wb;
        wb = wa;
        wa = temp1.wrapping_add(temp2);
    }

    for (slot, delta) in state.iter_mut().zip([wa, wb, wc, wd, we, wf, wg, wh]) {
        *slot = slot.wrapping_add(delta);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ads_plugin_sdk::{
        ConnectorCallCancel, ConnectorChildEntry, ConnectorChildKind, ConnectorHasChildrenHint,
        ConnectorListRequest, SdkErrorKind,
    };
    use std::cell::Cell;

    fn make_entry(key: &str, name: &str) -> ConnectorChildEntry {
        ConnectorChildEntry {
            kind: ConnectorChildKind::Dir,
            has_children_hint: ConnectorHasChildrenHint::True,
            item_count_hint: None,
            size_bytes: None,
            opaque_key: key.to_owned(),
            display_name: name.to_owned(),
        }
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 56-byte NIST multi-block vector (crosses the 56-byte padding boundary into 2 blocks).
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn rejects_path_traversal_and_injection_vectors() {
        let attack_keys = [
            "",
            "   ",
            "../finance",
            r"..\finance",
            "corp/../finance",
            "..",
            "%2e%2e/x",
            "%2E%2E/x",
            "%252e%252e/x",
            "%25252e%25252e/x",
            "corp/%2f/x",
            "corp/%252f/x",
            "corp/%5c/x",
            "corp/%255c/x",
            "corp/%00/x",
            "corp/%2500/x",
            "corp/%0a/x",
            "corp/%0d/x",
            "https://evil.host/x",
            "http://evil.host/x",
            "smb://evil/share",
            "s3://bucket/key",
            "file:///etc/passwd",
            "dav://evil/path",
            "//unc/share",
            "corp//hr",
            "C:/Windows",
            "c:Windows",
            "C%3a/Windows",
            "/C:/Windows",
            " C:/Windows",
            "/c:Windows",
            "/C%3a/Windows",
            "corp/hr\0secret",
            "corp/hr\r\nInjected",
            "corp/hr\nline",
            "corp/hr\rline",
            r"corp\hr",
        ];

        for key in attack_keys {
            let err = validate_path_key(key, "parent_key").unwrap_err();
            assert_eq!(
                err.kind(),
                Some(SdkErrorKind::InvalidArgument),
                "wrong error kind for path key {key:?}"
            );

            let err2 = validate_opaque_key(key, "parent_key").unwrap_err();
            assert_eq!(
                err2.kind(),
                Some(SdkErrorKind::InvalidArgument),
                "wrong error kind for opaque key {key:?}"
            );
        }

        // Valid path keys should pass
        for valid in [
            "corp/hr",
            "/corp/hr/",
            "/",
            "corp/hr/report..2026.csv",
            "corp/my%20folder/file.txt",
            "corp/100% done/file.txt",
            "logs/2026-01-01T00:00:00Z/file.log",
        ] {
            assert!(
                validate_path_key(valid, "parent_key").is_ok(),
                "expected valid path key {valid:?}"
            );
            assert!(
                validate_opaque_key(valid, "parent_key").is_ok(),
                "expected valid opaque key {valid:?}"
            );
        }
    }

    #[test]
    fn rejects_json_key_attacks_and_allows_safe_db_keys() {
        let bad_json_keys = [
            // Leading / trailing whitespace around JSON object
            " {\"db\":\"app\"}",
            " {\"schema\":\"hr\"}",
            "{\"db\":\"app\"} ",
            "\t{\"db\":\"app\"}",
            // Decoded NUL / CR / LF inside JSON strings or keys
            "{\"db\":\"app\\u0000\"}",
            "{\"schema\":\"a\\u0000\"}",
            "{\"db\":\"app\\n\"}",
            "{\"db\":\"app\\r\"}",
            "{\"db\\u0000\":\"app\"}",
            "{\"nested\":{\"table\":\"a\\u0000b\"}}",
            "{\"items\":[\"ok\",\"bad\\n\"]}",
            // Forbidden override / secret keys (top-level, nested, mixed case)
            "{\"endpoint\":\"http://evil\"}",
            "{\"ENDPOINTS\":[\"http://evil\"]}",
            "{\"host\":\"evil\"}",
            "{\"host\":\"evil.local\"}",
            "{\"hosts\":[\"evil.local\"]}",
            "{\"url\":\"http://evil\"}",
            "{\"urls\":[\"http://evil\"]}",
            "{\"base_url\":\"http://evil\"}",
            "{\"server\":\"evil\"}",
            "{\"auth\":\"basic\"}",
            "{\"username\":\"admin\"}",
            "{\"user\":\"admin\"}",
            "{\"password\":\"p\"}",
            "{\"passwd\":\"p\"}",
            "{\"secret\":\"s\"}",
            "{\"secrets\":\"s\"}",
            "{\"token\":\"t\"}",
            "{\"access_key\":\"k\"}",
            "{\"secret_key\":\"k\"}",
            "{\"api_key\":\"k\"}",
            "{\"connection_string\":\"postgres://...\"}",
            "{\"dsn\":\"postgres://...\"}",
            "{\"credentials\":\"c\"}",
            "{\"db\":\"app\",\"meta\":{\"Password\":\"leaked\"}}",
            "{\"db\":\"app\",\"arr\":[{\"Host\":\"evil\"}]}",
            // Duplicate keys attempting to smuggle control chars or override values
            "{\"schema\":\"a\",\"schema\":\"b\"}",
            "{\"db\":\"a\\u0000b\",\"db\":\"safe\"}",
            "{\"db\":\"app\",\"meta\":{\"k\":\"bad\\n\",\"k\":\"ok\"}}",
        ];

        for key in bad_json_keys {
            let err = validate_opaque_key(key, "selected_roots").unwrap_err();
            assert_eq!(
                err.kind(),
                Some(SdkErrorKind::InvalidArgument),
                "wrong error kind for JSON key {key:?}"
            );
        }

        // Non-JSON / malformed JSON strings are rejected by validate_json_object_key
        for malformed in ["{not-json}", "{\"db\":"] {
            let err = validate_json_object_key(malformed, "selected_roots").unwrap_err();
            assert_eq!(
                err.kind(),
                Some(SdkErrorKind::InvalidArgument),
                "wrong error kind for malformed JSON key {malformed:?}"
            );
        }

        // Valid Windows/SMB folder names starting with '{' (e.g. {GUID}) pass path and opaque validation
        for brace_path in ["{GUID}", "{1234-5678}/file.txt"] {
            validate_path_key(brace_path, "selected_roots")
                .unwrap_or_else(|e| panic!("expected valid path key {brace_path:?}: {e}"));
            validate_opaque_key(brace_path, "selected_roots")
                .unwrap_or_else(|e| panic!("expected valid opaque key {brace_path:?}: {e}"));
        }
        let subsumed_braces = subsume_path_roots(
            &[String::from("{GUID}"), String::from("{1234-5678}/file.txt")],
            false,
        )
        .expect("subsume brace path roots");
        assert_eq!(subsumed_braces, vec!["{GUID}", "{1234-5678}/file.txt"]);

        // Safe DB JSON object key passes
        let map = validate_json_object_key(
            "{\"db\":\"analytics\",\"schema\":\"public\",\"table\":\"events\"}",
            "parent_key",
        )
        .expect("valid DB JSON key");
        assert_eq!(map.get("db").and_then(|v| v.as_str()), Some("analytics"));
        validate_opaque_key("{\"db\":\"analytics\",\"schema\":\"public\"}", "parent_key")
            .expect("valid opaque DB JSON key");
    }

    #[test]
    fn enforces_selected_roots_limits_and_json_structure() {
        // Non-array / non-string rejected
        assert_eq!(
            parse_selected_roots_json("{}").unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );
        assert_eq!(
            parse_selected_roots_json("[123]").unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );
        assert_eq!(
            parse_selected_roots_json("not-json").unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );

        // Exact limit 256 passes
        let ok_256: Vec<String> = (0..MAX_SELECTED_ROOTS)
            .map(|i| format!("dir/item_{i}"))
            .collect();
        let json_256 = serde_json::to_string(&ok_256).expect("json");
        assert_eq!(
            parse_selected_roots_json(&json_256).expect("256 ok").len(),
            MAX_SELECTED_ROOTS
        );
        assert_eq!(
            validate_selected_roots(&ok_256).expect("256 ok").len(),
            MAX_SELECTED_ROOTS
        );

        // 257 roots rejected
        let too_many: Vec<String> = (0..=MAX_SELECTED_ROOTS)
            .map(|i| format!("dir/item_{i}"))
            .collect();
        let json_257 = serde_json::to_string(&too_many).expect("json");
        assert_eq!(
            parse_selected_roots_json(&json_257).unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );
        assert_eq!(
            validate_selected_roots(&too_many).unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );

        // > 64 KiB JSON rejected
        let huge_root = "a".repeat(MAX_SELECTED_ROOTS_JSON_BYTES);
        let huge_vec = vec![huge_root];
        let huge_json = serde_json::to_string(&huge_vec).expect("json");
        assert!(huge_json.len() > MAX_SELECTED_ROOTS_JSON_BYTES);
        assert_eq!(
            parse_selected_roots_json(&huge_json).unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );
        assert_eq!(
            validate_selected_roots(&huge_vec).unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );
    }

    #[test]
    fn enforces_segment_boundaries_and_scoped_path_validation() {
        assert!(is_within_path_prefix("corp/hr", "corp/hr", false));
        assert!(is_within_path_prefix("/corp/hr/", "corp/hr/", false));
        assert!(is_within_path_prefix("corp/hr", "corp/hr/2026", false));
        assert!(is_within_path_prefix("corp/hr", "corp/hr/file.txt", false));
        assert!(is_within_path_prefix("", "anything/at/all", false));
        assert!(is_within_path_prefix("/", "anything", false));

        assert!(!is_within_path_prefix("corp/hr", "corp/hr2", false));
        assert!(!is_within_path_prefix(
            "corp/hr",
            "corp/hr2/file.txt",
            false
        ));
        assert!(!is_within_path_prefix("corp/hr", "corp/h", false));
        assert!(!is_within_path_prefix("corp/hr", "finance", false));

        // Case-insensitive (SMB/Windows)
        assert!(!is_within_path_prefix("corp/hr", "CORP/HR/2026", false));
        assert!(is_within_path_prefix("corp/hr", "CORP/HR/2026", true));
        assert!(!is_within_path_prefix("corp/hr", "CORP/HR2/2026", true));

        // Scoped validation
        assert_eq!(
            validate_scoped_path_key(Some("/corp/hr/"), "corp/hr/2026/", false, "parent_key")
                .expect("within prefix"),
            "corp/hr/2026"
        );
        assert_eq!(
            validate_scoped_path_key(Some("corp/hr"), "corp/hr2/file.txt", false, "parent_key")
                .unwrap_err()
                .kind(),
            Some(SdkErrorKind::InvalidArgument)
        );
    }

    #[test]
    fn subsumes_path_roots_in_both_orders_and_case_modes() {
        let parent_first =
            subsume_path_roots(&["hr/".into(), "hr/2026/".into()], false).expect("subsume");
        assert_eq!(parent_first, vec!["hr"]);

        let child_first =
            subsume_path_roots(&["hr/2026/".into(), "hr/".into()], false).expect("subsume");
        assert_eq!(child_first, vec!["hr"]);

        // Segment boundary preserved
        let sibling_roots =
            subsume_path_roots(&["hr".into(), "hr2".into()], false).expect("subsume");
        assert_eq!(sibling_roots, vec!["hr", "hr2"]);

        // Case-insensitive subsumption (SMB)
        let upper_first =
            subsume_path_roots(&["HR/".into(), "hr/2026/".into()], true).expect("subsume");
        assert_eq!(upper_first, vec!["HR"]);

        let lower_first =
            subsume_path_roots(&["hr/2026/".into(), "HR/".into()], true).expect("subsume");
        assert_eq!(lower_first, vec!["HR"]);

        // Scoped subsumption rejects escaping roots
        assert_eq!(
            subsume_scoped_path_roots(
                Some("corp/hr"),
                &["corp/hr/2026".into(), "corp/hr2".into()],
                false,
            )
            .unwrap_err()
            .kind(),
            Some(SdkErrorKind::InvalidArgument)
        );

        let scoped_ok = subsume_scoped_path_roots(
            Some("corp/hr"),
            &["corp/hr/2026/q1".into(), "corp/hr/2026".into()],
            false,
        )
        .expect("scoped subsume");
        assert_eq!(scoped_ok, vec!["corp/hr/2026"]);

        // matches_any_selected_root
        assert!(matches_any_selected_root(&[], "anything", false));
        assert!(matches_any_selected_root(
            &parent_first,
            "hr/2026/doc.pdf",
            false
        ));
        assert!(!matches_any_selected_root(
            &parent_first,
            "hr2/doc.pdf",
            false
        ));
        assert!(matches_any_selected_root(
            &upper_first,
            "hr/2026/doc.pdf",
            true
        ));
    }

    #[test]
    fn validates_page_size_and_list_request() {
        assert_eq!(normalize_page_size(0).expect("default"), 200);
        assert_eq!(normalize_page_size(1).expect("min"), 1);
        assert_eq!(normalize_page_size(1000).expect("max"), 1000);
        assert_eq!(
            normalize_page_size(1001).unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );

        let oversized_cursor = "a".repeat(MAX_LIST_CURSOR_BYTES + 1);
        let req = ConnectorListRequest {
            parent_key: Some("corp/hr"),
            prefix_filter: Some(""),
            cursor: Some(&oversized_cursor),
            page_size: 50,
        };
        assert_eq!(
            validate_list_request(&req).unwrap_err().kind(),
            Some(SdkErrorKind::CursorInvalid)
        );

        // Empty cursor -> CursorInvalid
        let empty_cursor_req = ConnectorListRequest {
            parent_key: Some("corp/hr"),
            prefix_filter: None,
            cursor: Some(""),
            page_size: 50,
        };
        assert_eq!(
            validate_list_request(&empty_cursor_req).unwrap_err().kind(),
            Some(SdkErrorKind::CursorInvalid)
        );

        // Empty parent_key -> InvalidArgument
        let empty_parent_req = ConnectorListRequest {
            parent_key: Some(""),
            prefix_filter: None,
            cursor: None,
            page_size: 50,
        };
        assert_eq!(
            validate_list_request(&empty_parent_req).unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );

        // prefix_filter with control chars or > 4096 bytes -> InvalidArgument
        let ctrl_prefix_req = ConnectorListRequest {
            parent_key: None,
            prefix_filter: Some("bad\nprefix"),
            cursor: None,
            page_size: 50,
        };
        assert_eq!(
            validate_list_request(&ctrl_prefix_req).unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );

        let long_prefix = "p".repeat(MAX_LIST_CURSOR_BYTES + 1);
        let long_prefix_req = ConnectorListRequest {
            parent_key: None,
            prefix_filter: Some(&long_prefix),
            cursor: None,
            page_size: 50,
        };
        assert_eq!(
            validate_list_request(&long_prefix_req).unwrap_err().kind(),
            Some(SdkErrorKind::InvalidArgument)
        );

        let ok_req = ConnectorListRequest {
            parent_key: Some("corp/hr"),
            prefix_filter: Some(""),
            cursor: None,
            page_size: 0,
        };
        let validated = validate_list_request(&ok_req).expect("valid req");
        assert_eq!(validated.parent_key, Some("corp/hr"));
        assert_eq!(validated.prefix_filter, None);
        assert_eq!(validated.cursor, None);
        assert_eq!(validated.page_size, 200);
    }

    #[test]
    fn binds_cursor_to_parent_and_prefix_and_enforces_size_limit() {
        let cursor = encode_list_cursor(Some("corp/hr"), Some("2026"), &"k1".to_owned())
            .expect("encode cursor");
        assert!(cursor.len() <= MAX_LIST_CURSOR_BYTES);

        let decoded: String = decode_list_cursor(&cursor, Some("corp/hr"), Some("2026"))
            .expect("decode matching context");
        assert_eq!(decoded, "k1");

        // Mismatched parent_key -> CursorInvalid
        assert_eq!(
            decode_list_cursor::<String>(&cursor, Some("corp/finance"), Some("2026"))
                .unwrap_err()
                .kind(),
            Some(SdkErrorKind::CursorInvalid)
        );
        // Mismatched prefix_filter -> CursorInvalid
        assert_eq!(
            decode_list_cursor::<String>(&cursor, Some("corp/hr"), Some("2025"))
                .unwrap_err()
                .kind(),
            Some(SdkErrorKind::CursorInvalid)
        );
        // None vs Some -> CursorInvalid
        assert_eq!(
            decode_list_cursor::<String>(&cursor, None, Some("2026"))
                .unwrap_err()
                .kind(),
            Some(SdkErrorKind::CursorInvalid)
        );

        // Long parent_key stays compact because of SHA-256 context fingerprint
        let long_parent = "a/".repeat(2500);
        let compact_cursor =
            encode_list_cursor(Some(&long_parent), None, &"k2".to_owned()).expect("compact cursor");
        assert!(compact_cursor.len() < 512);
        let decoded2: String =
            decode_list_cursor(&compact_cursor, Some(&long_parent), None).expect("decode long");
        assert_eq!(decoded2, "k2");

        // Oversized state -> ResourceLimit on encode
        let huge_state = "x".repeat(MAX_LIST_CURSOR_BYTES);
        assert_eq!(
            encode_list_cursor(None, None, &huge_state)
                .unwrap_err()
                .kind(),
            Some(SdkErrorKind::ResourceLimit)
        );

        // Malformed base64 -> CursorInvalid
        assert_eq!(
            decode_list_cursor::<String>("!!!not-base64!!!", None, None)
                .unwrap_err()
                .kind(),
            Some(SdkErrorKind::CursorInvalid)
        );

        // Unsupported cursor version (v != 1) -> CursorInvalid
        let bad_ver_json = format!(
            "{{\"v\":99,\"ctx\":\"{}\",\"state\":\"k1\"}}",
            context_fingerprint(None, None)
        );
        let bad_ver_cursor = URL_SAFE_NO_PAD.encode(bad_ver_json.as_bytes());
        assert_eq!(
            decode_list_cursor::<String>(&bad_ver_cursor, None, None)
                .unwrap_err()
                .kind(),
            Some(SdkErrorKind::CursorInvalid)
        );
    }

    #[test]
    fn paginates_all_pages_without_gaps_or_duplicates_and_filters_prefix() {
        let entries = vec![
            make_entry("k5", "Beta_5"),
            make_entry("k1", "alpha_1"),
            make_entry("k3", "Alpha_3"),
            make_entry("k2", "alpha_2"),
            make_entry("k4", "beta_4"),
            make_entry("k2", "alpha_2"), // duplicate opaque_key
        ];

        // Full walk with page_size = 2
        let mut cursor: Option<String> = None;
        let mut collected = Vec::new();
        loop {
            let req = ConnectorListRequest {
                parent_key: Some("corp"),
                prefix_filter: None,
                cursor: cursor.as_deref(),
                page_size: 2,
            };
            let page = paginate_entries(entries.clone(), &req, &ConnectorCallCancel::none(), false)
                .expect("page");
            assert_eq!(page.truncated, page.next_cursor.is_some());
            collected.extend(page.entries.into_iter().map(|e| e.opaque_key));
            if !page.truncated {
                break;
            }
            cursor = page.next_cursor;
        }
        assert_eq!(collected, vec!["k1", "k2", "k3", "k4", "k5"]);

        // Case-sensitive prefix_filter
        let prefix_req = ConnectorListRequest {
            parent_key: Some("corp"),
            prefix_filter: Some("alpha_"),
            cursor: None,
            page_size: 10,
        };
        let sensitive_page = paginate_entries(
            entries.clone(),
            &prefix_req,
            &ConnectorCallCancel::none(),
            false,
        )
        .expect("case-sensitive page");
        let sensitive_keys: Vec<_> = sensitive_page
            .entries
            .iter()
            .map(|e| e.opaque_key.as_str())
            .collect();
        assert_eq!(sensitive_keys, vec!["k1", "k2"]);
        assert!(!sensitive_page.truncated);
        assert!(sensitive_page.next_cursor.is_none());

        // Case-insensitive prefix_filter
        let insensitive_page = paginate_entries(
            entries.clone(),
            &prefix_req,
            &ConnectorCallCancel::none(),
            true,
        )
        .expect("case-insensitive page");
        let insensitive_keys: Vec<_> = insensitive_page
            .entries
            .iter()
            .map(|e| e.opaque_key.as_str())
            .collect();
        assert_eq!(insensitive_keys, vec!["k1", "k2", "k3"]);

        // Exact boundary remaining == page_size (5 unique entries, page_size = 5)
        let exact_req = ConnectorListRequest {
            parent_key: Some("corp"),
            prefix_filter: None,
            cursor: None,
            page_size: 5,
        };
        let exact_page = paginate_entries(
            entries.clone(),
            &exact_req,
            &ConnectorCallCancel::none(),
            false,
        )
        .expect("exact page");
        assert_eq!(exact_page.entries.len(), 5);
        assert!(!exact_page.truncated);
        assert!(exact_page.next_cursor.is_none());

        // Cursor pointing past the last entry (e.g. deleted tail) -> empty page, not truncated
        let past_end_cursor = encode_list_cursor(
            Some("corp"),
            None,
            &KeysetCursorState {
                after_key: "k9".to_owned(),
            },
        )
        .expect("cursor");
        let past_end_req = ConnectorListRequest {
            parent_key: Some("corp"),
            prefix_filter: None,
            cursor: Some(&past_end_cursor),
            page_size: 2,
        };
        let past_end_page =
            paginate_entries(entries, &past_end_req, &ConnectorCallCancel::none(), false)
                .expect("past end page");
        assert_eq!(past_end_page.entries.len(), 0);
        assert!(!past_end_page.truncated);
        assert!(past_end_page.next_cursor.is_none());
    }

    #[test]
    fn honors_cancellation_before_and_during_pagination() {
        let entries = vec![
            make_entry("k1", "a"),
            make_entry("k2", "b"),
            make_entry("k3", "c"),
        ];
        let req = ConnectorListRequest {
            parent_key: None,
            prefix_filter: None,
            cursor: None,
            page_size: 10,
        };

        // Cancelled before start
        let err_before = paginate_entries_with_cancel(entries.clone(), &req, || true, false)
            .expect_err("cancelled before");
        assert_eq!(err_before.kind(), Some(SdkErrorKind::Cancelled));

        // Cancelled during processing (on 2nd poll)
        let polls = Cell::new(0usize);
        let err_during = paginate_entries_with_cancel(
            entries,
            &req,
            || {
                let n = polls.get() + 1;
                polls.set(n);
                n >= 2
            },
            false,
        )
        .expect_err("cancelled during");
        assert_eq!(err_during.kind(), Some(SdkErrorKind::Cancelled));
    }

    #[test]
    fn subsume_normalized_path_roots_deduplicates_and_subsumes_on_segment_boundaries() {
        let cs = subsume_normalized_path_roots(
            vec![
                "a/b/c".to_owned(),
                "a/b".to_owned(),
                "a/b2".to_owned(),
                "a/B".to_owned(),
            ],
            false,
        );
        assert_eq!(cs, vec!["a/B", "a/b", "a/b2"]);

        let ci = subsume_normalized_path_roots(
            vec![
                "a/b/c".to_owned(),
                "A/B".to_owned(),
                "a/b".to_owned(),
                "a/b2".to_owned(),
            ],
            true,
        );
        assert_eq!(ci, vec!["A/B", "a/b2"]);

        let with_root = subsume_normalized_path_roots(vec!["a/b".to_owned(), String::new()], false);
        assert_eq!(with_root, vec![""]);
    }

    #[test]
    fn validate_keyset_cursor_checks_encoding_and_context_binding() {
        let valid_cursor = encode_list_cursor(
            Some("corp/hr"),
            Some("2026"),
            &KeysetCursorState {
                after_key: "corp/hr/2026-a.txt".to_owned(),
            },
        )
        .expect("encode cursor");

        let ok_req = ConnectorListRequest {
            parent_key: Some("corp/hr"),
            prefix_filter: Some("2026"),
            cursor: Some(&valid_cursor),
            page_size: 10,
        };
        let validated = validate_list_request(&ok_req).expect("validate");
        assert_eq!(
            validate_keyset_cursor(&validated).expect("decode"),
            Some("corp/hr/2026-a.txt".to_owned())
        );

        // No cursor -> Ok(None)
        let none_req = ConnectorListRequest {
            parent_key: Some("corp/hr"),
            prefix_filter: None,
            cursor: None,
            page_size: 10,
        };
        assert_eq!(
            validate_keyset_cursor(&validate_list_request(&none_req).expect("validate"))
                .expect("none"),
            None
        );

        // Corrupted cursor -> CursorInvalid
        let bad_req = ConnectorListRequest {
            parent_key: Some("corp/hr"),
            prefix_filter: Some("2026"),
            cursor: Some("not-valid-base64!!!"),
            page_size: 10,
        };
        let err = validate_keyset_cursor(&validate_list_request(&bad_req).expect("validate"))
            .expect_err("must reject corrupted cursor");
        assert_eq!(err.kind(), Some(SdkErrorKind::CursorInvalid));

        // Cursor bound to different parent_key -> CursorInvalid
        let wrong_parent = ConnectorListRequest {
            parent_key: Some("corp/finance"),
            prefix_filter: Some("2026"),
            cursor: Some(&valid_cursor),
            page_size: 10,
        };
        let err2 = validate_keyset_cursor(&validate_list_request(&wrong_parent).expect("validate"))
            .expect_err("must reject mismatched parent_key");
        assert_eq!(err2.kind(), Some(SdkErrorKind::CursorInvalid));
    }

    #[test]
    fn validate_path_key_rejects_json_objects_and_enforces_exact_percent_decode_limit() {
        for json_path in [
            r#"{"host":"evil"}"#,
            r#"{"schema":"a","schema":"b"}"#,
            r#" {"schema":"public"} "#,
            "%7B%22host%22%3A%22evil%22%7D",
            "%257B%2522host%2522%253A%2522evil%2522%257D",
        ] {
            let err = validate_path_key(json_path, "parent_key").expect_err("JSON path must fail");
            assert_eq!(
                err.kind(),
                Some(SdkErrorKind::InvalidArgument),
                "wrong error kind for {json_path:?}"
            );
        }

        // Non-JSON brace folder names still pass validate_path_key and validate_opaque_key
        for valid_brace in ["{GUID}", "{1234-5678}/file.txt"] {
            assert!(validate_path_key(valid_brace, "parent_key").is_ok());
            assert!(validate_opaque_key(valid_brace, "parent_key").is_ok());
        }

        // 16 layers of percent-encoding are allowed; 17 layers are rejected (exact host parity)
        let mut encoded_16 = String::from("a");
        for _ in 0..MAX_PERCENT_DECODE_ITERATIONS {
            if encoded_16 == "a" {
                encoded_16 = String::from("%61");
            } else {
                encoded_16 = encoded_16.replace('%', "%25");
            }
        }
        assert!(
            validate_path_key(&encoded_16, "parent_key").is_ok(),
            "16 layers of percent-encoding should be allowed"
        );

        let encoded_17 = encoded_16.replace('%', "%25");
        let err_17 = validate_path_key(&encoded_17, "parent_key")
            .expect_err("17 layers of percent-encoding must be rejected");
        assert_eq!(err_17.kind(), Some(SdkErrorKind::InvalidArgument));
    }

    #[test]
    fn validate_json_object_key_rejects_hostname_port_seed_urls_and_uri_schemes() {
        for bad in [
            r#"{"hostname":"evil.local"}"#,
            r#"{"port":5432}"#,
            r#"{"seed_urls":["https://evil.local"]}"#,
            r#"{"schema":"https://evil.local/db"}"#,
            r#"{"https://evil.local":"value"}"#,
            r#"{"nested":{"table":"smb://evil/share"}}"#,
            r#"{"items":["ok","s3://bucket/key"]}"#,
        ] {
            let err = validate_json_object_key(bad, "selected_roots")
                .expect_err("forbidden JSON key or URI scheme must fail");
            assert_eq!(
                err.kind(),
                Some(SdkErrorKind::InvalidArgument),
                "wrong error kind for {bad:?}"
            );
            let err_opaque = validate_opaque_key(bad, "selected_roots")
                .expect_err("forbidden JSON key or URI scheme must fail via validate_opaque_key");
            assert_eq!(err_opaque.kind(), Some(SdkErrorKind::InvalidArgument));
        }
    }
}
