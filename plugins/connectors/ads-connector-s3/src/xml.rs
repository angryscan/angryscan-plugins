//! Streaming `quick-xml` parser for S3 `ListObjectsV2` and error responses with strict DTD/XXE rejection.

use ads_plugin_sdk::{SdkError, SdkResult};
use quick_xml::Reader;
use quick_xml::events::Event;

/// Maximum permitted XML response body size (16 MiB).
pub const MAX_XML_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum permitted S3 XML error/CopyObject response body size (256 KiB).
pub const MAX_ERROR_XML_BYTES: usize = 256 * 1024;
/// Maximum permitted object entries per `ListObjectsV2` page.
pub const MAX_LIST_PAGE_ENTRIES: usize = 10_000;

/// Single object entry returned by `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3ListEntry {
    /// Object key.
    pub key: String,
    /// Object size in bytes.
    pub size: u64,
    /// Optional `ETag` string.
    pub etag: Option<String>,
    /// Optional `LastModified` RFC 3339 timestamp string.
    pub last_modified: Option<String>,
}

/// Parsed page from S3 `ListObjectsV2`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListObjectsPage {
    /// Discovered object entries on this page.
    pub contents: Vec<S3ListEntry>,
    /// Grouped common prefixes returned when `delimiter` is set (e.g. `"corp/hr/2026/"`).
    pub common_prefixes: Vec<String>,
    /// Whether additional pages exist.
    pub is_truncated: bool,
    /// Continuation token for the next page, if any.
    pub next_continuation_token: Option<String>,
}

/// Parsed S3 XML error payload (`<Error><Code>...</Code><Message>...</Message></Error>`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct S3XmlError {
    /// S3 error code (e.g. `NotImplemented`, `PreconditionFailed`, `AccessDenied`).
    pub code: Option<String>,
    /// Human-readable error message.
    pub message: Option<String>,
}

/// Parses an S3 `ListObjectsV2` XML response strictly without DTD/XXE expansion.
#[allow(clippy::too_many_lines)]
pub fn parse_list_objects_v2(xml: &str) -> SdkResult<ListObjectsPage> {
    if xml.len() > MAX_XML_RESPONSE_BYTES {
        return Err(SdkError::resource_limit(format!(
            "S3 ListObjectsV2 XML exceeds MAX_XML_RESPONSE_BYTES ({MAX_XML_RESPONSE_BYTES})"
        )));
    }

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut page = ListObjectsPage::default();
    let mut in_contents = false;
    let mut in_common_prefixes = false;
    let mut current_tag: Option<String> = None;
    let mut current_text = String::new();

    let mut cur_key: Option<String> = None;
    let mut cur_size: Option<u64> = None;
    let mut cur_etag: Option<String> = None;
    let mut cur_last_modified: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(SdkError::invalid_argument(
                    "S3 XML response contains forbidden DOCTYPE/DTD declaration",
                ));
            }
            Ok(Event::Start(e)) => {
                let local = local_name(e.name().as_ref());
                if local == "Contents" {
                    in_contents = true;
                    cur_key = None;
                    cur_size = None;
                    cur_etag = None;
                    cur_last_modified = None;
                } else if local == "CommonPrefixes" {
                    in_common_prefixes = true;
                } else {
                    current_tag = Some(local);
                    current_text.clear();
                }
            }
            Ok(Event::Text(e)) => {
                if current_tag.is_some() {
                    current_text.push_str(e.as_ref());
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if current_tag.is_some() {
                    let name = e.as_ref();
                    match resolve_entity_or_char_ref(name) {
                        Some(ch) => current_text.push_str(&ch),
                        None => {
                            return Err(SdkError::invalid_argument(format!(
                                "forbidden or unknown XML entity '&{name};' in S3 response"
                            )));
                        }
                    }
                }
            }
            Ok(Event::CData(e)) => {
                if current_tag.is_some() {
                    current_text.push_str(e.as_ref());
                }
            }
            Ok(Event::End(e)) => {
                let local = local_name(e.name().as_ref());
                if local == "Contents" {
                    if let Some(key) = cur_key.take() {
                        if page.contents.len() + page.common_prefixes.len() >= MAX_LIST_PAGE_ENTRIES
                        {
                            return Err(SdkError::resource_limit(format!(
                                "S3 ListObjectsV2 page exceeds MAX_LIST_PAGE_ENTRIES ({MAX_LIST_PAGE_ENTRIES})"
                            )));
                        }
                        page.contents.push(S3ListEntry {
                            key,
                            size: cur_size.take().unwrap_or(0),
                            etag: cur_etag.take(),
                            last_modified: cur_last_modified.take(),
                        });
                    }
                    in_contents = false;
                } else if local == "CommonPrefixes" {
                    in_common_prefixes = false;
                } else if current_tag.as_deref() == Some(local.as_str()) {
                    let text = std::mem::take(&mut current_text);
                    if in_contents {
                        match local.as_str() {
                            "Key" => cur_key = Some(text),
                            "Size" => {
                                let parsed = text.trim().parse::<u64>().map_err(|err| {
                                    SdkError::io(format!(
                                        "invalid <Size> in S3 ListObjectsV2: {err}"
                                    ))
                                })?;
                                cur_size = Some(parsed);
                            }
                            "ETag" => {
                                let trimmed = text.trim();
                                if !trimmed.is_empty() {
                                    cur_etag = Some(trimmed.to_owned());
                                }
                            }
                            "LastModified" => {
                                let trimmed = text.trim();
                                if !trimmed.is_empty() {
                                    cur_last_modified = Some(trimmed.to_owned());
                                }
                            }
                            _ => {}
                        }
                    } else if in_common_prefixes {
                        if local == "Prefix" && !text.is_empty() {
                            if page.contents.len() + page.common_prefixes.len()
                                >= MAX_LIST_PAGE_ENTRIES
                            {
                                return Err(SdkError::resource_limit(format!(
                                    "S3 ListObjectsV2 page exceeds MAX_LIST_PAGE_ENTRIES ({MAX_LIST_PAGE_ENTRIES})"
                                )));
                            }
                            page.common_prefixes.push(text);
                        }
                    } else {
                        match local.as_str() {
                            "IsTruncated" => {
                                page.is_truncated = text.trim().eq_ignore_ascii_case("true");
                            }
                            "NextContinuationToken" => {
                                let trimmed = text.trim();
                                if !trimmed.is_empty() {
                                    page.next_continuation_token = Some(trimmed.to_owned());
                                }
                            }
                            _ => {}
                        }
                    }
                    current_tag = None;
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(SdkError::io(format!(
                    "malformed S3 ListObjectsV2 XML: {err}"
                )));
            }
        }
    }

    Ok(page)
}

/// Best-effort parser for S3 XML error payloads (rejecting DTD/XXE).
#[must_use]
pub fn parse_s3_error_xml(xml: &str) -> S3XmlError {
    if xml.len() > MAX_ERROR_XML_BYTES {
        return S3XmlError::default();
    }
    let mut reader = Reader::from_str(xml);
    let mut out = S3XmlError::default();
    let mut current_tag: Option<String> = None;
    let mut current_text = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::DocType(_) | Event::Eof) | Err(_) => break,
            Ok(Event::Start(e)) => {
                current_tag = Some(local_name(e.name().as_ref()));
                current_text.clear();
            }
            Ok(Event::Text(e)) => {
                if current_tag.is_some() {
                    current_text.push_str(e.as_ref());
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if current_tag.is_some()
                    && let Some(resolved) = resolve_entity_or_char_ref(e.as_ref())
                {
                    current_text.push_str(&resolved);
                }
            }
            Ok(Event::CData(e)) => {
                if current_tag.is_some() {
                    current_text.push_str(e.as_ref());
                }
            }
            Ok(Event::End(e)) => {
                let local = local_name(e.name().as_ref());
                if current_tag.as_deref() == Some(local.as_str()) {
                    let text = std::mem::take(&mut current_text);
                    match local.as_str() {
                        "Code" if out.code.is_none() => out.code = Some(text.trim().to_owned()),
                        "Message" if out.message.is_none() => {
                            out.message = Some(text.trim().to_owned());
                        }
                        _ => {}
                    }
                    current_tag = None;
                }
            }
            Ok(_) => {}
        }
    }

    out
}

fn local_name(raw: &str) -> String {
    match raw.rsplit_once(':') {
        Some((_, local)) => local.to_owned(),
        None => raw.to_owned(),
    }
}

fn resolve_entity_or_char_ref(name: &str) -> Option<String> {
    match name {
        "amp" => Some(String::from("&")),
        "lt" => Some(String::from("<")),
        "gt" => Some(String::from(">")),
        "quot" => Some(String::from("\"")),
        "apos" => Some(String::from("'")),
        _ => resolve_numeric_char_ref(name).map(|c| c.to_string()),
    }
}

fn resolve_numeric_char_ref(name: &str) -> Option<char> {
    let rest = name.strip_prefix('#')?;
    let code = if let Some(hex) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X')) {
        if hex.is_empty() || hex.len() > 8 {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()?
    } else {
        if rest.is_empty() || rest.len() > 10 {
            return None;
        }
        rest.parse::<u32>().ok()?
    };
    // XML 1.0 Char production: #x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]
    if !matches!(
        code,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10_FFFF
    ) {
        return None;
    }
    char::from_u32(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_list_objects_v2_and_entities() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>my-bucket</Name>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok-2</NextContinuationToken>
  <Contents>
    <Key>reports/q1&#x20;&amp;&#32;q2&#39;s.csv</Key>
    <LastModified>2025-02-01T12:00:00.000Z</LastModified>
    <ETag>&#34;abc123&#34;</ETag>
    <Size>4096</Size>
  </Contents>
</ListBucketResult>"#;

        let page = parse_list_objects_v2(xml).expect("parse list");
        assert!(page.is_truncated);
        assert_eq!(page.next_continuation_token.as_deref(), Some("tok-2"));
        assert_eq!(page.contents.len(), 1);
        assert_eq!(page.contents[0].key, "reports/q1 & q2's.csv");
        assert_eq!(page.contents[0].size, 4096);
        assert_eq!(page.contents[0].etag.as_deref(), Some("\"abc123\""));
        assert_eq!(
            page.contents[0].last_modified.as_deref(),
            Some("2025-02-01T12:00:00.000Z")
        );
    }

    #[test]
    fn rejects_doctype_custom_xxe_and_invalid_numeric_char_refs() {
        let xxe = r#"<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<ListBucketResult><Contents><Key>&xxe;</Key><Size>1</Size></Contents></ListBucketResult>"#;
        let err = parse_list_objects_v2(xxe).expect_err("must reject DOCTYPE/XXE");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );

        let unknown_entity = r"<ListBucketResult><Contents><Key>&secret;</Key><Size>1</Size></Contents></ListBucketResult>";
        assert!(parse_list_objects_v2(unknown_entity).is_err());

        let nul_char_ref = r"<ListBucketResult><Contents><Key>a&#0;b</Key><Size>1</Size></Contents></ListBucketResult>";
        assert!(parse_list_objects_v2(nul_char_ref).is_err());
    }

    #[test]
    fn parses_s3_error_xml_with_entities_and_cdata() {
        let xml = "<Error><Code>NotImplemented</Code><Message><![CDATA[If-Match]]> &amp; &#39;cond&#39;</Message></Error>";
        let parsed = parse_s3_error_xml(xml);
        assert_eq!(parsed.code.as_deref(), Some("NotImplemented"));
        assert_eq!(parsed.message.as_deref(), Some("If-Match & 'cond'"));
    }

    #[test]
    fn parses_common_prefixes_without_confusing_root_prefix() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>my-bucket</Name>
  <Prefix>corp/hr/</Prefix>
  <Delimiter>/</Delimiter>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>corp/hr/readme.txt</Key>
    <Size>12</Size>
  </Contents>
  <CommonPrefixes>
    <Prefix>corp/hr/2026 &amp; Q1/</Prefix>
  </CommonPrefixes>
  <CommonPrefixes>
    <Prefix>corp/hr/archive/</Prefix>
  </CommonPrefixes>
</ListBucketResult>"#;

        let page = parse_list_objects_v2(xml).expect("parse delimited");
        assert!(!page.is_truncated);
        assert_eq!(page.contents.len(), 1);
        assert_eq!(page.contents[0].key, "corp/hr/readme.txt");
        assert_eq!(
            page.common_prefixes,
            vec!["corp/hr/2026 & Q1/", "corp/hr/archive/"]
        );
    }

    #[test]
    fn enforces_combined_entry_limit_for_contents_and_common_prefixes() {
        use std::fmt::Write as _;
        let mut xml = String::from("<ListBucketResult>");
        let half = MAX_LIST_PAGE_ENTRIES / 2;
        for i in 0..half {
            let _ = write!(
                xml,
                "<Contents><Key>k{i}.txt</Key><Size>1</Size></Contents>"
            );
        }
        for i in 0..=(MAX_LIST_PAGE_ENTRIES - half) {
            let _ = write!(
                xml,
                "<CommonPrefixes><Prefix>p{i}/</Prefix></CommonPrefixes>"
            );
        }
        xml.push_str("</ListBucketResult>");
        let err = parse_list_objects_v2(&xml).expect_err("must enforce MAX_LIST_PAGE_ENTRIES");
        assert_eq!(err.status(), ads_plugin_sdk::error::ADS_ERR_RESOURCE_LIMIT);
    }

    #[test]
    fn parses_multiple_prefixes_inside_single_common_prefixes_block() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>my-bucket</Name>
  <IsTruncated>false</IsTruncated>
  <CommonPrefixes>
    <Prefix>corp/hr/2025/</Prefix>
    <Prefix>corp/hr/2026/</Prefix>
  </CommonPrefixes>
</ListBucketResult>"#;

        let page = parse_list_objects_v2(xml).expect("parse multiple prefixes");
        assert_eq!(page.common_prefixes, vec!["corp/hr/2025/", "corp/hr/2026/"]);
    }
}
