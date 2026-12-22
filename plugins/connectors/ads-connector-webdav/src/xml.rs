//! Streaming `quick-xml` parser for `WebDAV` `207 Multi-Status` `PROPFIND` responses with strict DTD/XXE rejection.

use ads_plugin_sdk::{SdkError, SdkResult};
use quick_xml::Reader;
use quick_xml::events::Event;

/// Maximum permitted `207 Multi-Status` XML body size (16 MiB).
pub const MAX_MULTISTATUS_BYTES: usize = 16 * 1024 * 1024;
/// Maximum permitted `<response>` entries parsed from a single `PROPFIND` response.
pub const MAX_PROPFIND_ENTRIES: usize = 10_000;

/// Minimal `PROPFIND` XML request body requesting only required metadata properties.
pub const PROPFIND_REQUEST_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:resourcetype/>
    <d:getcontentlength/>
    <d:getetag/>
    <d:getlastmodified/>
    <d:getcontenttype/>
  </d:prop>
</d:propfind>"#;

/// Single `<response>` entry parsed from a `WebDAV` `207 Multi-Status` XML document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PropfindEntry {
    /// Raw `<href>` value.
    pub href: String,
    /// `true` if `<resourcetype>` contains `<collection/>`.
    pub is_collection: bool,
    /// Optional `<getcontentlength>` in bytes.
    pub content_length: Option<u64>,
    /// Optional `<getetag>` value.
    pub etag: Option<String>,
    /// Optional `<getlastmodified>` value.
    pub last_modified: Option<String>,
    /// Optional `<getcontenttype>` value.
    pub content_type: Option<String>,
}

/// Parses a `WebDAV` `207 Multi-Status` XML response strictly without DTD/XXE expansion.
#[allow(clippy::too_many_lines)]
pub fn parse_propfind_multistatus(xml: &str) -> SdkResult<Vec<PropfindEntry>> {
    if xml.len() > MAX_MULTISTATUS_BYTES {
        return Err(SdkError::resource_limit(format!(
            "WebDAV PROPFIND XML exceeds MAX_MULTISTATUS_BYTES ({MAX_MULTISTATUS_BYTES})"
        )));
    }

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut entries = Vec::new();
    let mut in_response = false;
    let mut in_propstat = false;
    let mut in_resourcetype = false;
    let mut current_tag: Option<String> = None;
    let mut current_text = String::new();

    let mut cur_href: Option<String> = None;
    let mut cur_entry = PropfindEntry::default();

    // Per-propstat buffer (applied only if propstat <status> is HTTP 2xx).
    let mut ps_status_ok = false;
    let mut ps_is_collection = false;
    let mut ps_content_length: Option<u64> = None;
    let mut ps_etag: Option<String> = None;
    let mut ps_last_modified: Option<String> = None;
    let mut ps_content_type: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(SdkError::invalid_argument(
                    "WebDAV XML response contains forbidden DOCTYPE/DTD declaration",
                ));
            }
            Ok(Event::Start(e)) => {
                let local = local_name(e.name().as_ref());
                match local.as_str() {
                    "response" => {
                        in_response = true;
                        cur_href = None;
                        cur_entry = PropfindEntry::default();
                    }
                    "propstat" if in_response => {
                        in_propstat = true;
                        ps_status_ok = false;
                        ps_is_collection = false;
                        ps_content_length = None;
                        ps_etag = None;
                        ps_last_modified = None;
                        ps_content_type = None;
                    }
                    "resourcetype" if in_propstat => {
                        in_resourcetype = true;
                    }
                    "collection" if in_resourcetype => {
                        ps_is_collection = true;
                    }
                    _ if in_response => {
                        current_tag = Some(local);
                        current_text.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                let local = local_name(e.name().as_ref());
                if in_resourcetype && local == "collection" {
                    ps_is_collection = true;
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
                                "forbidden or unknown XML entity '&{name};' in WebDAV response"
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
                match local.as_str() {
                    "resourcetype" => {
                        in_resourcetype = false;
                    }
                    "propstat" if in_propstat => {
                        if ps_status_ok {
                            if ps_is_collection {
                                cur_entry.is_collection = true;
                            }
                            if ps_content_length.is_some() {
                                cur_entry.content_length = ps_content_length;
                            }
                            if ps_etag.is_some() {
                                cur_entry.etag = ps_etag.take();
                            }
                            if ps_last_modified.is_some() {
                                cur_entry.last_modified = ps_last_modified.take();
                            }
                            if ps_content_type.is_some() {
                                cur_entry.content_type = ps_content_type.take();
                            }
                        }
                        in_propstat = false;
                    }
                    "response" if in_response => {
                        if let Some(href) = cur_href.take() {
                            if entries.len() >= MAX_PROPFIND_ENTRIES {
                                return Err(SdkError::resource_limit(format!(
                                    "WebDAV PROPFIND exceeds MAX_PROPFIND_ENTRIES ({MAX_PROPFIND_ENTRIES})"
                                )));
                            }
                            cur_entry.href = href;
                            entries.push(std::mem::take(&mut cur_entry));
                        }
                        in_response = false;
                    }
                    _ if current_tag.as_deref() == Some(local.as_str()) => {
                        let text = std::mem::take(&mut current_text);
                        if in_propstat {
                            match local.as_str() {
                                "status" => {
                                    ps_status_ok = status_line_is_2xx(text.trim());
                                }
                                "getcontentlength" => {
                                    if let Ok(len) = text.trim().parse::<u64>() {
                                        ps_content_length = Some(len);
                                    }
                                }
                                "getetag" => {
                                    let trimmed = text.trim();
                                    if !trimmed.is_empty() {
                                        ps_etag = Some(trimmed.to_owned());
                                    }
                                }
                                "getlastmodified" => {
                                    let trimmed = text.trim();
                                    if !trimmed.is_empty() {
                                        ps_last_modified = Some(trimmed.to_owned());
                                    }
                                }
                                "getcontenttype" => {
                                    let trimmed = text.trim();
                                    if !trimmed.is_empty() {
                                        ps_content_type = Some(trimmed.to_owned());
                                    }
                                }
                                _ => {}
                            }
                        } else if in_response && local == "href" {
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                cur_href = Some(trimmed.to_owned());
                            }
                        }
                        current_tag = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(SdkError::io(format!(
                    "malformed WebDAV PROPFIND XML: {err}"
                )));
            }
        }
    }

    Ok(entries)
}

fn status_line_is_2xx(status_line: &str) -> bool {
    status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code))
}

fn local_name(raw: &str) -> String {
    match raw.rsplit_once(':') {
        Some((_, local)) => local.to_ascii_lowercase(),
        None => raw.to_ascii_lowercase(),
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
    fn parses_multistatus_collections_and_files() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/dav/docs/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/></D:resourcetype>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/docs/report&#x20;&amp;&#32;summary&#39;s.txt</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype/>
        <D:getcontentlength>1024</D:getcontentlength>
        <D:getetag>&#34;etag-1&#34;</D:getetag>
        <D:getlastmodified>Sat, 01 Mar 2025 00:00:00 GMT</D:getlastmodified>
        <D:getcontenttype>text/plain</D:getcontenttype>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
    <D:propstat>
      <D:prop>
        <D:getcontentlength>999999</D:getcontentlength>
      </D:prop>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let entries = parse_propfind_multistatus(xml).expect("parse propfind");
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_collection);
        assert_eq!(entries[0].href, "/dav/docs/");
        assert!(!entries[1].is_collection);
        assert_eq!(entries[1].href, "/dav/docs/report & summary's.txt");
        assert_eq!(entries[1].content_length, Some(1024));
        assert_eq!(entries[1].etag.as_deref(), Some("\"etag-1\""));
        assert_eq!(entries[1].content_type.as_deref(), Some("text/plain"));
    }

    #[test]
    fn rejects_doctype_xxe_unknown_and_invalid_numeric_entities() {
        let xxe = r#"<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<D:multistatus xmlns:D="DAV:"><D:response><D:href>&xxe;</D:href></D:response></D:multistatus>"#;
        let err = parse_propfind_multistatus(xxe).expect_err("must reject DOCTYPE");
        assert_eq!(
            err.status(),
            ads_plugin_sdk::error::ADS_ERR_INVALID_ARGUMENT
        );

        let custom = r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>&custom;</D:href></D:response></D:multistatus>"#;
        assert!(parse_propfind_multistatus(custom).is_err());

        let nul_ref = r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/a&#0;b</D:href></D:response></D:multistatus>"#;
        assert!(parse_propfind_multistatus(nul_ref).is_err());
    }
}
