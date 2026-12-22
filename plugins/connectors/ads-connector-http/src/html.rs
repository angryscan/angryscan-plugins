//! Bounded HTML `<a href="...">` link extraction using `html5gum`.

use std::collections::HashSet;

use html5gum::{Token, Tokenizer};
use url::Url;

use crate::config::is_same_origin;

/// Extracts unique same-origin HTTP(S) links from `<a href="...">` elements in `html`.
///
/// Relative URLs are resolved against `base_url`, `#fragment` is stripped, embedded userinfo is
/// removed, and any cross-origin or non-HTTP(S) links (`mailto:`, `javascript:`, etc.) are ignored.
#[must_use]
pub fn extract_same_origin_links(base_url: &Url, html: &str) -> Vec<Url> {
    let mut seen = HashSet::new();
    let mut links = Vec::new();
    for token in Tokenizer::new(html).flatten() {
        let Token::StartTag(tag) = token else {
            continue;
        };
        if !tag.name.eq_ignore_ascii_case(b"a") {
            continue;
        }
        for (attr_name, attr_val) in &tag.attributes {
            if !attr_name.eq_ignore_ascii_case(b"href") {
                continue;
            }
            let raw_href = String::from_utf8_lossy(attr_val);
            let trimmed = raw_href.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Ok(mut resolved) = base_url.join(trimmed) else {
                continue;
            };
            if !matches!(resolved.scheme(), "http" | "https") {
                continue;
            }
            resolved.set_fragment(None);
            let _ = resolved.set_username("");
            let _ = resolved.set_password(None);
            if !is_same_origin(base_url, &resolved) {
                continue;
            }
            if seen.insert(resolved.as_str().to_owned()) {
                links.push(resolved);
            }
        }
    }
    links
}

/// Returns `true` if `content_type` indicates an HTML document (`text/html` or `application/xhtml+xml`).
#[must_use]
pub fn is_html_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let mime = ct.split(';').next().unwrap_or("").trim();
    mime.eq_ignore_ascii_case("text/html") || mime.eq_ignore_ascii_case("application/xhtml+xml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_only_same_origin_http_links_and_strips_fragments() {
        let base = Url::parse("https://docs.example.com/dir/index.html").expect("base");
        let html = r##"
            <html><body>
              <a href="page1.html#section">P1</a>
              <a HREF="/root.pdf">Root</a>
              <a href="https://docs.example.com:443/same.txt#frag">Same</a>
              <a href="https://evil.example.org/phish.html">CrossHost</a>
              <a href="http://docs.example.com/downgrade.html">CrossScheme</a>
              <a href="https://docs.example.com:8443/altport.html">CrossPort</a>
              <a href="mailto:test@example.com">Mail</a>
              <a href="javascript:alert(1)">JS</a>
              <a href="#only-fragment">Frag</a>
            </body></html>
        "##;
        let links: Vec<String> = extract_same_origin_links(&base, html)
            .into_iter()
            .map(Into::into)
            .collect();
        assert_eq!(
            links,
            vec![
                "https://docs.example.com/dir/page1.html",
                "https://docs.example.com/root.pdf",
                "https://docs.example.com/same.txt",
            ]
        );
    }
}
