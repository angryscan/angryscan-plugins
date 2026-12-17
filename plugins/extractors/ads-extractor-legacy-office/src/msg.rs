//! Pure-Rust Outlook `.msg` (MAPI CFBF) extractor for headers, body, and attachments.

use std::io::Cursor;

use ads_plugin_sdk::{
    ChildStream, ExtractorSink, LocatorSegment, RecordFieldV2, ResolvedLocatorText, SdkError,
    SdkResult,
};
use cfb::CompoundFile;
use encoding_rs::{UTF_16LE, WINDOWS_1252};

use crate::doc::read_stream_bounded;

const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const MAX_ATTACHMENTS: usize = 1_024;

/// Parsed logical view of a `.msg` MAPI compound file.
pub struct ParsedMsg {
    pub headers: Vec<(&'static str, String)>,
    pub children: Vec<MsgChild>,
}

/// Sanitized virtual child stream inside a `.msg` container (body parts and attachments).
pub struct MsgChild {
    pub entry_path: String,
    pub mime_hint: Option<&'static str>,
    pub data: Vec<u8>,
}

/// Parses headers, body parts (`0x1000` plain, `0x1013` HTML), and attachments
/// (`__attach_version1.0_#...`) from a `.msg` CFBF container.
#[allow(clippy::too_many_lines)]
pub fn parse_msg(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_expanded_bytes: u64,
) -> SdkResult<ParsedMsg> {
    let mut cumulative_bytes = 0u64;

    let subject = read_mapi_string(comp, "", "0037", max_expanded_bytes)?;
    let sender_name = read_mapi_string(comp, "", "0C1A", max_expanded_bytes)?;
    let sender_email = read_mapi_string(comp, "", "0C1F", max_expanded_bytes)?
        .or(read_mapi_string(comp, "", "5D01", max_expanded_bytes)?);
    let sender = match (sender_name, sender_email) {
        (Some(name), Some(email)) if !name.is_empty() && !email.is_empty() => {
            Some(format!("{name} <{email}>"))
        }
        (Some(name), _) if !name.is_empty() => Some(name),
        (_, Some(email)) if !email.is_empty() => Some(email),
        _ => None,
    };

    let mut recipients_parts = Vec::new();
    for tag in ["0E04", "0E03", "0E02"] {
        if let Some(val) = read_mapi_string(comp, "", tag, max_expanded_bytes)?
            && !val.is_empty()
        {
            recipients_parts.push(val);
        }
    }
    let recipients = if recipients_parts.is_empty() {
        None
    } else {
        Some(recipients_parts.join("; "))
    };

    let mut headers: Vec<(&'static str, String)> = Vec::new();
    if let Some(s) = subject.filter(|v| !v.is_empty()) {
        cumulative_bytes =
            cumulative_bytes.saturating_add(u64::try_from(s.len()).unwrap_or(u64::MAX));
        headers.push(("Subject", s));
    }
    if let Some(s) = sender {
        cumulative_bytes =
            cumulative_bytes.saturating_add(u64::try_from(s.len()).unwrap_or(u64::MAX));
        headers.push(("Sender", s));
    }
    if let Some(s) = recipients {
        cumulative_bytes =
            cumulative_bytes.saturating_add(u64::try_from(s.len()).unwrap_or(u64::MAX));
        headers.push(("Recipients", s));
    }
    if cumulative_bytes > max_expanded_bytes {
        return Err(SdkError::resource_limit(
            "extracted .msg headers exceed AntiBombLimits::max_expanded_bytes",
        ));
    }

    let mut children = Vec::new();

    // Plain body (0x1000)
    if let Some(body) = read_mapi_string(comp, "", "1000", max_expanded_bytes)?
        && !body.is_empty()
    {
        let data = body.into_bytes();
        cumulative_bytes =
            cumulative_bytes.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if cumulative_bytes > max_expanded_bytes {
            return Err(SdkError::resource_limit(
                "extracted .msg content exceeds AntiBombLimits::max_expanded_bytes",
            ));
        }
        children.push(MsgChild {
            entry_path: String::from("part-001.txt"),
            mime_hint: Some("text/plain"),
            data,
        });
    }

    // HTML body (0x1013: may be 001F, 001E, or 0102 binary)
    if let Some(html_bytes) = read_mapi_html(comp, max_expanded_bytes)?
        && !html_bytes.is_empty()
    {
        cumulative_bytes =
            cumulative_bytes.saturating_add(u64::try_from(html_bytes.len()).unwrap_or(u64::MAX));
        if cumulative_bytes > max_expanded_bytes {
            return Err(SdkError::resource_limit(
                "extracted .msg content exceeds AntiBombLimits::max_expanded_bytes",
            ));
        }
        children.push(MsgChild {
            entry_path: String::from("part-002.html"),
            mime_hint: Some("text/html"),
            data: html_bytes,
        });
    }

    // Discover attachment storages: /__attach_version1.0_#...
    let mut attach_dirs: Vec<String> = comp
        .walk()
        .filter(cfb::Entry::is_storage)
        .filter_map(|e| {
            let p = e.path().to_str()?.to_owned();
            let name = p.trim_start_matches('/');
            if name.starts_with("__attach_version1.0_#") && !name.contains('/') {
                Some(format!("/{name}"))
            } else {
                None
            }
        })
        .collect();
    attach_dirs.sort();
    attach_dirs.truncate(MAX_ATTACHMENTS);

    for (idx, attach_dir) in attach_dirs.iter().enumerate() {
        let bin_path = format!("{attach_dir}/__substg1.0_37010102");
        if !comp.exists(&bin_path) {
            continue;
        }
        let data = read_stream_bounded(comp, &bin_path, max_expanded_bytes)?;
        cumulative_bytes =
            cumulative_bytes.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if cumulative_bytes > max_expanded_bytes {
            return Err(SdkError::resource_limit(
                "extracted .msg attachments exceed AntiBombLimits::max_expanded_bytes",
            ));
        }

        let raw_name = read_mapi_string(comp, attach_dir, "3707", max_expanded_bytes)?
            .or(read_mapi_string(
                comp,
                attach_dir,
                "3704",
                max_expanded_bytes,
            )?)
            .unwrap_or_else(|| String::from("attachment.bin"));
        let safe_name = sanitize_attachment_name(&raw_name);
        let entry_path = format!("att-{:03}-{safe_name}", idx + 1);
        children.push(MsgChild {
            entry_path,
            mime_hint: None,
            data,
        });
    }

    Ok(ParsedMsg { headers, children })
}

/// Emits `.msg` headers (1-row `RecordBatch`) and body/attachments as `ChildStream`s.
pub fn extract_msg(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_expanded_bytes: u64,
    sink: &mut ExtractorSink<'_>,
) -> SdkResult<bool> {
    let parsed = parse_msg(comp, max_expanded_bytes)?;
    let mut emitted_any = false;

    if !parsed.headers.is_empty() {
        let segs: Vec<LocatorSegment<'_>> = parsed
            .headers
            .iter()
            .map(|(col, val)| LocatorSegment::DbRecord {
                schema: Some("msg"),
                table: "headers",
                row_locator: "0",
                column: col,
                byte_range: Some((0, u64::try_from(val.len()).unwrap_or(u64::MAX))),
            })
            .collect();
        let fields: Vec<RecordFieldV2<'_>> = parsed
            .headers
            .iter()
            .enumerate()
            .map(|(idx, (col, val))| RecordFieldV2 {
                name: col,
                value: val.as_str(),
                locator_segments: &segs[idx..=idx],
                offset_map: None,
            })
            .collect();
        sink.emit_record_batch_v2(&fields)?;
        emitted_any = true;
    }

    let total_children = u64::try_from(parsed.children.len()).unwrap_or(u64::MAX);
    sink.emit_progress(0, Some("parts"), 0, Some(total_children))?;

    for (idx, child) in parsed.children.iter().enumerate() {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let known_len = u64::try_from(child.data.len()).ok();
        let mut child_stream = sink.open_child_stream_v2(
            &child.entry_path,
            known_len,
            Some(LocatorSegment::ArchiveEntry {
                path: &child.entry_path,
            }),
            child.mime_hint,
        )?;
        for chunk in child.data.chunks(STREAM_CHUNK_SIZE) {
            child_stream.write(chunk)?;
        }
        child_stream.finish()?;
        emitted_any = true;

        let done = u64::try_from(idx + 1).unwrap_or(u64::MAX);
        sink.emit_progress(
            known_len.unwrap_or(0),
            Some("parts"),
            done,
            Some(total_children),
        )?;
    }

    Ok(emitted_any)
}

/// Resolves a `.msg` header `DbRecord { schema: Some("msg"), table: "headers", row_locator: "0", column }`.
pub fn resolve_msg_header(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_expanded_bytes: u64,
    column: &str,
) -> SdkResult<Option<ResolvedLocatorText>> {
    let parsed = parse_msg(comp, max_expanded_bytes)?;
    let Some((_, val)) = parsed
        .headers
        .into_iter()
        .find(|(col, _)| col.eq_ignore_ascii_case(column))
    else {
        return Ok(None);
    };
    Ok(Some(ResolvedLocatorText {
        text: val,
        format: Some(String::from("msg")),
        schema: Some(String::from("msg")),
        table: Some(String::from("headers")),
        row_locator: Some(String::from("0")),
        column_name: Some(column.to_owned()),
        header_line: None,
    }))
}

/// Streams a single `.msg` child entry (`part-001.txt`, `part-002.html`, or `att-NNN-...`)
/// into `out_child` for Reveal.
pub fn resolve_msg_child_entry(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_expanded_bytes: u64,
    entry_path: &str,
    mut out_child: ChildStream<'_>,
) -> SdkResult<()> {
    let parsed = parse_msg(comp, max_expanded_bytes)?;
    let Some(child) = parsed
        .children
        .into_iter()
        .find(|c| c.entry_path == entry_path)
    else {
        return Err(SdkError::invalid_argument(format!(
            "msg entry '{entry_path}' not found"
        )));
    };
    for chunk in child.data.chunks(STREAM_CHUNK_SIZE) {
        out_child.write(chunk)?;
    }
    out_child.finish()
}

fn read_mapi_string(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    prefix: &str,
    prop_tag: &str,
    max_bytes: u64,
) -> SdkResult<Option<String>> {
    let unicode_path = format!("{prefix}/__substg1.0_{prop_tag}001F");
    if comp.exists(&unicode_path) {
        let bytes = read_stream_bounded(comp, &unicode_path, max_bytes)?;
        let even_len = bytes.len() & !1;
        let (cow, _, _) = UTF_16LE.decode(&bytes[..even_len]);
        return Ok(Some(cow.trim_end_matches('\0').to_owned()));
    }
    let ansi_path = format!("{prefix}/__substg1.0_{prop_tag}001E");
    if comp.exists(&ansi_path) {
        let bytes = read_stream_bounded(comp, &ansi_path, max_bytes)?;
        let (cow, _, _) = WINDOWS_1252.decode(&bytes);
        return Ok(Some(cow.trim_end_matches('\0').to_owned()));
    }
    Ok(None)
}

fn read_mapi_html(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_bytes: u64,
) -> SdkResult<Option<Vec<u8>>> {
    if let Some(s) = read_mapi_string(comp, "", "1013", max_bytes)? {
        return Ok(Some(s.into_bytes()));
    }
    let bin_path = "/__substg1.0_10130102";
    if comp.exists(bin_path) {
        let bytes = read_stream_bounded(comp, bin_path, max_bytes)?;
        return Ok(Some(bytes));
    }
    Ok(None)
}

fn sanitize_attachment_name(raw: &str) -> String {
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let mut safe = String::with_capacity(basename.len().min(64));
    for ch in basename.chars() {
        if safe.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            safe.push(ch);
        } else {
            safe.push('_');
        }
    }
    let trimmed = safe.trim_matches('.');
    if trimmed.is_empty() {
        String::from("attachment.bin")
    } else {
        trimmed.to_owned()
    }
}
