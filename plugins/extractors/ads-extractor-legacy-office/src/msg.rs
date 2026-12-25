//! Pure-Rust Outlook `.msg` (MAPI CFBF) extractor for headers, body, and attachments.

use std::io::{Cursor, Read};

use ads_plugin_sdk::{
    ChildStream, ExtractorSink, LocatorSegment, RecordFieldV2, ResolvedLocatorText, SdkError,
    SdkResult,
};
use cfb::CompoundFile;
use encoding_rs::{UTF_16LE, WINDOWS_1252};

const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const SMALL_PROP_CHUNK_SIZE: usize = 4 * 1024;
const MAX_ATTACHMENTS: usize = 1_024;

struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    fn zeroed(len: usize) -> Self {
        Self(vec![0u8; len])
    }

    fn clear_and_zeroize(&mut self) {
        self.0.fill(0);
        std::hint::black_box(self.0.as_mut_slice());
        self.0.clear();
    }

    fn clear_and_shrink_if_large(&mut self, max_retained_cap: usize) {
        if self.0.capacity() > max_retained_cap {
            self.0.fill(0);
            self.0.resize(self.0.capacity(), 0);
            std::hint::black_box(self.0.as_mut_slice());
            self.0 = Vec::new();
        } else {
            self.clear_and_zeroize();
        }
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        if self.0.capacity() > 0 {
            self.0.fill(0);
            self.0.resize(self.0.capacity(), 0);
            std::hint::black_box(self.0.as_mut_slice());
        }
    }
}

struct ZeroizingString(String);

impl ZeroizingString {
    fn into_plain_string(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        if self.0.capacity() > 0 {
            let mut bytes = std::mem::take(&mut self.0).into_bytes();
            bytes.fill(0);
            bytes.resize(bytes.capacity(), 0);
            std::hint::black_box(bytes.as_mut_slice());
        }
    }
}

enum HtmlBodyPlan {
    None,
    Decoded(ZeroizingBytes),
    BinaryStream { len: u64 },
}

struct AttachmentPlan {
    bin_path: String,
    entry_path: String,
    stream_len: u64,
}

/// Emits `.msg` headers (1-row `RecordBatch`) and body/attachments as `ChildStream`s
/// while streaming binary payloads one at a time through a single zeroized chunk buffer.
#[allow(clippy::too_many_lines)]
pub fn extract_msg(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_expanded_bytes: u64,
    sink: &mut ExtractorSink<'_>,
) -> SdkResult<bool> {
    if sink.is_cancelled() {
        return Err(SdkError::io("extraction cancelled"));
    }

    let mut chunk_buf = ZeroizingBytes::zeroed(STREAM_CHUNK_SIZE);
    let mut raw_scratch = ZeroizingBytes::with_capacity(256);

    let headers =
        read_all_msg_headers(comp, max_expanded_bytes, &mut chunk_buf.0, &mut raw_scratch)?;
    let mut actual_cumulative: u64 = headers.iter().fold(0u64, |acc, (_, v)| {
        acc.saturating_add(u64::try_from(v.0.len()).unwrap_or(u64::MAX))
    });
    if actual_cumulative > max_expanded_bytes {
        return Err(SdkError::resource_limit(
            "extracted .msg headers exceed AntiBombLimits::max_expanded_bytes",
        ));
    }

    if sink.is_cancelled() {
        return Err(SdkError::io("extraction cancelled"));
    }

    // Plain body (0x1000)
    let mut plain_body = match read_mapi_string_buf(
        comp,
        "",
        "1000",
        max_expanded_bytes,
        &mut chunk_buf.0,
        &mut raw_scratch,
    )? {
        Some(body) if !body.0.is_empty() => {
            let data = ZeroizingBytes(body.into_plain_string().into_bytes());
            actual_cumulative =
                actual_cumulative.saturating_add(u64::try_from(data.0.len()).unwrap_or(u64::MAX));
            if actual_cumulative > max_expanded_bytes {
                return Err(SdkError::resource_limit(
                    "extracted .msg content exceeds AntiBombLimits::max_expanded_bytes",
                ));
            }
            Some(data)
        }
        _ => None,
    };
    raw_scratch.clear_and_shrink_if_large(SMALL_PROP_CHUNK_SIZE);

    if sink.is_cancelled() {
        return Err(SdkError::io("extraction cancelled"));
    }

    // HTML body (0x1013: 001F/001E string takes precedence over 0102 binary stream)
    let mut planned_cumulative = actual_cumulative;
    let html_body = if let Some(html_str) = read_mapi_string_buf(
        comp,
        "",
        "1013",
        max_expanded_bytes,
        &mut chunk_buf.0,
        &mut raw_scratch,
    )? {
        if html_str.0.is_empty() {
            HtmlBodyPlan::None
        } else {
            let data = ZeroizingBytes(html_str.into_plain_string().into_bytes());
            let len = u64::try_from(data.0.len()).unwrap_or(u64::MAX);
            actual_cumulative = actual_cumulative.saturating_add(len);
            planned_cumulative = actual_cumulative;
            if planned_cumulative > max_expanded_bytes {
                return Err(SdkError::resource_limit(
                    "extracted .msg content exceeds AntiBombLimits::max_expanded_bytes",
                ));
            }
            HtmlBodyPlan::Decoded(data)
        }
    } else if let Some(len) =
        inspect_cfb_stream_len(comp, "/__substg1.0_10130102", max_expanded_bytes)?
    {
        if len == 0 {
            HtmlBodyPlan::None
        } else {
            planned_cumulative = planned_cumulative.saturating_add(len);
            if planned_cumulative > max_expanded_bytes {
                return Err(SdkError::resource_limit(
                    "extracted .msg content exceeds AntiBombLimits::max_expanded_bytes",
                ));
            }
            HtmlBodyPlan::BinaryStream { len }
        }
    } else {
        HtmlBodyPlan::None
    };
    raw_scratch.clear_and_shrink_if_large(SMALL_PROP_CHUNK_SIZE);

    // Enumerate attachment metadata & display names upfront without reading binary payloads.
    let attach_dirs = list_attachment_storages(comp);
    let mut attachments = Vec::with_capacity(attach_dirs.len());
    for (idx, attach_dir) in attach_dirs.iter().enumerate() {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let bin_path = format!("{attach_dir}/__substg1.0_37010102");
        let Some(stream_len) = inspect_cfb_stream_len(comp, &bin_path, max_expanded_bytes)? else {
            continue;
        };
        planned_cumulative = planned_cumulative.saturating_add(stream_len);
        if planned_cumulative > max_expanded_bytes {
            return Err(SdkError::resource_limit(
                "extracted .msg attachments exceed AntiBombLimits::max_expanded_bytes",
            ));
        }

        let safe_name = read_attachment_safe_name(
            comp,
            attach_dir,
            max_expanded_bytes,
            &mut chunk_buf.0,
            &mut raw_scratch,
        )?;
        let entry_path = format!("att-{:03}-{safe_name}", idx + 1);
        attachments.push(AttachmentPlan {
            bin_path,
            entry_path,
            stream_len,
        });
    }
    drop(raw_scratch);

    let mut emitted_any = false;
    if !headers.is_empty() {
        let segs: Vec<LocatorSegment<'_>> = headers
            .iter()
            .map(|(col, val)| LocatorSegment::DbRecord {
                schema: Some("msg"),
                table: "headers",
                row_locator: "0",
                column: col,
                byte_range: Some((0, u64::try_from(val.0.len()).unwrap_or(u64::MAX))),
            })
            .collect();
        let fields: Vec<RecordFieldV2<'_>> = headers
            .iter()
            .enumerate()
            .map(|(idx, (col, val))| RecordFieldV2 {
                name: col,
                value: val.0.as_str(),
                locator_segments: &segs[idx..=idx],
                offset_map: None,
            })
            .collect();
        sink.emit_record_batch_v2(&fields)?;
        emitted_any = true;
    }
    drop(headers);

    let total_children = u64::from(plain_body.is_some())
        + u64::from(!matches!(html_body, HtmlBodyPlan::None))
        + u64::try_from(attachments.len()).unwrap_or(u64::MAX);
    sink.emit_progress(0, Some("parts"), 0, Some(total_children))?;
    let mut done_parts = 0u64;

    if let Some(plain_bytes) = plain_body.take() {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let known_len = u64::try_from(plain_bytes.0.len()).ok();
        let mut child_stream = sink.open_child_stream_v2(
            "part-001.txt",
            known_len,
            Some(LocatorSegment::ArchiveEntry {
                path: "part-001.txt",
            }),
            Some("text/plain"),
        )?;
        for chunk in plain_bytes.0.chunks(STREAM_CHUNK_SIZE) {
            child_stream.write(chunk)?;
        }
        child_stream.finish()?;
        drop(plain_bytes);
        emitted_any = true;
        done_parts = done_parts.saturating_add(1);
        sink.emit_progress(
            known_len.unwrap_or(0),
            Some("parts"),
            done_parts,
            Some(total_children),
        )?;
    }

    match html_body {
        HtmlBodyPlan::None => {}
        HtmlBodyPlan::Decoded(html_bytes) => {
            if sink.is_cancelled() {
                return Err(SdkError::io("extraction cancelled"));
            }
            let known_len = u64::try_from(html_bytes.0.len()).ok();
            let mut child_stream = sink.open_child_stream_v2(
                "part-002.html",
                known_len,
                Some(LocatorSegment::ArchiveEntry {
                    path: "part-002.html",
                }),
                Some("text/html"),
            )?;
            for chunk in html_bytes.0.chunks(STREAM_CHUNK_SIZE) {
                child_stream.write(chunk)?;
            }
            child_stream.finish()?;
            drop(html_bytes);
            emitted_any = true;
            done_parts = done_parts.saturating_add(1);
            sink.emit_progress(
                known_len.unwrap_or(0),
                Some("parts"),
                done_parts,
                Some(total_children),
            )?;
        }
        HtmlBodyPlan::BinaryStream { len } => {
            if sink.is_cancelled() {
                return Err(SdkError::io("extraction cancelled"));
            }
            let child_stream = sink.open_child_stream_v2(
                "part-002.html",
                Some(len),
                Some(LocatorSegment::ArchiveEntry {
                    path: "part-002.html",
                }),
                Some("text/html"),
            )?;
            let streamed = stream_cfb_to_child(
                comp,
                "/__substg1.0_10130102",
                max_expanded_bytes,
                &mut actual_cumulative,
                "extracted .msg content exceeds AntiBombLimits::max_expanded_bytes",
                &mut chunk_buf,
                child_stream,
            )?;
            emitted_any = true;
            done_parts = done_parts.saturating_add(1);
            sink.emit_progress(streamed, Some("parts"), done_parts, Some(total_children))?;
        }
    }

    for att in &attachments {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let child_stream = sink.open_child_stream_v2(
            &att.entry_path,
            Some(att.stream_len),
            Some(LocatorSegment::ArchiveEntry {
                path: &att.entry_path,
            }),
            None,
        )?;
        let streamed = stream_cfb_to_child(
            comp,
            &att.bin_path,
            max_expanded_bytes,
            &mut actual_cumulative,
            "extracted .msg attachments exceed AntiBombLimits::max_expanded_bytes",
            &mut chunk_buf,
            child_stream,
        )?;
        emitted_any = true;
        done_parts = done_parts.saturating_add(1);
        sink.emit_progress(streamed, Some("parts"), done_parts, Some(total_children))?;
    }

    Ok(emitted_any)
}

/// Resolves a `.msg` header `DbRecord { schema: Some("msg"), table: "headers", row_locator: "0", column }`
/// by reading only the MAPI header streams for `column` (never body or attachment streams).
pub fn resolve_msg_header(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_expanded_bytes: u64,
    column: &str,
) -> SdkResult<Option<ResolvedLocatorText>> {
    let mut chunk_buf = ZeroizingBytes::zeroed(SMALL_PROP_CHUNK_SIZE);
    let mut raw_scratch = ZeroizingBytes::with_capacity(256);

    let val = if column.eq_ignore_ascii_case("Subject") {
        read_subject_header(comp, max_expanded_bytes, &mut chunk_buf.0, &mut raw_scratch)?
    } else if column.eq_ignore_ascii_case("Sender") {
        read_sender_header(comp, max_expanded_bytes, &mut chunk_buf.0, &mut raw_scratch)?
    } else if column.eq_ignore_ascii_case("Recipients") {
        read_recipients_header(comp, max_expanded_bytes, &mut chunk_buf.0, &mut raw_scratch)?
    } else {
        return Ok(None);
    };

    let Some(val) = val else {
        return Ok(None);
    };
    if u64::try_from(val.0.len()).unwrap_or(u64::MAX) > max_expanded_bytes {
        return Err(SdkError::resource_limit(
            "extracted .msg headers exceed AntiBombLimits::max_expanded_bytes",
        ));
    }
    Ok(Some(ResolvedLocatorText {
        text: val.into_plain_string(),
        format: Some(String::from("msg")),
        schema: Some(String::from("msg")),
        table: Some(String::from("headers")),
        row_locator: Some(String::from("0")),
        column_name: Some(column.to_owned()),
        header_line: None,
    }))
}

/// Streams a single `.msg` child entry (`part-001.txt`, `part-002.html`, or `att-NNN-...`)
/// into `out_child` for Reveal without reading unrelated body or attachment streams.
pub fn resolve_msg_child_entry(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_expanded_bytes: u64,
    entry_path: &str,
    out_child: ChildStream<'_>,
) -> SdkResult<()> {
    match entry_path {
        "part-001.txt" => {
            let mut chunk_buf = ZeroizingBytes::zeroed(STREAM_CHUNK_SIZE);
            let mut raw_scratch = ZeroizingBytes::with_capacity(256);
            let Some(body) = read_mapi_string_buf(
                comp,
                "",
                "1000",
                max_expanded_bytes,
                &mut chunk_buf.0,
                &mut raw_scratch,
            )?
            else {
                return Err(msg_entry_not_found(entry_path));
            };
            drop(raw_scratch);
            drop(chunk_buf);
            finish_decoded_body_child(&body, entry_path, max_expanded_bytes, out_child)
        }
        "part-002.html" => {
            let mut chunk_buf = ZeroizingBytes::zeroed(STREAM_CHUNK_SIZE);
            let mut raw_scratch = ZeroizingBytes::with_capacity(256);
            if let Some(html_str) = read_mapi_string_buf(
                comp,
                "",
                "1013",
                max_expanded_bytes,
                &mut chunk_buf.0,
                &mut raw_scratch,
            )? {
                drop(raw_scratch);
                drop(chunk_buf);
                return finish_decoded_body_child(
                    &html_str,
                    entry_path,
                    max_expanded_bytes,
                    out_child,
                );
            }
            drop(raw_scratch);
            let Some(len) =
                inspect_cfb_stream_len(comp, "/__substg1.0_10130102", max_expanded_bytes)?
            else {
                return Err(msg_entry_not_found(entry_path));
            };
            if len == 0 {
                return Err(msg_entry_not_found(entry_path));
            }
            let mut cumulative = 0u64;
            let _ = stream_cfb_to_child(
                comp,
                "/__substg1.0_10130102",
                max_expanded_bytes,
                &mut cumulative,
                "extracted .msg content exceeds AntiBombLimits::max_expanded_bytes",
                &mut chunk_buf,
                out_child,
            )?;
            Ok(())
        }
        _ => resolve_msg_attachment_child(comp, max_expanded_bytes, entry_path, out_child),
    }
}

fn finish_decoded_body_child(
    body: &ZeroizingString,
    entry_path: &str,
    max_expanded_bytes: u64,
    mut out_child: ChildStream<'_>,
) -> SdkResult<()> {
    if body.0.is_empty() {
        return Err(msg_entry_not_found(entry_path));
    }
    if u64::try_from(body.0.len()).unwrap_or(u64::MAX) > max_expanded_bytes {
        return Err(SdkError::resource_limit(
            "extracted .msg content exceeds AntiBombLimits::max_expanded_bytes",
        ));
    }
    for chunk in body.0.as_bytes().chunks(STREAM_CHUNK_SIZE) {
        out_child.write(chunk)?;
    }
    out_child.finish()
}

fn resolve_msg_attachment_child(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_expanded_bytes: u64,
    entry_path: &str,
    out_child: ChildStream<'_>,
) -> SdkResult<()> {
    let Some((target_idx, expected_safe_name)) = parse_attachment_locator(entry_path) else {
        return Err(msg_entry_not_found(entry_path));
    };
    let attach_dirs = list_attachment_storages(comp);
    let Some(attach_dir) = attach_dirs.get(target_idx) else {
        return Err(msg_entry_not_found(entry_path));
    };
    let bin_path = format!("{attach_dir}/__substg1.0_37010102");
    if !comp.exists(&bin_path) {
        return Err(msg_entry_not_found(entry_path));
    }

    let mut chunk_buf = ZeroizingBytes::zeroed(STREAM_CHUNK_SIZE);
    let mut raw_scratch = ZeroizingBytes::with_capacity(256);
    let actual_safe_name = read_attachment_safe_name(
        comp,
        attach_dir,
        max_expanded_bytes,
        &mut chunk_buf.0[..SMALL_PROP_CHUNK_SIZE],
        &mut raw_scratch,
    )?;
    drop(raw_scratch);
    if actual_safe_name != expected_safe_name {
        return Err(msg_entry_not_found(entry_path));
    }

    let _ = inspect_cfb_stream_len(comp, &bin_path, max_expanded_bytes)?;
    let mut cumulative = 0u64;
    let _ = stream_cfb_to_child(
        comp,
        &bin_path,
        max_expanded_bytes,
        &mut cumulative,
        "extracted .msg attachments exceed AntiBombLimits::max_expanded_bytes",
        &mut chunk_buf,
        out_child,
    )?;
    Ok(())
}

fn msg_entry_not_found(entry_path: &str) -> SdkError {
    SdkError::invalid_argument(format!("msg entry '{entry_path}' not found"))
}

fn parse_attachment_locator(entry_path: &str) -> Option<(usize, &str)> {
    let rest = entry_path.strip_prefix("att-")?;
    let (num_str, safe_name) = rest.split_once('-')?;
    if safe_name.is_empty()
        || !matches!(num_str.len(), 3 | 4)
        || !num_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let num: usize = num_str.parse().ok()?;
    if !(1..=MAX_ATTACHMENTS).contains(&num) || (num < 1_000 && num_str.len() != 3) {
        return None;
    }
    Some((num - 1, safe_name))
}

fn list_attachment_storages(comp: &CompoundFile<Cursor<&[u8]>>) -> Vec<String> {
    let mut attach_dirs: Vec<String> = comp
        .read_root_storage()
        .filter(cfb::Entry::is_storage)
        .filter_map(|e| {
            let name = e.name();
            if name.starts_with("__attach_version1.0_#") && !name.contains('/') {
                Some(format!("/{name}"))
            } else {
                None
            }
        })
        .collect();
    attach_dirs.sort();
    attach_dirs.truncate(MAX_ATTACHMENTS);
    attach_dirs
}

fn read_all_msg_headers(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_expanded_bytes: u64,
    chunk_buf: &mut [u8],
    raw_scratch: &mut ZeroizingBytes,
) -> SdkResult<Vec<(&'static str, ZeroizingString)>> {
    let mut headers = Vec::with_capacity(3);
    if let Some(s) = read_subject_header(comp, max_expanded_bytes, chunk_buf, raw_scratch)? {
        headers.push(("Subject", s));
    }
    if let Some(s) = read_sender_header(comp, max_expanded_bytes, chunk_buf, raw_scratch)? {
        headers.push(("Sender", s));
    }
    if let Some(s) = read_recipients_header(comp, max_expanded_bytes, chunk_buf, raw_scratch)? {
        headers.push(("Recipients", s));
    }
    Ok(headers)
}

fn read_subject_header(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_bytes: u64,
    chunk_buf: &mut [u8],
    raw_scratch: &mut ZeroizingBytes,
) -> SdkResult<Option<ZeroizingString>> {
    Ok(
        read_mapi_string_buf(comp, "", "0037", max_bytes, chunk_buf, raw_scratch)?
            .filter(|v| !v.0.is_empty()),
    )
}

fn read_sender_header(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_bytes: u64,
    chunk_buf: &mut [u8],
    raw_scratch: &mut ZeroizingBytes,
) -> SdkResult<Option<ZeroizingString>> {
    let sender_name = read_mapi_string_buf(comp, "", "0C1A", max_bytes, chunk_buf, raw_scratch)?;
    let sender_email = if let Some(v) =
        read_mapi_string_buf(comp, "", "0C1F", max_bytes, chunk_buf, raw_scratch)?
    {
        Some(v)
    } else {
        read_mapi_string_buf(comp, "", "5D01", max_bytes, chunk_buf, raw_scratch)?
    };
    Ok(match (sender_name, sender_email) {
        (Some(name), Some(email)) if !name.0.is_empty() && !email.0.is_empty() => {
            Some(ZeroizingString(format!("{} <{}>", name.0, email.0)))
        }
        (Some(name), _) if !name.0.is_empty() => Some(name),
        (_, Some(email)) if !email.0.is_empty() => Some(email),
        _ => None,
    })
}

fn read_recipients_header(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    max_bytes: u64,
    chunk_buf: &mut [u8],
    raw_scratch: &mut ZeroizingBytes,
) -> SdkResult<Option<ZeroizingString>> {
    let mut parts: Vec<ZeroizingString> = Vec::new();
    for tag in ["0E04", "0E03", "0E02"] {
        if let Some(val) = read_mapi_string_buf(comp, "", tag, max_bytes, chunk_buf, raw_scratch)?
            && !val.0.is_empty()
        {
            parts.push(val);
        }
    }
    if parts.is_empty() {
        return Ok(None);
    }
    if parts.len() == 1 {
        return Ok(parts.pop());
    }
    let total_len: usize = parts.iter().map(|p| p.0.len()).sum::<usize>() + (parts.len() - 1) * 2;
    let mut joined = String::with_capacity(total_len);
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            joined.push_str("; ");
        }
        joined.push_str(&part.0);
    }
    Ok(Some(ZeroizingString(joined)))
}

fn read_attachment_safe_name(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    attach_dir: &str,
    max_bytes: u64,
    chunk_buf: &mut [u8],
    raw_scratch: &mut ZeroizingBytes,
) -> SdkResult<String> {
    let raw_name = if let Some(long_name) =
        read_mapi_string_buf(comp, attach_dir, "3707", max_bytes, chunk_buf, raw_scratch)?
    {
        Some(long_name)
    } else {
        read_mapi_string_buf(comp, attach_dir, "3704", max_bytes, chunk_buf, raw_scratch)?
    };
    Ok(match raw_name {
        Some(name) => sanitize_attachment_name(&name.0),
        None => String::from("attachment.bin"),
    })
}

fn inspect_cfb_stream_len(
    comp: &CompoundFile<Cursor<&[u8]>>,
    path: &str,
    max_bytes: u64,
) -> SdkResult<Option<u64>> {
    if !comp.exists(path) {
        return Ok(None);
    }
    let entry = comp
        .entry(path)
        .map_err(|err| SdkError::io(format!("failed to open CFBF stream '{path}': {err}")))?;
    if !entry.is_stream() {
        return Err(SdkError::io(format!(
            "failed to open CFBF stream '{path}': entry is not a stream"
        )));
    }
    let stream_len = entry.len();
    if stream_len > max_bytes {
        return Err(SdkError::resource_limit(format!(
            "CFBF stream '{path}' ({stream_len} bytes) exceeds limit ({max_bytes} bytes)"
        )));
    }
    Ok(Some(stream_len))
}

fn stream_cfb_to_child(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    path: &str,
    max_expanded_bytes: u64,
    cumulative_bytes: &mut u64,
    cumulative_err_msg: &'static str,
    chunk_buf: &mut ZeroizingBytes,
    mut out_child: ChildStream<'_>,
) -> SdkResult<u64> {
    let mut stream = comp
        .open_stream(path)
        .map_err(|err| SdkError::io(format!("failed to open CFBF stream '{path}': {err}")))?;
    let declared_len = stream.len();
    if declared_len > max_expanded_bytes {
        return Err(SdkError::resource_limit(format!(
            "CFBF stream '{path}' ({declared_len} bytes) exceeds limit ({max_expanded_bytes} bytes)"
        )));
    }

    let mut streamed = 0u64;
    loop {
        let n = read_full_chunk(&mut stream, &mut chunk_buf.0)
            .map_err(|err| SdkError::io(format!("failed to read CFBF stream '{path}': {err}")))?;
        if n == 0 {
            break;
        }
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        streamed = streamed.saturating_add(n_u64);
        if streamed > max_expanded_bytes {
            return Err(SdkError::resource_limit(format!(
                "CFBF stream '{path}' exceeds limit ({max_expanded_bytes} bytes)"
            )));
        }
        *cumulative_bytes = cumulative_bytes.saturating_add(n_u64);
        if *cumulative_bytes > max_expanded_bytes {
            return Err(SdkError::resource_limit(cumulative_err_msg));
        }
        out_child.write(&chunk_buf.0[..n])?;
    }

    chunk_buf.0.fill(0);
    std::hint::black_box(chunk_buf.0.as_mut_slice());
    out_child.finish()?;
    Ok(streamed)
}

fn read_full_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

fn read_mapi_string_buf(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    prefix: &str,
    prop_tag: &str,
    max_bytes: u64,
    chunk_buf: &mut [u8],
    raw_scratch: &mut ZeroizingBytes,
) -> SdkResult<Option<ZeroizingString>> {
    let unicode_path = format!("{prefix}/__substg1.0_{prop_tag}001F");
    if comp.exists(&unicode_path) {
        read_stream_bounded_into(comp, &unicode_path, max_bytes, chunk_buf, raw_scratch)?;
        let even_len = raw_scratch.0.len() & !1;
        let (cow, _, _) = UTF_16LE.decode(&raw_scratch.0[..even_len]);
        let decoded = ZeroizingString(cow.trim_end_matches('\0').to_owned());
        raw_scratch.clear_and_zeroize();
        return Ok(Some(decoded));
    }
    let ansi_path = format!("{prefix}/__substg1.0_{prop_tag}001E");
    if comp.exists(&ansi_path) {
        read_stream_bounded_into(comp, &ansi_path, max_bytes, chunk_buf, raw_scratch)?;
        let (cow, _, _) = WINDOWS_1252.decode(&raw_scratch.0);
        let decoded = ZeroizingString(cow.trim_end_matches('\0').to_owned());
        raw_scratch.clear_and_zeroize();
        return Ok(Some(decoded));
    }
    Ok(None)
}

fn read_stream_bounded_into(
    comp: &mut CompoundFile<Cursor<&[u8]>>,
    path: &str,
    max_bytes: u64,
    chunk_buf: &mut [u8],
    out: &mut ZeroizingBytes,
) -> SdkResult<()> {
    out.clear_and_zeroize();
    let mut stream = comp
        .open_stream(path)
        .map_err(|err| SdkError::io(format!("failed to open CFBF stream '{path}': {err}")))?;
    let stream_len = stream.len();
    if stream_len > max_bytes {
        return Err(SdkError::resource_limit(format!(
            "CFBF stream '{path}' ({stream_len} bytes) exceeds limit ({max_bytes} bytes)"
        )));
    }
    let reserve_cap = usize::try_from(stream_len)
        .unwrap_or(0)
        .min(4 * 1024 * 1024);
    if out.0.capacity() < reserve_cap {
        out.0.reserve(reserve_cap - out.0.capacity());
    }
    loop {
        let n = stream
            .read(chunk_buf)
            .map_err(|err| SdkError::io(format!("failed to read CFBF stream '{path}': {err}")))?;
        if n == 0 {
            break;
        }
        out.0.extend_from_slice(&chunk_buf[..n]);
        if u64::try_from(out.0.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(SdkError::resource_limit(format!(
                "CFBF stream '{path}' exceeds limit ({max_bytes} bytes)"
            )));
        }
    }
    chunk_buf.fill(0);
    std::hint::black_box(&mut *chunk_buf);
    Ok(())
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

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use ads_plugin_sdk::traits::{ChildStreamOps, ExtractorSinkOps};
    use ads_plugin_sdk::{
        ChildStream, ExtractorSink, LocatorSegment, OffsetMap, RecordField, RecordFieldV2,
        SdkErrorKind, SdkResult,
    };
    use cfb::CompoundFile;

    use super::{STREAM_CHUNK_SIZE, extract_msg, resolve_msg_child_entry, resolve_msg_header};

    fn utf16le_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RecordedChild {
        entry_path: String,
        known_len: Option<u64>,
        locator_path: Option<String>,
        mime_hint: Option<String>,
        data: Vec<u8>,
    }

    type SharedChildren = Arc<Mutex<Vec<RecordedChild>>>;

    struct RecordingChildStream {
        child: RecordedChild,
        out: SharedChildren,
    }

    impl ChildStreamOps for RecordingChildStream {
        fn write(&mut self, data: &[u8]) -> SdkResult<()> {
            self.child.data.extend_from_slice(data);
            Ok(())
        }
        fn finish(&mut self) -> SdkResult<()> {
            self.out.lock().expect("lock").push(std::mem::replace(
                &mut self.child,
                RecordedChild {
                    entry_path: String::new(),
                    known_len: None,
                    locator_path: None,
                    mime_hint: None,
                    data: Vec::new(),
                },
            ));
            Ok(())
        }
        fn abort(&mut self) {
            self.child.data.clear();
        }
    }

    type RecordedHeader = (String, String, Option<(u64, u64)>);
    type RecordedProgress = (u64, Option<String>, u64, Option<u64>);

    #[derive(Default)]
    struct FullRecordingSink {
        records: Vec<RecordedHeader>,
        progress: Vec<RecordedProgress>,
        children: SharedChildren,
    }

    impl ExtractorSinkOps for FullRecordingSink {
        fn emit_chunk(&mut self, _: &str, _: Option<u64>, _: Option<&str>) -> SdkResult<()> {
            Ok(())
        }
        fn emit_chunk_v2(
            &mut self,
            _: &str,
            _: Option<u64>,
            _: Option<&str>,
            _: Option<&OffsetMap>,
        ) -> SdkResult<()> {
            Ok(())
        }
        fn push_locator(&mut self, _: LocatorSegment<'_>) -> SdkResult<()> {
            Ok(())
        }
        fn push_locator_v2(&mut self, _: LocatorSegment<'_>) -> SdkResult<()> {
            Ok(())
        }
        fn pop_locator(&mut self) {}
        fn open_child_stream<'b>(
            &'b mut self,
            entry_path: &str,
            known_len: Option<u64>,
            locator: Option<LocatorSegment<'_>>,
        ) -> SdkResult<ChildStream<'b>> {
            self.open_child_stream_v2(entry_path, known_len, locator, None)
        }
        fn open_child_stream_v2<'b>(
            &'b mut self,
            entry_path: &str,
            known_len: Option<u64>,
            locator: Option<LocatorSegment<'_>>,
            mime_hint: Option<&str>,
        ) -> SdkResult<ChildStream<'b>> {
            let locator_path = match locator {
                Some(LocatorSegment::ArchiveEntry { path }) => Some(path.to_owned()),
                _ => None,
            };
            Ok(ChildStream::new(Box::new(RecordingChildStream {
                child: RecordedChild {
                    entry_path: entry_path.to_owned(),
                    known_len,
                    locator_path,
                    mime_hint: mime_hint.map(str::to_owned),
                    data: Vec::new(),
                },
                out: Arc::clone(&self.children),
            })))
        }
        fn emit_record_batch(&mut self, _: &[RecordField<'_>]) -> SdkResult<()> {
            Ok(())
        }
        fn emit_record_batch_v2(&mut self, fields: &[RecordFieldV2<'_>]) -> SdkResult<()> {
            for f in fields {
                let byte_range = match f.locator_segments {
                    [LocatorSegment::DbRecord { byte_range, .. }] => *byte_range,
                    _ => None,
                };
                self.records
                    .push((f.name.to_owned(), f.value.to_owned(), byte_range));
            }
            Ok(())
        }
        fn emit_progress(
            &mut self,
            delta: u64,
            unit: Option<&str>,
            current: u64,
            total: Option<u64>,
        ) -> SdkResult<()> {
            self.progress
                .push((delta, unit.map(str::to_owned), current, total));
            Ok(())
        }
        fn skip(&mut self, _: u32) -> SdkResult<()> {
            Ok(())
        }
        fn escalate(&mut self, _: u32, _: &str) -> SdkResult<()> {
            Ok(())
        }
        fn is_cancelled(&self) -> bool {
            false
        }
    }

    fn new_capture_child(buf: Arc<Mutex<Vec<u8>>>) -> ChildStream<'static> {
        struct VecChild(Arc<Mutex<Vec<u8>>>, Vec<u8>);
        impl ChildStreamOps for VecChild {
            fn write(&mut self, data: &[u8]) -> SdkResult<()> {
                self.1.extend_from_slice(data);
                Ok(())
            }
            fn finish(&mut self) -> SdkResult<()> {
                *self.0.lock().expect("lock") = std::mem::take(&mut self.1);
                Ok(())
            }
            fn abort(&mut self) {
                self.1.clear();
            }
        }
        ChildStream::new(Box::new(VecChild(buf, Vec::new())))
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn multi_attachment_msg_extraction_and_reveal_parity() {
        let cursor = Cursor::new(Vec::new());
        let mut comp = CompoundFile::create(cursor).expect("create cfb");

        // UTF-16LE Subject with trailing NULs, CP1252 Sender name + 5D01 fallback email,
        // and multi-tag Recipients (0E04 + 0E03 + 0E02).
        let mut subj = utf16le_bytes("Project café summary");
        subj.extend_from_slice(&[0, 0]);
        comp.create_stream("/__substg1.0_0037001F")
            .unwrap()
            .write_all(&subj)
            .unwrap();
        comp.create_stream("/__substg1.0_0C1A001E")
            .unwrap()
            .write_all(b"Ren\xE9 Sender\0")
            .unwrap();
        comp.create_stream("/__substg1.0_5D01001F")
            .unwrap()
            .write_all(&utf16le_bytes("rene@example.com"))
            .unwrap();
        comp.create_stream("/__substg1.0_0E04001F")
            .unwrap()
            .write_all(&utf16le_bytes("to@example.com"))
            .unwrap();
        comp.create_stream("/__substg1.0_0E03001E")
            .unwrap()
            .write_all(b"cc@example.com")
            .unwrap();
        comp.create_stream("/__substg1.0_0E02001F")
            .unwrap()
            .write_all(&utf16le_bytes("bcc@example.com"))
            .unwrap();

        // Plain body + binary HTML body
        let plain_body = "Plain body text with PII alice@example.com";
        comp.create_stream("/__substg1.0_1000001F")
            .unwrap()
            .write_all(&utf16le_bytes(plain_body))
            .unwrap();
        let html_body = b"<html><body>HTML body bob@example.com</body></html>";
        comp.create_stream("/__substg1.0_10130102")
            .unwrap()
            .write_all(html_body)
            .unwrap();

        // Create attachments out-of-order to verify deterministic sort + idx+1 numbering
        // even when storage #00000001 has no 37010102 binary payload.
        let large_att: Vec<u8> = (0..(STREAM_CHUNK_SIZE * 2 + 1337))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();

        comp.create_storage("/__attach_version1.0_#00000002")
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000002/__substg1.0_3704001E")
            .unwrap()
            .write_all(b"..\\..\\odd name!.bin\0")
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000002/__substg1.0_37010102")
            .unwrap()
            .write_all(&large_att)
            .unwrap();

        // Storage #00000001 without 37010102 (e.g. embedded message without binary payload)
        comp.create_storage("/__attach_version1.0_#00000001")
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000001/__substg1.0_3707001F")
            .unwrap()
            .write_all(&utf16le_bytes("skipped.msg"))
            .unwrap();

        // Storage #00000000 with long filename 3707
        comp.create_storage("/__attach_version1.0_#00000000")
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000000/__substg1.0_3707001F")
            .unwrap()
            .write_all(&utf16le_bytes("invoice-2026.csv"))
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000000/__substg1.0_37010102")
            .unwrap()
            .write_all(b"id,email\n1,carol@example.com\n")
            .unwrap();

        // Storage #00000003 with no filename and 0-byte payload
        comp.create_storage("/__attach_version1.0_#00000003")
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000003/__substg1.0_37010102")
            .unwrap()
            .write_all(b"")
            .unwrap();

        let msg_bytes = comp.into_inner().into_inner();

        let mut reader = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
        let mut rec = FullRecordingSink::default();
        let mut sink = ExtractorSink::new(&mut rec);
        let emitted = extract_msg(&mut reader, u64::MAX, &mut sink).expect("extract_msg");
        assert!(emitted);

        assert_eq!(
            rec.records,
            vec![
                (
                    String::from("Subject"),
                    String::from("Project café summary"),
                    Some((0, "Project café summary".len() as u64)),
                ),
                (
                    String::from("Sender"),
                    String::from("René Sender <rene@example.com>"),
                    Some((0, "René Sender <rene@example.com>".len() as u64)),
                ),
                (
                    String::from("Recipients"),
                    String::from("to@example.com; cc@example.com; bcc@example.com"),
                    Some((0, 47)),
                ),
            ]
        );

        let kids = rec.children.lock().unwrap().clone();
        assert_eq!(kids.len(), 5);
        assert_eq!(kids[0].entry_path, "part-001.txt");
        assert_eq!(kids[0].mime_hint.as_deref(), Some("text/plain"));
        assert_eq!(kids[0].data, plain_body.as_bytes());

        assert_eq!(kids[1].entry_path, "part-002.html");
        assert_eq!(kids[1].mime_hint.as_deref(), Some("text/html"));
        assert_eq!(kids[1].data, html_body);

        assert_eq!(kids[2].entry_path, "att-001-invoice-2026.csv");
        assert_eq!(kids[2].mime_hint, None);
        assert_eq!(kids[2].data, b"id,email\n1,carol@example.com\n");

        // Notice att-002 was skipped because #00000001 had no 37010102, so #00000002 is att-003!
        assert_eq!(kids[3].entry_path, "att-003-odd_name_.bin");
        assert_eq!(kids[3].known_len, Some(large_att.len() as u64));
        assert_eq!(kids[3].data, large_att);

        assert_eq!(kids[4].entry_path, "att-004-attachment.bin");
        assert_eq!(kids[4].known_len, Some(0));
        assert_eq!(kids[4].data, b"");

        // Progress parity: initial 0/5 + 5 completed parts
        assert_eq!(rec.progress.len(), 6);
        assert_eq!(
            rec.progress[0],
            (0, Some(String::from("parts")), 0, Some(5))
        );
        assert_eq!(
            rec.progress[4],
            (
                large_att.len() as u64,
                Some(String::from("parts")),
                4,
                Some(5)
            )
        );

        // Header reveal parity (case-insensitive column match, preserving caller column_name)
        let mut r_hdr = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
        let subj_rev = resolve_msg_header(&mut r_hdr, u64::MAX, "subject")
            .unwrap()
            .unwrap();
        assert_eq!(subj_rev.text, "Project café summary");
        assert_eq!(subj_rev.column_name.as_deref(), Some("subject"));
        let sender_rev = resolve_msg_header(&mut r_hdr, u64::MAX, "Sender")
            .unwrap()
            .unwrap();
        assert_eq!(sender_rev.text, "René Sender <rene@example.com>");
        let rcpt_rev = resolve_msg_header(&mut r_hdr, u64::MAX, "Recipients")
            .unwrap()
            .unwrap();
        assert_eq!(
            rcpt_rev.text,
            "to@example.com; cc@example.com; bcc@example.com"
        );
        assert!(
            resolve_msg_header(&mut r_hdr, u64::MAX, "NonExistent")
                .unwrap()
                .is_none()
        );

        // Child reveal parity for every emitted child + negative lookups
        for expected in &kids {
            let mut r_child = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
            let out = Arc::new(Mutex::new(Vec::new()));
            resolve_msg_child_entry(
                &mut r_child,
                u64::MAX,
                &expected.entry_path,
                new_capture_child(Arc::clone(&out)),
            )
            .expect("resolve child");
            assert_eq!(*out.lock().unwrap(), expected.data);
        }

        for missing in [
            "att-002-skipped.msg",
            "att-001-wrong.csv",
            "att-1-invoice-2026.csv",
            "att-000-invoice-2026.csv",
            "att-1025-invoice-2026.csv",
            "part-003.txt",
        ] {
            let mut r_miss = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
            let out = Arc::new(Mutex::new(Vec::new()));
            let err =
                resolve_msg_child_entry(&mut r_miss, u64::MAX, missing, new_capture_child(out))
                    .expect_err("missing child must fail");
            assert_eq!(err.kind(), Some(SdkErrorKind::InvalidArgument));
        }

        // Cumulative AntiBombLimits::max_expanded_bytes enforcement
        let mut r_bomb = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
        let mut bomb_rec = FullRecordingSink::default();
        let mut bomb_sink = ExtractorSink::new(&mut bomb_rec);
        let bomb_err = extract_msg(&mut r_bomb, (large_att.len() / 2) as u64, &mut bomb_sink)
            .expect_err("must reject when cumulative bytes exceed max_expanded_bytes");
        assert_eq!(bomb_err.kind(), Some(SdkErrorKind::ResourceLimit));
    }

    #[test]
    fn resolve_msg_header_and_child_entry_do_not_read_unrelated_streams() {
        let cursor = Cursor::new(Vec::new());
        let mut comp = CompoundFile::create(cursor).expect("create cfb");

        comp.create_stream("/__substg1.0_0037001F")
            .unwrap()
            .write_all(&utf16le_bytes("Targeted Subject"))
            .unwrap();
        comp.create_stream("/__substg1.0_1000001F")
            .unwrap()
            .write_all(&utf16le_bytes("Small plain body"))
            .unwrap();

        // Attachment 1: small (24 bytes)
        comp.create_storage("/__attach_version1.0_#00000000")
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000000/__substg1.0_3707001F")
            .unwrap()
            .write_all(&utf16le_bytes("target.txt"))
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000000/__substg1.0_37010102")
            .unwrap()
            .write_all(b"target-attachment-secret")
            .unwrap();

        // Attachment 2: 8 KiB (> 256-byte limit passed below!)
        comp.create_storage("/__attach_version1.0_#00000001")
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000001/__substg1.0_3707001F")
            .unwrap()
            .write_all(&utf16le_bytes("unrelated_huge.bin"))
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000001/__substg1.0_37010102")
            .unwrap()
            .write_all(&vec![0xAB; 8 * 1024])
            .unwrap();

        let msg_bytes = comp.into_inner().into_inner();

        // 1. Targeted header resolution must not read body or unrelated 8 KiB attachment
        let mut r1 = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
        let hdr = resolve_msg_header(&mut r1, 256, "Subject")
            .expect("resolve_msg_header must not read unrelated attachments")
            .expect("Subject present");
        assert_eq!(hdr.text, "Targeted Subject");

        // 2. Targeted plain-body resolution must not read unrelated 8 KiB attachment
        let mut r2 = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
        let body_out = Arc::new(Mutex::new(Vec::new()));
        resolve_msg_child_entry(
            &mut r2,
            256,
            "part-001.txt",
            new_capture_child(Arc::clone(&body_out)),
        )
        .expect("resolve_msg_child_entry(part-001.txt) must not read unrelated attachments");
        assert_eq!(*body_out.lock().unwrap(), b"Small plain body");

        // 3. Targeted att-001 resolution must not read unrelated att-002
        let mut r3 = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
        let att_out = Arc::new(Mutex::new(Vec::new()));
        resolve_msg_child_entry(
            &mut r3,
            256,
            "att-001-target.txt",
            new_capture_child(Arc::clone(&att_out)),
        )
        .expect("resolve_msg_child_entry(att-001) must not read unrelated att-002");
        assert_eq!(*att_out.lock().unwrap(), b"target-attachment-secret");

        // 4. Requesting the oversized att-002 itself still enforces max_expanded_bytes
        let mut r4 = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
        let huge_out = Arc::new(Mutex::new(Vec::new()));
        let err = resolve_msg_child_entry(
            &mut r4,
            256,
            "att-002-unrelated_huge.bin",
            new_capture_child(huge_out),
        )
        .expect_err("oversized target attachment must hit resource limit");
        assert_eq!(err.kind(), Some(SdkErrorKind::ResourceLimit));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn extract_msg_cooperatively_cancels_mid_attachments() {
        struct CancelSink {
            cancelled: Arc<AtomicBool>,
            fail_mid_second_stream: bool,
            opened_count: usize,
            att2_chunks: Arc<AtomicUsize>,
            finished: Arc<Mutex<Vec<String>>>,
            aborted: Arc<Mutex<Vec<String>>>,
        }

        struct CancelChild {
            name: String,
            is_second: bool,
            fail_mid_second_stream: bool,
            cancelled: Arc<AtomicBool>,
            att2_chunks: Arc<AtomicUsize>,
            finished: Arc<Mutex<Vec<String>>>,
            aborted: Arc<Mutex<Vec<String>>>,
        }

        impl ChildStreamOps for CancelChild {
            fn write(&mut self, _data: &[u8]) -> SdkResult<()> {
                if self.is_second {
                    let prev = self.att2_chunks.fetch_add(1, Ordering::SeqCst);
                    if prev == 0 {
                        self.cancelled.store(true, Ordering::SeqCst);
                        if self.fail_mid_second_stream {
                            return Err(ads_plugin_sdk::SdkError::new(
                                ads_plugin_sdk::ADS_ERR_CANCELLED,
                                "child stream cancelled mid-attachment",
                            ));
                        }
                    }
                }
                Ok(())
            }
            fn finish(&mut self) -> SdkResult<()> {
                self.finished
                    .lock()
                    .unwrap()
                    .push(std::mem::take(&mut self.name));
                Ok(())
            }
            fn abort(&mut self) {
                self.aborted
                    .lock()
                    .unwrap()
                    .push(std::mem::take(&mut self.name));
            }
        }

        impl ExtractorSinkOps for CancelSink {
            fn emit_chunk(&mut self, _: &str, _: Option<u64>, _: Option<&str>) -> SdkResult<()> {
                Ok(())
            }
            fn emit_chunk_v2(
                &mut self,
                _: &str,
                _: Option<u64>,
                _: Option<&str>,
                _: Option<&OffsetMap>,
            ) -> SdkResult<()> {
                Ok(())
            }
            fn push_locator(&mut self, _: LocatorSegment<'_>) -> SdkResult<()> {
                Ok(())
            }
            fn push_locator_v2(&mut self, _: LocatorSegment<'_>) -> SdkResult<()> {
                Ok(())
            }
            fn pop_locator(&mut self) {}
            fn open_child_stream<'b>(
                &'b mut self,
                entry_path: &str,
                known_len: Option<u64>,
                locator: Option<LocatorSegment<'_>>,
            ) -> SdkResult<ChildStream<'b>> {
                self.open_child_stream_v2(entry_path, known_len, locator, None)
            }
            fn open_child_stream_v2<'b>(
                &'b mut self,
                entry_path: &str,
                _: Option<u64>,
                _: Option<LocatorSegment<'_>>,
                _: Option<&str>,
            ) -> SdkResult<ChildStream<'b>> {
                self.opened_count += 1;
                Ok(ChildStream::new(Box::new(CancelChild {
                    name: entry_path.to_owned(),
                    is_second: self.opened_count == 2,
                    fail_mid_second_stream: self.fail_mid_second_stream,
                    cancelled: Arc::clone(&self.cancelled),
                    att2_chunks: Arc::clone(&self.att2_chunks),
                    finished: Arc::clone(&self.finished),
                    aborted: Arc::clone(&self.aborted),
                })))
            }
            fn emit_record_batch(&mut self, _: &[RecordField<'_>]) -> SdkResult<()> {
                Ok(())
            }
            fn emit_record_batch_v2(&mut self, _: &[RecordFieldV2<'_>]) -> SdkResult<()> {
                Ok(())
            }
            fn emit_progress(
                &mut self,
                _: u64,
                _: Option<&str>,
                _: u64,
                _: Option<u64>,
            ) -> SdkResult<()> {
                Ok(())
            }
            fn skip(&mut self, _: u32) -> SdkResult<()> {
                Ok(())
            }
            fn escalate(&mut self, _: u32, _: &str) -> SdkResult<()> {
                Ok(())
            }
            fn is_cancelled(&self) -> bool {
                self.cancelled.load(Ordering::SeqCst)
            }
        }

        let cursor = Cursor::new(Vec::new());
        let mut comp = CompoundFile::create(cursor).expect("create cfb");
        let payload = vec![0x5A; STREAM_CHUNK_SIZE * 3]; // 192 KiB = 3 chunks per attachment
        for idx in 0..4 {
            let dir = format!("/__attach_version1.0_#{idx:08X}");
            comp.create_storage(&dir).unwrap();
            comp.create_stream(format!("{dir}/__substg1.0_3707001F"))
                .unwrap()
                .write_all(&utf16le_bytes(&format!("item_{idx}.bin")))
                .unwrap();
            comp.create_stream(format!("{dir}/__substg1.0_37010102"))
                .unwrap()
                .write_all(&payload)
                .unwrap();
        }
        let msg_bytes = comp.into_inner().into_inner();

        // Case 1: Mid-stream ChildStream::write cancellation stops after chunk 1 of att-002
        // and aborts att-002 via RAII Drop without opening att-003 or att-004.
        {
            let cancelled = Arc::new(AtomicBool::new(false));
            let att2_chunks = Arc::new(AtomicUsize::new(0));
            let finished = Arc::new(Mutex::new(Vec::new()));
            let aborted = Arc::new(Mutex::new(Vec::new()));
            let mut cancel_sink = CancelSink {
                cancelled,
                fail_mid_second_stream: true,
                opened_count: 0,
                att2_chunks: Arc::clone(&att2_chunks),
                finished: Arc::clone(&finished),
                aborted: Arc::clone(&aborted),
            };

            let mut reader = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
            let mut sink = ExtractorSink::new(&mut cancel_sink);
            let err = extract_msg(&mut reader, u64::MAX, &mut sink).expect_err("must cancel");
            assert_eq!(err.kind(), Some(SdkErrorKind::Cancelled));
            assert_eq!(cancel_sink.opened_count, 2);
            assert_eq!(att2_chunks.load(Ordering::SeqCst), 1);
            assert_eq!(*finished.lock().unwrap(), vec!["att-001-item_0.bin"]);
            assert_eq!(*aborted.lock().unwrap(), vec!["att-002-item_1.bin"]);
        }

        // Case 2: Cooperative sink.is_cancelled() between items stops cleanly after att-002
        // finishes without opening or reading att-003 or att-004.
        {
            let cancelled = Arc::new(AtomicBool::new(false));
            let att2_chunks = Arc::new(AtomicUsize::new(0));
            let finished = Arc::new(Mutex::new(Vec::new()));
            let aborted = Arc::new(Mutex::new(Vec::new()));
            let mut cancel_sink = CancelSink {
                cancelled,
                fail_mid_second_stream: false,
                opened_count: 0,
                att2_chunks: Arc::clone(&att2_chunks),
                finished: Arc::clone(&finished),
                aborted: Arc::clone(&aborted),
            };

            let mut reader = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
            let mut sink = ExtractorSink::new(&mut cancel_sink);
            let err = extract_msg(&mut reader, u64::MAX, &mut sink).expect_err("must cancel");
            assert!(err.to_string().contains("cancelled"));
            assert_eq!(cancel_sink.opened_count, 2);
            assert_eq!(att2_chunks.load(Ordering::SeqCst), 3);
            assert_eq!(
                *finished.lock().unwrap(),
                vec!["att-001-item_0.bin", "att-002-item_1.bin"]
            );
            assert_eq!(*aborted.lock().unwrap(), Vec::<String>::new());
        }
    }

    fn read_proc_status_kib(field: &str) -> u64 {
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return 0;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix(field) {
                let num_str = rest.trim().trim_end_matches("kB").trim();
                if let Ok(val) = num_str.parse::<u64>() {
                    return val;
                }
            }
        }
        0
    }

    fn build_bench_msg(num_attachments: usize, attachment_bytes: usize) -> Vec<u8> {
        let cursor = Cursor::new(Vec::with_capacity(
            num_attachments * attachment_bytes + 512 * 1024,
        ));
        let mut comp = CompoundFile::create(cursor).expect("create cfb");
        comp.create_stream("/__substg1.0_0037001F")
            .unwrap()
            .write_all(&utf16le_bytes(
                "Quarterly board bundle for executive.review@corp.example.com",
            ))
            .unwrap();
        comp.create_stream("/__substg1.0_0C1A001F")
            .unwrap()
            .write_all(&utf16le_bytes("Corporate Finance"))
            .unwrap();
        comp.create_stream("/__substg1.0_0C1F001F")
            .unwrap()
            .write_all(&utf16le_bytes("finance@corp.example.com"))
            .unwrap();
        comp.create_stream("/__substg1.0_0E04001F")
            .unwrap()
            .write_all(&utf16le_bytes(
                "audit@corp.example.com; legal@corp.example.com",
            ))
            .unwrap();

        let plain = "Summary line with alice@corp.example.com.\n".repeat(96);
        comp.create_stream("/__substg1.0_1000001F")
            .unwrap()
            .write_all(&utf16le_bytes(&plain))
            .unwrap();
        let html = "<p>HTML report bob@corp.example.com</p>\n".repeat(384);
        comp.create_stream("/__substg1.0_10130102")
            .unwrap()
            .write_all(html.as_bytes())
            .unwrap();

        let mut payload = vec![0u8; attachment_bytes];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = u8::try_from((i * 31 + 17) % 251).unwrap();
        }

        for idx in 0..num_attachments {
            let dir = format!("/__attach_version1.0_#{idx:08X}");
            comp.create_storage(&dir).unwrap();
            comp.create_stream(format!("{dir}/__substg1.0_3707001F"))
                .unwrap()
                .write_all(&utf16le_bytes(&format!("payload_{idx:03}.bin")))
                .unwrap();
            payload[0] = u8::try_from(idx % 251).unwrap();
            comp.create_stream(format!("{dir}/__substg1.0_37010102"))
                .unwrap()
                .write_all(&payload)
                .unwrap();
        }
        comp.into_inner().into_inner()
    }

    #[test]
    #[ignore = "release perf & memory benchmark: cargo test --release -p ads-extractor-legacy-office bench_msg_64_attachments_32mib -- --ignored --exact --nocapture"]
    #[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
    fn bench_msg_64_attachments_32mib() {
        const ATTACHMENTS: usize = 64;
        const ATT_SIZE: usize = 512 * 1024; // 512 KiB * 64 = 32 MiB

        struct DiscardChild(u64);
        impl ChildStreamOps for DiscardChild {
            fn write(&mut self, data: &[u8]) -> SdkResult<()> {
                self.0 += std::hint::black_box(data).len() as u64;
                Ok(())
            }
            fn finish(&mut self) -> SdkResult<()> {
                assert_eq!(self.0, ATT_SIZE as u64);
                Ok(())
            }
            fn abort(&mut self) {}
        }

        struct StreamingBenchSink {
            children_finished: usize,
            streamed_bytes: u64,
            peak_rss_kib: Arc<Mutex<u64>>,
        }

        // Light O(1) sink that touches streamed bytes without buffering a second copy in the test.
        struct CountingChild<'a> {
            bytes: &'a mut u64,
            children: &'a mut usize,
        }

        impl ChildStreamOps for CountingChild<'_> {
            fn write(&mut self, data: &[u8]) -> SdkResult<()> {
                let data = std::hint::black_box(data);
                *self.bytes += data.len() as u64;
                Ok(())
            }
            fn finish(&mut self) -> SdkResult<()> {
                *self.children += 1;
                Ok(())
            }
            fn abort(&mut self) {}
        }

        impl ExtractorSinkOps for StreamingBenchSink {
            fn emit_chunk(&mut self, _: &str, _: Option<u64>, _: Option<&str>) -> SdkResult<()> {
                Ok(())
            }
            fn emit_chunk_v2(
                &mut self,
                _: &str,
                _: Option<u64>,
                _: Option<&str>,
                _: Option<&OffsetMap>,
            ) -> SdkResult<()> {
                Ok(())
            }
            fn push_locator(&mut self, _: LocatorSegment<'_>) -> SdkResult<()> {
                Ok(())
            }
            fn push_locator_v2(&mut self, _: LocatorSegment<'_>) -> SdkResult<()> {
                Ok(())
            }
            fn pop_locator(&mut self) {}
            fn open_child_stream<'b>(
                &'b mut self,
                entry_path: &str,
                known_len: Option<u64>,
                locator: Option<LocatorSegment<'_>>,
            ) -> SdkResult<ChildStream<'b>> {
                self.open_child_stream_v2(entry_path, known_len, locator, None)
            }
            fn open_child_stream_v2<'b>(
                &'b mut self,
                _: &str,
                _: Option<u64>,
                _: Option<LocatorSegment<'_>>,
                _: Option<&str>,
            ) -> SdkResult<ChildStream<'b>> {
                let rss = read_proc_status_kib("VmRSS:");
                let mut guard = self.peak_rss_kib.lock().unwrap();
                if rss > *guard {
                    *guard = rss;
                }
                drop(guard);
                Ok(ChildStream::new(Box::new(CountingChild {
                    bytes: &mut self.streamed_bytes,
                    children: &mut self.children_finished,
                })))
            }
            fn emit_record_batch(&mut self, _: &[RecordField<'_>]) -> SdkResult<()> {
                Ok(())
            }
            fn emit_record_batch_v2(&mut self, fields: &[RecordFieldV2<'_>]) -> SdkResult<()> {
                std::hint::black_box(fields);
                Ok(())
            }
            fn emit_progress(
                &mut self,
                _: u64,
                _: Option<&str>,
                _: u64,
                _: Option<u64>,
            ) -> SdkResult<()> {
                Ok(())
            }
            fn skip(&mut self, _: u32) -> SdkResult<()> {
                Ok(())
            }
            fn escalate(&mut self, _: u32, _: &str) -> SdkResult<()> {
                Ok(())
            }
            fn is_cancelled(&self) -> bool {
                false
            }
        }

        let msg_bytes = build_bench_msg(ATTACHMENTS, ATT_SIZE);
        let rss_before_kib = read_proc_status_kib("VmRSS:");
        let hwm_before_kib = read_proc_status_kib("VmHWM:");

        let mut extract_samples_ms = Vec::with_capacity(5);
        let mut first_run_peak_rss_delta_kib = 0u64;
        for run in 0..6 {
            let peak_rss_kib = Arc::new(Mutex::new(rss_before_kib));
            let mut bench_sink = StreamingBenchSink {
                children_finished: 0,
                streamed_bytes: 0,
                peak_rss_kib: Arc::clone(&peak_rss_kib),
            };
            let mut comp = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
            let mut sink = ExtractorSink::new(&mut bench_sink);
            let t0 = Instant::now();
            let emitted = extract_msg(&mut comp, u64::MAX, &mut sink).expect("extract_msg");
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;
            assert!(emitted);
            assert_eq!(bench_sink.children_finished, ATTACHMENTS + 2);
            assert!(bench_sink.streamed_bytes >= (ATTACHMENTS * ATT_SIZE) as u64);
            if run == 0 {
                first_run_peak_rss_delta_kib =
                    peak_rss_kib.lock().unwrap().saturating_sub(rss_before_kib);
            } else {
                extract_samples_ms.push(elapsed_ms);
            }
        }
        let hwm_after_extract_kib = read_proc_status_kib("VmHWM:");
        extract_samples_ms.sort_by(f64::total_cmp);
        let extract_median_ms = extract_samples_ms[extract_samples_ms.len() / 2];

        // Benchmark resolve_msg_header (pure on opened CompoundFile + full with CompoundFile::open)
        let mut hdr_pure_us = Vec::with_capacity(100);
        {
            let mut comp = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
            for run in 0..105 {
                let t0 = Instant::now();
                let hdr = resolve_msg_header(&mut comp, u64::MAX, "Subject")
                    .unwrap()
                    .unwrap();
                let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
                assert!(hdr.text.contains("Quarterly board bundle"));
                if run >= 5 {
                    hdr_pure_us.push(elapsed_us);
                }
            }
        }
        hdr_pure_us.sort_by(f64::total_cmp);
        let hdr_pure_median_us = hdr_pure_us[hdr_pure_us.len() / 2];

        let mut hdr_samples_us = Vec::with_capacity(50);
        for run in 0..55 {
            let mut comp = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
            let t0 = Instant::now();
            let hdr = resolve_msg_header(&mut comp, u64::MAX, "Subject")
                .unwrap()
                .unwrap();
            let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
            assert!(hdr.text.contains("Quarterly board bundle"));
            if run >= 5 {
                hdr_samples_us.push(elapsed_us);
            }
        }
        hdr_samples_us.sort_by(f64::total_cmp);
        let hdr_open_plus_median_us = hdr_samples_us[hdr_samples_us.len() / 2];

        // Benchmark single-attachment resolve_msg_child_entry (last attachment #64)
        let mut child_pure_us = Vec::with_capacity(50);
        {
            let mut comp = CompoundFile::open(Cursor::new(msg_bytes.as_slice())).unwrap();
            for run in 0..55 {
                let t0 = Instant::now();
                resolve_msg_child_entry(
                    &mut comp,
                    u64::MAX,
                    "att-064-payload_063.bin",
                    ChildStream::new(Box::new(DiscardChild(0))),
                )
                .unwrap();
                let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
                if run >= 5 {
                    child_pure_us.push(elapsed_us);
                }
            }
        }
        child_pure_us.sort_by(f64::total_cmp);
        let child_pure_median_us = child_pure_us[child_pure_us.len() / 2];

        println!(
            "[bench] ads-extractor-legacy-office (msg 64x512KiB = 32MiB): \
             extract_median_ms={extract_median_ms:.2}, \
             peak_rss_delta_kib={first_run_peak_rss_delta_kib}, \
             vm_hwm_before_kib={hwm_before_kib}, \
             vm_hwm_after_kib={hwm_after_extract_kib}, \
             resolve_header_pure_us={hdr_pure_median_us:.1}, \
             resolve_header_after_open_us={hdr_open_plus_median_us:.1}, \
             resolve_single_att_pure_us={child_pure_median_us:.1}"
        );
    }
}
