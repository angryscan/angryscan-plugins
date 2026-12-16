use std::collections::{BTreeMap, VecDeque};

use serde::Deserialize;

/// Magic header for the reference `adswasm_example` container format.
pub const MAGIC_PREFIX: &[u8] = b"ADSEX1\n";

/// Canonical format name advertised by this reference extractor.
pub const FORMAT_NAME: &str = "adswasm_example";

/// Default maximum bytes emitted per chunk.
pub const DEFAULT_MAX_CHUNK_BYTES: usize = 65_536;

/// Minimum allowed `max_chunk_bytes` matching `config.schema.json`.
pub const MIN_CHUNK_BYTES: usize = 64;

/// Maximum allowed `max_chunk_bytes` matching `config.schema.json`.
pub const MAX_CHUNK_BYTES: usize = 1_048_576;

/// Error code for invalid configuration or arguments.
pub const ERR_INVALID_ARGUMENT: u32 = 1;

/// Error code for invalid or unreadable input.
pub const ERR_INVALID_INPUT: u32 = 2;

/// Error code for unknown stream handle.
pub const ERR_INVALID_HANDLE: u32 = 3;

/// Runtime configuration parsed from `lifecycle.configure`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExampleConfig {
    /// Upper bound on bytes emitted per text or child stream chunk.
    pub max_chunk_bytes: usize,
    /// Whether embedded child entries are emitted as streaming child events.
    pub emit_child_stream: bool,
}

impl Default for ExampleConfig {
    fn default() -> Self {
        Self {
            max_chunk_bytes: DEFAULT_MAX_CHUNK_BYTES,
            emit_child_stream: true,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    max_chunk_bytes: Option<usize>,
    #[serde(default)]
    emit_child_stream: Option<bool>,
}

/// A nested child payload parsed from a `CHILD:<path>:<payload>` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildEntry {
    /// Sanitized archive entry path.
    pub entry_path: String,
    /// Raw UTF-8 bytes of the child payload.
    pub data: Vec<u8>,
}

/// Parsed representation of an `ADSEX1` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDocument {
    /// Concatenated extracted logical UTF-8 text body.
    pub text: String,
    /// Nested child entries in document order.
    pub children: Vec<ChildEntry>,
}

/// Core streaming event mapped 1:1 onto WIT `ads:plugin@1.2.0` `extractor-event`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreEvent {
    /// UTF-8 text chunk with identity offset map base.
    Chunk { data: Vec<u8>, base_offset: u64 },
    /// Opens a nested child stream.
    ChildOpen {
        child_id: u64,
        entry_path: String,
        known_len: u64,
    },
    /// Delivers a data chunk for an open child stream.
    ChildChunk { child_id: u64, data: Vec<u8> },
    /// Closes an open child stream.
    ChildFinish { child_id: u64 },
    /// Terminal completion event.
    Completed {
        estimated: bool,
        encoding: Option<String>,
        detected_format: Option<String>,
    },
}

/// Resolved leaf text for `resolve-locator-text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreResolvedText {
    /// Resolved UTF-8 text slice.
    pub text: String,
    /// Canonical format name.
    pub format: Option<String>,
}

/// Supported locator kinds for `resolve-locator-text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreLocator {
    /// Byte range `[start, end)` within the extracted UTF-8 text.
    FileByteRange { start: u64, end: u64 },
    /// 1-based page number (`1` returns the full extracted text).
    DocumentPage(u32),
    /// Any other locator segment.
    Other,
}

#[derive(Debug)]
enum StreamState {
    Events {
        queue: VecDeque<CoreEvent>,
        flat_text: Vec<u8>,
        flat_pos: usize,
    },
    ArchiveEntry {
        data: Vec<u8>,
        pos: usize,
    },
}

/// Stateful host-independent implementation of the reference `ads:plugin@1.2.0` extractor.
#[derive(Debug, Default)]
pub struct EngineState {
    config: ExampleConfig,
    next_handle: u64,
    streams: BTreeMap<u64, StreamState>,
}

impl EngineState {
    /// Creates a new engine with default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: ExampleConfig::default(),
            next_handle: 1,
            streams: BTreeMap::new(),
        }
    }

    /// Parses and applies JSON configuration matching `config.schema.json`.
    pub fn configure(&mut self, config_json: &str) -> Result<(), (u32, String)> {
        let trimmed = config_json.trim();
        if trimmed.is_empty() {
            self.config = ExampleConfig::default();
            return Ok(());
        }
        let raw: RawConfig = serde_json::from_str(trimmed)
            .map_err(|err| (ERR_INVALID_ARGUMENT, format!("invalid config JSON: {err}")))?;

        let max_chunk_bytes = raw.max_chunk_bytes.unwrap_or(DEFAULT_MAX_CHUNK_BYTES);
        if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&max_chunk_bytes) {
            return Err((
                ERR_INVALID_ARGUMENT,
                format!(
                    "max_chunk_bytes {max_chunk_bytes} out of range [{MIN_CHUNK_BYTES}, {MAX_CHUNK_BYTES}]"
                ),
            ));
        }

        self.config = ExampleConfig {
            max_chunk_bytes,
            emit_child_stream: raw.emit_child_stream.unwrap_or(true),
        };
        Ok(())
    }

    /// Returns the active configuration.
    #[must_use]
    pub const fn config(&self) -> &ExampleConfig {
        &self.config
    }

    /// Probes whether the input matches the reference `adswasm_example` format.
    #[must_use]
    pub fn probe(head: &[u8], extension: Option<&str>, mime_hint: Option<&str>) -> (bool, u8) {
        if head.starts_with(MAGIC_PREFIX) {
            return (true, 100);
        }
        if extension.is_some_and(|ext| ext.eq_ignore_ascii_case("adsex"))
            || mime_hint
                .is_some_and(|mime| mime.eq_ignore_ascii_case("application/x-ads-wasm-example"))
        {
            return (true, 50);
        }
        (false, 0)
    }

    /// Opens an extraction stream over `raw` source bytes and returns a stream handle.
    pub fn open_stream(&mut self, raw: &[u8]) -> Result<u64, (u32, String)> {
        let parsed = parse_document(raw)?;
        let mut queue = VecDeque::new();

        if !parsed.text.is_empty() {
            queue.push_back(CoreEvent::Chunk {
                data: parsed.text.as_bytes().to_vec(),
                base_offset: 0,
            });
        }

        if self.config.emit_child_stream {
            for (idx, child) in parsed.children.into_iter().enumerate() {
                let child_id = u64::try_from(idx + 1).unwrap_or(u64::MAX);
                let known_len = u64::try_from(child.data.len()).unwrap_or(u64::MAX);
                queue.push_back(CoreEvent::ChildOpen {
                    child_id,
                    entry_path: child.entry_path,
                    known_len,
                });
                if !child.data.is_empty() {
                    queue.push_back(CoreEvent::ChildChunk {
                        child_id,
                        data: child.data,
                    });
                }
                queue.push_back(CoreEvent::ChildFinish { child_id });
            }
        }

        queue.push_back(CoreEvent::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from(FORMAT_NAME)),
        });

        let handle = self.alloc_handle();
        self.streams.insert(
            handle,
            StreamState::Events {
                queue,
                flat_text: parsed.text.into_bytes(),
                flat_pos: 0,
            },
        );
        Ok(handle)
    }

    /// Opens a pull-stream handle for a single child archive entry (`resolve-archive-entry`).
    pub fn open_archive_entry(
        &mut self,
        raw: &[u8],
        entry_path: &str,
    ) -> Result<Option<u64>, (u32, String)> {
        let parsed = parse_document(raw)?;
        let Some(child) = parsed
            .children
            .into_iter()
            .find(|entry| entry.entry_path == entry_path)
        else {
            return Ok(None);
        };
        let handle = self.alloc_handle();
        self.streams.insert(
            handle,
            StreamState::ArchiveEntry {
                data: child.data,
                pos: 0,
            },
        );
        Ok(Some(handle))
    }

    /// Reads the next raw chunk up to `max_bytes` from either a normal stream or an archive entry.
    pub fn next_chunk(
        &mut self,
        handle: u64,
        max_bytes: u32,
    ) -> Result<Option<Vec<u8>>, (u32, String)> {
        let limit = self.effective_limit(max_bytes);
        let state = self.streams.get_mut(&handle).ok_or_else(|| {
            (
                ERR_INVALID_HANDLE,
                format!("unknown stream handle {handle}"),
            )
        })?;

        let (data, pos) = match state {
            StreamState::Events {
                flat_text,
                flat_pos,
                ..
            } => (flat_text.as_slice(), flat_pos),
            StreamState::ArchiveEntry { data, pos } => (data.as_slice(), pos),
        };

        if *pos >= data.len() {
            return Ok(None);
        }
        let end = (*pos).saturating_add(limit).min(data.len());
        let chunk = data[*pos..end].to_vec();
        *pos = end;
        Ok(Some(chunk))
    }

    /// Pops the next structured extraction event, splitting chunk payloads at `max_bytes`.
    pub fn next_event(
        &mut self,
        handle: u64,
        max_bytes: u32,
    ) -> Result<Option<CoreEvent>, (u32, String)> {
        let limit = self.effective_limit(max_bytes);
        let state = self.streams.get_mut(&handle).ok_or_else(|| {
            (
                ERR_INVALID_HANDLE,
                format!("unknown stream handle {handle}"),
            )
        })?;

        let StreamState::Events { queue, .. } = state else {
            return Err((
                ERR_INVALID_HANDLE,
                format!("stream handle {handle} is an archive-entry pull stream"),
            ));
        };

        let Some(event) = queue.pop_front() else {
            return Ok(None);
        };

        match event {
            CoreEvent::Chunk {
                mut data,
                base_offset,
            } if data.len() > limit => {
                let split_at = utf8_split_index(&data, limit);
                if split_at < data.len() {
                    let rest = data.split_off(split_at);
                    let next_offset =
                        base_offset.saturating_add(u64::try_from(data.len()).unwrap_or(0));
                    queue.push_front(CoreEvent::Chunk {
                        data: rest,
                        base_offset: next_offset,
                    });
                }
                Ok(Some(CoreEvent::Chunk { data, base_offset }))
            }
            CoreEvent::ChildChunk { child_id, mut data } if data.len() > limit => {
                let rest = data.split_off(limit);
                queue.push_front(CoreEvent::ChildChunk {
                    child_id,
                    data: rest,
                });
                Ok(Some(CoreEvent::ChildChunk { child_id, data }))
            }
            other => Ok(Some(other)),
        }
    }

    /// Closes an open stream handle.
    pub fn close_stream(&mut self, handle: u64) {
        self.streams.remove(&handle);
    }

    /// Resolves leaf text for `segments` without access to keys or detector catalog.
    pub fn resolve_locator_text(
        raw: &[u8],
        segments: &[CoreLocator],
    ) -> Result<Option<CoreResolvedText>, (u32, String)> {
        let parsed = parse_document(raw)?;
        let Some(last) = segments.last() else {
            return Ok(Some(CoreResolvedText {
                text: parsed.text,
                format: Some(String::from(FORMAT_NAME)),
            }));
        };

        match *last {
            CoreLocator::DocumentPage(1) => Ok(Some(CoreResolvedText {
                text: parsed.text,
                format: Some(String::from(FORMAT_NAME)),
            })),
            CoreLocator::FileByteRange { start, end } => {
                let bytes = parsed.text.as_bytes();
                let (Ok(start_idx), Ok(end_idx)) = (usize::try_from(start), usize::try_from(end))
                else {
                    return Ok(None);
                };
                if start_idx > end_idx || end_idx > bytes.len() {
                    return Ok(None);
                }
                let slice = std::str::from_utf8(&bytes[start_idx..end_idx])
                    .map_err(|err| (ERR_INVALID_INPUT, format!("non-UTF-8 byte range: {err}")))?;
                Ok(Some(CoreResolvedText {
                    text: slice.to_owned(),
                    format: Some(String::from(FORMAT_NAME)),
                }))
            }
            CoreLocator::DocumentPage(_) | CoreLocator::Other => Ok(None),
        }
    }

    fn alloc_handle(&mut self) -> u64 {
        let handle = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        handle
    }

    fn effective_limit(&self, max_bytes: u32) -> usize {
        let requested = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        if requested == 0 {
            self.config.max_chunk_bytes
        } else {
            requested.min(self.config.max_chunk_bytes)
        }
    }
}

fn utf8_split_index(data: &[u8], limit: usize) -> usize {
    if data.len() <= limit {
        return data.len();
    }
    let mut idx = limit;
    while idx > 0 && (data[idx] & 0b1100_0000) == 0b1000_0000 {
        idx -= 1;
    }
    if idx == 0 {
        // `limit` is smaller than the first UTF-8 scalar value; emit the full first scalar.
        idx = 1;
        while idx < data.len() && (data[idx] & 0b1100_0000) == 0b1000_0000 {
            idx += 1;
        }
    }
    idx
}

/// Parses an `ADSEX1` (or plain UTF-8) payload into extracted text and nested child entries.
pub fn parse_document(raw: &[u8]) -> Result<ParsedDocument, (u32, String)> {
    let body = raw.strip_prefix(MAGIC_PREFIX).unwrap_or(raw);

    let body_str = std::str::from_utf8(body).map_err(|err| {
        (
            ERR_INVALID_INPUT,
            format!("input is not valid UTF-8: {err}"),
        )
    })?;

    let mut text_lines = Vec::new();
    let mut children = Vec::new();

    for line in body_str.lines() {
        if let Some(rest) = line.strip_prefix("TEXT:") {
            text_lines.push(rest);
        } else if let Some(rest) = line.strip_prefix("CHILD:") {
            if let Some((entry_path, payload)) = rest.split_once(':')
                && !entry_path.is_empty()
                && !entry_path.contains("..")
                && !entry_path.starts_with('/')
                && !entry_path.starts_with('\\')
            {
                children.push(ChildEntry {
                    entry_path: entry_path.to_owned(),
                    data: payload.as_bytes().to_vec(),
                });
            }
        } else {
            text_lines.push(line);
        }
    }

    Ok(ParsedDocument {
        text: text_lines.join("\n"),
        children,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_matches_magic_extension_and_mime() {
        assert_eq!(
            EngineState::probe(b"ADSEX1\nhello", None, None),
            (true, 100)
        );
        assert_eq!(
            EngineState::probe(b"plain", Some("adsex"), None),
            (true, 50)
        );
        assert_eq!(
            EngineState::probe(b"plain", None, Some("application/x-ads-wasm-example")),
            (true, 50)
        );
        assert_eq!(EngineState::probe(b"plain", Some("txt"), None), (false, 0));
    }

    #[test]
    fn configure_validates_bounds_and_unknown_fields() {
        let mut engine = EngineState::new();
        engine
            .configure(r#"{"max_chunk_bytes": 128, "emit_child_stream": false}"#)
            .expect("valid config should succeed");
        assert_eq!(engine.config().max_chunk_bytes, 128);
        assert!(!engine.config().emit_child_stream);

        assert!(engine.configure(r#"{"max_chunk_bytes": 16}"#).is_err());
        assert!(engine.configure(r#"{"unknown": true}"#).is_err());
    }

    #[test]
    fn streams_text_and_child_events_and_resolves_reveal() {
        let mut engine = EngineState::new();
        let doc = b"ADSEX1\nTEXT:hello world\nCHILD:nested/note.txt:secret payload\n";

        let handle = engine.open_stream(doc).expect("open_stream should succeed");
        let mut events = Vec::new();
        while let Some(ev) = engine.next_event(handle, 64).expect("next_event") {
            events.push(ev);
        }
        engine.close_stream(handle);

        assert_eq!(
            events,
            vec![
                CoreEvent::Chunk {
                    data: b"hello world".to_vec(),
                    base_offset: 0,
                },
                CoreEvent::ChildOpen {
                    child_id: 1,
                    entry_path: String::from("nested/note.txt"),
                    known_len: 14,
                },
                CoreEvent::ChildChunk {
                    child_id: 1,
                    data: b"secret payload".to_vec(),
                },
                CoreEvent::ChildFinish { child_id: 1 },
                CoreEvent::Completed {
                    estimated: false,
                    encoding: Some(String::from("utf-8")),
                    detected_format: Some(String::from("adswasm_example")),
                },
            ]
        );

        let resolved = EngineState::resolve_locator_text(
            doc,
            &[CoreLocator::FileByteRange { start: 6, end: 11 }],
        )
        .expect("resolve_locator_text")
        .expect("range should resolve");
        assert_eq!(resolved.text, "world");

        let child_handle = engine
            .open_archive_entry(doc, "nested/note.txt")
            .expect("resolve_archive_entry")
            .expect("entry should exist");
        let chunk = engine
            .next_chunk(child_handle, 64)
            .expect("next_chunk")
            .expect("child payload");
        assert_eq!(chunk, b"secret payload");
        assert_eq!(engine.next_chunk(child_handle, 64).expect("eof"), None);
        engine.close_stream(child_handle);
    }

    #[test]
    fn splits_multibyte_utf8_chunks_on_char_boundaries_and_preserves_offsets() {
        let mut engine = EngineState::new();
        let text = "Привет, мир! Тест 🚀";
        let doc = format!("ADSEX1\nTEXT:{text}\n");

        for limit in [1_u32, 3, 5, 7] {
            let handle = engine
                .open_stream(doc.as_bytes())
                .expect("open_stream should succeed");
            let mut reassembled = String::new();
            let mut expected_offset = 0_u64;
            while let Some(ev) = engine.next_event(handle, limit).expect("next_event") {
                if let CoreEvent::Chunk { data, base_offset } = ev {
                    let s =
                        std::str::from_utf8(&data).expect("every split chunk must be valid UTF-8");
                    assert_eq!(base_offset, expected_offset);
                    expected_offset += u64::try_from(data.len()).expect("len");
                    reassembled.push_str(s);
                }
            }
            engine.close_stream(handle);
            assert_eq!(reassembled, text);
        }

        // Verify logical offset consistency with resolve_locator_text.
        let start = u64::try_from("Привет, ".len()).expect("start");
        let end = start + u64::try_from("мир".len()).expect("len");
        let resolved = EngineState::resolve_locator_text(
            doc.as_bytes(),
            &[CoreLocator::FileByteRange { start, end }],
        )
        .expect("resolve_locator_text")
        .expect("range should resolve");
        assert_eq!(resolved.text, "мир");
    }

    #[test]
    fn resolve_locator_text_returns_none_for_out_of_range_u64_bounds() {
        let doc = b"ADSEX1\nTEXT:hello\n";
        assert_eq!(
            EngineState::resolve_locator_text(
                doc,
                &[CoreLocator::FileByteRange {
                    start: u64::MAX,
                    end: u64::MAX,
                }],
            )
            .expect("resolve_locator_text"),
            None
        );
        assert_eq!(
            EngineState::resolve_locator_text(
                doc,
                &[CoreLocator::FileByteRange {
                    start: 0,
                    end: u64::MAX,
                }],
            )
            .expect("resolve_locator_text"),
            None
        );
    }
}
