//! Pure-Rust OLE2 / CFBF legacy Office extractor plugin (`ADS_ABI_V1` v1.2).
//!
//! Dispatches inside OLE2 Compound Binary File containers (`D0 CF 11 E0 A1 B1 1A E1`) to:
//! - `.xls` (`Workbook` / `Book`) via `calamine::Xls` (`SpreadsheetCell` + `detected_format = "xls"`)
//! - `.msg` (`__substg1.0_*`) MAPI headers (`DbRecord`), body & attachments (`ChildStream`) (`detected_format = "msg"`)
//! - `.doc` (`WordDocument` + `0Table`/`1Table`) bounded Word97 FIB + `Clx`/`PlcPcd` (`DocumentPage` + `detected_format = "doc"`)
//! - `.ppt` (`PowerPoint Document`) bounded binary record walker (`DocumentPage` + `detected_format = "ppt"`)

mod doc;
mod msg;
mod ppt;
mod xls;

use std::io::Cursor;

use ads_plugin::native_abi::ADS_SKIP_REASON_ENCRYPTED;
use ads_plugin_sdk::{
    AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorCapabilities,
    ExtractorPlugin, ExtractorSink, ExtractorSource, ExtractorTierScore, HostContext,
    LocatorSegment, NativePlugin, OffsetMap, ProbeInfo, ProbeMatch, ReadPlan, ResolvedLocatorText,
    SdkError, SdkResult,
};
use cfb::CompoundFile;
use serde::Deserialize;

use crate::doc::{DocExtractResult, encrypted_skip_code, extract_doc_pages};
use crate::msg::{extract_msg, resolve_msg_child_entry, resolve_msg_header};
use crate::ppt::extract_ppt_slides;
use crate::xls::{extract_xls, resolve_xls_cell};

const OLE2_MAGIC: &[u8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
const DEFAULT_MAX_DOCUMENT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ALLOWED_DOCUMENT_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_MAX_NESTING_DEPTH: usize = 64;
const READ_CHUNK_SIZE: usize = 256 * 1024;
const TEXT_EMIT_CHUNK_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_field_names)]
struct LegacyOfficeConfig {
    max_document_bytes: u64,
    max_nesting_depth: usize,
}

impl Default for LegacyOfficeConfig {
    fn default() -> Self {
        Self {
            max_document_bytes: DEFAULT_MAX_DOCUMENT_BYTES,
            max_nesting_depth: DEFAULT_MAX_NESTING_DEPTH,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ole2Kind {
    EncryptedPackage,
    Xls,
    Doc,
    Ppt,
    Msg,
    Unknown,
}

/// Native `ADS_ABI_V1` v1.2 pure-Rust OLE2 legacy Office extractor plugin.
#[derive(Debug)]
pub struct LegacyOfficeExtractor {
    config: LegacyOfficeConfig,
}

impl NativePlugin for LegacyOfficeExtractor {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config: LegacyOfficeConfig = if cfg_json.is_empty() {
            LegacyOfficeConfig::default()
        } else {
            serde_json::from_slice(cfg_json).map_err(|err| {
                SdkError::invalid_argument(format!(
                    "invalid legacy-office plugin config JSON: {err}"
                ))
            })?
        };
        if !(1024..=MAX_ALLOWED_DOCUMENT_BYTES).contains(&config.max_document_bytes)
            || !(4..=256).contains(&config.max_nesting_depth)
        {
            return Err(SdkError::invalid_argument(
                "invalid legacy-office config bounds (max_document_bytes, max_nesting_depth)",
            ));
        }
        Ok(Self { config })
    }
}

impl ExtractorPlugin for LegacyOfficeExtractor {
    fn probe(&self, info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        if info.head.len() >= OLE2_MAGIC.len() && &info.head[..OLE2_MAGIC.len()] == OLE2_MAGIC {
            return Ok(ExtractorTierScore::supported(ProbeMatch::Magic, 95));
        }

        let ext_match = info.extension.is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "doc" | "xls" | "ppt" | "msg" | "ole2"
            )
        });
        let mime_match = info.mime_hint.is_some_and(|mime| {
            matches!(
                mime.to_ascii_lowercase().as_str(),
                "application/msword"
                    | "application/vnd.ms-excel"
                    | "application/vnd.ms-powerpoint"
                    | "application/vnd.ms-outlook"
                    | "application/x-ole-storage"
            )
        });
        if ext_match || mime_match {
            return Ok(ExtractorTierScore::supported(ProbeMatch::ExtensionOnly, 60));
        }

        Ok(ExtractorTierScore::unsupported())
    }

    fn capabilities(&self) -> Option<ExtractorCapabilities> {
        Some(ExtractorCapabilities {
            format_name: String::from("legacy_office"),
            supported_formats: vec![
                String::from("legacy_office"),
                String::from("doc"),
                String::from("xls"),
                String::from("ppt"),
                String::from("msg"),
                String::from("ole2"),
            ],
            is_container: true,
            supports_fast_scan: false,
            supports_structured_records: true,
            supports_random_access_striping: false,
            requires_random_access: true,
            supports_reveal_resolve: true,
        })
    }

    fn extract_stream(
        &self,
        host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<()> {
        let ctx = ExtractContext {
            file_name: None,
            extension: None,
            mime_hint: None,
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };
        let _ = self.extract_stream_v2(host, source, &ctx, sink)?;
        Ok(())
    }

    fn extract_stream_v2(
        &self,
        _host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<ExtractOutcome> {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }

        let max_bytes = effective_byte_limit(self.config.max_document_bytes, ctx);
        let max_expanded = if ctx.limits.max_expanded_bytes == 0 {
            u64::MAX
        } else {
            ctx.limits.max_expanded_bytes
        };
        let bytes = read_source_bounded(source, max_bytes, || sink.is_cancelled())?;

        let mut comp = CompoundFile::open(Cursor::new(bytes.as_slice()))
            .map_err(|err| SdkError::io(format!("failed to open OLE2 CFBF container: {err}")))?;

        match classify_ole2(&comp) {
            Ole2Kind::EncryptedPackage => {
                sink.skip(ADS_SKIP_REASON_ENCRYPTED)?;
                Ok(ExtractOutcome::Skipped {
                    reason_code: ADS_SKIP_REASON_ENCRYPTED,
                })
            }
            Ole2Kind::Xls => {
                let emitted = extract_xls(&bytes, max_expanded, sink)?;
                Ok(ExtractOutcome::Completed {
                    estimated: false,
                    encoding: emitted.then(|| String::from("utf-8")),
                    detected_format: Some(String::from("xls")),
                })
            }
            Ole2Kind::Msg => {
                let emitted = extract_msg(&mut comp, max_expanded, sink)?;
                Ok(ExtractOutcome::Completed {
                    estimated: false,
                    encoding: emitted.then(|| String::from("utf-8")),
                    detected_format: Some(String::from("msg")),
                })
            }
            Ole2Kind::Doc => match extract_doc_pages(&mut comp, max_expanded)? {
                DocExtractResult::Encrypted => {
                    sink.skip(encrypted_skip_code())?;
                    Ok(ExtractOutcome::Skipped {
                        reason_code: encrypted_skip_code(),
                    })
                }
                DocExtractResult::Pages(pages) => {
                    let emitted = emit_pages(sink, &pages)?;
                    Ok(ExtractOutcome::Completed {
                        estimated: false,
                        encoding: emitted.then(|| String::from("utf-8")),
                        detected_format: Some(String::from("doc")),
                    })
                }
            },
            Ole2Kind::Ppt => {
                let slides =
                    extract_ppt_slides(&mut comp, self.config.max_nesting_depth, max_expanded)?;
                let emitted = emit_pages(sink, &slides)?;
                Ok(ExtractOutcome::Completed {
                    estimated: false,
                    encoding: emitted.then(|| String::from("utf-8")),
                    detected_format: Some(String::from("ppt")),
                })
            }
            Ole2Kind::Unknown => Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("ole2")),
            }),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_locator_text(
        &self,
        _host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        segments: &[LocatorSegment<'_>],
    ) -> SdkResult<Option<ResolvedLocatorText>> {
        // Validate locator shape BEFORE reading the document.
        if !is_supported_reveal_locator(segments) {
            return Ok(None);
        }

        // Check OLE2 magic before reading the full document so non-OLE2 files with
        // .doc/.xls extensions (e.g. RTF/HTML) return Ok(None) instead of IoError.
        if source.is_random_access() && !has_ole2_magic_prefix(source)? {
            return Ok(None);
        }

        let bytes = read_source_bounded(source, self.config.max_document_bytes, || false)?;
        if bytes.len() < OLE2_MAGIC.len() || &bytes[..OLE2_MAGIC.len()] != OLE2_MAGIC {
            return Ok(None);
        }
        let mut comp = CompoundFile::open(Cursor::new(bytes.as_slice()))
            .map_err(|err| SdkError::io(format!("failed to open OLE2 for reveal: {err}")))?;
        let kind = classify_ole2(&comp);

        match segments {
            [LocatorSegment::SpreadsheetCell { sheet, row, col }]
            | [
                LocatorSegment::SpreadsheetCell { sheet, row, col },
                LocatorSegment::FileByteRange { .. },
            ] => {
                if kind != Ole2Kind::Xls {
                    return Ok(None);
                }
                resolve_xls_cell(&bytes, sheet, *row, *col)
            }
            [LocatorSegment::DocumentPage { page }]
            | [
                LocatorSegment::DocumentPage { page },
                LocatorSegment::FileByteRange { .. },
            ] => {
                if *page == 0 {
                    return Ok(None);
                }
                let page_idx = usize::try_from(*page - 1).unwrap_or(usize::MAX);
                match kind {
                    Ole2Kind::Doc => {
                        match extract_doc_pages(&mut comp, self.config.max_document_bytes)? {
                            DocExtractResult::Encrypted => Ok(None),
                            DocExtractResult::Pages(pages) => {
                                let Some(text) = pages.get(page_idx) else {
                                    return Ok(None);
                                };
                                Ok(Some(ResolvedLocatorText {
                                    text: text.clone(),
                                    format: Some(String::from("doc")),
                                    ..ResolvedLocatorText::default()
                                }))
                            }
                        }
                    }
                    Ole2Kind::Ppt => {
                        let slides = extract_ppt_slides(
                            &mut comp,
                            self.config.max_nesting_depth,
                            self.config.max_document_bytes,
                        )?;
                        let Some(text) = slides.get(page_idx) else {
                            return Ok(None);
                        };
                        Ok(Some(ResolvedLocatorText {
                            text: text.clone(),
                            format: Some(String::from("ppt")),
                            ..ResolvedLocatorText::default()
                        }))
                    }
                    _ => Ok(None),
                }
            }
            [
                LocatorSegment::DbRecord {
                    schema,
                    table,
                    row_locator,
                    column,
                    ..
                },
            ]
            | [
                LocatorSegment::DbRecord {
                    schema,
                    table,
                    row_locator,
                    column,
                    ..
                },
                LocatorSegment::FileByteRange { .. },
            ] => {
                if kind == Ole2Kind::Msg
                    && *schema == Some("msg")
                    && *table == "headers"
                    && *row_locator == "0"
                {
                    resolve_msg_header(&mut comp, self.config.max_document_bytes, column)
                } else {
                    Ok(None)
                }
            }
            _ => Ok(None),
        }
    }

    fn resolve_archive_entry(
        &self,
        _host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        entry_path: &str,
        out_child: ChildStream<'_>,
    ) -> SdkResult<()> {
        if source.is_random_access() && !has_ole2_magic_prefix(source)? {
            return Err(SdkError::unsupported_dialect(
                "resolve_archive_entry requires an OLE2 .msg container",
            ));
        }
        let bytes = read_source_bounded(source, self.config.max_document_bytes, || false)?;
        if bytes.len() < OLE2_MAGIC.len() || &bytes[..OLE2_MAGIC.len()] != OLE2_MAGIC {
            return Err(SdkError::unsupported_dialect(
                "resolve_archive_entry requires an OLE2 .msg container",
            ));
        }
        let mut comp = CompoundFile::open(Cursor::new(bytes.as_slice())).map_err(|err| {
            SdkError::io(format!("failed to open OLE2 for archive reveal: {err}"))
        })?;
        if classify_ole2(&comp) != Ole2Kind::Msg {
            return Err(SdkError::unsupported_dialect(
                "resolve_archive_entry is only supported for .msg containers",
            ));
        }
        resolve_msg_child_entry(
            &mut comp,
            self.config.max_document_bytes,
            entry_path,
            out_child,
        )
    }
}

fn is_supported_reveal_locator(segments: &[LocatorSegment<'_>]) -> bool {
    let ([lead] | [lead, LocatorSegment::FileByteRange { .. }]) = segments else {
        return false;
    };
    matches!(
        lead,
        LocatorSegment::SpreadsheetCell { .. }
            | LocatorSegment::DocumentPage { page: 1.. }
            | LocatorSegment::DbRecord {
                schema: Some("msg"),
                table: "headers",
                row_locator: "0",
                ..
            }
    )
}

fn has_ole2_magic_prefix(source: &mut ExtractorSource<'_>) -> SdkResult<bool> {
    let mut head = [0u8; 8];
    let mut filled = 0usize;
    while filled < head.len() {
        let n = source.read_at(
            u64::try_from(filled).unwrap_or(u64::MAX),
            &mut head[filled..],
        )?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled == OLE2_MAGIC.len() && head == OLE2_MAGIC)
}

fn classify_ole2(comp: &CompoundFile<Cursor<&[u8]>>) -> Ole2Kind {
    if comp.exists("/EncryptedPackage") {
        return Ole2Kind::EncryptedPackage;
    }
    if comp.exists("/Workbook") || comp.exists("/Book") {
        return Ole2Kind::Xls;
    }
    if comp.exists("/WordDocument") {
        return Ole2Kind::Doc;
    }
    if comp.exists("/PowerPoint Document") {
        return Ole2Kind::Ppt;
    }
    if comp.walk().any(|entry| {
        entry.name().starts_with("__substg1.0_")
            || entry.name().starts_with("__attach_version1.0_#")
    }) {
        return Ole2Kind::Msg;
    }
    Ole2Kind::Unknown
}

fn emit_pages(sink: &mut ExtractorSink<'_>, pages: &[String]) -> SdkResult<bool> {
    let total = u64::try_from(pages.len()).unwrap_or(u64::MAX);
    sink.emit_progress(0, Some("pages"), 0, Some(total))?;
    let mut emitted_any = false;

    for (idx, page_text) in pages.iter().enumerate() {
        if sink.is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        if !page_text.is_empty() {
            emitted_any = true;
            let page_num = u32::try_from(idx + 1)
                .map_err(|_| SdkError::invalid_argument("page number exceeds u32::MAX"))?;
            sink.push_locator_v2(LocatorSegment::DocumentPage { page: page_num })?;
            let res = emit_text_chunks(sink, page_text);
            sink.pop_locator();
            res?;
        }
        let done = u64::try_from(idx + 1).unwrap_or(u64::MAX);
        let page_bytes = u64::try_from(page_text.len()).unwrap_or(u64::MAX);
        sink.emit_progress(page_bytes, Some("pages"), done, Some(total))?;
    }

    Ok(emitted_any)
}

fn emit_text_chunks(sink: &mut ExtractorSink<'_>, text: &str) -> SdkResult<()> {
    let mut offset = 0usize;
    while offset < text.len() {
        let mut end = (offset + TEXT_EMIT_CHUNK_BYTES).min(text.len());
        while end < text.len() && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == offset {
            end = text.len();
        }
        let chunk = &text[offset..end];
        let raw_start = u64::try_from(offset).unwrap_or(u64::MAX);
        let len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let map = OffsetMap::Identity { raw_start, len };
        sink.emit_chunk_v2(chunk, Some(raw_start), Some("utf-8"), Some(&map))?;
        offset = end;
    }
    Ok(())
}

fn effective_byte_limit(config_max: u64, ctx: &ExtractContext<'_>) -> u64 {
    if ctx.limits.max_expanded_bytes == 0 {
        config_max
    } else {
        config_max.min(ctx.limits.max_expanded_bytes)
    }
}

fn read_source_bounded<F>(
    source: &mut ExtractorSource<'_>,
    max_bytes: u64,
    is_cancelled: F,
) -> SdkResult<Vec<u8>>
where
    F: Fn() -> bool,
{
    if let Some(total) = source.total_len()
        && total > max_bytes
    {
        return Err(SdkError::resource_limit(format!(
            "OLE2 document size ({total} bytes) exceeds limit ({max_bytes} bytes)"
        )));
    }
    let initial_cap = source
        .total_len()
        .and_then(|len| usize::try_from(len.min(max_bytes)).ok())
        .map_or(0, |cap| cap.min(4 * 1024 * 1024));
    let mut out = Vec::with_capacity(initial_cap);
    let mut buf = vec![0u8; READ_CHUNK_SIZE];
    let use_ra = source.is_random_access();
    let mut offset = 0u64;

    loop {
        if is_cancelled() {
            return Err(SdkError::io("extraction cancelled"));
        }
        let n = if use_ra {
            source.read_at(offset, &mut buf)?
        } else {
            source.read(&mut buf)?
        };
        if n == 0 {
            break;
        }
        offset = offset.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if offset > max_bytes {
            return Err(SdkError::resource_limit(format!(
                "OLE2 document exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

ads_plugin_sdk::export_native_plugin!(
    kind: extractor,
    plugin: LegacyOfficeExtractor,
    id: "ads-extractor-legacy-office",
    version: env!("CARGO_PKG_VERSION"),
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_2,
);

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Cursor, Write};
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use ads_plugin::manifest::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::traits::{ChildStreamOps, ExtractorSinkOps, ExtractorSourceOps};
    use ads_plugin_sdk::{
        AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorPlugin,
        ExtractorSink, ExtractorSource, HostContext, LocatorSegment, NativePlugin, OffsetMap,
        ProbeInfo, ProbeMatch, ReadPlan, RecordField, RecordFieldV2, SdkResult,
    };
    use cfb::CompoundFile;

    use super::LegacyOfficeExtractor;

    struct MemSource {
        data: Vec<u8>,
        pos: usize,
    }

    impl MemSource {
        fn new(data: Vec<u8>) -> Self {
            Self { data, pos: 0 }
        }
    }

    impl ExtractorSourceOps for MemSource {
        fn total_len(&self) -> Option<u64> {
            Some(self.data.len() as u64)
        }
        fn is_random_access(&self) -> bool {
            true
        }
        fn read(&mut self, buf: &mut [u8]) -> SdkResult<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> SdkResult<usize> {
            let Ok(off) = usize::try_from(offset) else {
                return Ok(0);
            };
            if off >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        }
    }

    type SharedChildEntries = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

    struct MemChildStream {
        entry_path: String,
        buf: Vec<u8>,
        out: SharedChildEntries,
    }

    impl ChildStreamOps for MemChildStream {
        fn write(&mut self, data: &[u8]) -> SdkResult<()> {
            self.buf.extend_from_slice(data);
            Ok(())
        }
        fn finish(&mut self) -> SdkResult<()> {
            let mut guard = self.out.lock().expect("lock");
            guard.push((self.entry_path.clone(), std::mem::take(&mut self.buf)));
            Ok(())
        }
        fn abort(&mut self) {
            self.buf.clear();
        }
    }

    #[derive(Default)]
    struct RecordingSink {
        pages: Vec<(Option<u32>, String)>,
        current_page: Option<u32>,
        records: Vec<(String, String)>,
        children: SharedChildEntries,
    }

    impl ExtractorSinkOps for RecordingSink {
        fn emit_chunk(&mut self, text: &str, _: Option<u64>, _: Option<&str>) -> SdkResult<()> {
            self.pages.push((self.current_page, text.to_owned()));
            Ok(())
        }
        fn emit_chunk_v2(
            &mut self,
            text: &str,
            _: Option<u64>,
            _: Option<&str>,
            _: Option<&OffsetMap>,
        ) -> SdkResult<()> {
            self.pages.push((self.current_page, text.to_owned()));
            Ok(())
        }
        fn push_locator(&mut self, seg: LocatorSegment<'_>) -> SdkResult<()> {
            if let LocatorSegment::DocumentPage { page } = seg {
                self.current_page = Some(page);
            }
            Ok(())
        }
        fn push_locator_v2(&mut self, seg: LocatorSegment<'_>) -> SdkResult<()> {
            self.push_locator(seg)
        }
        fn pop_locator(&mut self) {
            self.current_page = None;
        }
        fn open_child_stream<'b>(
            &'b mut self,
            entry_path: &str,
            _: Option<u64>,
            _: Option<LocatorSegment<'_>>,
        ) -> SdkResult<ChildStream<'b>> {
            Ok(ChildStream::new(Box::new(MemChildStream {
                entry_path: entry_path.to_owned(),
                buf: Vec::new(),
                out: Arc::clone(&self.children),
            })))
        }
        fn open_child_stream_v2<'b>(
            &'b mut self,
            entry_path: &str,
            known_len: Option<u64>,
            locator: Option<LocatorSegment<'_>>,
            _: Option<&str>,
        ) -> SdkResult<ChildStream<'b>> {
            self.open_child_stream(entry_path, known_len, locator)
        }
        fn emit_record_batch(&mut self, _: &[RecordField<'_>]) -> SdkResult<()> {
            Ok(())
        }
        fn emit_record_batch_v2(&mut self, fields: &[RecordFieldV2<'_>]) -> SdkResult<()> {
            for f in fields {
                self.records.push((f.name.to_owned(), f.value.to_owned()));
            }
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

    fn build_synthetic_doc(cp1252_text: &str, utf16_text: &str) -> Vec<u8> {
        let mut word_doc = vec![0u8; 512];
        // wIdent = 0xA5EC
        word_doc[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes());
        // flags: fWhichTblStm = 0x0200 (1Table)
        word_doc[10..12].copy_from_slice(&0x0200u16.to_le_bytes());

        let cp1252_offset = word_doc.len();
        word_doc.extend_from_slice(cp1252_text.as_bytes());

        let utf16_offset = word_doc.len();
        let utf16_units: Vec<u16> = utf16_text.encode_utf16().collect();
        for u in &utf16_units {
            word_doc.extend_from_slice(&u.to_le_bytes());
        }

        // Build Clx (Pcdt with 2 pieces)
        let mut plc = Vec::new();
        let cp0 = 0u32;
        let cp1 = u32::try_from(cp1252_text.len()).unwrap();
        let cp2 = cp1 + u32::try_from(utf16_units.len()).unwrap();
        plc.extend_from_slice(&cp0.to_le_bytes());
        plc.extend_from_slice(&cp1.to_le_bytes());
        plc.extend_from_slice(&cp2.to_le_bytes());

        // Piece 0: compressed CP1252 -> fc = (byte_offset * 2) | 0x4000_0000
        let fc0 = (u32::try_from(cp1252_offset * 2).unwrap()) | 0x4000_0000;
        plc.extend_from_slice(&0u16.to_le_bytes());
        plc.extend_from_slice(&fc0.to_le_bytes());
        plc.extend_from_slice(&0u16.to_le_bytes());

        // Piece 1: uncompressed UTF-16LE -> fc = byte_offset
        let fc1 = u32::try_from(utf16_offset).unwrap();
        plc.extend_from_slice(&0u16.to_le_bytes());
        plc.extend_from_slice(&fc1.to_le_bytes());
        plc.extend_from_slice(&0u16.to_le_bytes());

        let mut table = Vec::new();
        table.push(0x02); // Pcdt
        table.extend_from_slice(&u32::try_from(plc.len()).unwrap().to_le_bytes());
        table.extend_from_slice(&plc);

        // Write fcClx = 0, lcbClx = table.len() in FIB
        word_doc[0x01A2..0x01A6].copy_from_slice(&0u32.to_le_bytes());
        word_doc[0x01A6..0x01AA]
            .copy_from_slice(&u32::try_from(table.len()).unwrap().to_le_bytes());

        let cursor = Cursor::new(Vec::new());
        let mut comp = CompoundFile::create(cursor).expect("create cfb");
        comp.create_stream("/WordDocument")
            .expect("WordDocument")
            .write_all(&word_doc)
            .expect("write word_doc");
        comp.create_stream("/1Table")
            .expect("1Table")
            .write_all(&table)
            .expect("write 1Table");
        comp.into_inner().into_inner()
    }

    fn build_synthetic_ppt(slide1_text: &str, slide2_text: &str) -> Vec<u8> {
        let mut ppt = Vec::new();
        // Slide 1 container (0x03EE, ver=0x0F) with TextBytesAtom (0x0FA8)
        let mut s1_body = Vec::new();
        s1_body.extend_from_slice(&0u16.to_le_bytes());
        s1_body.extend_from_slice(&0x0FA8u16.to_le_bytes());
        s1_body.extend_from_slice(&u32::try_from(slide1_text.len()).unwrap().to_le_bytes());
        s1_body.extend_from_slice(slide1_text.as_bytes());

        ppt.extend_from_slice(&0x000Fu16.to_le_bytes());
        ppt.extend_from_slice(&0x03EEu16.to_le_bytes());
        ppt.extend_from_slice(&u32::try_from(s1_body.len()).unwrap().to_le_bytes());
        ppt.extend_from_slice(&s1_body);

        // Slide 2 container with TextCharsAtom (0x0FA0, UTF-16LE)
        let mut s2_utf16 = Vec::new();
        for u in slide2_text.encode_utf16() {
            s2_utf16.extend_from_slice(&u.to_le_bytes());
        }
        let mut s2_body = Vec::new();
        s2_body.extend_from_slice(&0u16.to_le_bytes());
        s2_body.extend_from_slice(&0x0FA0u16.to_le_bytes());
        s2_body.extend_from_slice(&u32::try_from(s2_utf16.len()).unwrap().to_le_bytes());
        s2_body.extend_from_slice(&s2_utf16);

        ppt.extend_from_slice(&0x000Fu16.to_le_bytes());
        ppt.extend_from_slice(&0x03EEu16.to_le_bytes());
        ppt.extend_from_slice(&u32::try_from(s2_body.len()).unwrap().to_le_bytes());
        ppt.extend_from_slice(&s2_body);

        let cursor = Cursor::new(Vec::new());
        let mut comp = CompoundFile::create(cursor).expect("create cfb");
        comp.create_stream("/PowerPoint Document")
            .expect("ppt stream")
            .write_all(&ppt)
            .expect("write ppt");
        comp.into_inner().into_inner()
    }

    fn utf16le_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn build_synthetic_msg() -> Vec<u8> {
        let cursor = Cursor::new(Vec::new());
        let mut comp = CompoundFile::create(cursor).expect("create cfb");
        comp.create_stream("/__substg1.0_0037001F")
            .unwrap()
            .write_all(&utf16le_bytes("Invoice for alice@example.com"))
            .unwrap();
        comp.create_stream("/__substg1.0_0C1F001F")
            .unwrap()
            .write_all(&utf16le_bytes("billing@example.com"))
            .unwrap();
        comp.create_stream("/__substg1.0_0E04001F")
            .unwrap()
            .write_all(&utf16le_bytes("alice@example.com"))
            .unwrap();
        comp.create_stream("/__substg1.0_1000001F")
            .unwrap()
            .write_all(&utf16le_bytes("Card 4532 0151 1283 0366 in body"))
            .unwrap();

        comp.create_storage("/__attach_version1.0_#00000000")
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000000/__substg1.0_3707001F")
            .unwrap()
            .write_all(&utf16le_bytes("../evil/secret.txt"))
            .unwrap();
        comp.create_stream("/__attach_version1.0_#00000000/__substg1.0_37010102")
            .unwrap()
            .write_all(b"Attachment bob@example.com")
            .unwrap();

        comp.into_inner().into_inner()
    }

    fn push_biff_record(out: &mut Vec<u8>, rec_id: u16, payload: &[u8]) {
        out.extend_from_slice(&rec_id.to_le_bytes());
        out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_le_bytes());
        out.extend_from_slice(payload);
    }

    /// Builds a minimal valid BIFF8 `.xls` workbook readable by `calamine::Xls`.
    fn build_synthetic_xls(sheet_name: &str, cell_a1: &str) -> Vec<u8> {
        let mut wb = Vec::new();
        // Workbook Globals BOF (0x0809): BIFF8 (0x0600), Globals (0x0005)
        let mut bof_globals = [0u8; 16];
        bof_globals[0..2].copy_from_slice(&0x0600u16.to_le_bytes());
        bof_globals[2..4].copy_from_slice(&0x0005u16.to_le_bytes());
        push_biff_record(&mut wb, 0x0809, &bof_globals);

        // CODEPAGE (0x0042) = UTF-16 (1200)
        push_biff_record(&mut wb, 0x0042, &1200u16.to_le_bytes());

        // BOUNDSHEET (0x0085): placeholder offset patched below
        let boundsheet_offset_pos = wb.len() + 4;
        let mut bs = Vec::new();
        bs.extend_from_slice(&0u32.to_le_bytes()); // sheet BOF stream offset
        bs.push(0); // visible
        bs.push(0); // worksheet
        bs.push(u8::try_from(sheet_name.len()).unwrap());
        bs.push(0); // compressed 8-bit
        bs.extend_from_slice(sheet_name.as_bytes());
        push_biff_record(&mut wb, 0x0085, &bs);

        // Globals EOF (0x000A)
        push_biff_record(&mut wb, 0x000A, &[]);

        // Patch worksheet BOF offset
        let ws_bof_offset = u32::try_from(wb.len()).unwrap();
        wb[boundsheet_offset_pos..boundsheet_offset_pos + 4]
            .copy_from_slice(&ws_bof_offset.to_le_bytes());

        // Worksheet BOF (0x0809): BIFF8 (0x0600), Worksheet (0x0010)
        let mut bof_ws = [0u8; 16];
        bof_ws[0..2].copy_from_slice(&0x0600u16.to_le_bytes());
        bof_ws[2..4].copy_from_slice(&0x0010u16.to_le_bytes());
        push_biff_record(&mut wb, 0x0809, &bof_ws);

        // LABEL (0x0204): row=0, col=0, xf=0, string len (u16), flags=0 (8-bit), bytes
        let mut label = Vec::new();
        label.extend_from_slice(&0u16.to_le_bytes());
        label.extend_from_slice(&0u16.to_le_bytes());
        label.extend_from_slice(&0u16.to_le_bytes());
        label.extend_from_slice(&u16::try_from(cell_a1.len()).unwrap().to_le_bytes());
        label.push(0); // 8-bit compressed
        label.extend_from_slice(cell_a1.as_bytes());
        push_biff_record(&mut wb, 0x0204, &label);

        // Worksheet EOF (0x000A)
        push_biff_record(&mut wb, 0x000A, &[]);

        let cursor = Cursor::new(Vec::new());
        let mut comp = CompoundFile::create(cursor).expect("create cfb");
        comp.create_stream("/Workbook")
            .expect("Workbook")
            .write_all(&wb)
            .expect("write Workbook");
        comp.into_inner().into_inner()
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_toml = fs::read_to_string(dir.join("manifest.toml")).expect("manifest");
        let manifest = PluginManifest::from_toml_unchecked_core(&manifest_toml).expect("valid");
        assert_eq!(manifest.id, "ads-extractor-legacy-office");

        let schema_str = fs::read_to_string(dir.join("config.schema.json")).expect("schema");
        let _ = ConfigSchema::from_json_str(&schema_str).expect("valid schema");
        let _ = PluginLocales::from_dir(&dir.join("locales")).expect("valid locales");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn extracts_and_reveals_doc_ppt_msg_and_xls() {
        let host = HostContext::empty();
        let plugin = LegacyOfficeExtractor::init(&host, &[]).expect("init");
        let ctx = ExtractContext {
            file_name: None,
            extension: None,
            mime_hint: None,
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        // 1. .doc (both CP1252 and UTF-16LE pieces + page break)
        let doc_bytes = build_synthetic_doc("Page1 alice@example.com\x0C", "Page2 Привет мир");
        let probe = plugin
            .probe(&ProbeInfo {
                head: &doc_bytes[..8],
                tail: None,
                file_name: Some("contract.doc"),
                extension: Some("doc"),
                mime_hint: None,
                total_len: Some(doc_bytes.len() as u64),
            })
            .expect("probe");
        assert!(probe.supported);
        assert_eq!(probe.probe_match, ProbeMatch::Magic);

        let mut mem = MemSource::new(doc_bytes.clone());
        let mut src = ExtractorSource::new(&mut mem);
        let mut rec = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut rec);
        let out = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect("doc");
        assert_eq!(
            out,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("doc")),
            }
        );
        assert_eq!(rec.pages.len(), 2);
        assert_eq!(
            rec.pages[0],
            (Some(1), String::from("Page1 alice@example.com"))
        );
        assert_eq!(rec.pages[1], (Some(2), String::from("Page2 Привет мир")));

        let mut mem_r = MemSource::new(doc_bytes);
        let mut src_r = ExtractorSource::new(&mut mem_r);
        let rev = plugin
            .resolve_locator_text(
                &host,
                &mut src_r,
                &[LocatorSegment::DocumentPage { page: 2 }],
            )
            .expect("resolve doc")
            .expect("some");
        assert_eq!(rev.text, "Page2 Привет мир");
        assert_eq!(rev.format.as_deref(), Some("doc"));

        // 2. .ppt
        let ppt_bytes =
            build_synthetic_ppt("Slide1 card 4532 0151 1283 0366", "Slide2 bob@example.com");
        let mut mem = MemSource::new(ppt_bytes.clone());
        let mut src = ExtractorSource::new(&mut mem);
        let mut rec = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut rec);
        let out = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect("ppt");
        assert_eq!(
            out,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("ppt")),
            }
        );
        assert_eq!(rec.pages.len(), 2);
        assert_eq!(
            rec.pages[1],
            (Some(2), String::from("Slide2 bob@example.com"))
        );

        let mut mem_r = MemSource::new(ppt_bytes);
        let mut src_r = ExtractorSource::new(&mut mem_r);
        let rev = plugin
            .resolve_locator_text(
                &host,
                &mut src_r,
                &[LocatorSegment::DocumentPage { page: 1 }],
            )
            .expect("resolve ppt")
            .expect("some");
        assert_eq!(rev.text, "Slide1 card 4532 0151 1283 0366");
        assert_eq!(rev.format.as_deref(), Some("ppt"));

        // 3. .msg (headers + body + sanitized attachment + reveal)
        let msg_bytes = build_synthetic_msg();
        let mut mem = MemSource::new(msg_bytes.clone());
        let mut src = ExtractorSource::new(&mut mem);
        let mut rec = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut rec);
        let out = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect("msg");
        assert_eq!(
            out,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("msg")),
            }
        );
        assert!(
            rec.records
                .iter()
                .any(|(k, v)| k == "Subject" && v.contains("alice@example.com"))
        );
        {
            let kids = rec.children.lock().unwrap();
            assert_eq!(kids.len(), 2);
            assert_eq!(kids[0].0, "part-001.txt");
            assert_eq!(kids[1].0, "att-001-secret.txt");
            assert_eq!(kids[1].1, b"Attachment bob@example.com");
        }

        // Reveal .msg header
        let mut mem_r = MemSource::new(msg_bytes.clone());
        let mut src_r = ExtractorSource::new(&mut mem_r);
        let rev_hdr = plugin
            .resolve_locator_text(
                &host,
                &mut src_r,
                &[LocatorSegment::DbRecord {
                    schema: Some("msg"),
                    table: "headers",
                    row_locator: "0",
                    column: "Subject",
                    byte_range: None,
                }],
            )
            .expect("resolve msg hdr")
            .expect("some");
        assert_eq!(rev_hdr.text, "Invoice for alice@example.com");

        // Reveal .msg attachment via resolve_archive_entry
        let mut mem_a = MemSource::new(msg_bytes);
        let mut src_a = ExtractorSource::new(&mut mem_a);
        let out_entries = Arc::new(Mutex::new(Vec::new()));
        let child = ChildStream::new(Box::new(MemChildStream {
            entry_path: String::from("att-001-secret.txt"),
            buf: Vec::new(),
            out: Arc::clone(&out_entries),
        }));
        plugin
            .resolve_archive_entry(&host, &mut src_a, "att-001-secret.txt", child)
            .expect("resolve_archive_entry");
        let resolved_kids = out_entries.lock().unwrap();
        assert_eq!(resolved_kids.len(), 1);
        assert_eq!(resolved_kids[0].1, b"Attachment bob@example.com");

        // 4. .xls
        let xls_bytes = build_synthetic_xls("Sheet1", "alice@example.com");
        let mut mem = MemSource::new(xls_bytes.clone());
        let mut src = ExtractorSource::new(&mut mem);
        let mut rec = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut rec);
        let out = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect("xls");
        assert_eq!(
            out,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("xls")),
            }
        );
        assert!(rec.records.iter().any(|(_, v)| v == "alice@example.com"));

        let mut mem_r = MemSource::new(xls_bytes);
        let mut src_r = ExtractorSource::new(&mut mem_r);
        let rev_xls = plugin
            .resolve_locator_text(
                &host,
                &mut src_r,
                &[LocatorSegment::SpreadsheetCell {
                    sheet: "Sheet1",
                    row: 1,
                    col: 1,
                }],
            )
            .expect("resolve xls")
            .expect("some");
        assert_eq!(rev_xls.text, "alice@example.com");
        assert_eq!(rev_xls.format.as_deref(), Some("xls"));
    }

    #[test]
    fn resolve_locator_returns_none_for_non_ole2_or_unsupported_segments() {
        let host = HostContext::empty();
        let plugin = LegacyOfficeExtractor::init(&host, &[]).expect("init");

        // HTML file disguised as .xls: must return Ok(None) rather than Err(Io).
        let mut mem = MemSource::new(
            b"<html><body><table><tr><td>hello</td></tr></table></body></html>".to_vec(),
        );
        let mut src = ExtractorSource::new(&mut mem);
        let res = plugin
            .resolve_locator_text(
                &host,
                &mut src,
                &[LocatorSegment::SpreadsheetCell {
                    sheet: "Sheet1",
                    row: 1,
                    col: 1,
                }],
            )
            .expect("non-OLE2 must not return IoError");
        assert!(res.is_none());

        // Unsupported segment shape must return Ok(None) without error.
        let mut mem2 = MemSource::new(b"not even read".to_vec());
        let mut src2 = ExtractorSource::new(&mut mem2);
        let res2 = plugin
            .resolve_locator_text(
                &host,
                &mut src2,
                &[LocatorSegment::JsonPath { path: "$.a" }],
            )
            .expect("unsupported segment must return Ok(None)");
        assert!(res2.is_none());
    }
}
