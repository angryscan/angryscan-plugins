//! Out-of-process vendored BSD-2 `libarchive` container extractor plugin (`ADS_ABI_V1` v1.2).
//!
//! # Supported Formats
//! - Primary: `rar` (RAR4 and RAR5)
//! - Additional: `cab`, `iso` (ISO9660), `cpio`, `7z`
//!
//! # Security & Isolation
//! - Statically links vendored BSD-2 `libarchive` built with `ENABLE_LZO=OFF`,
//!   `ENABLE_NETTLE=OFF`, `ENABLE_ACL=OFF`, `ENABLE_XATTR=OFF`, `ENABLE_ICONV=OFF`.
//! - Streams directly over `ads_extractor_source_v1_t` (`read`/`read_at`/`total_len`) via custom
//!   `libarchive` read/seek/skip callbacks without creating temporary archive copies on disk.
//! - Rejects path traversal (`..`, leading `/` or `\`, drive prefixes) and enforces
//!   `AntiBombLimits` (nesting depth, entry count, expanded bytes, and expansion ratio).

mod ffi;

use std::ffi::{CStr, c_int, c_void};
use std::ptr;

use ads_plugin::native_abi::ADS_SKIP_REASON_ENCRYPTED;
use ads_plugin_sdk::{
    AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorCapabilities,
    ExtractorPlugin, ExtractorSink, ExtractorSource, ExtractorTierScore, HostContext,
    LocatorSegment, NativePlugin, ProbeInfo, ProbeMatch, ReadPlan, SdkError, SdkResult,
};
use serde::Deserialize;

const DEFAULT_READ_CHUNK_BYTES: usize = 64 * 1024;
const RAR4_MAGIC: &[u8] = b"Rar!\x1A\x07\x00";
const RAR5_MAGIC: &[u8] = b"Rar!\x1A\x07\x01\x00";
const CAB_MAGIC: &[u8] = b"MSCF";
const SEVENZ_MAGIC: &[u8] = b"\x37\x7A\xBC\xAF\x27\x1C";
const ISO9660_MAGIC: &[u8] = b"CD001";
const ISO9660_OFFSETS: [usize; 3] = [0x8001, 0x8801, 0x9001];

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct LibarchiveConfig {
    read_chunk_bytes: usize,
    skip_unsafe_paths: bool,
}

impl Default for LibarchiveConfig {
    fn default() -> Self {
        Self {
            read_chunk_bytes: DEFAULT_READ_CHUNK_BYTES,
            skip_unsafe_paths: true,
        }
    }
}

/// Native `ADS_ABI_V1` v1.2 vendored BSD-2 `libarchive` extractor plugin.
#[derive(Debug)]
pub struct LibarchiveExtractor {
    config: LibarchiveConfig,
}

impl NativePlugin for LibarchiveExtractor {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config: LibarchiveConfig = if cfg_json.is_empty() {
            LibarchiveConfig::default()
        } else {
            serde_json::from_slice(cfg_json).map_err(|err| {
                SdkError::invalid_argument(format!("invalid libarchive plugin config JSON: {err}"))
            })?
        };
        if !(4096..=1024 * 1024).contains(&config.read_chunk_bytes) {
            return Err(SdkError::invalid_argument(
                "read_chunk_bytes must be within 4096..=1048576",
            ));
        }
        Ok(Self { config })
    }
}

impl ExtractorPlugin for LibarchiveExtractor {
    fn probe(&self, info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        if has_magic(info.head) {
            return Ok(ExtractorTierScore::supported(ProbeMatch::Magic, 95));
        }

        let ext_match = info.extension.is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "rar" | "cab" | "iso" | "cpio" | "7z"
            )
        });
        let mime_match = info.mime_hint.is_some_and(|mime| {
            matches!(
                mime.to_ascii_lowercase().as_str(),
                "application/vnd.rar"
                    | "application/x-rar-compressed"
                    | "application/vnd.ms-cab-compressed"
                    | "application/x-iso9660-image"
                    | "application/x-cpio"
                    | "application/x-7z-compressed"
            )
        });
        if ext_match || mime_match {
            return Ok(ExtractorTierScore::supported(ProbeMatch::ExtensionOnly, 60));
        }

        Ok(ExtractorTierScore::unsupported())
    }

    fn capabilities(&self) -> Option<ExtractorCapabilities> {
        Some(ExtractorCapabilities {
            format_name: String::from("rar"),
            supported_formats: vec![
                String::from("rar"),
                String::from("cab"),
                String::from("iso"),
                String::from("cpio"),
                String::from("7z"),
            ],
            is_container: true,
            supports_fast_scan: false,
            supports_structured_records: false,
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
        if ctx.limits.max_depth > 0 && ctx.limits.current_depth >= ctx.limits.max_depth {
            return Err(SdkError::resource_limit(
                "archive nesting depth exceeds AntiBombLimits::max_depth",
            ));
        }

        let mut reader = ArchiveReader::open(source, self.config.read_chunk_bytes)?;
        let mut detected_format: Option<&'static str> = None;
        let mut entries_seen = 0u64;
        let mut emitted_entries = 0u64;
        let mut saw_encrypted = false;
        let mut cumulative_expanded = 0u64;
        let mut io_buf = vec![0u8; self.config.read_chunk_bytes];

        loop {
            if sink.is_cancelled() {
                return Err(SdkError::io("extraction cancelled"));
            }

            let entry = match reader.next_entry() {
                Ok(Some(entry)) => entry,
                Ok(None) => break,
                Err(err)
                    if should_skip_encrypted_read_error(&err, sink, emitted_entries, &reader) =>
                {
                    return skip_encrypted(sink);
                }
                Err(err) => return Err(err),
            };

            if detected_format.is_none() {
                detected_format = reader.detected_format();
            }

            entries_seen = entries_seen.saturating_add(1);
            if ctx.limits.max_entries > 0 && entries_seen > ctx.limits.max_entries {
                return Err(SdkError::resource_limit(
                    "archive entry count exceeds AntiBombLimits::max_entries",
                ));
            }

            if entry.is_encrypted {
                saw_encrypted = true;
                reader.skip_entry_data()?;
                continue;
            }

            if !entry.is_regular_file {
                reader.skip_entry_data()?;
                continue;
            }

            let clean_path = match normalize_and_validate_entry_path(&entry.raw_path) {
                Ok(p) => p,
                Err(err) => {
                    if self.config.skip_unsafe_paths {
                        reader.skip_entry_data()?;
                        continue;
                    }
                    return Err(err);
                }
            };

            if let Some(known_len) = entry.known_len
                && ctx.limits.max_expanded_bytes > 0
                && cumulative_expanded.saturating_add(known_len) > ctx.limits.max_expanded_bytes
            {
                return Err(SdkError::resource_limit(
                    "archive entry declared size exceeds AntiBombLimits::max_expanded_bytes",
                ));
            }

            let entry_bytes = match stream_entry_into_child(
                &mut reader,
                sink,
                &clean_path,
                entry.known_len,
                ctx.limits,
                &mut cumulative_expanded,
                &mut io_buf,
            ) {
                Ok(bytes) => bytes,
                Err(StreamEntryError::ArchiveRead(err))
                    if should_skip_encrypted_read_error(&err, sink, emitted_entries, &reader) =>
                {
                    return skip_encrypted(sink);
                }
                Err(StreamEntryError::ArchiveRead(err) | StreamEntryError::Other(err)) => {
                    return Err(err);
                }
            };
            sink.emit_progress(entry_bytes, Some("entries"), entries_seen, None)?;
            emitted_entries = emitted_entries.saturating_add(1);
        }

        if emitted_entries == 0 && (saw_encrypted || reader.has_encrypted_entries()) {
            return skip_encrypted(sink);
        }

        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: detected_format.map(str::to_owned),
        })
    }

    fn resolve_archive_entry(
        &self,
        _host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        entry_path: &str,
        mut out_child: ChildStream<'_>,
    ) -> SdkResult<()> {
        let target_path = normalize_and_validate_entry_path(entry_path)?;
        let limits = AntiBombLimits::default();
        let mut reader = ArchiveReader::open(source, self.config.read_chunk_bytes)?;
        let mut io_buf = vec![0u8; self.config.read_chunk_bytes];
        let mut entries_seen = 0u64;
        let mut written_bytes = 0u64;

        loop {
            let Some(entry) = reader.next_entry()? else {
                out_child.abort();
                return Err(SdkError::io(format!(
                    "archive entry '{target_path}' not found"
                )));
            };

            entries_seen = entries_seen.saturating_add(1);
            if limits.max_entries > 0 && entries_seen > limits.max_entries {
                out_child.abort();
                return Err(SdkError::resource_limit(
                    "archive entry count exceeds AntiBombLimits::max_entries",
                ));
            }

            if !entry.is_regular_file || entry.is_encrypted {
                reader.skip_entry_data()?;
                continue;
            }

            let Ok(clean_path) = normalize_and_validate_entry_path(&entry.raw_path) else {
                reader.skip_entry_data()?;
                continue;
            };

            if clean_path != target_path {
                reader.skip_entry_data()?;
                continue;
            }

            loop {
                let n = match reader.read_entry_data(&mut io_buf) {
                    Ok(n) => n,
                    Err(err) => {
                        out_child.abort();
                        return Err(err);
                    }
                };
                if n == 0 {
                    break;
                }
                let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                written_bytes = written_bytes.saturating_add(n_u64);
                if let Err(err) =
                    check_expansion_limits(written_bytes, reader.bytes_read_from_source(), limits)
                {
                    out_child.abort();
                    return Err(err);
                }
                if let Err(err) = out_child.write(&io_buf[..n]) {
                    out_child.abort();
                    return Err(err);
                }
            }

            return out_child.finish();
        }
    }
}

fn should_skip_encrypted_read_error(
    err: &SdkError,
    sink: &ExtractorSink<'_>,
    emitted_entries: u64,
    reader: &ArchiveReader<'_, '_>,
) -> bool {
    !sink.is_cancelled()
        && err.status() == ads_plugin_sdk::ADS_ERR_IO
        && emitted_entries == 0
        && reader.has_encrypted_entries()
}

fn skip_encrypted(sink: &mut ExtractorSink<'_>) -> SdkResult<ExtractOutcome> {
    sink.skip(ADS_SKIP_REASON_ENCRYPTED)?;
    Ok(ExtractOutcome::Skipped {
        reason_code: ADS_SKIP_REASON_ENCRYPTED,
    })
}

enum StreamEntryError {
    ArchiveRead(SdkError),
    Other(SdkError),
}

fn stream_entry_into_child(
    reader: &mut ArchiveReader<'_, '_>,
    sink: &mut ExtractorSink<'_>,
    clean_path: &str,
    known_len: Option<u64>,
    limits: AntiBombLimits,
    cumulative_expanded: &mut u64,
    io_buf: &mut [u8],
) -> Result<u64, StreamEntryError> {
    let mut entry_bytes = 0u64;
    let mut child = sink
        .open_child_stream_v2(
            clean_path,
            known_len,
            Some(LocatorSegment::ArchiveEntry { path: clean_path }),
            None,
        )
        .map_err(StreamEntryError::Other)?;

    loop {
        let n = match reader.read_entry_data(io_buf) {
            Ok(n) => n,
            Err(err) => {
                child.abort();
                return Err(StreamEntryError::ArchiveRead(err));
            }
        };
        if n == 0 {
            break;
        }

        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        entry_bytes = entry_bytes.saturating_add(n_u64);
        *cumulative_expanded = cumulative_expanded.saturating_add(n_u64);
        if let Err(err) = check_expansion_limits(
            *cumulative_expanded,
            reader.bytes_read_from_source(),
            limits,
        ) {
            child.abort();
            return Err(StreamEntryError::Other(err));
        }

        if let Err(err) = child.write(&io_buf[..n]) {
            child.abort();
            return Err(StreamEntryError::Other(err));
        }
    }

    child.finish().map_err(StreamEntryError::Other)?;
    Ok(entry_bytes)
}

fn has_magic(head: &[u8]) -> bool {
    if head.starts_with(RAR5_MAGIC)
        || head.starts_with(RAR4_MAGIC)
        || head.starts_with(CAB_MAGIC)
        || head.starts_with(SEVENZ_MAGIC)
        || head.starts_with(b"070701")
        || head.starts_with(b"070702")
        || head.starts_with(b"070707")
        || head.starts_with(&[0x71, 0xC7])
        || head.starts_with(&[0xC7, 0x71])
    {
        return true;
    }
    for offset in ISO9660_OFFSETS {
        if head.len() >= offset + ISO9660_MAGIC.len()
            && &head[offset..offset + ISO9660_MAGIC.len()] == ISO9660_MAGIC
        {
            return true;
        }
    }
    false
}

fn check_expansion_limits(
    cumulative_expanded: u64,
    compressed_read: u64,
    limits: AntiBombLimits,
) -> SdkResult<()> {
    if limits.max_expanded_bytes > 0 && cumulative_expanded > limits.max_expanded_bytes {
        return Err(SdkError::resource_limit(
            "archive expanded bytes exceed AntiBombLimits::max_expanded_bytes",
        ));
    }
    if limits.max_expansion_ratio > 0 && cumulative_expanded >= limits.min_ratio_check_bytes {
        let denom = compressed_read.max(1);
        let ratio = cumulative_expanded / denom;
        if ratio > limits.max_expansion_ratio {
            return Err(SdkError::resource_limit(format!(
                "archive expansion ratio ({ratio}x) exceeds AntiBombLimits::max_expansion_ratio ({}x)",
                limits.max_expansion_ratio
            )));
        }
    }
    Ok(())
}

/// Normalizes an archive entry path (`\` -> `/`, strips leading `./`) and rejects unsafe paths
/// (empty, NUL bytes, leading `/` or `\`, Windows drive letters, or `..` segments).
pub fn normalize_and_validate_entry_path(raw: &str) -> SdkResult<String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(SdkError::invalid_argument(
            "empty or NUL archive entry path",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(SdkError::invalid_argument(format!(
            "absolute archive entry path rejected: '{raw}'"
        )));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(SdkError::invalid_argument(format!(
            "drive-prefixed archive entry path rejected: '{raw}'"
        )));
    }

    let normalized = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        let seg_bytes = seg.as_bytes();
        let is_leading_drive = parts.is_empty()
            && seg_bytes.len() >= 2
            && seg_bytes[0].is_ascii_alphabetic()
            && seg_bytes[1] == b':';
        if seg == ".." || is_leading_drive {
            return Err(SdkError::invalid_argument(format!(
                "unsafe traversal archive entry path rejected: '{raw}'"
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(SdkError::invalid_argument(format!(
            "archive entry path resolves to empty: '{raw}'"
        )));
    }
    Ok(parts.join("/"))
}

struct EntryMeta {
    raw_path: String,
    is_regular_file: bool,
    known_len: Option<u64>,
    is_encrypted: bool,
}

struct CallbackState<'a, 'b> {
    source: &'a mut ExtractorSource<'b>,
    pos: u64,
    total_len: Option<u64>,
    random_access: bool,
    total_bytes_read: u64,
    buf: Vec<u8>,
}

struct ArchiveReader<'a, 'b> {
    raw: *mut ffi::Archive,
    state: *mut CallbackState<'a, 'b>,
}

impl<'a, 'b> ArchiveReader<'a, 'b> {
    #[allow(unsafe_code)]
    fn open(source: &'a mut ExtractorSource<'b>, chunk_size: usize) -> SdkResult<Self> {
        let total_len = source.total_len();
        let random_access = source.is_random_access();

        // SAFETY: All libarchive calls check return codes; `raw` and `state` are freed in `Drop`.
        let raw = unsafe { ffi::archive_read_new() };
        if raw.is_null() {
            return Err(SdkError::resource_limit("archive_read_new returned NULL"));
        }

        let state = Box::into_raw(Box::new(CallbackState {
            source,
            pos: 0,
            total_len,
            random_access,
            total_bytes_read: 0,
            buf: vec![0u8; chunk_size],
        }));

        let reader = Self { raw, state };

        // SAFETY: `reader.raw` is a valid non-null `struct archive*`.
        // Do not call `archive_read_support_filter_all` to prevent libarchive from spawning
        // external decompressor processes (`__archive_read_program`) on untrusted inputs.
        unsafe {
            check_la(
                reader.raw,
                ffi::archive_read_support_format_rar(reader.raw),
                "support_format_rar",
            )?;
            check_la(
                reader.raw,
                ffi::archive_read_support_format_rar5(reader.raw),
                "support_format_rar5",
            )?;
            check_la(
                reader.raw,
                ffi::archive_read_support_format_cab(reader.raw),
                "support_format_cab",
            )?;
            check_la(
                reader.raw,
                ffi::archive_read_support_format_iso9660(reader.raw),
                "support_format_iso9660",
            )?;
            check_la(
                reader.raw,
                ffi::archive_read_support_format_cpio(reader.raw),
                "support_format_cpio",
            )?;
            check_la(
                reader.raw,
                ffi::archive_read_support_format_7zip(reader.raw),
                "support_format_7zip",
            )?;

            check_la(
                reader.raw,
                ffi::archive_read_set_callback_data(reader.raw, reader.state.cast::<c_void>()),
                "set_callback_data",
            )?;
            check_la(
                reader.raw,
                ffi::archive_read_set_read_callback(reader.raw, source_read_callback),
                "set_read_callback",
            )?;
            check_la(
                reader.raw,
                ffi::archive_read_set_skip_callback(reader.raw, source_skip_callback),
                "set_skip_callback",
            )?;
            if random_access && total_len.is_some() {
                check_la(
                    reader.raw,
                    ffi::archive_read_set_seek_callback(reader.raw, source_seek_callback),
                    "set_seek_callback",
                )?;
            }

            check_la(reader.raw, ffi::archive_read_open1(reader.raw), "open1")?;
        }

        Ok(reader)
    }

    #[allow(unsafe_code)]
    fn bytes_read_from_source(&self) -> u64 {
        // SAFETY: `self.state` is a valid non-null pointer owned by `ArchiveReader`, and no
        // libarchive FFI callback is executing while `&self` is borrowed here.
        let (total_len, total_bytes_read) =
            unsafe { ((*self.state).total_len, (*self.state).total_bytes_read) };
        total_len.map_or(total_bytes_read, |len| total_bytes_read.min(len))
    }

    #[allow(unsafe_code)]
    fn detected_format(&self) -> Option<&'static str> {
        // SAFETY: `self.raw` is open and valid.
        let fmt = unsafe { ffi::archive_format(self.raw) } & ffi::ARCHIVE_FORMAT_BASE_MASK;
        match fmt {
            ffi::ARCHIVE_FORMAT_RAR | ffi::ARCHIVE_FORMAT_RAR_V5 => Some("rar"),
            ffi::ARCHIVE_FORMAT_CAB => Some("cab"),
            ffi::ARCHIVE_FORMAT_ISO9660 => Some("iso"),
            ffi::ARCHIVE_FORMAT_CPIO => Some("cpio"),
            ffi::ARCHIVE_FORMAT_7ZIP => Some("7z"),
            _ => None,
        }
    }

    #[allow(unsafe_code)]
    fn has_encrypted_entries(&self) -> bool {
        // SAFETY: `self.raw` is open and valid.
        unsafe { ffi::archive_read_has_encrypted_entries(self.raw) > 0 }
    }

    #[allow(unsafe_code)]
    fn next_entry(&mut self) -> SdkResult<Option<EntryMeta>> {
        let mut entry_ptr: *mut ffi::ArchiveEntry = ptr::null_mut();
        loop {
            // SAFETY: `self.raw` is open and valid; `entry_ptr` is writable.
            let rc = unsafe { ffi::archive_read_next_header(self.raw, &raw mut entry_ptr) };
            match rc {
                ffi::ARCHIVE_EOF => return Ok(None),
                ffi::ARCHIVE_RETRY => {}
                ffi::ARCHIVE_OK | ffi::ARCHIVE_WARN => {
                    if entry_ptr.is_null() {
                        return Ok(None);
                    }
                    // SAFETY: `entry_ptr` is valid until the next `archive_read_next_header` call.
                    let meta = unsafe { read_entry_meta(entry_ptr) };
                    return Ok(Some(meta));
                }
                _ => {
                    return Err(SdkError::io(format!(
                        "libarchive next_header failed ({rc}): {}",
                        archive_error_msg(self.raw)
                    )));
                }
            }
        }
    }

    #[allow(unsafe_code)]
    fn read_entry_data(&mut self, buf: &mut [u8]) -> SdkResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            // SAFETY: `self.raw` is valid and `buf` is writable for `buf.len()` bytes.
            let n = unsafe { ffi::archive_read_data(self.raw, buf.as_mut_ptr().cast(), buf.len()) };
            if n >= 0 {
                return Ok(usize::try_from(n).unwrap_or(0));
            }
            if n == isize::try_from(ffi::ARCHIVE_RETRY).unwrap_or(-10) {
                continue;
            }
            return Err(SdkError::io(format!(
                "libarchive read_data failed ({n}): {}",
                archive_error_msg(self.raw)
            )));
        }
    }

    #[allow(unsafe_code)]
    fn skip_entry_data(&mut self) -> SdkResult<()> {
        // SAFETY: `self.raw` is valid.
        let rc = unsafe { ffi::archive_read_data_skip(self.raw) };
        if rc == ffi::ARCHIVE_OK || rc == ffi::ARCHIVE_WARN {
            Ok(())
        } else {
            Err(SdkError::io(format!(
                "libarchive data_skip failed ({rc}): {}",
                archive_error_msg(self.raw)
            )))
        }
    }
}

impl Drop for ArchiveReader<'_, '_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was created by `archive_read_new` and is freed strictly before
            // `self.state` so libarchive callbacks can never dereference freed memory.
            unsafe {
                let _ = ffi::archive_read_free(self.raw);
            }
            self.raw = ptr::null_mut();
        }
        if !self.state.is_null() {
            // SAFETY: `self.state` was allocated via `Box::into_raw` and `self.raw` is already freed.
            unsafe {
                drop(Box::from_raw(self.state));
            }
            self.state = ptr::null_mut();
        }
    }
}

#[allow(unsafe_code)]
unsafe fn read_entry_meta(entry: *mut ffi::ArchiveEntry) -> EntryMeta {
    // SAFETY: `entry` is a valid non-null `archive_entry*` returned by `archive_read_next_header`.
    let path_ptr = unsafe {
        let utf8 = ffi::archive_entry_pathname_utf8(entry);
        if utf8.is_null() {
            ffi::archive_entry_pathname(entry)
        } else {
            utf8
        }
    };
    let raw_path = if path_ptr.is_null() {
        String::new()
    } else {
        // SAFETY: `path_ptr` is a NUL-terminated C string owned by `entry`.
        unsafe { CStr::from_ptr(path_ptr) }
            .to_string_lossy()
            .into_owned()
    };

    // SAFETY: `entry` is valid.
    #[allow(clippy::unnecessary_cast)]
    let filetype = unsafe { ffi::archive_entry_filetype(entry) } as u32;
    let mode_kind = filetype & ffi::AE_IFMT;
    let is_regular_file = mode_kind == ffi::AE_IFREG || mode_kind == 0;

    // SAFETY: `entry` is valid.
    let known_len = if unsafe { ffi::archive_entry_size_is_set(entry) } != 0 {
        let sz = unsafe { ffi::archive_entry_size(entry) };
        u64::try_from(sz).ok()
    } else {
        None
    };

    // SAFETY: `entry` is valid.
    let is_encrypted = unsafe { ffi::archive_entry_is_encrypted(entry) } != 0;

    EntryMeta {
        raw_path,
        is_regular_file,
        known_len,
        is_encrypted,
    }
}

#[allow(unsafe_code)]
fn check_la(archive: *mut ffi::Archive, rc: c_int, op: &str) -> SdkResult<()> {
    if rc == ffi::ARCHIVE_OK || rc == ffi::ARCHIVE_WARN {
        Ok(())
    } else {
        Err(SdkError::io(format!(
            "libarchive {op} failed ({rc}): {}",
            archive_error_msg(archive)
        )))
    }
}

#[allow(unsafe_code)]
fn archive_error_msg(archive: *mut ffi::Archive) -> String {
    if archive.is_null() {
        return String::from("null archive handle");
    }
    // SAFETY: `archive` is valid.
    let ptr = unsafe { ffi::archive_error_string(archive) };
    if ptr.is_null() {
        String::from("unknown libarchive error")
    } else {
        // SAFETY: `ptr` is a NUL-terminated string owned by `archive`.
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn source_read_callback(
    _archive: *mut ffi::Archive,
    client_data: *mut c_void,
    buffer: *mut *const c_void,
) -> isize {
    if client_data.is_null() || buffer.is_null() {
        return -1;
    }
    // SAFETY: `client_data` points to `CallbackState` allocated via `Box::into_raw` and owned by `ArchiveReader`.
    let state = unsafe { &mut *(client_data.cast::<CallbackState<'_, '_>>()) };
    let res = if state.random_access {
        state.source.read_at(state.pos, &mut state.buf)
    } else {
        state.source.read(&mut state.buf)
    };
    match res {
        Ok(n) => {
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            state.pos = state.pos.saturating_add(n_u64);
            state.total_bytes_read = state.total_bytes_read.saturating_add(n_u64);
            // SAFETY: `buffer` is valid and `state.buf` stays alive until next callback or drop.
            unsafe {
                *buffer = state.buf.as_ptr().cast::<c_void>();
            }
            isize::try_from(n).unwrap_or(-1)
        }
        Err(_) => -1,
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn source_skip_callback(
    _archive: *mut ffi::Archive,
    client_data: *mut c_void,
    request: i64,
) -> i64 {
    if client_data.is_null() || request <= 0 {
        return 0;
    }
    // SAFETY: `client_data` points to `CallbackState` allocated via `Box::into_raw` and owned by `ArchiveReader`.
    let state = unsafe { &mut *(client_data.cast::<CallbackState<'_, '_>>()) };
    let req_u64 = u64::try_from(request).unwrap_or(0);
    if state.random_access {
        let target = state.pos.saturating_add(req_u64);
        let clamped = state.total_len.map_or(target, |len| target.min(len));
        let skipped = clamped.saturating_sub(state.pos);
        state.pos = clamped;
        return i64::try_from(skipped).unwrap_or(i64::MAX);
    }

    let mut remaining = req_u64;
    let mut total_skipped = 0u64;
    while remaining > 0 {
        let step =
            usize::try_from(remaining.min(state.buf.len() as u64)).unwrap_or(state.buf.len());
        match state.source.read(&mut state.buf[..step]) {
            Ok(0) => break,
            Ok(n) => {
                let n_u64 = u64::try_from(n).unwrap_or(0);
                state.pos = state.pos.saturating_add(n_u64);
                state.total_bytes_read = state.total_bytes_read.saturating_add(n_u64);
                total_skipped = total_skipped.saturating_add(n_u64);
                remaining = remaining.saturating_sub(n_u64);
            }
            Err(_) => return i64::from(ffi::ARCHIVE_FATAL),
        }
    }
    i64::try_from(total_skipped).unwrap_or(i64::MAX)
}

#[allow(unsafe_code)]
unsafe extern "C" fn source_seek_callback(
    _archive: *mut ffi::Archive,
    client_data: *mut c_void,
    offset: i64,
    whence: c_int,
) -> i64 {
    if client_data.is_null() {
        return i64::from(ffi::ARCHIVE_FATAL);
    }
    // SAFETY: `client_data` points to `CallbackState` allocated via `Box::into_raw` and owned by `ArchiveReader`.
    let state = unsafe { &mut *(client_data.cast::<CallbackState<'_, '_>>()) };
    let Some(total_len) = state.total_len else {
        return i64::from(ffi::ARCHIVE_FATAL);
    };
    let base: i128 = match whence {
        libc::SEEK_SET => 0,
        libc::SEEK_CUR => i128::from(state.pos),
        libc::SEEK_END => i128::from(total_len),
        _ => return i64::from(ffi::ARCHIVE_FATAL),
    };
    let next = base + i128::from(offset);
    if next < 0 || next > i128::from(total_len) {
        return i64::from(ffi::ARCHIVE_FATAL);
    }
    let next_u64 = u64::try_from(next).unwrap_or(total_len);
    state.pos = next_u64;
    i64::try_from(next_u64).unwrap_or(i64::MAX)
}

ads_plugin_sdk::export_native_plugin!(
    kind: extractor,
    plugin: LibarchiveExtractor,
    id: "ads-extractor-libarchive",
    version: env!("CARGO_PKG_VERSION"),
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_2,
);

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::path::PathBuf;
    use std::rc::Rc;

    use ads_plugin::manifest::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::traits::{ChildStreamOps, ExtractorSinkOps, ExtractorSourceOps};
    use ads_plugin_sdk::{
        AntiBombLimits, ChildStream, ExtractContext, ExtractOutcome, ExtractorPlugin,
        ExtractorSink, ExtractorSource, HostContext, LocatorSegment, NativePlugin, OffsetMap,
        ProbeInfo, ProbeMatch, ReadPlan, RecordField, RecordFieldV2, SdkError, SdkResult,
    };

    use super::{LibarchiveExtractor, normalize_and_validate_entry_path};

    struct MemSource {
        data: Vec<u8>,
        pos: usize,
        random_access: bool,
    }

    impl MemSource {
        fn new(data: Vec<u8>) -> Self {
            Self {
                data,
                pos: 0,
                random_access: true,
            }
        }
    }

    impl ExtractorSourceOps for MemSource {
        fn total_len(&self) -> Option<u64> {
            Some(self.data.len() as u64)
        }

        fn is_random_access(&self) -> bool {
            self.random_access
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

    #[derive(Debug, Default)]
    struct RecordedChild {
        path: String,
        data: Vec<u8>,
        finished: bool,
        aborted: bool,
    }

    struct VecChildOps {
        target: Rc<RefCell<Vec<RecordedChild>>>,
        idx: usize,
    }

    impl ChildStreamOps for VecChildOps {
        fn write(&mut self, data: &[u8]) -> SdkResult<()> {
            self.target.borrow_mut()[self.idx]
                .data
                .extend_from_slice(data);
            Ok(())
        }

        fn finish(&mut self) -> SdkResult<()> {
            self.target.borrow_mut()[self.idx].finished = true;
            Ok(())
        }

        fn abort(&mut self) {
            self.target.borrow_mut()[self.idx].aborted = true;
        }
    }

    #[derive(Default)]
    struct RecordingSink {
        children: Rc<RefCell<Vec<RecordedChild>>>,
        progress_count: usize,
        skipped_reason: Option<u32>,
        fail_open_child_with: Option<fn() -> SdkError>,
    }

    impl ExtractorSinkOps for RecordingSink {
        fn emit_chunk(
            &mut self,
            _text: &str,
            _base_offset: Option<u64>,
            _encoding: Option<&str>,
        ) -> SdkResult<()> {
            Ok(())
        }

        fn emit_chunk_v2(
            &mut self,
            _text: &str,
            _base_offset: Option<u64>,
            _encoding: Option<&str>,
            _offset_map: Option<&OffsetMap>,
        ) -> SdkResult<()> {
            Ok(())
        }

        fn push_locator(&mut self, _segment: LocatorSegment<'_>) -> SdkResult<()> {
            Ok(())
        }

        fn push_locator_v2(&mut self, _segment: LocatorSegment<'_>) -> SdkResult<()> {
            Ok(())
        }

        fn pop_locator(&mut self) {}

        fn open_child_stream<'b>(
            &'b mut self,
            entry_path: &str,
            _known_len: Option<u64>,
            _locator: Option<LocatorSegment<'_>>,
        ) -> SdkResult<ChildStream<'b>> {
            if let Some(make_err) = self.fail_open_child_with {
                return Err(make_err());
            }
            let mut list = self.children.borrow_mut();
            let idx = list.len();
            list.push(RecordedChild {
                path: entry_path.to_owned(),
                data: Vec::new(),
                finished: false,
                aborted: false,
            });
            drop(list);
            Ok(ChildStream::new(Box::new(VecChildOps {
                target: Rc::clone(&self.children),
                idx,
            })))
        }

        fn open_child_stream_v2<'b>(
            &'b mut self,
            entry_path: &str,
            known_len: Option<u64>,
            locator: Option<LocatorSegment<'_>>,
            _mime_hint: Option<&str>,
        ) -> SdkResult<ChildStream<'b>> {
            self.open_child_stream(entry_path, known_len, locator)
        }

        fn emit_record_batch(&mut self, _fields: &[RecordField<'_>]) -> SdkResult<()> {
            Ok(())
        }

        fn emit_record_batch_v2(&mut self, _fields: &[RecordFieldV2<'_>]) -> SdkResult<()> {
            Ok(())
        }

        fn emit_progress(
            &mut self,
            _scanned_bytes_delta: u64,
            _structural_unit: Option<&str>,
            _current: u64,
            _total: Option<u64>,
        ) -> SdkResult<()> {
            self.progress_count += 1;
            Ok(())
        }

        fn skip(&mut self, reason_code: u32) -> SdkResult<()> {
            self.skipped_reason = Some(reason_code);
            Ok(())
        }

        fn escalate(&mut self, _reason_code: u32, _detail: &str) -> SdkResult<()> {
            Ok(())
        }

        fn is_cancelled(&self) -> bool {
            false
        }
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    fn push_rar5_vint(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let mut byte = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn push_rar5_block(out: &mut Vec<u8>, header_body: &[u8], data: &[u8]) {
        let mut block = Vec::new();
        push_rar5_vint(&mut block, header_body.len() as u64);
        block.extend_from_slice(header_body);
        let crc = crc32_ieee(&block);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&block);
        out.extend_from_slice(data);
    }

    /// Builds a valid uncompressed RAR5 archive with the given `(path, payload)` entries.
    fn build_rar5(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mixed: Vec<(&str, &[u8], bool)> = entries
            .iter()
            .map(|&(name, data)| (name, data, false))
            .collect();
        build_rar5_mixed(&mixed)
    }

    /// Builds a valid RAR5 archive where individual entries may carry an `EX_CRYPT` extra record.
    fn build_rar5_mixed(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"Rar!\x1A\x07\x01\x00");

        // Main archive header: type=1, flags=0, archive_flags=0
        let mut main_hdr = Vec::new();
        push_rar5_vint(&mut main_hdr, 1); // header type = Main
        push_rar5_vint(&mut main_hdr, 0); // header flags
        push_rar5_vint(&mut main_hdr, 0); // archive flags
        push_rar5_block(&mut out, &main_hdr, &[]);

        for &(name, data, encrypted) in entries {
            let mut extra = Vec::new();
            if encrypted {
                let mut rec = Vec::new();
                push_rar5_vint(&mut rec, 0x01); // FHEXTRA_CRYPT
                push_rar5_vint(&mut rec, 0); // encryption version (AES-256)
                push_rar5_vint(&mut rec, 0); // encryption flags
                rec.push(15); // KDF count
                rec.extend_from_slice(&[0x22u8; 16]); // salt
                rec.extend_from_slice(&[0x33u8; 16]); // IV
                push_rar5_vint(&mut extra, rec.len() as u64);
                extra.extend_from_slice(&rec);

                // Include an empty EX_UOWNER record so libarchive's process_head_file_extra
                // returns ARCHIVE_OK (matching real RAR5 encoders that emit EX_HTIME/EX_UOWNER).
                let mut owner_rec = Vec::new();
                push_rar5_vint(&mut owner_rec, 0x06); // EX_UOWNER
                push_rar5_vint(&mut owner_rec, 0); // flags = 0
                push_rar5_vint(&mut extra, owner_rec.len() as u64);
                extra.extend_from_slice(&owner_rec);
            }

            let mut fh = Vec::new();
            push_rar5_vint(&mut fh, 2); // header type = File
            let hdr_flags = if encrypted { 0x0001 | 0x0002 } else { 0x0002 }; // HFL_EXTRA | HFL_DATA
            push_rar5_vint(&mut fh, hdr_flags);
            if encrypted {
                push_rar5_vint(&mut fh, extra.len() as u64); // extra area size
            }
            push_rar5_vint(&mut fh, data.len() as u64); // data size
            push_rar5_vint(&mut fh, 0x0004); // file flags: FFL_CRC32
            push_rar5_vint(&mut fh, data.len() as u64); // unpacked size
            push_rar5_vint(&mut fh, 0o100_644); // attributes
            fh.extend_from_slice(&crc32_ieee(data).to_le_bytes()); // data CRC32
            // Compression info: version=0 (RAR5), solid=0, method=0 (stored), dict=0
            push_rar5_vint(&mut fh, 0);
            push_rar5_vint(&mut fh, 1); // Host OS = Unix
            push_rar5_vint(&mut fh, name.len() as u64);
            fh.extend_from_slice(name.as_bytes());
            fh.extend_from_slice(&extra);
            push_rar5_block(&mut out, &fh, data);
        }

        // End of archive header: type=5, flags=0, end_flags=0
        let mut end_hdr = Vec::new();
        push_rar5_vint(&mut end_hdr, 5);
        push_rar5_vint(&mut end_hdr, 0);
        push_rar5_vint(&mut end_hdr, 0);
        push_rar5_block(&mut out, &end_hdr, &[]);

        out
    }

    /// Builds a valid SVR4 `newc` (`070701`) CPIO archive.
    fn build_cpio_newc(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let pad4 = |buf: &mut Vec<u8>| {
            while !buf.len().is_multiple_of(4) {
                buf.push(0);
            }
        };
        for (idx, (name, data)) in entries.iter().enumerate() {
            let name_len = name.len() + 1;
            let header = format!(
                "070701{:08X}{:08X}00000000000000000000000100000000{:08X}00000000000000000000000000000000{:08X}00000000",
                idx + 1,
                0o100_644u32,
                data.len(),
                name_len,
            );
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            pad4(&mut out);
            out.extend_from_slice(data);
            pad4(&mut out);
        }
        let trailer = "TRAILER!!!";
        let header = format!(
            "0707010000000000000000000000000000000000000001000000000000000000000000000000000000000000000000{:08X}00000000",
            trailer.len() + 1
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(trailer.as_bytes());
        out.push(0);
        pad4(&mut out);
        out
    }

    /// Builds a valid uncompressed Microsoft CAB (`MSCF`) archive with a single file.
    fn build_cab_single(name: &str, data: &[u8]) -> Vec<u8> {
        let cfheader_len = 36u32;
        let cffolder_len = 8u32;
        let cffile_len = 16u32 + u32::try_from(name.len()).unwrap() + 1;
        let coff_files = cfheader_len + cffolder_len;
        let coff_cab_start = coff_files + cffile_len;
        let cfdata_len = 8u32 + u32::try_from(data.len()).unwrap();
        let total_size = coff_cab_start + cfdata_len;

        let mut out = Vec::with_capacity(total_size as usize);
        // CFHEADER (36 bytes)
        out.extend_from_slice(b"MSCF");
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        out.extend_from_slice(&total_size.to_le_bytes()); // cbCabinet
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        out.extend_from_slice(&coff_files.to_le_bytes()); // coffFiles
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved3
        out.push(3); // versionMinor
        out.push(1); // versionMajor
        out.extend_from_slice(&1u16.to_le_bytes()); // cFolders
        out.extend_from_slice(&1u16.to_le_bytes()); // cFiles
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&1u16.to_le_bytes()); // setID
        out.extend_from_slice(&0u16.to_le_bytes()); // iCabinet

        // CFFOLDER (8 bytes)
        out.extend_from_slice(&coff_cab_start.to_le_bytes()); // coffCabStart
        out.extend_from_slice(&1u16.to_le_bytes()); // cCFData
        out.extend_from_slice(&0u16.to_le_bytes()); // typeCompress = NONE

        // CFFILE (16 + name + NUL)
        out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes()); // cbFile
        out.extend_from_slice(&0u32.to_le_bytes()); // uoffFolderStart
        out.extend_from_slice(&0u16.to_le_bytes()); // iFolder
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0x20u16.to_le_bytes()); // attribs (_A_ARCH)
        out.extend_from_slice(name.as_bytes());
        out.push(0);

        // CFDATA (8 + payload)
        out.extend_from_slice(&0u32.to_le_bytes()); // csum (0 = no checksum)
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes()); // cbData
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes()); // cbUncomp
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let manifest_toml = fs::read_to_string(dir.join("manifest.toml")).unwrap();
        let manifest = PluginManifest::from_toml_unchecked_core(&manifest_toml).unwrap();
        assert_eq!(manifest.id, "ads-extractor-libarchive");
        assert_eq!(manifest.isolation.as_str(), "out-of-process");
        let ext = manifest.extractor.expect("extractor section");
        assert_eq!(ext.format_name, "rar");
        assert!(ext.is_container);
        assert!(ext.requires_random_access);
        assert!(ext.supports_reveal_resolve);

        let schema_str = fs::read_to_string(dir.join("config.schema.json")).unwrap();
        let schema = ConfigSchema::from_json_str(&schema_str).unwrap();
        schema.validate_json_str("{}").unwrap();
        schema
            .validate_json_str(r#"{"read_chunk_bytes": 32768, "skip_unsafe_paths": true}"#)
            .unwrap();
        assert!(
            schema
                .validate_json_str(r#"{"read_chunk_bytes": 100}"#)
                .is_err()
        );

        let locales = PluginLocales::from_dir(&dir.join("locales")).unwrap();
        assert!(locales.localize("en", "read-chunk-bytes").is_some());
        assert!(locales.localize("ru", "read-chunk-bytes").is_some());
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        assert_eq!(
            normalize_and_validate_entry_path("./dir/file.txt").unwrap(),
            "dir/file.txt"
        );
        assert_eq!(
            normalize_and_validate_entry_path(r"dir\sub\file.txt").unwrap(),
            "dir/sub/file.txt"
        );
        assert_eq!(
            normalize_and_validate_entry_path("logs/2026-01-01T12:00:00Z.log").unwrap(),
            "logs/2026-01-01T12:00:00Z.log"
        );
        assert!(normalize_and_validate_entry_path("../evil.txt").is_err());
        assert!(normalize_and_validate_entry_path("a/../../evil.txt").is_err());
        assert!(normalize_and_validate_entry_path("/etc/passwd").is_err());
        assert!(normalize_and_validate_entry_path(r"C:\Windows\win.ini").is_err());
        assert!(normalize_and_validate_entry_path("./C:/evil.txt").is_err());
    }

    #[test]
    fn encrypted_rar5_head_crypt_returns_skipped_encrypted() {
        let host = HostContext::empty();
        let plugin = LibarchiveExtractor::init(&host, b"{}").unwrap();

        let mut enc_rar = Vec::new();
        enc_rar.extend_from_slice(b"Rar!\x1A\x07\x01\x00");
        // RAR5 HEAD_CRYPT block: header type = 4, flags = 0, encryption version = 0, enc flags = 0, kdf_count = 15, salt[16]
        let mut crypt_hdr = Vec::new();
        push_rar5_vint(&mut crypt_hdr, 4); // HEAD_CRYPT
        push_rar5_vint(&mut crypt_hdr, 0); // header flags
        push_rar5_vint(&mut crypt_hdr, 0); // encryption version (AES-256)
        push_rar5_vint(&mut crypt_hdr, 0); // encryption flags
        crypt_hdr.push(15); // KDF count
        crypt_hdr.extend_from_slice(&[0x11u8; 16]); // 16-byte salt
        push_rar5_block(&mut enc_rar, &crypt_hdr, &[]);

        let mut src_ops = MemSource::new(enc_rar);
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let ctx = ExtractContext {
            file_name: Some("encrypted.rar"),
            extension: Some("rar"),
            mime_hint: Some("application/vnd.rar"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        let outcome = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect("encrypted RAR5 should return Skipped(Encrypted)");
        assert_eq!(
            outcome,
            ExtractOutcome::Skipped {
                reason_code: ads_plugin::native_abi::ADS_SKIP_REASON_ENCRYPTED,
            }
        );
        assert_eq!(
            sink_ops.skipped_reason,
            Some(ads_plugin::native_abi::ADS_SKIP_REASON_ENCRYPTED)
        );
        assert_eq!(sink_ops.children.borrow().len(), 0);
    }

    #[test]
    fn probes_all_supported_archive_formats() {
        let host = HostContext::empty();
        let plugin = LibarchiveExtractor::init(&host, b"{}").unwrap();

        for magic in [
            &b"Rar!\x1A\x07\x00rest"[..],
            &b"Rar!\x1A\x07\x01\x00rest"[..],
            &b"MSCF\x00\x00"[..],
            &b"0707010000"[..],
            &b"\x37\x7A\xBC\xAF\x27\x1C\x00"[..],
        ] {
            let score = plugin
                .probe(&ProbeInfo {
                    head: magic,
                    tail: None,
                    file_name: Some("blob.bin"),
                    extension: Some("bin"),
                    mime_hint: None,
                    total_len: Some(magic.len() as u64),
                })
                .unwrap();
            assert!(score.supported);
            assert_eq!(score.probe_match, ProbeMatch::Magic);
        }

        let ext_score = plugin
            .probe(&ProbeInfo {
                head: b"unknown",
                tail: None,
                file_name: Some("disc.iso"),
                extension: Some("iso"),
                mime_hint: None,
                total_len: Some(7),
            })
            .unwrap();
        assert!(ext_score.supported);
        assert_eq!(ext_score.probe_match, ProbeMatch::ExtensionOnly);
    }

    #[test]
    fn extracts_rar5_blocks_traversal_and_enforces_bomb_limits() {
        let host = HostContext::empty();
        let plugin = LibarchiveExtractor::init(&host, b"{}").unwrap();

        let rar = build_rar5(&[
            ("../evil.txt", b"should be skipped"),
            ("nested/secret.txt", b"Card: 4111-1111-1111-1111"),
        ]);

        let mut src_ops = MemSource::new(rar.clone());
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let ctx = ExtractContext {
            file_name: Some("sample.rar"),
            extension: Some("rar"),
            mime_hint: Some("application/vnd.rar"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        let outcome = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect("rar5 extract");
        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("rar")),
            }
        );

        let children = sink_ops.children.borrow();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].path, "nested/secret.txt");
        assert!(children[0].finished);
        assert!(!children[0].aborted);
        assert_eq!(children[0].data, b"Card: 4111-1111-1111-1111");
        drop(children);

        // Reveal: resolve_archive_entry streams the requested entry
        let mut rev_src_ops = MemSource::new(rar);
        let mut rev_src = ExtractorSource::new(&mut rev_src_ops);
        let rev_children = Rc::new(RefCell::new(vec![RecordedChild {
            path: String::from("nested/secret.txt"),
            ..RecordedChild::default()
        }]));
        let out_child = ChildStream::new(Box::new(VecChildOps {
            target: Rc::clone(&rev_children),
            idx: 0,
        }));
        plugin
            .resolve_archive_entry(&host, &mut rev_src, "nested/secret.txt", out_child)
            .expect("resolve_archive_entry");
        assert!(rev_children.borrow()[0].finished);
        assert_eq!(rev_children.borrow()[0].data, b"Card: 4111-1111-1111-1111");

        // Bomb limit enforcement (max_expanded_bytes exceeded)
        let big_payload = vec![b'A'; 16 * 1024];
        let bomb_rar = build_rar5(&[("bomb.txt", &big_payload)]);
        let mut bomb_src_ops = MemSource::new(bomb_rar);
        let mut bomb_src = ExtractorSource::new(&mut bomb_src_ops);
        let mut bomb_sink_ops = RecordingSink::default();
        let mut bomb_sink = ExtractorSink::new(&mut bomb_sink_ops);
        let tight_ctx = ExtractContext {
            limits: AntiBombLimits {
                max_expanded_bytes: 4096,
                ..AntiBombLimits::default()
            },
            ..ctx
        };
        let err = plugin
            .extract_stream_v2(&host, &mut bomb_src, &tight_ctx, &mut bomb_sink)
            .unwrap_err();
        assert_eq!(err.status(), ads_plugin_sdk::ADS_ERR_RESOURCE_LIMIT);
    }

    #[test]
    fn extracts_cpio_and_cab_with_accurate_detected_format() {
        let host = HostContext::empty();
        let plugin = LibarchiveExtractor::init(&host, b"{}").unwrap();
        let base_ctx = ExtractContext {
            file_name: None,
            extension: None,
            mime_hint: None,
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        // CPIO
        let cpio = build_cpio_newc(&[
            ("../bad.txt", b"nope"),
            ("reports/pii.txt", b"SSN: 123-45-6789"),
        ]);
        let mut cpio_src_ops = MemSource::new(cpio);
        let mut cpio_src = ExtractorSource::new(&mut cpio_src_ops);
        let mut cpio_sink_ops = RecordingSink::default();
        let mut cpio_sink = ExtractorSink::new(&mut cpio_sink_ops);
        let cpio_out = plugin
            .extract_stream_v2(&host, &mut cpio_src, &base_ctx, &mut cpio_sink)
            .expect("cpio extract");
        assert_eq!(
            cpio_out,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("cpio")),
            }
        );
        assert_eq!(cpio_sink_ops.children.borrow().len(), 1);
        assert_eq!(cpio_sink_ops.children.borrow()[0].path, "reports/pii.txt");
        assert_eq!(cpio_sink_ops.children.borrow()[0].data, b"SSN: 123-45-6789");

        // CAB
        let cab = build_cab_single("payload.txt", b"Token: ABC-123456");
        let mut cab_src_ops = MemSource::new(cab);
        let mut cab_src = ExtractorSource::new(&mut cab_src_ops);
        let mut cab_sink_ops = RecordingSink::default();
        let mut cab_sink = ExtractorSink::new(&mut cab_sink_ops);
        let cab_out = plugin
            .extract_stream_v2(&host, &mut cab_src, &base_ctx, &mut cab_sink)
            .expect("cab extract");
        assert_eq!(
            cab_out,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("cab")),
            }
        );
        assert_eq!(cab_sink_ops.children.borrow().len(), 1);
        assert_eq!(cab_sink_ops.children.borrow()[0].path, "payload.txt");
        assert_eq!(cab_sink_ops.children.borrow()[0].data, b"Token: ABC-123456");
    }

    #[test]
    fn resolve_archive_entry_rejects_unsafe_path() {
        let host = HostContext::empty();
        let plugin = LibarchiveExtractor::init(&host, b"{}").unwrap();
        let mut src_ops = MemSource::new(Vec::new());
        let mut src = ExtractorSource::new(&mut src_ops);
        let children = Rc::new(RefCell::new(vec![RecordedChild::default()]));
        let out_child = ChildStream::new(Box::new(VecChildOps {
            target: Rc::clone(&children),
            idx: 0,
        }));
        let err = plugin
            .resolve_archive_entry(&host, &mut src, "../secret.txt", out_child)
            .unwrap_err();
        assert_eq!(err.status(), SdkError::invalid_argument("").status());
    }

    #[test]
    fn mixed_encrypted_and_plain_rar5_extracts_plain_entry() {
        let host = HostContext::empty();
        let plugin = LibarchiveExtractor::init(&host, b"{}").unwrap();

        let mixed_rar = build_rar5_mixed(&[
            ("locked.bin", &[0xAAu8; 32], true),
            ("docs/plain.txt", b"Visible PII: 4532-0151-1283-0366", false),
        ]);

        let mut src_ops = MemSource::new(mixed_rar);
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let ctx = ExtractContext {
            file_name: Some("mixed.rar"),
            extension: Some("rar"),
            mime_hint: Some("application/vnd.rar"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        let outcome = plugin
            .extract_stream_v2(&host, &mut src, &ctx, &mut sink)
            .expect("mixed archive should extract unencrypted entries");
        assert_eq!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("rar")),
            }
        );
        assert_eq!(sink_ops.skipped_reason, None);
        let children = sink_ops.children.borrow();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].path, "docs/plain.txt");
        assert!(children[0].finished);
        assert_eq!(children[0].data, b"Visible PII: 4532-0151-1283-0366");
    }

    #[test]
    fn mixed_archive_resource_limit_is_not_masked_as_skipped_encrypted() {
        let host = HostContext::empty();
        let plugin = LibarchiveExtractor::init(&host, b"{}").unwrap();

        let base_ctx = ExtractContext {
            file_name: Some("mixed.rar"),
            extension: Some("rar"),
            mime_hint: Some("application/vnd.rar"),
            read_plan: ReadPlan::Full,
            limits: AntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        };

        // 1) max_entries counts encrypted entries before skipping them
        let two_encrypted = build_rar5_mixed(&[
            ("enc1.bin", &[0x11u8; 16], true),
            ("enc2.bin", &[0x22u8; 16], true),
        ]);
        let mut src_ops = MemSource::new(two_encrypted);
        let mut src = ExtractorSource::new(&mut src_ops);
        let mut sink_ops = RecordingSink::default();
        let mut sink = ExtractorSink::new(&mut sink_ops);
        let max_entries_ctx = ExtractContext {
            limits: AntiBombLimits {
                max_entries: 1,
                ..AntiBombLimits::default()
            },
            ..base_ctx
        };
        let err = plugin
            .extract_stream_v2(&host, &mut src, &max_entries_ctx, &mut sink)
            .unwrap_err();
        assert_eq!(err.status(), ads_plugin_sdk::ADS_ERR_RESOURCE_LIMIT);
        assert_eq!(sink_ops.skipped_reason, None);

        // 2) ADS_ERR_RESOURCE_LIMIT from stream_entry_into_child after seeing an encrypted entry
        // must NOT be converted to Skipped(Encrypted)
        let mixed_rar = build_rar5_mixed(&[
            ("locked.bin", &[0xAAu8; 32], true),
            ("plain.txt", b"payload", false),
        ]);
        let mut src_ops2 = MemSource::new(mixed_rar);
        let mut src2 = ExtractorSource::new(&mut src_ops2);
        let mut sink_ops2 = RecordingSink {
            fail_open_child_with: Some(|| SdkError::resource_limit("bomb limit reached")),
            ..RecordingSink::default()
        };
        let mut sink2 = ExtractorSink::new(&mut sink_ops2);
        let err2 = plugin
            .extract_stream_v2(&host, &mut src2, &base_ctx, &mut sink2)
            .unwrap_err();
        assert_eq!(err2.status(), ads_plugin_sdk::ADS_ERR_RESOURCE_LIMIT);
        assert_eq!(sink_ops2.skipped_reason, None);
    }
}
