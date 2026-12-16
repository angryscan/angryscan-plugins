//! Reference `wasm-wit` (`ads:plugin@1.2.0`) streaming extractor fixture.

pub mod core;

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code, clippy::all, clippy::pedantic)]
mod wit_bindings {
    use std::sync::{Mutex, OnceLock};

    use crate::core::{CoreEvent, CoreLocator, EngineState, FORMAT_NAME};

    wit_bindgen::generate!({
        path: "../../../../angryscan/spec/wit-v1_2",
        world: "extractor-plugin",
    });

    use ads::plugin::types::{
        ChildChunkEvent, ChildOpenEvent, ChildStreamMeta, ChunkData, ExtractOutcome,
    };
    use exports::ads::plugin::extractor::{
        ExtractContext, ExtractorCapabilities, ExtractorEvent, Guest as ExtractorGuest,
        LocatorSegmentDto, PluginError, ProbeInfo, ProbeResult, ResolvedLocatorText,
    };
    use exports::ads::plugin::lifecycle::Guest as LifecycleGuest;

    const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;
    const HOST_READ_CHUNK: u32 = 65_536;

    fn state() -> &'static Mutex<EngineState> {
        static STATE: OnceLock<Mutex<EngineState>> = OnceLock::new();
        STATE.get_or_init(|| Mutex::new(EngineState::new()))
    }

    fn map_err((code, message): (u32, String)) -> PluginError {
        PluginError { code, message }
    }

    fn read_all_source(source_id: u64) -> Result<Vec<u8>, PluginError> {
        let mut out = Vec::new();
        loop {
            let Some(chunk) = ads::plugin::host_source::read(source_id, HOST_READ_CHUNK)? else {
                break;
            };
            if chunk.is_empty() {
                break;
            }
            if out.len().saturating_add(chunk.len()) > MAX_SOURCE_BYTES {
                return Err(PluginError {
                    code: crate::core::ERR_INVALID_INPUT,
                    message: format!("source exceeds {MAX_SOURCE_BYTES} byte limit"),
                });
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    struct Component;

    impl LifecycleGuest for Component {
        fn configure(config_json: String) -> Result<(), PluginError> {
            let mut guard = state().lock().map_err(|_| PluginError {
                code: crate::core::ERR_INVALID_ARGUMENT,
                message: String::from("engine state mutex poisoned"),
            })?;
            guard.configure(&config_json).map_err(map_err)
        }
    }

    impl ExtractorGuest for Component {
        fn capabilities() -> Result<ExtractorCapabilities, PluginError> {
            Ok(ExtractorCapabilities {
                format_name: String::from(FORMAT_NAME),
                supported_formats: vec![String::from(FORMAT_NAME)],
                is_container: true,
                supports_fast_scan: false,
                supports_structured_records: false,
                supports_random_access_striping: false,
                requires_random_access: false,
                supports_reveal_resolve: true,
            })
        }

        fn probe(info: ProbeInfo) -> Result<ProbeResult, PluginError> {
            let (supported, confidence) = EngineState::probe(
                &info.head,
                info.extension.as_deref(),
                info.mime_hint.as_deref(),
            );
            Ok(ProbeResult {
                supported,
                confidence,
            })
        }

        fn open_stream(source_id: u64, _ctx: ExtractContext) -> Result<u64, PluginError> {
            let raw = read_all_source(source_id)?;
            let mut guard = state().lock().map_err(|_| PluginError {
                code: crate::core::ERR_INVALID_HANDLE,
                message: String::from("engine state mutex poisoned"),
            })?;
            guard.open_stream(&raw).map_err(map_err)
        }

        fn next_chunk(handle: u64, max_bytes: u32) -> Result<Option<Vec<u8>>, PluginError> {
            let mut guard = state().lock().map_err(|_| PluginError {
                code: crate::core::ERR_INVALID_HANDLE,
                message: String::from("engine state mutex poisoned"),
            })?;
            guard.next_chunk(handle, max_bytes).map_err(map_err)
        }

        fn next_event(handle: u64, max_bytes: u32) -> Result<Option<ExtractorEvent>, PluginError> {
            let mut guard = state().lock().map_err(|_| PluginError {
                code: crate::core::ERR_INVALID_HANDLE,
                message: String::from("engine state mutex poisoned"),
            })?;
            let Some(ev) = guard.next_event(handle, max_bytes).map_err(map_err)? else {
                return Ok(None);
            };
            let mapped = match ev {
                CoreEvent::Chunk { data, base_offset } => ExtractorEvent::Chunk(ChunkData {
                    data,
                    base_offset: Some(base_offset),
                    encoding: Some(String::from("utf-8")),
                    offset_map: None,
                }),
                CoreEvent::ChildOpen {
                    child_id,
                    entry_path,
                    known_len,
                } => ExtractorEvent::ChildOpen(ChildOpenEvent {
                    child_id,
                    meta: ChildStreamMeta {
                        entry_path: entry_path.clone(),
                        known_len: Some(known_len),
                        locator: LocatorSegmentDto::ArchiveEntry(entry_path),
                        mime_hint: Some(String::from("text/plain")),
                    },
                }),
                CoreEvent::ChildChunk { child_id, data } => {
                    ExtractorEvent::ChildChunk(ChildChunkEvent { child_id, data })
                }
                CoreEvent::ChildFinish { child_id } => ExtractorEvent::ChildFinish(child_id),
                CoreEvent::Completed {
                    estimated,
                    encoding,
                    detected_format,
                } => ExtractorEvent::Completed(ExtractOutcome {
                    estimated,
                    encoding,
                    detected_format,
                }),
            };
            Ok(Some(mapped))
        }

        fn close_stream(handle: u64) {
            if let Ok(mut guard) = state().lock() {
                guard.close_stream(handle);
            }
        }

        fn resolve_locator_text(
            source_id: u64,
            segments: Vec<LocatorSegmentDto>,
        ) -> Result<Option<ResolvedLocatorText>, PluginError> {
            let raw = read_all_source(source_id)?;
            let core_segments: Vec<CoreLocator> = segments
                .into_iter()
                .map(|seg| match seg {
                    LocatorSegmentDto::FileByteRange(range) => CoreLocator::FileByteRange {
                        start: range.start,
                        end: range.end,
                    },
                    LocatorSegmentDto::DocumentPage(page) => CoreLocator::DocumentPage(page),
                    _ => CoreLocator::Other,
                })
                .collect();
            let Some(resolved) =
                EngineState::resolve_locator_text(&raw, &core_segments).map_err(map_err)?
            else {
                return Ok(None);
            };
            Ok(Some(ResolvedLocatorText {
                text: resolved.text,
                format: resolved.format,
                schema: None,
                table: None,
                row_locator: None,
                column_name: None,
                header_line: None,
            }))
        }

        fn resolve_archive_entry(
            source_id: u64,
            entry_path: String,
        ) -> Result<Option<u64>, PluginError> {
            let raw = read_all_source(source_id)?;
            let mut guard = state().lock().map_err(|_| PluginError {
                code: crate::core::ERR_INVALID_HANDLE,
                message: String::from("engine state mutex poisoned"),
            })?;
            guard.open_archive_entry(&raw, &entry_path).map_err(map_err)
        }
    }

    export!(Component);
}
