//! Apache Parquet Stage B post-scan exporter plugin (`ADS_ABI_V1` v1.2).
//!
//! Writes scanned objects (`Affected`, `Clean`, `Skipped`, `Errored`), findings, and distinct
//! values into a single unified Apache Parquet file with a `record_type` discriminator column
//! (`"object" | "finding" | "distinct"`).
//!
//! # Privacy & Cancellation
//! - `value_hmac` is recorded ONLY when explicitly provided (`Some(...)`) by the host.
//! - `raw_value` is recorded ONLY when explicitly provided (`Some(...)`) by the host.
//! - Checks `sink.is_cancelled()` regularly and releases buffers cleanly on `abort_export`
//!   without writing a truncated or corrupt Parquet file.

use std::ffi::CStr;
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use ads_plugin_sdk::{
    ExportDistinct, ExportDistinctV2, ExportFinding, ExportFindingV2, ExportObject,
    ExportObjectStatus, ExportObjectV2, ExportSink, ExporterPlugin, HostContext, NativePlugin,
    SdkError, SdkResult, Severity,
};
use arrow_array::builder::{StringBuilder, UInt16Builder, UInt32Builder, UInt64Builder};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema, SchemaRef};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, GzipLevel, ZstdLevel};
use parquet::file::metadata::KeyValue;
use parquet::file::properties::WriterProperties;
use serde::Deserialize;

const DEFAULT_ROW_GROUP_SIZE: usize = 65_536;
const MIN_ROW_GROUP_SIZE: usize = 100;
const MAX_ROW_GROUP_SIZE: usize = 1_000_000;
const SINK_WRITE_CHUNK_BYTES: usize = 256 * 1024;
/// Maximum capacity retained by [`SharedDrainBuffer`] after draining a row group to [`ExportSink`].
const MAX_RETAINED_DRAIN_BUFFER_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Default)]
struct ZeroingBuffer {
    bytes: Vec<u8>,
    #[cfg(test)]
    peak_len: usize,
}

impl ZeroingBuffer {
    fn scrub_and_clear(&mut self) {
        if !self.bytes.is_empty() {
            self.bytes.fill(0);
            std::hint::black_box(self.bytes.as_mut_slice());
            self.bytes.clear();
        }
        if self.bytes.capacity() > MAX_RETAINED_DRAIN_BUFFER_BYTES {
            self.bytes.shrink_to(MAX_RETAINED_DRAIN_BUFFER_BYTES);
        }
    }
}

impl Drop for ZeroingBuffer {
    fn drop(&mut self) {
        if !self.bytes.is_empty() {
            self.bytes.fill(0);
            std::hint::black_box(self.bytes.as_mut_slice());
            self.bytes.clear();
        }
    }
}

/// Compact `Write + Send` shared in-memory drain buffer coupling [`ArrowWriter`] to [`ExportSink`]
/// without unbounded `O(total_findings)` accumulation or disk/tmpfs spill.
#[derive(Debug, Clone, Default)]
struct SharedDrainBuffer {
    inner: Arc<Mutex<ZeroingBuffer>>,
}

impl SharedDrainBuffer {
    fn drain_to_sink(&self, sink: &mut ExportSink<'_>) -> SdkResult<()> {
        struct ScrubGuard<'a>(&'a mut ZeroingBuffer);
        impl Drop for ScrubGuard<'_> {
            fn drop(&mut self) {
                self.0.scrub_and_clear();
            }
        }

        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.bytes.is_empty() {
            if guard.bytes.capacity() > MAX_RETAINED_DRAIN_BUFFER_BYTES {
                guard.bytes.shrink_to(MAX_RETAINED_DRAIN_BUFFER_BYTES);
            }
            return Ok(());
        }
        let scrub_guard = ScrubGuard(&mut guard);
        for chunk in scrub_guard.0.bytes.chunks(SINK_WRITE_CHUNK_BYTES) {
            if sink.is_cancelled() {
                return Err(SdkError::io("export cancelled"));
            }
            sink.write_all(chunk)?;
        }
        Ok(())
    }

    fn scrub(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.scrub_and_clear();
    }

    #[cfg(test)]
    fn peak_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .peak_len
    }

    #[cfg(test)]
    fn retained_capacity(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .bytes
            .capacity()
    }
}

impl Write for SharedDrainBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.bytes.extend_from_slice(buf);
        #[cfg(test)]
        if guard.bytes.len() > guard.peak_len {
            guard.peak_len = guard.bytes.len();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ParquetExporterConfig {
    compression: String,
    row_group_size: usize,
}

impl Default for ParquetExporterConfig {
    fn default() -> Self {
        Self {
            compression: String::from("zstd"),
            row_group_size: DEFAULT_ROW_GROUP_SIZE,
        }
    }
}

impl ParquetExporterConfig {
    fn compression_codec(&self) -> SdkResult<Compression> {
        match self.compression.to_ascii_lowercase().as_str() {
            "zstd" => Ok(Compression::ZSTD(ZstdLevel::default())),
            "snappy" => Ok(Compression::SNAPPY),
            "gzip" => Ok(Compression::GZIP(GzipLevel::default())),
            "uncompressed" => Ok(Compression::UNCOMPRESSED),
            other => Err(SdkError::invalid_argument(format!(
                "unsupported parquet compression codec '{other}'"
            ))),
        }
    }
}

/// Native `ADS_ABI_V1` v1.2 Apache Parquet post-scan exporter plugin.
#[derive(Debug)]
pub struct ParquetExporter {
    config: ParquetExporterConfig,
}

/// Per-export session streaming completed Parquet row groups through a bounded, zeroizing
/// in-memory buffer into [`ExportSink`] during row-group flushes and `finish_export`.
pub struct ParquetExportSession {
    schema: SchemaRef,
    writer: ArrowWriter<SharedDrainBuffer>,
    drain_buf: SharedDrainBuffer,
    row_group_size: usize,
    buffered_rows: usize,
    cols: ColumnBuilders,
}

impl std::fmt::Debug for ParquetExportSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParquetExportSession")
            .field("row_group_size", &self.row_group_size)
            .field("buffered_rows", &self.buffered_rows)
            .finish_non_exhaustive()
    }
}

struct ColumnBuilders {
    record_type: StringBuilder,
    object_status: StringBuilder,
    object_id: UInt64Builder,
    source_uri: StringBuilder,
    format: StringBuilder,
    total_bytes: UInt64Builder,
    scanned_bytes: UInt64Builder,
    finding_count: UInt64Builder,
    distinct_value_count: UInt64Builder,
    skip_reason: StringBuilder,
    error_message: StringBuilder,
    severity: StringBuilder,
    confidence_bp: UInt16Builder,
    detector_key: StringBuilder,
    detector_name: StringBuilder,
    category: StringBuilder,
    jurisdiction: StringBuilder,
    masked_preview: StringBuilder,
    locator: StringBuilder,
    sanitized_context: StringBuilder,
    raw_value: StringBuilder,
    reveal_status: UInt32Builder,
    value_hmac: StringBuilder,
    total_count: UInt64Builder,
    affected_object_count: UInt64Builder,
}

impl ColumnBuilders {
    fn new() -> Self {
        Self {
            record_type: StringBuilder::new(),
            object_status: StringBuilder::new(),
            object_id: UInt64Builder::new(),
            source_uri: StringBuilder::new(),
            format: StringBuilder::new(),
            total_bytes: UInt64Builder::new(),
            scanned_bytes: UInt64Builder::new(),
            finding_count: UInt64Builder::new(),
            distinct_value_count: UInt64Builder::new(),
            skip_reason: StringBuilder::new(),
            error_message: StringBuilder::new(),
            severity: StringBuilder::new(),
            confidence_bp: UInt16Builder::new(),
            detector_key: StringBuilder::new(),
            detector_name: StringBuilder::new(),
            category: StringBuilder::new(),
            jurisdiction: StringBuilder::new(),
            masked_preview: StringBuilder::new(),
            locator: StringBuilder::new(),
            sanitized_context: StringBuilder::new(),
            raw_value: StringBuilder::new(),
            reveal_status: UInt32Builder::new(),
            value_hmac: StringBuilder::new(),
            total_count: UInt64Builder::new(),
            affected_object_count: UInt64Builder::new(),
        }
    }

    fn finish_batch(&mut self, schema: &SchemaRef) -> SdkResult<RecordBatch> {
        let arrays: Vec<ArrayRef> = vec![
            Arc::new(self.record_type.finish()),
            Arc::new(self.object_status.finish()),
            Arc::new(self.object_id.finish()),
            Arc::new(self.source_uri.finish()),
            Arc::new(self.format.finish()),
            Arc::new(self.total_bytes.finish()),
            Arc::new(self.scanned_bytes.finish()),
            Arc::new(self.finding_count.finish()),
            Arc::new(self.distinct_value_count.finish()),
            Arc::new(self.skip_reason.finish()),
            Arc::new(self.error_message.finish()),
            Arc::new(self.severity.finish()),
            Arc::new(self.confidence_bp.finish()),
            Arc::new(self.detector_key.finish()),
            Arc::new(self.detector_name.finish()),
            Arc::new(self.category.finish()),
            Arc::new(self.jurisdiction.finish()),
            Arc::new(self.masked_preview.finish()),
            Arc::new(self.locator.finish()),
            Arc::new(self.sanitized_context.finish()),
            Arc::new(self.raw_value.finish()),
            Arc::new(self.reveal_status.finish()),
            Arc::new(self.value_hmac.finish()),
            Arc::new(self.total_count.finish()),
            Arc::new(self.affected_object_count.finish()),
        ];
        RecordBatch::try_new(Arc::clone(schema), arrays)
            .map_err(|err| SdkError::io(format!("failed to build Arrow RecordBatch: {err}")))
    }
}

fn export_schema() -> SchemaRef {
    Arc::new(Schema::new(vec![
        Field::new("record_type", DataType::Utf8, false),
        Field::new("object_status", DataType::Utf8, true),
        Field::new("object_id", DataType::UInt64, true),
        Field::new("source_uri", DataType::Utf8, true),
        Field::new("format", DataType::Utf8, true),
        Field::new("total_bytes", DataType::UInt64, true),
        Field::new("scanned_bytes", DataType::UInt64, true),
        Field::new("finding_count", DataType::UInt64, true),
        Field::new("distinct_value_count", DataType::UInt64, true),
        Field::new("skip_reason", DataType::Utf8, true),
        Field::new("error_message", DataType::Utf8, true),
        Field::new("severity", DataType::Utf8, true),
        Field::new("confidence_bp", DataType::UInt16, true),
        Field::new("detector_key", DataType::Utf8, true),
        Field::new("detector_name", DataType::Utf8, true),
        Field::new("category", DataType::Utf8, true),
        Field::new("jurisdiction", DataType::Utf8, true),
        Field::new("masked_preview", DataType::Utf8, true),
        Field::new("locator", DataType::Utf8, true),
        Field::new("sanitized_context", DataType::Utf8, true),
        Field::new("raw_value", DataType::Utf8, true),
        Field::new("reveal_status", DataType::UInt32, true),
        Field::new("value_hmac", DataType::Utf8, true),
        Field::new("total_count", DataType::UInt64, true),
        Field::new("affected_object_count", DataType::UInt64, true),
    ]))
}

impl ParquetExportSession {
    fn maybe_flush_batch(&mut self, sink: &mut ExportSink<'_>) -> SdkResult<()> {
        if self.buffered_rows >= self.row_group_size {
            self.flush_batch(sink)?;
        }
        Ok(())
    }

    fn flush_batch(&mut self, sink: &mut ExportSink<'_>) -> SdkResult<()> {
        self.write_pending_batch()?;
        self.drain_buf.drain_to_sink(sink)
    }

    fn write_pending_batch(&mut self) -> SdkResult<()> {
        if self.buffered_rows == 0 {
            return Ok(());
        }
        let batch = self.cols.finish_batch(&self.schema)?;
        self.writer
            .write(&batch)
            .map_err(|err| SdkError::io(format!("failed to write Parquet batch: {err}")))?;
        self.buffered_rows = 0;
        Ok(())
    }
}

fn status_str(status: ExportObjectStatus) -> &'static str {
    match status {
        ExportObjectStatus::Affected => "affected",
        ExportObjectStatus::Clean => "clean",
        ExportObjectStatus::Skipped => "skipped",
        ExportObjectStatus::Errored => "errored",
    }
}

fn severity_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

impl NativePlugin for ParquetExporter {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config: ParquetExporterConfig = if cfg_json.is_empty() {
            ParquetExporterConfig::default()
        } else {
            serde_json::from_slice(cfg_json).map_err(|err| {
                SdkError::invalid_argument(format!("invalid parquet exporter config JSON: {err}"))
            })?
        };
        let _ = config.compression_codec()?;
        if !(MIN_ROW_GROUP_SIZE..=MAX_ROW_GROUP_SIZE).contains(&config.row_group_size) {
            return Err(SdkError::invalid_argument(
                "row_group_size must be within 100..=1000000",
            ));
        }
        Ok(Self { config })
    }
}

impl ExporterPlugin for ParquetExporter {
    type ExportSession = ParquetExportSession;

    const FORMAT_ID: &'static CStr = c"parquet";
    const SUPPORTS_STREAMING: bool = false;

    fn begin_export(
        &self,
        meta_json: &[u8],
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<Self::ExportSession> {
        if sink.is_cancelled() {
            return Err(SdkError::io("export cancelled"));
        }
        let schema = export_schema();
        let compression = self.config.compression_codec()?;
        let mut props_builder = WriterProperties::builder()
            .set_compression(compression)
            .set_max_row_group_size(self.config.row_group_size);
        if !meta_json.is_empty()
            && let Ok(meta_str) = std::str::from_utf8(meta_json)
        {
            props_builder = props_builder.set_key_value_metadata(Some(vec![KeyValue::new(
                String::from("ads.scan_meta_json"),
                Some(meta_str.to_owned()),
            )]));
        }
        let drain_buf = SharedDrainBuffer::default();
        let writer = ArrowWriter::try_new(
            drain_buf.clone(),
            Arc::clone(&schema),
            Some(props_builder.build()),
        )
        .map_err(|err| SdkError::io(format!("failed to initialize Parquet writer: {err}")))?;

        Ok(ParquetExportSession {
            schema,
            writer,
            drain_buf,
            row_group_size: self.config.row_group_size,
            buffered_rows: 0,
            cols: ColumnBuilders::new(),
        })
    }

    fn begin_export_v2(
        &self,
        _host: &HostContext<'_>,
        meta_json: &[u8],
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<Self::ExportSession> {
        self.begin_export(meta_json, sink)
    }

    fn write_object(
        &self,
        session: &mut Self::ExportSession,
        object: &ExportObject<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        let status = if object.finding_count > 0 {
            ExportObjectStatus::Affected
        } else {
            ExportObjectStatus::Clean
        };
        let dto = ExportObjectV2 {
            status,
            object_id: object.object_id,
            source_uri: object.source_uri,
            format: object.format,
            total_bytes: object.total_bytes,
            finding_count: object.finding_count,
            scanned_bytes: object.total_bytes,
            distinct_value_count: 0,
            skip_reason: None,
            error_message: None,
        };
        self.write_object_v2(session, &dto, sink)
    }

    fn write_object_v2(
        &self,
        session: &mut Self::ExportSession,
        object: &ExportObjectV2<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        if sink.is_cancelled() {
            return Err(SdkError::io("export cancelled"));
        }
        let c = &mut session.cols;
        c.record_type.append_value("object");
        c.object_status.append_value(status_str(object.status));
        c.object_id.append_value(object.object_id);
        c.source_uri.append_value(object.source_uri);
        c.format.append_option(object.format);
        c.total_bytes.append_value(object.total_bytes);
        c.scanned_bytes.append_value(object.scanned_bytes);
        c.finding_count.append_value(object.finding_count);
        c.distinct_value_count
            .append_value(object.distinct_value_count);
        c.skip_reason.append_option(object.skip_reason);
        c.error_message.append_option(object.error_message);
        c.severity.append_null();
        c.confidence_bp.append_null();
        c.detector_key.append_null();
        c.detector_name.append_null();
        c.category.append_null();
        c.jurisdiction.append_null();
        c.masked_preview.append_null();
        c.locator.append_null();
        c.sanitized_context.append_null();
        c.raw_value.append_null();
        c.reveal_status.append_null();
        c.value_hmac.append_null();
        c.total_count.append_null();
        c.affected_object_count.append_null();

        session.buffered_rows += 1;
        session.maybe_flush_batch(sink)
    }

    fn write_finding(
        &self,
        session: &mut Self::ExportSession,
        finding: &ExportFinding<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        let dto = ExportFindingV2 {
            severity: finding.severity,
            confidence_bp: finding.confidence_bp,
            object_id: finding.object_id,
            source_uri: finding.source_uri,
            format: finding.format,
            detector_key: finding.detector_key,
            detector_name: finding.detector_name,
            category: finding.category,
            jurisdiction: finding.jurisdiction,
            masked_preview: finding.masked_preview,
            locator: finding.locator,
            sanitized_context: finding.sanitized_context,
            raw_value: finding.raw_value,
            reveal_status: finding.reveal_status,
            value_hmac: None,
        };
        self.write_finding_v2(session, &dto, sink)
    }

    fn write_finding_v2(
        &self,
        session: &mut Self::ExportSession,
        finding: &ExportFindingV2<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        if sink.is_cancelled() {
            return Err(SdkError::io("export cancelled"));
        }
        let c = &mut session.cols;
        c.record_type.append_value("finding");
        c.object_status.append_null();
        c.object_id.append_value(finding.object_id);
        c.source_uri.append_value(finding.source_uri);
        c.format.append_option(finding.format);
        c.total_bytes.append_null();
        c.scanned_bytes.append_null();
        c.finding_count.append_null();
        c.distinct_value_count.append_null();
        c.skip_reason.append_null();
        c.error_message.append_null();
        c.severity.append_value(severity_str(finding.severity));
        c.confidence_bp.append_value(finding.confidence_bp);
        c.detector_key.append_value(finding.detector_key);
        c.detector_name.append_value(finding.detector_name);
        c.category.append_value(finding.category);
        c.jurisdiction.append_option(finding.jurisdiction);
        c.masked_preview.append_value(finding.masked_preview);
        c.locator.append_value(finding.locator);
        c.sanitized_context.append_option(finding.sanitized_context);
        c.raw_value.append_option(finding.raw_value);
        c.reveal_status.append_value(finding.reveal_status);
        c.value_hmac.append_option(finding.value_hmac);
        c.total_count.append_null();
        c.affected_object_count.append_null();

        session.buffered_rows += 1;
        session.maybe_flush_batch(sink)
    }

    fn write_distinct(
        &self,
        session: &mut Self::ExportSession,
        distinct: &ExportDistinct<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        let dto = ExportDistinctV2 {
            severity: distinct.severity,
            total_count: distinct.total_count,
            affected_object_count: distinct.affected_object_count,
            detector_key: distinct.detector_key,
            detector_name: distinct.detector_name,
            category: distinct.category,
            masked_preview: distinct.masked_preview,
            raw_value: distinct.raw_value,
            reveal_status: distinct.reveal_status,
            value_hmac: None,
        };
        self.write_distinct_v2(session, &dto, sink)
    }

    fn write_distinct_v2(
        &self,
        session: &mut Self::ExportSession,
        distinct: &ExportDistinctV2<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        if sink.is_cancelled() {
            return Err(SdkError::io("export cancelled"));
        }
        let c = &mut session.cols;
        c.record_type.append_value("distinct");
        c.object_status.append_null();
        c.object_id.append_null();
        c.source_uri.append_null();
        c.format.append_null();
        c.total_bytes.append_null();
        c.scanned_bytes.append_null();
        c.finding_count.append_null();
        c.distinct_value_count.append_null();
        c.skip_reason.append_null();
        c.error_message.append_null();
        c.severity.append_value(severity_str(distinct.severity));
        c.confidence_bp.append_null();
        c.detector_key.append_value(distinct.detector_key);
        c.detector_name.append_value(distinct.detector_name);
        c.category.append_value(distinct.category);
        c.jurisdiction.append_null();
        c.masked_preview.append_value(distinct.masked_preview);
        c.locator.append_null();
        c.sanitized_context.append_null();
        c.raw_value.append_option(distinct.raw_value);
        c.reveal_status.append_value(distinct.reveal_status);
        c.value_hmac.append_option(distinct.value_hmac);
        c.total_count.append_value(distinct.total_count);
        c.affected_object_count
            .append_value(distinct.affected_object_count);

        session.buffered_rows += 1;
        session.maybe_flush_batch(sink)
    }

    fn finish_export(
        &self,
        mut session: Self::ExportSession,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        if sink.is_cancelled() {
            session.drain_buf.scrub();
            return Err(SdkError::io("export cancelled"));
        }
        session.write_pending_batch()?;
        let drain_buf = session.drain_buf.clone();
        session
            .writer
            .close()
            .map_err(|err| SdkError::io(format!("failed to finalize Parquet file: {err}")))?;
        drain_buf.drain_to_sink(sink)?;
        sink.flush()
    }

    fn abort_export(&self, session: Self::ExportSession, _sink: &mut ExportSink<'_>) {
        let ParquetExportSession {
            writer,
            drain_buf,
            cols,
            ..
        } = session;
        drop(cols);
        drop(writer);
        drain_buf.scrub();
    }
}

ads_plugin_sdk::export_native_plugin!(
    kind: exporter,
    plugin: ParquetExporter,
    id: "ads-exporter-parquet",
    version: env!("CARGO_PKG_VERSION"),
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_2,
);

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use ads_plugin::manifest::{ConfigSchema, PluginLocales, PluginManifest};
    use ads_plugin_sdk::traits::ExportSinkOps;
    use ads_plugin_sdk::{
        ExportDistinctV2, ExportFindingV2, ExportObjectStatus, ExportObjectV2, ExportSink,
        ExporterPlugin, HostContext, NativePlugin, SdkResult, Severity,
    };
    use arrow_array::{Array, StringArray, UInt64Array};
    use bytes::Bytes;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    use super::{
        MAX_RETAINED_DRAIN_BUFFER_BYTES, ParquetExporter, SharedDrainBuffer, export_schema,
    };

    #[derive(Default)]
    struct MemExportSink {
        bytes: Vec<u8>,
        flushed: bool,
        cancelled: bool,
    }

    impl ExportSinkOps for MemExportSink {
        fn write(&mut self, bytes: &[u8]) -> SdkResult<()> {
            self.bytes.extend_from_slice(bytes);
            Ok(())
        }

        fn flush(&mut self) -> SdkResult<()> {
            self.flushed = true;
            Ok(())
        }

        fn is_cancelled(&self) -> bool {
            self.cancelled
        }
    }

    #[test]
    fn manifest_schema_and_locales_are_valid() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest_toml = fs::read_to_string(dir.join("manifest.toml")).expect("manifest");
        let manifest = PluginManifest::from_toml_unchecked_core(&manifest_toml).expect("valid");
        assert_eq!(manifest.id, "ads-exporter-parquet");

        let schema_str = fs::read_to_string(dir.join("config.schema.json")).expect("schema");
        let _ = ConfigSchema::from_json_str(&schema_str).expect("valid schema");
        let _ = PluginLocales::from_dir(&dir.join("locales")).expect("valid locales");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exports_all_record_types_and_enforces_hmac_privacy_and_abort() {
        let host = HostContext::empty();
        let plugin = ParquetExporter::init(&host, &[]).expect("init");

        // 1. Export without value_hmac / raw_value
        let mut mem_sink = MemExportSink::default();
        let mut sink = ExportSink::new(&mut mem_sink);
        let mut session = plugin
            .begin_export_v2(&host, br#"{"scan_id":"01TEST"}"#, &mut sink)
            .expect("begin");

        for (id, status, skip_reason, error_message) in [
            (1, ExportObjectStatus::Affected, None, None),
            (2, ExportObjectStatus::Clean, None, None),
            (3, ExportObjectStatus::Skipped, Some("encrypted"), None),
            (4, ExportObjectStatus::Errored, None, Some("io timeout")),
        ] {
            plugin
                .write_object_v2(
                    &mut session,
                    &ExportObjectV2 {
                        status,
                        object_id: id,
                        source_uri: &format!("file:///tmp/obj_{id}"),
                        format: Some("sqlite"),
                        total_bytes: 1024,
                        finding_count: u64::from(status == ExportObjectStatus::Affected),
                        scanned_bytes: 1024,
                        distinct_value_count: u64::from(status == ExportObjectStatus::Affected),
                        skip_reason,
                        error_message,
                    },
                    &mut sink,
                )
                .expect("write_object_v2");
        }

        plugin
            .write_finding_v2(
                &mut session,
                &ExportFindingV2 {
                    severity: Severity::High,
                    confidence_bp: 9500,
                    object_id: 1,
                    source_uri: "file:///tmp/obj_1",
                    format: Some("sqlite"),
                    detector_key: "global.email",
                    detector_name: "Email",
                    category: "pii",
                    jurisdiction: Some("global"),
                    masked_preview: "a***@example.com",
                    locator: "customers:rowid=1:email",
                    sanitized_context: None,
                    raw_value: None,
                    reveal_status: 0,
                    value_hmac: None,
                },
                &mut sink,
            )
            .expect("write_finding_v2");

        plugin
            .write_distinct_v2(
                &mut session,
                &ExportDistinctV2 {
                    severity: Severity::High,
                    total_count: 1,
                    affected_object_count: 1,
                    detector_key: "global.email",
                    detector_name: "Email",
                    category: "pii",
                    masked_preview: "a***@example.com",
                    raw_value: None,
                    reveal_status: 0,
                    value_hmac: None,
                },
                &mut sink,
            )
            .expect("write_distinct_v2");

        plugin.finish_export(session, &mut sink).expect("finish");
        assert!(mem_sink.flushed);
        assert!(mem_sink.bytes.starts_with(b"PAR1"));
        assert!(mem_sink.bytes.ends_with(b"PAR1"));

        let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(mem_sink.bytes))
            .expect("open exported parquet")
            .build()
            .expect("build reader");
        let mut total_rows = 0usize;
        for batch in reader {
            let batch = batch.expect("batch");
            total_rows += batch.num_rows();
            let hmac_col = batch
                .column_by_name("value_hmac")
                .expect("value_hmac col")
                .as_any()
                .downcast_ref::<StringArray>()
                .expect("utf8");
            assert_eq!(hmac_col.null_count(), batch.num_rows());
            let raw_col = batch
                .column_by_name("raw_value")
                .expect("raw_value col")
                .as_any()
                .downcast_ref::<StringArray>()
                .expect("utf8");
            assert_eq!(raw_col.null_count(), batch.num_rows());
        }
        assert_eq!(total_rows, 6);

        // 2. Abort on cancel writes 0 bytes
        let mut cancel_sink = MemExportSink {
            cancelled: false,
            ..Default::default()
        };
        let session2 = {
            let mut sink2 = ExportSink::new(&mut cancel_sink);
            plugin
                .begin_export_v2(&host, &[], &mut sink2)
                .expect("begin")
        };
        cancel_sink.cancelled = true;
        let mut sink3 = ExportSink::new(&mut cancel_sink);
        plugin.abort_export(session2, &mut sink3);
        assert_eq!(cancel_sink.bytes.len(), 0);
    }

    #[test]
    fn supports_streaming_constant_remains_false() {
        const {
            assert!(!ParquetExporter::SUPPORTS_STREAMING);
        }
    }

    #[test]
    fn begin_then_abort_export_writes_zero_bytes_even_with_buffered_rows() {
        let host = HostContext::empty();
        let plugin =
            ParquetExporter::init(&host, br#"{"row_group_size":100}"#).expect("init exporter");

        // Immediate begin -> abort (v1 & v2) writes 0 bytes despite ArrowWriter's PAR1 header
        // flushing into SharedDrainBuffer when ArrowWriter's internal BufWriter drops.
        let mut mem_sink = MemExportSink::default();
        let probe = {
            let mut sink = ExportSink::new(&mut mem_sink);
            let session = plugin
                .begin_export(br#"{"scan_id":"01ABORT"}"#, &mut sink)
                .expect("begin_export");
            let probe = session.drain_buf.clone();
            plugin.abort_export(session, &mut sink);
            probe
        };
        assert_eq!(probe.peak_len(), 4);
        assert_eq!(mem_sink.bytes.len(), 0);
        assert!(!mem_sink.flushed);

        // Partial row group (< 100 rows) -> abort also writes 0 bytes to sink.
        let mut partial_sink = MemExportSink::default();
        {
            let mut sink = ExportSink::new(&mut partial_sink);
            let mut session = plugin
                .begin_export_v2(&host, &[], &mut sink)
                .expect("begin_export_v2");
            for id in 0..99_u64 {
                plugin
                    .write_object_v2(
                        &mut session,
                        &ExportObjectV2 {
                            status: ExportObjectStatus::Clean,
                            object_id: id,
                            source_uri: "file:///tmp/clean",
                            format: Some("text"),
                            total_bytes: 64,
                            finding_count: 0,
                            scanned_bytes: 64,
                            distinct_value_count: 0,
                            skip_reason: None,
                            error_message: None,
                        },
                        &mut sink,
                    )
                    .expect("write_object_v2");
            }
            plugin.abort_export(session, &mut sink);
        }
        assert_eq!(partial_sink.bytes.len(), 0);
        assert!(!partial_sink.flushed);
    }

    #[test]
    fn empty_export_produces_valid_zero_row_parquet_file() {
        let host = HostContext::empty();
        let plugin = ParquetExporter::init(&host, &[]).expect("init");
        let mut mem_sink = MemExportSink::default();
        let session = {
            let mut sink = ExportSink::new(&mut mem_sink);
            plugin
                .begin_export_v2(&host, br#"{"scan_id":"01EMPTY"}"#, &mut sink)
                .expect("begin_export_v2")
        };
        assert_eq!(mem_sink.bytes.len(), 0);
        {
            let mut sink = ExportSink::new(&mut mem_sink);
            plugin
                .finish_export(session, &mut sink)
                .expect("finish_export");
        }
        assert!(mem_sink.flushed);
        assert!(mem_sink.bytes.starts_with(b"PAR1"));
        assert!(mem_sink.bytes.ends_with(b"PAR1"));

        let builder = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(mem_sink.bytes))
            .expect("open 0-row parquet");
        assert_eq!(builder.schema().fields(), export_schema().fields());
        assert_eq!(builder.metadata().file_metadata().num_rows(), 0);
        let kv = builder
            .metadata()
            .file_metadata()
            .key_value_metadata()
            .expect("kv metadata");
        assert!(kv.iter().any(|entry| entry.key == "ads.scan_meta_json"
            && entry.value.as_deref() == Some(r#"{"scan_id":"01EMPTY"}"#)));
        let mut reader = builder.build().expect("build 0-row reader");
        assert!(reader.next().is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn streams_multiple_row_groups_incrementally_and_bounds_drain_buffer() {
        use std::io::Write as _;

        let host = HostContext::empty();
        let plugin = ParquetExporter::init(
            &host,
            br#"{"compression":"uncompressed","row_group_size":100}"#,
        )
        .expect("init");

        let mut mem_sink = MemExportSink::default();
        let mut session = {
            let mut sink = ExportSink::new(&mut mem_sink);
            plugin
                .begin_export_v2(&host, br#"{"scan_id":"01STREAM"}"#, &mut sink)
                .expect("begin_export_v2")
        };
        let drain_probe = session.drain_buf.clone();
        assert_eq!(
            mem_sink.bytes.len(),
            0,
            "begin_export must not drain PAR1 to sink"
        );

        let mut checkpoints = Vec::new();
        // Write 350 rows across 3 full row groups (100 each) + 1 trailing row group (50 rows).
        for idx in 0..350_u64 {
            let uri = format!("file:///data/{idx:0128}/item_{idx}.txt");
            {
                let mut sink = ExportSink::new(&mut mem_sink);
                match idx % 3 {
                    0 => {
                        plugin
                            .write_object_v2(
                                &mut session,
                                &ExportObjectV2 {
                                    status: ExportObjectStatus::Affected,
                                    object_id: idx,
                                    source_uri: &uri,
                                    format: Some("text"),
                                    total_bytes: 1000 + idx,
                                    finding_count: 1,
                                    scanned_bytes: 1000 + idx,
                                    distinct_value_count: 1,
                                    skip_reason: None,
                                    error_message: None,
                                },
                                &mut sink,
                            )
                            .expect("write_object_v2");
                    }
                    1 => {
                        plugin
                            .write_finding_v2(
                                &mut session,
                                &ExportFindingV2 {
                                    severity: Severity::Critical,
                                    confidence_bp: 9900,
                                    object_id: idx,
                                    source_uri: &uri,
                                    format: Some("text"),
                                    detector_key: "global.email",
                                    detector_name: "Email",
                                    category: "pii",
                                    jurisdiction: Some("global"),
                                    masked_preview: "u***@example.org",
                                    locator: &format!("byte:{idx}..{}", idx + 16),
                                    sanitized_context: Some("email=[REDACTED]"),
                                    raw_value: Some(&format!("user{idx}@example.org")),
                                    reveal_status: 1,
                                    value_hmac: Some(&format!("{idx:064x}")),
                                },
                                &mut sink,
                            )
                            .expect("write_finding_v2");
                    }
                    _ => {
                        plugin
                            .write_distinct_v2(
                                &mut session,
                                &ExportDistinctV2 {
                                    severity: Severity::Medium,
                                    total_count: idx + 1,
                                    affected_object_count: 1,
                                    detector_key: "global.email",
                                    detector_name: "Email",
                                    category: "pii",
                                    masked_preview: "u***@example.org",
                                    raw_value: Some(&format!("distinct{idx}@example.org")),
                                    reveal_status: 1,
                                    value_hmac: Some(&format!("{idx:064x}")),
                                },
                                &mut sink,
                            )
                            .expect("write_distinct_v2");
                    }
                }
            }

            if idx == 98 {
                assert_eq!(
                    mem_sink.bytes.len(),
                    0,
                    "no bytes drained before first row group completes"
                );
            }
            if matches!(idx, 99 | 199 | 299 | 349) {
                checkpoints.push(mem_sink.bytes.len());
            }
        }

        // Verify strictly increasing incremental bytes received BEFORE finish_export.
        assert!(
            checkpoints[0] > 4,
            "first row group + PAR1 header must be drained at row 100"
        );
        assert!(mem_sink.bytes.starts_with(b"PAR1"));
        assert!(checkpoints[1] > checkpoints[0]);
        assert!(checkpoints[2] > checkpoints[1]);
        assert_eq!(
            checkpoints[3], checkpoints[2],
            "partial 4th row group remains buffered until finish_export"
        );
        assert!(
            drain_probe.peak_len() < checkpoints[2],
            "shared drain buffer peak ({}) must stay strictly smaller than cumulative output ({})",
            drain_probe.peak_len(),
            checkpoints[2]
        );

        {
            let mut sink = ExportSink::new(&mut mem_sink);
            plugin
                .finish_export(session, &mut sink)
                .expect("finish_export");
        }
        assert!(mem_sink.flushed);
        assert!(mem_sink.bytes.len() > checkpoints[2]);
        assert!(mem_sink.bytes.ends_with(b"PAR1"));

        // Decode concatenated bytes and verify exact schema, row groups, and row contents.
        let builder = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(mem_sink.bytes))
            .expect("open streamed parquet");
        assert_eq!(builder.schema().fields(), export_schema().fields());
        assert_eq!(builder.metadata().num_row_groups(), 4);
        let rg_rows: Vec<i64> = builder
            .metadata()
            .row_groups()
            .iter()
            .map(parquet::file::metadata::RowGroupMetaData::num_rows)
            .collect();
        assert_eq!(rg_rows, vec![100, 100, 100, 50]);

        let reader = builder.build().expect("build reader");
        let mut decoded_rows = 0_u64;
        for batch in reader {
            let batch = batch.expect("valid record batch");
            let record_types = batch
                .column_by_name("record_type")
                .expect("record_type")
                .as_any()
                .downcast_ref::<StringArray>()
                .expect("utf8");
            let object_ids = batch
                .column_by_name("object_id")
                .expect("object_id")
                .as_any()
                .downcast_ref::<UInt64Array>()
                .expect("u64");
            let raw_values = batch
                .column_by_name("raw_value")
                .expect("raw_value")
                .as_any()
                .downcast_ref::<StringArray>()
                .expect("utf8");

            for row in 0..batch.num_rows() {
                let idx = decoded_rows;
                match idx % 3 {
                    0 => {
                        assert_eq!(record_types.value(row), "object");
                        assert_eq!(object_ids.value(row), idx);
                        assert!(raw_values.is_null(row));
                    }
                    1 => {
                        assert_eq!(record_types.value(row), "finding");
                        assert_eq!(object_ids.value(row), idx);
                        assert_eq!(raw_values.value(row), format!("user{idx}@example.org"));
                    }
                    _ => {
                        assert_eq!(record_types.value(row), "distinct");
                        assert!(object_ids.is_null(row));
                        assert_eq!(raw_values.value(row), format!("distinct{idx}@example.org"));
                    }
                }
                decoded_rows += 1;
            }
        }
        assert_eq!(decoded_rows, 350);

        // Verify oversized drain buffer capacity shrinks back to MAX_RETAINED_DRAIN_BUFFER_BYTES.
        let mut big_buf = SharedDrainBuffer::default();
        let payload = vec![0xAB_u8; MAX_RETAINED_DRAIN_BUFFER_BYTES + 2 * 1024 * 1024];
        big_buf.write_all(&payload).expect("write oversized chunk");
        assert!(big_buf.retained_capacity() > MAX_RETAINED_DRAIN_BUFFER_BYTES);
        let mut cap_sink_backing = MemExportSink::default();
        let mut cap_sink = ExportSink::new(&mut cap_sink_backing);
        big_buf.drain_to_sink(&mut cap_sink).expect("drain big_buf");
        assert_eq!(cap_sink_backing.bytes.len(), payload.len());
        assert!(big_buf.retained_capacity() <= MAX_RETAINED_DRAIN_BUFFER_BYTES);
    }

    #[derive(Default)]
    struct BenchCountingSink {
        total_bytes: usize,
        write_calls: usize,
    }

    impl ExportSinkOps for BenchCountingSink {
        fn write(&mut self, bytes: &[u8]) -> SdkResult<()> {
            self.total_bytes += bytes.len();
            self.write_calls += 1;
            std::hint::black_box(bytes);
            Ok(())
        }

        fn flush(&mut self) -> SdkResult<()> {
            Ok(())
        }

        fn is_cancelled(&self) -> bool {
            false
        }
    }

    fn read_proc_status_kib(key: &str) -> Option<u64> {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix(key) {
                let num = rest.split_whitespace().next()?;
                return num.parse::<u64>().ok();
            }
        }
        None
    }

    fn fill_pseudo_hex(seed: &mut u64, out: &mut [u8]) {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut s = *seed;
        for chunk in out.chunks_mut(16) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let mut v = s;
            for b in chunk {
                *b = LUT[(v & 0xF) as usize];
                v >>= 4;
            }
        }
        *seed = s;
    }

    #[test]
    #[ignore = "release benchmark: cargo test --release -p ads-exporter-parquet -- --ignored --nocapture"]
    #[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
    fn bench_export_500k_rows_streaming_memory() {
        const TOTAL_ROWS: usize = 500_000;
        let host = HostContext::empty();
        let plugin = ParquetExporter::init(&host, &[]).expect("init default exporter");

        let rss_before_kib = read_proc_status_kib("VmRSS:").unwrap_or(0);
        let hwm_before_kib = read_proc_status_kib("VmHWM:").unwrap_or(0);

        let mut counting_sink = BenchCountingSink::default();
        let start = std::time::Instant::now();
        let mut peak_rss_during_kib = rss_before_kib;

        let (session, drain_probe) = {
            let mut sink = ExportSink::new(&mut counting_sink);
            let mut session = plugin
                .begin_export_v2(&host, br#"{"scan_id":"01BENCH500K"}"#, &mut sink)
                .expect("begin_export_v2");
            let drain_probe = session.drain_buf.clone();

            let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
            let mut uri_buf = *b"file:///srv/data/obj_00000000000000000000000000000000.parquet";
            let mut loc_buf = [0u8; 64];
            let mut ctx_buf = [0u8; 128];
            let mut hmac_buf = [0u8; 64];

            for i in 0..TOTAL_ROWS {
                fill_pseudo_hex(&mut seed, &mut uri_buf[21..53]);
                fill_pseudo_hex(&mut seed, &mut loc_buf);
                fill_pseudo_hex(&mut seed, &mut ctx_buf);
                fill_pseudo_hex(&mut seed, &mut hmac_buf);

                let source_uri = std::str::from_utf8(&uri_buf).expect("ascii");
                let locator = std::str::from_utf8(&loc_buf).expect("ascii");
                let sanitized_context = std::str::from_utf8(&ctx_buf).expect("ascii");
                let value_hmac = std::str::from_utf8(&hmac_buf).expect("ascii");

                plugin
                    .write_finding_v2(
                        &mut session,
                        &ExportFindingV2 {
                            severity: Severity::High,
                            confidence_bp: 9500,
                            object_id: (i / 10) as u64,
                            source_uri,
                            format: Some("parquet"),
                            detector_key: "global.secret_token",
                            detector_name: "Secret Token",
                            category: "credentials",
                            jurisdiction: Some("global"),
                            masked_preview: "tok_****_redacted",
                            locator,
                            sanitized_context: Some(sanitized_context),
                            raw_value: None,
                            reveal_status: 0,
                            value_hmac: Some(value_hmac),
                        },
                        &mut sink,
                    )
                    .expect("write_finding_v2");

                if (i + 1) % 65_536 == 0
                    && let Some(rss) = read_proc_status_kib("VmRSS:")
                {
                    peak_rss_during_kib = peak_rss_during_kib.max(rss);
                }
            }
            (session, drain_probe)
        };

        let bytes_before_finish = counting_sink.total_bytes;
        let writes_before_finish = counting_sink.write_calls;
        if let Some(rss) = read_proc_status_kib("VmRSS:") {
            peak_rss_during_kib = peak_rss_during_kib.max(rss);
        }

        let mut sink = ExportSink::new(&mut counting_sink);
        plugin
            .finish_export(session, &mut sink)
            .expect("finish_export");
        let elapsed = start.elapsed();

        let rss_after_kib = read_proc_status_kib("VmRSS:").unwrap_or(0);
        let hwm_after_kib = read_proc_status_kib("VmHWM:").unwrap_or(0);
        let peak_drain_buf_bytes = drain_probe.peak_len();
        let retained_drain_cap_bytes = drain_probe.retained_capacity();
        let rows_per_sec = TOTAL_ROWS as f64 / elapsed.as_secs_f64();

        println!(
            "BENCH ads-exporter-parquet ({TOTAL_ROWS} rows): elapsed={:.3}s, rows/s={:.0}, \
             total_bytes={}, bytes_before_finish={} ({:.1}%), writes_before_finish={}, \
             total_writes={}, peak_drain_buf={}B, retained_drain_cap={}B, \
             rss_before={}KiB, peak_rss_during={}KiB, rss_after={}KiB, \
             hwm_before={}KiB, hwm_after={}KiB (hwm_delta=+{}KiB)",
            elapsed.as_secs_f64(),
            rows_per_sec,
            counting_sink.total_bytes,
            bytes_before_finish,
            (bytes_before_finish as f64 / counting_sink.total_bytes.max(1) as f64) * 100.0,
            writes_before_finish,
            counting_sink.write_calls,
            peak_drain_buf_bytes,
            retained_drain_cap_bytes,
            rss_before_kib,
            peak_rss_during_kib,
            rss_after_kib,
            hwm_before_kib,
            hwm_after_kib,
            hwm_after_kib.saturating_sub(hwm_before_kib),
        );

        assert!(
            bytes_before_finish > (counting_sink.total_bytes * 80) / 100,
            "expected >80% of Parquet bytes drained incrementally prior to finish_export"
        );
        assert!(
            peak_drain_buf_bytes < counting_sink.total_bytes / 4,
            "expected O(1 row_group) peak drain buffer ({peak_drain_buf_bytes} B) << total output ({} B)",
            counting_sink.total_bytes
        );
        assert!(retained_drain_cap_bytes <= MAX_RETAINED_DRAIN_BUFFER_BYTES);
    }
}
