//! CPU-only INT8 ONNX NER analyzer plugin (`ADS_ABI_V1` v1.2).
//!
//! Task 3.1 scaffold: exports a valid `ADS_ABI_V1` v1.2 `AnalyzerPlugin` C-ABI entrypoint,
//! configuration parsing/validation, manifest, JSON Schema, Fluent locales, and model provenance.
//! Full ONNX Runtime (`ort`) and `tokenizers` inference integration is implemented in task 3.2.

use ads_plugin_sdk::{
    AnalyzerPlugin, ChunkInput, HostContext, NativePlugin, SdkError, SdkResult, SpanFinding,
};
use serde::Deserialize;

/// Entity emission mode for person (`PER`) spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PerMode {
    /// Emit as standalone spans (without `ADS_SPAN_SIGNAL_BOOST_ONLY`).
    #[default]
    Standalone,
    /// Emit with `ADS_SPAN_SIGNAL_BOOST_ONLY`.
    Boost,
    /// Suppress person spans.
    Off,
}

/// Entity emission mode for organization (`ORG`) spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrgMode {
    /// Emit with `ADS_SPAN_SIGNAL_BOOST_ONLY`.
    #[default]
    Boost,
    /// Emit as standalone spans (without `ADS_SPAN_SIGNAL_BOOST_ONLY`).
    Standalone,
    /// Suppress organization spans.
    Off,
}

/// Entity emission mode for location/address (`LOC`) spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocMode {
    /// Emit with `ADS_SPAN_SIGNAL_BOOST_ONLY`.
    #[default]
    Boost,
    /// Suppress location spans.
    Off,
}

/// Deterministic chunk pre-filter mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PreFilterMode {
    /// Skip chunks without prose text (hex/base64/digits/URLs).
    #[default]
    Auto,
    /// Disable pre-filtering.
    Off,
}

/// Runtime configuration parsed from JSON (`config.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OnnxNerConfig {
    /// Person entity emission mode.
    pub per_mode: PerMode,
    /// Organization entity emission mode.
    pub org_mode: OrgMode,
    /// Location/address entity emission mode.
    pub loc_mode: LocMode,
    /// Deterministic pre-filter mode.
    pub pre_filter: PreFilterMode,
    /// Maximum concurrent ONNX inference calls (`1..=2`).
    pub max_concurrent_inferences: u8,
}

impl Default for OnnxNerConfig {
    fn default() -> Self {
        Self {
            per_mode: PerMode::Standalone,
            org_mode: OrgMode::Boost,
            loc_mode: LocMode::Boost,
            pre_filter: PreFilterMode::Auto,
            max_concurrent_inferences: 1,
        }
    }
}

impl OnnxNerConfig {
    /// Parses and validates configuration JSON bytes.
    pub fn from_json_slice(cfg_json: &[u8]) -> SdkResult<Self> {
        let config: Self = if cfg_json.is_empty() {
            Self::default()
        } else {
            serde_json::from_slice(cfg_json).map_err(|err| {
                SdkError::invalid_argument(format!("invalid onnx-ner plugin config JSON: {err}"))
            })?
        };
        if !(1..=2).contains(&config.max_concurrent_inferences) {
            return Err(SdkError::invalid_argument(
                "invalid onnx-ner config: max_concurrent_inferences must be in 1..=2",
            ));
        }
        Ok(config)
    }
}

/// Native `ADS_ABI_V1` v1.2 ONNX NER analyzer plugin.
#[derive(Debug)]
pub struct OnnxNerAnalyzer {
    config: OnnxNerConfig,
}

impl OnnxNerAnalyzer {
    /// Returns the active validated configuration.
    #[must_use]
    pub const fn config(&self) -> &OnnxNerConfig {
        &self.config
    }
}

impl NativePlugin for OnnxNerAnalyzer {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = OnnxNerConfig::from_json_slice(cfg_json)?;
        Ok(Self { config })
    }
}

impl AnalyzerPlugin for OnnxNerAnalyzer {
    fn analyze_batch(&self, _chunks: &[ChunkInput<'_>]) -> SdkResult<Vec<SpanFinding>> {
        // Stub implementation for task 3.1; ONNX Runtime + tokenizers inference lands in task 3.2.
        Ok(Vec::new())
    }
}

ads_plugin_sdk::export_native_plugin!(
    kind: analyzer,
    plugin: OnnxNerAnalyzer,
    id: "ads-analyzer-onnx-ner",
    version: env!("CARGO_PKG_VERSION"),
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_2,
);

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use ads_plugin::manifest::{
        ConfigSchema, PluginAbi, PluginIsolation, PluginKind, PluginLocales, PluginManifest,
    };
    use ads_plugin_sdk::{AnalyzerPlugin, ChunkInput, HostContext, NativePlugin};
    use serde_json::{Value, json};

    use super::{LocMode, OnnxNerAnalyzer, OnnxNerConfig, OrgMode, PerMode, PreFilterMode};

    fn crate_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn manifest_toml_validates_with_analyzer_metadata_and_auto_isolation() {
        let manifest_str =
            fs::read_to_string(crate_dir().join("manifest.toml")).expect("read manifest.toml");
        let unchecked = PluginManifest::from_toml_unchecked_core(&manifest_str)
            .expect("manifest.toml must pass schema validation");
        let manifest = PluginManifest::from_toml_str(&manifest_str, &unchecked.version)
            .expect("manifest.toml must pass core compatibility validation");

        assert_eq!(manifest.id, "ads-analyzer-onnx-ner");
        assert_eq!(manifest.kind, PluginKind::Analyzer);
        assert_eq!(manifest.abi, PluginAbi::NativeCAbi);
        assert_eq!(manifest.isolation, PluginIsolation::Auto);
        assert_eq!(manifest.license, "Apache-2.0");
        assert_eq!(manifest.capabilities, vec![String::from("analyze.batch")]);

        let analyzer = manifest
            .analyzer
            .as_ref()
            .expect("[analyzer] metadata must be present");
        assert_eq!(
            analyzer.target_detectors,
            vec![
                "ru.full_name",
                "ru.legal_entity_name",
                "ru.address",
                "us.full_name",
                "us.address",
            ]
        );
        assert_eq!(analyzer.max_batch_chunks, 16);
        assert_eq!(analyzer.max_chunk_bytes, 65536);
        assert!(analyzer.supports_field_names);
        assert_eq!(analyzer.estimated_rss_mib, Some(320));
        assert_eq!(analyzer.ort_abi_version.as_deref(), Some("1.20"));
    }

    #[test]
    fn config_schema_and_locales_validate_and_localize() {
        let schema_str = fs::read_to_string(crate_dir().join("config.schema.json"))
            .expect("read config.schema.json");
        let schema_value: Value =
            serde_json::from_str(&schema_str).expect("parse config.schema.json as JSON");
        let schema =
            ConfigSchema::from_value(schema_value).expect("config.schema.json must compile");

        schema
            .validate_value(&json!({}))
            .expect("empty object must be valid");
        schema
            .validate_value(&json!({
                "per_mode": "standalone",
                "org_mode": "boost",
                "loc_mode": "boost",
                "pre_filter": "auto",
                "max_concurrent_inferences": 1
            }))
            .expect("default config must be valid");
        schema
            .validate_value(&json!({
                "per_mode": "boost",
                "org_mode": "standalone",
                "loc_mode": "off",
                "pre_filter": "off",
                "max_concurrent_inferences": 2
            }))
            .expect("override config must be valid");

        assert!(
            schema
                .validate_value(&json!({ "loc_mode": "standalone" }))
                .is_err(),
            "loc_mode must not allow standalone"
        );
        assert!(
            schema
                .validate_value(&json!({ "max_concurrent_inferences": 3 }))
                .is_err(),
            "max_concurrent_inferences must reject > 2"
        );
        assert!(
            schema
                .validate_value(&json!({ "unknown_key": true }))
                .is_err(),
            "additionalProperties must be rejected"
        );

        let locales = PluginLocales::from_dir(&crate_dir().join("locales"))
            .expect("locales/{en,ru}.ftl must parse");
        assert_eq!(locales.locales(), vec!["en", "ru"]);

        let en_fields = schema
            .ui_descriptors(Some(&locales), "en")
            .expect("en UI descriptors");
        let ru_fields = schema
            .ui_descriptors(Some(&locales), "ru")
            .expect("ru UI descriptors");
        assert_eq!(en_fields.len(), 5);
        assert_eq!(ru_fields.len(), 5);
        for (en, ru) in en_fields.iter().zip(ru_fields.iter()) {
            assert_ne!(en.label, "");
            assert!(en.description.as_deref().is_some_and(|d| !d.is_empty()));
            assert_ne!(ru.label, "");
            assert!(ru.description.as_deref().is_some_and(|d| !d.is_empty()));
            assert_ne!(
                en.label, ru.label,
                "Russian locale must localize field '{}'",
                en.key
            );
        }
    }

    #[test]
    fn analyzer_stub_initializes_and_validates_config() {
        let host = HostContext::empty();
        let plugin = OnnxNerAnalyzer::init(&host, b"{}").expect("init with default config");
        assert_eq!(plugin.config(), &OnnxNerConfig::default());
        assert_eq!(plugin.config().per_mode, PerMode::Standalone);
        assert_eq!(plugin.config().org_mode, OrgMode::Boost);
        assert_eq!(plugin.config().loc_mode, LocMode::Boost);
        assert_eq!(plugin.config().pre_filter, PreFilterMode::Auto);
        assert_eq!(plugin.config().max_concurrent_inferences, 1);

        let chunk = ChunkInput {
            chunk_id: 1,
            data: "Иван Петров".as_bytes(),
            field_name: Some("full_name"),
        };
        let findings = plugin
            .analyze_batch(&[chunk])
            .expect("stub analyze_batch must succeed");
        assert_eq!(findings.len(), 0);

        let invalid = OnnxNerAnalyzer::init(&host, br#"{"max_concurrent_inferences": 0}"#);
        assert!(invalid.is_err());
    }
}
