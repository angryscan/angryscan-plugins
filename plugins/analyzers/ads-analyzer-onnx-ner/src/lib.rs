//! CPU-only INT8 ONNX NER analyzer plugin (`ADS_ABI_V1` v1.2).

pub mod config;
pub mod postprocess;
pub mod prefilter;
pub mod runtime;

pub use config::{LocMode, OnnxNerConfig, OrgMode, PerMode, PreFilterMode};

use std::path::Path;

use ads_plugin_sdk::{
    AnalyzerPlugin, ChunkInput, HostContext, NativePlugin, SdkError, SdkResult, SpanFinding,
};

use crate::runtime::OnnxNerRuntime;

/// Native `ADS_ABI_V1` v1.2 ONNX NER analyzer plugin.
#[derive(Debug)]
pub struct OnnxNerAnalyzer {
    config: OnnxNerConfig,
    runtime: OnnxNerRuntime,
}

impl OnnxNerAnalyzer {
    /// Initializes an [`OnnxNerAnalyzer`] directly from an explicit module directory path and JSON
    /// configuration bytes.
    pub fn init_with_module_dir(module_dir: &Path, cfg_json: &[u8]) -> SdkResult<Self> {
        let dir_str = module_dir.to_str().ok_or_else(|| {
            SdkError::invalid_argument("onnx-ner module_dir path must be valid UTF-8")
        })?;
        let config = OnnxNerConfig::from_json_slice(cfg_json)?;
        let runtime = OnnxNerRuntime::load(dir_str, &config)?;
        Ok(Self { config, runtime })
    }

    /// Returns the active validated configuration.
    #[must_use]
    pub const fn config(&self) -> &OnnxNerConfig {
        &self.config
    }
}

impl NativePlugin for OnnxNerAnalyzer {
    fn init(host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let config = OnnxNerConfig::from_json_slice(cfg_json)?;
        let module_dir = host.module_dir().ok_or_else(|| {
            SdkError::invalid_argument(
                "onnx-ner plugin requires ADS_ABI_V1 v1.2 host module_dir_utf8",
            )
        })?;
        let runtime = OnnxNerRuntime::load(module_dir, &config)?;
        Ok(Self { config, runtime })
    }
}

impl AnalyzerPlugin for OnnxNerAnalyzer {
    fn analyze_batch(&self, chunks: &[ChunkInput<'_>]) -> SdkResult<Vec<SpanFinding>> {
        let mut findings = Vec::new();
        for chunk in chunks {
            let Ok(text) = std::str::from_utf8(chunk.data) else {
                continue;
            };
            let chunk_findings = self
                .runtime
                .analyze_text(chunk.chunk_id, text, &self.config)?;
            findings.extend(chunk_findings);
        }
        Ok(findings)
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
    use ads_plugin_sdk::{HostContext, NativePlugin};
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
                "max_concurrent_inferences": 1,
                "temperature": 1.0,
                "pi_cal": 0.15
            }))
            .expect("default config must be valid");
        schema
            .validate_value(&json!({
                "per_mode": "boost",
                "org_mode": "standalone",
                "loc_mode": "off",
                "pre_filter": "off",
                "max_concurrent_inferences": 2,
                "temperature": 1.5,
                "pi_cal": 0.2,
                "pi_cal_per": 0.18,
                "pi_cal_org": 0.12,
                "pi_cal_loc": 0.1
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
        assert_eq!(en_fields.len(), 10);
        assert_eq!(ru_fields.len(), 10);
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
    fn config_parsing_and_missing_module_dir_rejection() {
        let cfg = OnnxNerConfig::from_json_slice(b"{}").expect("default config");
        assert_eq!(cfg, OnnxNerConfig::default());
        assert_eq!(cfg.per_mode, PerMode::Standalone);
        assert_eq!(cfg.org_mode, OrgMode::Boost);
        assert_eq!(cfg.loc_mode, LocMode::Boost);
        assert_eq!(cfg.pre_filter, PreFilterMode::Auto);
        assert_eq!(cfg.max_concurrent_inferences, 1);

        assert!(OnnxNerConfig::from_json_slice(br#"{"max_concurrent_inferences": 0}"#).is_err());
        assert!(OnnxNerConfig::from_json_slice(br#"{"temperature": 0.0}"#).is_err());
        assert!(OnnxNerConfig::from_json_slice(br#"{"pi_cal": 1.0}"#).is_err());

        // Init without host module_dir_utf8 must fail deterministically.
        let host = HostContext::empty();
        assert!(OnnxNerAnalyzer::init(&host, b"{}").is_err());

        // Parent traversal must be rejected.
        assert!(
            crate::runtime::resolve_module_artifacts("/tmp/../etc").is_err(),
            "parent dir traversal must be rejected"
        );
    }
}
