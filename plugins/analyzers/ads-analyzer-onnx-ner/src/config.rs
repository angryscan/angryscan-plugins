//! Configuration parsing and validation for `ads-analyzer-onnx-ner`.

use ads_plugin_sdk::{SdkError, SdkResult};
use serde::Deserialize;

/// Default softmax calibration temperature (`T = 1.0`).
pub const DEFAULT_TEMPERATURE: f64 = 1.0;

/// Default span-level calibration prior (`pi_cal = 0.15`).
pub const DEFAULT_PI_CAL: f64 = 0.15;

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

const fn default_temperature() -> f64 {
    DEFAULT_TEMPERATURE
}

const fn default_pi_cal() -> f64 {
    DEFAULT_PI_CAL
}

const fn default_max_concurrent_inferences() -> u8 {
    1
}

/// Runtime configuration parsed from JSON (`config.schema.json`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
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
    #[serde(default = "default_max_concurrent_inferences")]
    pub max_concurrent_inferences: u8,
    /// Softmax calibration temperature `T > 0` (`<= 10.0`).
    #[serde(default = "default_temperature")]
    pub temperature: f64,
    /// Default span-level calibration prior `pi_cal` in `(0, 1)`.
    #[serde(default = "default_pi_cal")]
    pub pi_cal: f64,
    /// Optional per-class span calibration prior override for `PER`.
    pub pi_cal_per: Option<f64>,
    /// Optional per-class span calibration prior override for `ORG`.
    pub pi_cal_org: Option<f64>,
    /// Optional per-class span calibration prior override for `LOC`.
    pub pi_cal_loc: Option<f64>,
}

impl Default for OnnxNerConfig {
    fn default() -> Self {
        Self {
            per_mode: PerMode::Standalone,
            org_mode: OrgMode::Boost,
            loc_mode: LocMode::Boost,
            pre_filter: PreFilterMode::Auto,
            max_concurrent_inferences: 1,
            temperature: DEFAULT_TEMPERATURE,
            pi_cal: DEFAULT_PI_CAL,
            pi_cal_per: None,
            pi_cal_org: None,
            pi_cal_loc: None,
        }
    }
}

fn validate_pi_cal(name: &str, value: f64) -> SdkResult<()> {
    if !value.is_finite() || value <= 0.0 || value >= 1.0 {
        return Err(SdkError::invalid_argument(format!(
            "invalid onnx-ner config: {name} must be finite and strictly in (0, 1)"
        )));
    }
    Ok(())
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
        if !config.temperature.is_finite()
            || config.temperature <= 0.0
            || config.temperature > 10.0
        {
            return Err(SdkError::invalid_argument(
                "invalid onnx-ner config: temperature must be finite and in (0, 10]",
            ));
        }
        validate_pi_cal("pi_cal", config.pi_cal)?;
        if let Some(v) = config.pi_cal_per {
            validate_pi_cal("pi_cal_per", v)?;
        }
        if let Some(v) = config.pi_cal_org {
            validate_pi_cal("pi_cal_org", v)?;
        }
        if let Some(v) = config.pi_cal_loc {
            validate_pi_cal("pi_cal_loc", v)?;
        }
        Ok(config)
    }
}
