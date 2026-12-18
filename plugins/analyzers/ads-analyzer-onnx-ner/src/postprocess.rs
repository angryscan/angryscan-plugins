//! BIO span assembly, word-start softmax/LLR calibration, overlap deduplication,
//! and script-aware detector routing.

use std::cmp::Ordering;
use std::collections::HashMap;

use ads_plugin_sdk::SpanFinding;

use crate::config::{LocMode, OnnxNerConfig, OrgMode, PerMode};

/// Maximum sliding-window token length including `[CLS]` and `[SEP]`.
pub const MAX_SEQ_LEN: usize = 256;

/// Maximum body token count per sliding window (`MAX_SEQ_LEN - 2`).
pub const MAX_WINDOW_BODY_TOKENS: usize = MAX_SEQ_LEN - 2;

/// Token overlap (stride overlap) between consecutive sliding windows.
pub const WINDOW_OVERLAP_TOKENS: usize = 32;

/// Minimum clamped `external_llr` bound.
pub const LLR_CLAMP_MIN: f64 = -12.0;

/// Maximum clamped `external_llr` bound.
pub const LLR_CLAMP_MAX: f64 = 12.0;

/// Minimum probability clamp before `logit(p)`.
const PROB_EPS: f64 = 1e-6;

/// Supported coarse NER entity categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntityCategory {
    /// Person (`PER` / `PERSON`).
    Per,
    /// Organization (`ORG` / `ORGANIZATION`).
    Org,
    /// Location / address (`LOC` / `LOCATION`).
    Loc,
}

/// Parsed BIO tag for a single model output class index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BioLabel {
    /// Outside any entity.
    O,
    /// Beginning of an entity span.
    B(EntityCategory),
    /// Inside / continuation of an entity span.
    I(EntityCategory),
}

fn parse_category(raw: &str) -> Option<EntityCategory> {
    match raw.to_ascii_uppercase().as_str() {
        "PER" | "PERSON" => Some(EntityCategory::Per),
        "ORG" | "ORGANIZATION" => Some(EntityCategory::Org),
        "LOC" | "LOCATION" => Some(EntityCategory::Loc),
        _ => None,
    }
}

fn parse_bio_tag(raw: &str) -> BioLabel {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("O") {
        return BioLabel::O;
    }
    if let Some(rest) = trimmed
        .strip_prefix("B-")
        .or_else(|| trimmed.strip_prefix("b-"))
        .or_else(|| trimmed.strip_prefix("B_"))
        .or_else(|| trimmed.strip_prefix("b_"))
    {
        return parse_category(rest).map_or(BioLabel::O, BioLabel::B);
    }
    if let Some(rest) = trimmed
        .strip_prefix("I-")
        .or_else(|| trimmed.strip_prefix("i-"))
        .or_else(|| trimmed.strip_prefix("I_"))
        .or_else(|| trimmed.strip_prefix("i_"))
    {
        return parse_category(rest).map_or(BioLabel::O, BioLabel::I);
    }
    BioLabel::O
}

/// Mapping from model class index to [`BioLabel`], parsed from `config.json` `id2label`.
#[derive(Debug, Clone)]
pub struct LabelMap {
    labels: Vec<BioLabel>,
}

/// Maximum number of output labels accepted from `config.json` `id2label`.
const MAX_LABELS: usize = 4096;

impl LabelMap {
    /// Parses `id2label` map from `config.json`.
    pub fn from_id2label(id2label: &HashMap<String, String>) -> Result<Self, String> {
        if id2label.is_empty() {
            return Err("config.json id2label map is empty".to_owned());
        }
        let mut parsed = Vec::with_capacity(id2label.len());
        let mut max_id = 0usize;
        for (k, v) in id2label {
            let idx = k
                .parse::<usize>()
                .map_err(|err| format!("invalid id2label key '{k}': {err}"))?;
            if idx >= MAX_LABELS {
                return Err(format!(
                    "id2label index {idx} exceeds maximum allowed label count {MAX_LABELS}"
                ));
            }
            max_id = max_id.max(idx);
            parsed.push((idx, parse_bio_tag(v)));
        }
        let len = max_id
            .checked_add(1)
            .ok_or_else(|| "id2label length overflow".to_owned())?;
        let mut labels = vec![BioLabel::O; len];
        for (idx, tag) in parsed {
            labels[idx] = tag;
        }
        Ok(Self { labels })
    }

    /// Returns the parsed [`BioLabel`] for `class_idx`, defaulting to [`BioLabel::O`].
    #[must_use]
    pub fn label_for(&self, class_idx: usize) -> BioLabel {
        self.labels.get(class_idx).copied().unwrap_or(BioLabel::O)
    }

    /// Returns the number of configured output classes.
    #[must_use]
    pub fn num_labels(&self) -> usize {
        self.labels.len()
    }
}

/// Decoded entity span prior to detector routing.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedSpan {
    /// Entity category.
    pub category: EntityCategory,
    /// Inclusive UTF-8 byte start offset in the source chunk.
    pub start: usize,
    /// Exclusive UTF-8 byte end offset in the source chunk.
    pub end: usize,
    /// Calibrated span-level log-likelihood ratio (`[-12.0, 12.0]`).
    pub external_llr: f64,
    /// Calibrated confidence in basis points (`0..=10_000`).
    pub confidence_bp: u16,
}

/// Computes `softmax(logits / temperature)[class_idx]` with numerical stability.
#[must_use]
pub fn softmax_prob(logits: &[f32], class_idx: usize, temperature: f64) -> f64 {
    if logits.is_empty() || class_idx >= logits.len() {
        return 0.0;
    }
    let temp = if temperature.is_finite() && temperature > 0.0 {
        temperature
    } else {
        1.0
    };
    let max_scaled = logits
        .iter()
        .map(|&v| f64::from(v) / temp)
        .fold(f64::NEG_INFINITY, f64::max);
    if !max_scaled.is_finite() {
        return 0.0;
    }
    let mut denom = 0.0_f64;
    let mut target_num = 0.0_f64;
    for (idx, &v) in logits.iter().enumerate() {
        let exp_v = ((f64::from(v) / temp) - max_scaled).exp();
        denom += exp_v;
        if idx == class_idx {
            target_num = exp_v;
        }
    }
    if denom <= 0.0 || !denom.is_finite() {
        0.0
    } else {
        (target_num / denom).clamp(0.0, 1.0)
    }
}

#[inline]
fn logit(p: f64) -> f64 {
    (p / (1.0 - p)).ln()
}

/// Computes `(external_llr, confidence_bp)` from word-start probabilities and `pi_cal`.
#[must_use]
pub fn compute_span_llr(word_probs: &[f64], pi_cal: f64) -> (f64, u16) {
    if word_probs.is_empty() {
        return (LLR_CLAMP_MIN, 0);
    }
    #[allow(clippy::cast_precision_loss)]
    let mean_p = word_probs.iter().copied().sum::<f64>() / (word_probs.len() as f64);
    let prob_cal = mean_p.clamp(PROB_EPS, 1.0 - PROB_EPS);
    let prior_cal = pi_cal.clamp(PROB_EPS, 1.0 - PROB_EPS);
    let llr = (logit(prob_cal) - logit(prior_cal)).clamp(LLR_CLAMP_MIN, LLR_CLAMP_MAX);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let confidence_bp = (prob_cal * 10_000.0).round().clamp(0.0, 10_000.0) as u16;
    (llr, confidence_bp)
}

/// Computes `(start, end)` token index ranges for sliding windows over `total_tokens`.
#[must_use]
pub fn sliding_window_ranges(total_tokens: usize) -> Vec<(usize, usize)> {
    if total_tokens == 0 {
        return Vec::new();
    }
    if total_tokens <= MAX_WINDOW_BODY_TOKENS {
        return vec![(0, total_tokens)];
    }
    let step = MAX_WINDOW_BODY_TOKENS.saturating_sub(WINDOW_OVERLAP_TOKENS);
    debug_assert!(step > 0);
    let mut ranges = Vec::new();
    let mut start = 0usize;
    while start < total_tokens {
        let end = (start + MAX_WINDOW_BODY_TOKENS).min(total_tokens);
        ranges.push((start, end));
        if end == total_tokens {
            break;
        }
        start += step;
    }
    ranges
}

fn pi_cal_for_category(category: EntityCategory, config: &OnnxNerConfig) -> f64 {
    match category {
        EntityCategory::Per => config.pi_cal_per.unwrap_or(config.pi_cal),
        EntityCategory::Org => config.pi_cal_org.unwrap_or(config.pi_cal),
        EntityCategory::Loc => config.pi_cal_loc.unwrap_or(config.pi_cal),
    }
}

struct ActiveSpan {
    category: EntityCategory,
    start: usize,
    end: usize,
    word_probs: Vec<f64>,
}

fn flush_active(
    active: &mut Option<ActiveSpan>,
    text: &str,
    config: &OnnxNerConfig,
    out: &mut Vec<DecodedSpan>,
) {
    if let Some(span) = active.take()
        && span.start < span.end
        && span.end <= text.len()
        && text.is_char_boundary(span.start)
        && text.is_char_boundary(span.end)
        && !span.word_probs.is_empty()
    {
        let pi = pi_cal_for_category(span.category, config);
        let (external_llr, confidence_bp) = compute_span_llr(&span.word_probs, pi);
        out.push(DecodedSpan {
            category: span.category,
            start: span.start,
            end: span.end,
            external_llr,
            confidence_bp,
        });
    }
}

fn argmax_index(row: &[f32]) -> Option<usize> {
    let mut best_idx = None;
    let mut best_val = f32::NEG_INFINITY;
    for (idx, &v) in row.iter().enumerate() {
        if v.is_finite() && (best_idx.is_none() || v > best_val) {
            best_idx = Some(idx);
            best_val = v;
        }
    }
    best_idx
}

/// Decodes BIO entity spans from a single window's body tokens, UTF-8 byte offsets,
/// and per-body-token logits (`logits_rows.len() == tokens.len() == offsets.len()`).
#[must_use]
pub fn decode_window_spans(
    text: &str,
    tokens: &[String],
    offsets: &[(usize, usize)],
    logits_rows: &[&[f32]],
    label_map: &LabelMap,
    config: &OnnxNerConfig,
) -> Vec<DecodedSpan> {
    let count = tokens.len().min(offsets.len()).min(logits_rows.len());
    let mut out = Vec::new();
    let mut active: Option<ActiveSpan> = None;

    for idx in 0..count {
        let token = &tokens[idx];
        let (start, end) = offsets[idx];
        if start >= end
            || end > text.len()
            || !text.is_char_boundary(start)
            || !text.is_char_boundary(end)
        {
            flush_active(&mut active, text, config, &mut out);
            continue;
        }

        // WordPiece continuation subtoken (`##...`): extend span end without double-counting
        // word-start softmax probability.
        if token.starts_with("##") {
            if let Some(curr) = active.as_mut() {
                curr.end = curr.end.max(end);
            }
            continue;
        }

        let logits = logits_rows[idx];
        let Some(best_class) = argmax_index(logits) else {
            flush_active(&mut active, text, config, &mut out);
            continue;
        };

        match label_map.label_for(best_class) {
            BioLabel::O => {
                flush_active(&mut active, text, config, &mut out);
            }
            BioLabel::B(category) => {
                flush_active(&mut active, text, config, &mut out);
                let prob = softmax_prob(logits, best_class, config.temperature);
                active = Some(ActiveSpan {
                    category,
                    start,
                    end,
                    word_probs: vec![prob],
                });
            }
            BioLabel::I(category) => {
                let prob = softmax_prob(logits, best_class, config.temperature);
                if let Some(curr) = active.as_mut()
                    && curr.category == category
                {
                    curr.end = curr.end.max(end);
                    curr.word_probs.push(prob);
                } else {
                    flush_active(&mut active, text, config, &mut out);
                    active = Some(ActiveSpan {
                        category,
                        start,
                        end,
                        word_probs: vec![prob],
                    });
                }
            }
        }
    }

    flush_active(&mut active, text, config, &mut out);
    out
}

/// Deduplicates overlapping spans of the same [`EntityCategory`], keeping the span with
/// higher `external_llr` (tie-breaking by longer byte span, then earlier start).
#[must_use]
pub fn deduplicate_overlapping_spans(mut spans: Vec<DecodedSpan>) -> Vec<DecodedSpan> {
    if spans.len() <= 1 {
        return spans;
    }

    // Sort descending by external_llr, then descending by span length, then ascending by start.
    spans.sort_by(|a, b| {
        b.external_llr
            .total_cmp(&a.external_llr)
            .then_with(|| {
                b.end
                    .saturating_sub(b.start)
                    .cmp(&a.end.saturating_sub(a.start))
            })
            .then_with(|| a.start.cmp(&b.start))
            .then_with(|| a.end.cmp(&b.end))
    });

    let mut kept: Vec<DecodedSpan> = Vec::with_capacity(spans.len());
    for candidate in spans {
        let overlaps_existing = kept.iter().any(|existing| {
            existing.category == candidate.category
                && candidate.start < existing.end
                && existing.start < candidate.end
        });
        if !overlaps_existing {
            kept.push(candidate);
        }
    }

    kept.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| match (a.category, b.category) {
                (EntityCategory::Per, EntityCategory::Per)
                | (EntityCategory::Org, EntityCategory::Org)
                | (EntityCategory::Loc, EntityCategory::Loc) => Ordering::Equal,
                (EntityCategory::Per, _) | (EntityCategory::Org, EntityCategory::Loc) => {
                    Ordering::Less
                }
                (_, EntityCategory::Per) | (EntityCategory::Loc, EntityCategory::Org) => {
                    Ordering::Greater
                }
            })
    });
    kept
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DominantScript {
    Cyrillic,
    Latin,
    Other,
}

fn is_cyrillic(ch: char) -> bool {
    matches!(
        ch,
        '\u{0400}'..='\u{04FF}'
            | '\u{0500}'..='\u{052F}'
            | '\u{2DE0}'..='\u{2DFF}'
            | '\u{A640}'..='\u{A69F}'
    )
}

fn is_latin(ch: char) -> bool {
    ch.is_ascii_alphabetic() || matches!(ch, '\u{00C0}'..='\u{024F}')
}

fn detect_script(text: &str) -> DominantScript {
    let mut cyrillic = 0usize;
    let mut latin = 0usize;
    for ch in text.chars() {
        if !ch.is_alphabetic() {
            continue;
        }
        if is_cyrillic(ch) {
            cyrillic += 1;
        } else if is_latin(ch) {
            latin += 1;
        }
    }
    if cyrillic == 0 && latin == 0 {
        DominantScript::Other
    } else if cyrillic >= latin {
        DominantScript::Cyrillic
    } else {
        DominantScript::Latin
    }
}

/// Routes a [`DecodedSpan`] to a target [`SpanFinding`] according to script and entity modes.
#[must_use]
pub fn route_span_to_finding(
    chunk_id: u64,
    chunk_text: &str,
    span: &DecodedSpan,
    config: &OnnxNerConfig,
) -> Option<SpanFinding> {
    if span.start >= span.end
        || span.end > chunk_text.len()
        || !chunk_text.is_char_boundary(span.start)
        || !chunk_text.is_char_boundary(span.end)
    {
        return None;
    }

    let span_text = &chunk_text[span.start..span.end];
    let span_script = detect_script(span_text);

    let (detector_key, boost_only) = match span.category {
        EntityCategory::Per => {
            let boost_only = match config.per_mode {
                PerMode::Standalone => false,
                PerMode::Boost => true,
                PerMode::Off => return None,
            };
            let key = match span_script {
                DominantScript::Cyrillic => "ru.full_name",
                DominantScript::Latin => "us.full_name",
                DominantScript::Other => return None,
            };
            (key, boost_only)
        }
        EntityCategory::Org => {
            let boost_only = match config.org_mode {
                OrgMode::Boost => true,
                OrgMode::Standalone => false,
                OrgMode::Off => return None,
            };
            // Only `ru.legal_entity_name` is in manifest target_detectors.
            let is_ru_org = span_script == DominantScript::Cyrillic
                || (span_script == DominantScript::Latin
                    && detect_script(chunk_text) == DominantScript::Cyrillic);
            if !is_ru_org {
                return None;
            }
            ("ru.legal_entity_name", boost_only)
        }
        EntityCategory::Loc => {
            let boost_only = match config.loc_mode {
                LocMode::Boost => true,
                LocMode::Off => return None,
            };
            let key = match span_script {
                DominantScript::Cyrillic => "ru.address",
                DominantScript::Latin => "us.address",
                DominantScript::Other => return None,
            };
            (key, boost_only)
        }
    };

    let start = u32::try_from(span.start).ok()?;
    let end = u32::try_from(span.end).ok()?;

    let finding = SpanFinding {
        chunk_id,
        detector_key: detector_key.to_owned(),
        start,
        end,
        confidence_bp: span.confidence_bp,
        external_llr: Some(span.external_llr),
        signal_flags: 0,
    }
    .with_boost_only(boost_only);

    Some(finding)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::{
        BioLabel, DecodedSpan, EntityCategory, LLR_CLAMP_MAX, LLR_CLAMP_MIN, LabelMap,
        compute_span_llr, decode_window_spans, deduplicate_overlapping_spans,
        route_span_to_finding, sliding_window_ranges, softmax_prob,
    };
    use crate::config::{LocMode, OnnxNerConfig, OrgMode, PerMode};

    fn test_label_map() -> LabelMap {
        let map = HashMap::from([
            ("0".to_owned(), "O".to_owned()),
            ("1".to_owned(), "B-PER".to_owned()),
            ("2".to_owned(), "I-PER".to_owned()),
            ("3".to_owned(), "B-ORG".to_owned()),
            ("4".to_owned(), "I-ORG".to_owned()),
            ("5".to_owned(), "B-LOC".to_owned()),
            ("6".to_owned(), "I-LOC".to_owned()),
        ]);
        LabelMap::from_id2label(&map).expect("valid id2label")
    }

    #[test]
    fn label_map_parses_standard_and_synonym_bio_tags() {
        let lm = test_label_map();
        assert_eq!(lm.num_labels(), 7);
        assert_eq!(lm.label_for(0), BioLabel::O);
        assert_eq!(lm.label_for(1), BioLabel::B(EntityCategory::Per));
        assert_eq!(lm.label_for(2), BioLabel::I(EntityCategory::Per));
        assert_eq!(lm.label_for(3), BioLabel::B(EntityCategory::Org));
        assert_eq!(lm.label_for(4), BioLabel::I(EntityCategory::Org));
        assert_eq!(lm.label_for(5), BioLabel::B(EntityCategory::Loc));
        assert_eq!(lm.label_for(6), BioLabel::I(EntityCategory::Loc));

        let synonyms = HashMap::from([
            ("0".to_owned(), "O".to_owned()),
            ("1".to_owned(), "B-PERSON".to_owned()),
            ("2".to_owned(), "I-ORGANIZATION".to_owned()),
            ("3".to_owned(), "B-LOCATION".to_owned()),
        ]);
        let lm2 = LabelMap::from_id2label(&synonyms).expect("synonyms");
        assert_eq!(lm2.label_for(1), BioLabel::B(EntityCategory::Per));
        assert_eq!(lm2.label_for(2), BioLabel::I(EntityCategory::Org));
        assert_eq!(lm2.label_for(3), BioLabel::B(EntityCategory::Loc));

        let oversized = HashMap::from([("1000000000".to_owned(), "B-PER".to_owned())]);
        assert!(LabelMap::from_id2label(&oversized).is_err());
    }

    #[test]
    fn llr_math_matches_logit_formula_and_clamps() {
        let p = 0.85_f64;
        let pi = 0.15_f64;
        let expected = (p / (1.0 - p)).ln() - (pi / (1.0 - pi)).ln();
        let (llr, bp) = compute_span_llr(&[p], pi);
        assert!(
            (llr - expected).abs() < 1e-9,
            "got {llr}, expected {expected}"
        );
        assert_eq!(bp, 8500);

        let (llr_high, bp_high) = compute_span_llr(&[1.0], 0.01);
        assert!((llr_high - LLR_CLAMP_MAX).abs() < 1e-9);
        assert_eq!(bp_high, 10_000);

        let (llr_low, bp_low) = compute_span_llr(&[0.0], 0.99);
        assert!((llr_low - LLR_CLAMP_MIN).abs() < 1e-9);
        assert_eq!(bp_low, 0);
    }

    #[test]
    fn wordpiece_suffix_subtokens_extend_span_without_double_counting_probability() {
        let text = "Семён Ёлкин";
        let lm = test_label_map();
        let cfg = OnnxNerConfig::default();

        let tokens = vec![
            "Сем".to_owned(),
            "##ён".to_owned(),
            "Ёл".to_owned(),
            "##кин".to_owned(),
        ];
        let sem_end = "Сем".len();
        let semen_end = "Семён".len();
        let el_start = "Семён ".len();
        let el_end = "Семён Ёл".len();
        let offsets = vec![
            (0, sem_end),
            (sem_end, semen_end),
            (el_start, el_end),
            (el_end, text.len()),
        ];

        let begin_per_logits = [0.0_f32, 4.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let suffix_noise_logits = [10.0_f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let inside_per_logits = [0.0_f32, 0.0, 2.0, 0.0, 0.0, 0.0, 0.0];
        let logits: Vec<&[f32]> = vec![
            &begin_per_logits,
            &suffix_noise_logits,
            &inside_per_logits,
            &suffix_noise_logits,
        ];

        let spans = decode_window_spans(text, &tokens, &offsets, &logits, &lm, &cfg);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].category, EntityCategory::Per);
        assert_eq!(spans[0].start, 0);
        assert_eq!(spans[0].end, text.len());
        assert_eq!(&text[spans[0].start..spans[0].end], "Семён Ёлкин");

        let p1 = softmax_prob(&begin_per_logits, 1, cfg.temperature);
        let p2 = softmax_prob(&inside_per_logits, 2, cfg.temperature);
        let (expected_llr, expected_bp) = compute_span_llr(&[p1, p2], cfg.pi_cal);
        assert!((spans[0].external_llr - expected_llr).abs() < 1e-9);
        assert_eq!(spans[0].confidence_bp, expected_bp);
    }

    #[test]
    fn sliding_windows_use_254_body_and_32_overlap() {
        assert_eq!(sliding_window_ranges(0), Vec::<(usize, usize)>::new());
        assert_eq!(sliding_window_ranges(100), vec![(0, 100)]);
        assert_eq!(sliding_window_ranges(254), vec![(0, 254)]);
        assert_eq!(sliding_window_ranges(255), vec![(0, 254), (222, 255)]);
        assert_eq!(
            sliding_window_ranges(500),
            vec![(0, 254), (222, 476), (444, 500)]
        );
    }

    #[test]
    fn deduplicates_overlapping_same_category_spans_by_llr_then_length() {
        let s1 = DecodedSpan {
            category: EntityCategory::Per,
            start: 10,
            end: 25,
            external_llr: 3.5,
            confidence_bp: 9000,
        };
        let s2 = DecodedSpan {
            category: EntityCategory::Per,
            start: 10,
            end: 30,
            external_llr: 4.2,
            confidence_bp: 9400,
        };
        let s3 = DecodedSpan {
            category: EntityCategory::Org,
            start: 10,
            end: 25,
            external_llr: 2.0,
            confidence_bp: 8000,
        };
        let dedup = deduplicate_overlapping_spans(vec![s1, s2.clone(), s3.clone()]);
        assert_eq!(dedup.len(), 2);
        assert!(dedup.contains(&s2));
        assert!(dedup.contains(&s3));

        // Tie on LLR -> prefer longer span.
        let t1 = DecodedSpan {
            category: EntityCategory::Loc,
            start: 0,
            end: 10,
            external_llr: 3.0,
            confidence_bp: 8500,
        };
        let t2 = DecodedSpan {
            category: EntityCategory::Loc,
            start: 0,
            end: 18,
            external_llr: 3.0,
            confidence_bp: 8500,
        };
        let dedup_tie = deduplicate_overlapping_spans(vec![t1, t2.clone()]);
        assert_eq!(dedup_tie, vec![t2]);
    }

    #[test]
    fn routing_applies_script_and_boost_only_modes() {
        let default_cfg = OnnxNerConfig::default();

        let ru_text = "Иван Петров прилетел в г. Москва в ООО Яндекс";
        let per_span = DecodedSpan {
            category: EntityCategory::Per,
            start: 0,
            end: "Иван Петров".len(),
            external_llr: 4.0,
            confidence_bp: 9200,
        };
        let per_f =
            route_span_to_finding(1, ru_text, &per_span, &default_cfg).expect("PER must emit");
        assert_eq!(per_f.detector_key, "ru.full_name");
        assert!(!per_f.is_boost_only());

        let org_start = ru_text.find("Яндекс").expect("find org");
        let org_span = DecodedSpan {
            category: EntityCategory::Org,
            start: org_start,
            end: org_start + "Яндекс".len(),
            external_llr: 3.0,
            confidence_bp: 8800,
        };
        let org_f =
            route_span_to_finding(1, ru_text, &org_span, &default_cfg).expect("ORG must emit");
        assert_eq!(org_f.detector_key, "ru.legal_entity_name");
        assert!(org_f.is_boost_only());

        let mut org_standalone_cfg = default_cfg.clone();
        org_standalone_cfg.org_mode = OrgMode::Standalone;
        let org_standalone_f = route_span_to_finding(1, ru_text, &org_span, &org_standalone_cfg)
            .expect("ORG standalone must emit");
        assert!(!org_standalone_f.is_boost_only());

        let loc_start = ru_text.find("Москва").expect("find loc");
        let loc_span = DecodedSpan {
            category: EntityCategory::Loc,
            start: loc_start,
            end: loc_start + "Москва".len(),
            external_llr: 2.5,
            confidence_bp: 8400,
        };
        let loc_f =
            route_span_to_finding(1, ru_text, &loc_span, &default_cfg).expect("LOC must emit");
        assert_eq!(loc_f.detector_key, "ru.address");
        assert!(loc_f.is_boost_only());

        let en_text = "John Smith works at Acme Corp in New York";
        let en_per = DecodedSpan {
            category: EntityCategory::Per,
            start: 0,
            end: "John Smith".len(),
            external_llr: 4.0,
            confidence_bp: 9200,
        };
        assert_eq!(
            route_span_to_finding(2, en_text, &en_per, &default_cfg)
                .expect("EN PER")
                .detector_key,
            "us.full_name"
        );
        let en_org_start = en_text.find("Acme Corp").expect("find en org");
        let en_org = DecodedSpan {
            category: EntityCategory::Org,
            start: en_org_start,
            end: en_org_start + "Acme Corp".len(),
            external_llr: 3.0,
            confidence_bp: 8800,
        };
        assert!(route_span_to_finding(2, en_text, &en_org, &default_cfg).is_none());

        let en_loc_start = en_text.find("New York").expect("find en loc");
        let en_loc = DecodedSpan {
            category: EntityCategory::Loc,
            start: en_loc_start,
            end: en_loc_start + "New York".len(),
            external_llr: 3.0,
            confidence_bp: 8800,
        };
        let en_loc_f = route_span_to_finding(2, en_text, &en_loc, &default_cfg).expect("EN LOC");
        assert_eq!(en_loc_f.detector_key, "us.address");
        assert!(en_loc_f.is_boost_only());

        let off_cfg = OnnxNerConfig {
            per_mode: PerMode::Off,
            org_mode: OrgMode::Off,
            loc_mode: LocMode::Off,
            ..OnnxNerConfig::default()
        };
        assert!(route_span_to_finding(1, ru_text, &per_span, &off_cfg).is_none());
        assert!(route_span_to_finding(1, ru_text, &org_span, &off_cfg).is_none());
        assert!(route_span_to_finding(1, ru_text, &loc_span, &off_cfg).is_none());
    }
}
