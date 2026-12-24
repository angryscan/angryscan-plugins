//! Pure-Rust `PaddleOCR` ONNX pipeline (`PP-OCRv5_mobile_det`, optional `cls`, `eslav_PP-OCRv5_mobile_rec`).

use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ads_plugin_sdk::{SdkError, SdkResult};
use image::RgbImage;
use image::imageops::{FilterType, crop_imm, resize, rotate180};
use ndarray::Array4;
use ort::environment::Environment;
use ort::session::Session;
use ort::value::TensorRef;

use crate::config::{ModuleArtifacts, OcrConfig};

/// `DBNet` pixel binarization threshold.
pub const DET_THRESH: f32 = 0.3;
/// `DBNet` minimum average box score threshold.
pub const DET_BOX_THRESH: f32 = 0.5;
/// `DBNet` box expansion (unclip) ratio.
pub const UNCLIP_RATIO: f32 = 1.5;
/// Orientation classifier (180-degree) probability threshold.
pub const CLS_THRESH: f32 = 0.9;
/// Orientation classifier input height.
pub const CLS_INPUT_HEIGHT: u32 = 80;
/// Orientation classifier input width.
pub const CLS_INPUT_WIDTH: u32 = 160;
/// Text recognizer input height.
pub const REC_IMAGE_HEIGHT: u32 = 48;
/// Text recognizer minimum input width (right-padded with zeros to prevent CNN width collapse).
pub const REC_MIN_WIDTH: u32 = 32;
/// Text recognizer maximum input width.
pub const REC_MAX_WIDTH: u32 = 1280;
/// Maximum number of detected text box candidates retained per page before reading-order sort.
pub const MAX_DET_CANDIDATES: usize = 1_000;

const IMAGENET_MEAN: [f32; 3] = [0.485, 0.456, 0.406];
const IMAGENET_STD: [f32; 3] = [0.229, 0.224, 0.225];
const MIN_BOX_DIM_PX: u32 = 3;
const CROP_CANCEL_CHECK_INTERVAL: usize = 8;

/// Process-wide ORT environment cache keyed by canonicalized `libonnxruntime` path.
static ORT_ENV_STATE: Mutex<Option<(PathBuf, Environment)>> = Mutex::new(None);

/// Axis-aligned detected text bounding box in original image coordinates (`[x0, x1) x [y0, y1)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextBox {
    /// Left coordinate (inclusive).
    pub x0: u32,
    /// Top coordinate (inclusive).
    pub y0: u32,
    /// Right coordinate (exclusive).
    pub x1: u32,
    /// Bottom coordinate (exclusive).
    pub y1: u32,
}

impl TextBox {
    /// Box width in pixels.
    #[must_use]
    pub const fn width(self) -> u32 {
        self.x1.saturating_sub(self.x0)
    }

    /// Box height in pixels.
    #[must_use]
    pub const fn height(self) -> u32 {
        self.y1.saturating_sub(self.y0)
    }

    /// Vertical center coordinate.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn y_center(self) -> f32 {
        f32::midpoint(self.y0 as f32, self.y1 as f32)
    }
}

/// Lazily initialized `PaddleOCR` ONNX inference pipeline.
pub struct OcrPipeline {
    det_session: Mutex<Session>,
    det_input_name: String,
    cls_session: Option<(Mutex<Session>, String)>,
    rec_session: Mutex<Session>,
    rec_input_name: String,
    dict: Vec<String>,
    det_max_side_len: u32,
    rec_score_thresh: f32,
}

impl fmt::Debug for OcrPipeline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OcrPipeline")
            .field("det_input_name", &self.det_input_name)
            .field("cls_enabled", &self.cls_session.is_some())
            .field("rec_input_name", &self.rec_input_name)
            .field("dict_len", &self.dict.len())
            .field("det_max_side_len", &self.det_max_side_len)
            .field("rec_score_thresh", &self.rec_score_thresh)
            .finish_non_exhaustive()
    }
}

impl OcrPipeline {
    /// Loads ONNX Runtime from `artifacts.ort_lib_path`, parses `rec_dict.txt`, and builds
    /// CPU-only low-RAM sessions for `det.onnx`, `rec.onnx`, and optionally `cls.onnx`.
    pub fn load(
        artifacts: &ModuleArtifacts,
        cfg: &OcrConfig,
        effective_threads: usize,
    ) -> SdkResult<Self> {
        let threads = effective_threads.max(1);
        let dict_raw = fs::read_to_string(&artifacts.rec_dict_path).map_err(|err| {
            SdkError::io(format!(
                "failed to read OCR dictionary '{}': {err}",
                artifacts.rec_dict_path.display()
            ))
        })?;
        let dict = parse_rec_dict(&dict_raw);
        if dict.is_empty() {
            return Err(SdkError::invalid_argument(format!(
                "OCR dictionary '{}' is empty",
                artifacts.rec_dict_path.display()
            )));
        }

        let env = load_or_reuse_ort_env(&artifacts.ort_lib_path)?;

        let det_session = build_ocr_cpu_session(&env, &artifacts.det_model_path, threads)?;
        let det_input_name = first_input_name(&det_session, "x");

        let cls_session = if cfg.enable_cls {
            let sess = build_ocr_cpu_session(&env, &artifacts.cls_model_path, threads)?;
            let name = first_input_name(&sess, "x");
            Some((Mutex::new(sess), name))
        } else {
            None
        };

        let rec_session = build_ocr_cpu_session(&env, &artifacts.rec_model_path, threads)?;
        let rec_input_name = first_input_name(&rec_session, "x");

        Ok(Self {
            det_session: Mutex::new(det_session),
            det_input_name,
            cls_session,
            rec_session: Mutex::new(rec_session),
            rec_input_name,
            dict,
            det_max_side_len: cfg.det_max_side_len,
            rec_score_thresh: cfg.rec_score_thresh,
        })
    }

    /// Runs detection, optional 180-degree orientation classification, and CTC recognition on an
    /// RGB image, polling `is_cancelled` before detection and every 8 crops.
    pub fn recognize_rgb(
        &self,
        img: &RgbImage,
        is_cancelled: &dyn Fn() -> bool,
    ) -> SdkResult<String> {
        if img.width() == 0 || img.height() == 0 {
            return Ok(String::new());
        }
        if is_cancelled() {
            return Err(SdkError::cancelled("OCR extraction cancelled"));
        }

        let boxes = self.detect_boxes(img)?;
        if boxes.is_empty() {
            return Ok(String::new());
        }

        let mut lines = Vec::with_capacity(boxes.len());
        for (idx, bbox) in boxes.iter().enumerate() {
            if idx % CROP_CANCEL_CHECK_INTERVAL == 0 && is_cancelled() {
                return Err(SdkError::cancelled("OCR extraction cancelled"));
            }

            let mut crop = crop_rgb(img, *bbox);
            if crop.width() == 0 || crop.height() == 0 {
                continue;
            }

            if self.cls_session.is_some() && self.is_upside_down(&crop)? {
                crop = rotate180(&crop);
            }

            if let Some((line, _score)) = self.recognize_crop(&crop)? {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    lines.push(trimmed.to_owned());
                }
            }
        }

        Ok(lines.join("\n"))
    }

    fn detect_boxes(&self, img: &RgbImage) -> SdkResult<Vec<TextBox>> {
        let input_tensor = preprocess_det(img, self.det_max_side_len);
        let mut session = self
            .det_session
            .lock()
            .map_err(|_| SdkError::io("det ORT session mutex poisoned"))?;

        let tensor_ref = TensorRef::from_array_view(&input_tensor)
            .map_err(|err| SdkError::io(format!("failed to wrap det input tensor: {err}")))?;
        let inputs = ort::inputs![self.det_input_name.as_str() => tensor_ref];
        let outputs = session
            .run(inputs)
            .map_err(|err| SdkError::io(format!("det ORT inference failed: {err}")))?;

        if outputs.len() == 0 {
            return Err(SdkError::io("det ORT session returned 0 outputs"));
        }
        let (shape, data) = outputs[0]
            .try_extract_tensor::<f32>()
            .map_err(|err| SdkError::io(format!("failed to extract det output tensor: {err}")))?;

        let (map_h, map_w) = match shape.len() {
            4 => (
                usize::try_from(shape[2]).unwrap_or(0),
                usize::try_from(shape[3]).unwrap_or(0),
            ),
            3 => (
                usize::try_from(shape[1]).unwrap_or(0),
                usize::try_from(shape[2]).unwrap_or(0),
            ),
            2 => (
                usize::try_from(shape[0]).unwrap_or(0),
                usize::try_from(shape[1]).unwrap_or(0),
            ),
            rank => {
                return Err(SdkError::io(format!(
                    "unexpected det output rank {rank}, expected 2, 3, or 4"
                )));
            }
        };

        let expected = map_h
            .checked_mul(map_w)
            .ok_or_else(|| SdkError::io("det probability map dimensions overflow"))?;
        if expected == 0 || data.len() < expected {
            return Err(SdkError::io(format!(
                "det output buffer too short: {} < {expected} ({map_h}x{map_w})",
                data.len()
            )));
        }

        Ok(dbnet_postprocess(
            &data[..expected],
            map_w,
            map_h,
            img.width(),
            img.height(),
        ))
    }

    fn is_upside_down(&self, crop: &RgbImage) -> SdkResult<bool> {
        let Some((cls_mutex, cls_input_name)) = self.cls_session.as_ref() else {
            return Ok(false);
        };

        let input_tensor = preprocess_cls(crop);
        let mut session = cls_mutex
            .lock()
            .map_err(|_| SdkError::io("cls ORT session mutex poisoned"))?;

        let tensor_ref = TensorRef::from_array_view(&input_tensor)
            .map_err(|err| SdkError::io(format!("failed to wrap cls input tensor: {err}")))?;
        let inputs = ort::inputs![cls_input_name.as_str() => tensor_ref];
        let outputs = session
            .run(inputs)
            .map_err(|err| SdkError::io(format!("cls ORT inference failed: {err}")))?;

        if outputs.len() == 0 {
            return Err(SdkError::io("cls ORT session returned 0 outputs"));
        }
        let (_shape, data) = outputs[0]
            .try_extract_tensor::<f32>()
            .map_err(|err| SdkError::io(format!("failed to extract cls output tensor: {err}")))?;

        if data.len() < 2 {
            return Ok(false);
        }
        let prob_180 = class_probability(&data[..2], 1);
        Ok(prob_180 >= CLS_THRESH)
    }

    fn recognize_crop(&self, crop: &RgbImage) -> SdkResult<Option<(String, f32)>> {
        let input_tensor = preprocess_rec(crop);
        let mut session = self
            .rec_session
            .lock()
            .map_err(|_| SdkError::io("rec ORT session mutex poisoned"))?;

        let tensor_ref = TensorRef::from_array_view(&input_tensor)
            .map_err(|err| SdkError::io(format!("failed to wrap rec input tensor: {err}")))?;
        let inputs = ort::inputs![self.rec_input_name.as_str() => tensor_ref];
        let outputs = session
            .run(inputs)
            .map_err(|err| SdkError::io(format!("rec ORT inference failed: {err}")))?;

        if outputs.len() == 0 {
            return Err(SdkError::io("rec ORT session returned 0 outputs"));
        }
        let (shape, data) = outputs[0]
            .try_extract_tensor::<f32>()
            .map_err(|err| SdkError::io(format!("failed to extract rec output tensor: {err}")))?;

        let (time_steps, num_classes) = match shape.len() {
            3 => (
                usize::try_from(shape[1]).unwrap_or(0),
                usize::try_from(shape[2]).unwrap_or(0),
            ),
            2 => (
                usize::try_from(shape[0]).unwrap_or(0),
                usize::try_from(shape[1]).unwrap_or(0),
            ),
            rank => {
                return Err(SdkError::io(format!(
                    "unexpected rec output rank {rank}, expected 2 or 3"
                )));
            }
        };

        let expected = time_steps
            .checked_mul(num_classes)
            .ok_or_else(|| SdkError::io("rec logits dimensions overflow"))?;
        if expected == 0 || data.len() < expected {
            return Err(SdkError::io(format!(
                "rec output buffer too short: {} < {expected} ({time_steps}x{num_classes})",
                data.len()
            )));
        }

        Ok(ctc_greedy_decode(
            &data[..expected],
            time_steps,
            num_classes,
            &self.dict,
            self.rec_score_thresh,
        ))
    }
}

fn first_input_name(session: &Session, fallback: &str) -> String {
    session
        .inputs()
        .first()
        .map_or_else(|| String::from(fallback), |outlet| outlet.name().to_owned())
}

fn load_or_reuse_ort_env(ort_lib_path: &Path) -> SdkResult<Environment> {
    let canonical = fs::canonicalize(ort_lib_path).map_err(|err| {
        SdkError::io(format!(
            "failed to canonicalize ONNX Runtime library '{}': {err}",
            ort_lib_path.display()
        ))
    })?;

    let mut guard = ORT_ENV_STATE
        .lock()
        .map_err(|_| SdkError::io("ORT environment mutex poisoned"))?;

    if let Some((loaded_path, env)) = guard.as_ref() {
        if loaded_path == &canonical {
            return Ok(env.clone());
        }
        return Err(SdkError::invalid_argument(format!(
            "ONNX Runtime is already loaded from '{}', cannot reload from '{}'",
            loaded_path.display(),
            canonical.display()
        )));
    }

    let env = ort::init_from(&canonical)
        .map_err(|err| {
            SdkError::io(format!(
                "failed to dynamically load ONNX Runtime from '{}': {err}",
                ort_lib_path.display()
            ))
        })?
        .with_name("ads-extractor-ocr")
        .with_telemetry(false)
        .build()
        .map_err(|err| SdkError::io(format!("failed to create ORT environment: {err}")))?;

    *guard = Some((canonical, env.clone()));
    Ok(env)
}

fn build_ocr_cpu_session(
    env: &Environment,
    model_path: &Path,
    effective_threads: usize,
) -> SdkResult<Session> {
    let cpu_ep = ort::ep::CPU::default().with_arena_allocator(false).build();

    Session::builder(env)
        .map_err(|err| SdkError::io(format!("failed to create ORT SessionBuilder: {err}")))?
        .with_execution_providers([cpu_ep])
        .map_err(|err| {
            SdkError::io(format!(
                "failed to configure CPU EP with arena allocator disabled: {err}"
            ))
        })?
        .with_intra_threads(effective_threads)
        .map_err(|err| SdkError::io(format!("failed to set intra_op threads: {err}")))?
        .with_inter_threads(1)
        .map_err(|err| SdkError::io(format!("failed to set inter_op threads: {err}")))?
        .with_parallel_execution(false)
        .map_err(|err| SdkError::io(format!("failed to disable parallel execution: {err}")))?
        .with_memory_pattern(false)
        .map_err(|err| SdkError::io(format!("failed to disable ORT memory pattern: {err}")))?
        .with_config_entry("session.intra_op.allow_spinning", "0")
        .map_err(|err| SdkError::io(format!("failed to disable intra-op spinning: {err}")))?
        .with_config_entry("session.inter_op.allow_spinning", "0")
        .map_err(|err| SdkError::io(format!("failed to disable inter-op spinning: {err}")))?
        .with_config_entry("session.disable_prepacking", "1")
        .map_err(|err| SdkError::io(format!("failed to disable ORT weight prepacking: {err}")))?
        .commit_from_file(model_path)
        .map_err(|err| {
            SdkError::io(format!(
                "failed to load ONNX model '{}': {err}",
                model_path.display()
            ))
        })
}

/// Computes `DBNet` detector input dimensions `(target_w, target_h)`: caps the long side at
/// `det_max_side_len` and rounds both dimensions to multiples of 32 (minimum 32).
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn compute_det_resize_dims(orig_w: u32, orig_h: u32, det_max_side_len: u32) -> (u32, u32) {
    let max_side = orig_w.max(orig_h).max(1);
    let ratio = if max_side > det_max_side_len {
        det_max_side_len as f32 / max_side as f32
    } else {
        1.0
    };
    let round32 = |v: f32| -> u32 {
        let rounded = ((v / 32.0).round() as u32).saturating_mul(32);
        rounded.max(32)
    };
    (
        round32(orig_w as f32 * ratio),
        round32(orig_h as f32 * ratio),
    )
}

fn preprocess_det(img: &RgbImage, det_max_side_len: u32) -> Array4<f32> {
    let (target_w, target_h) = compute_det_resize_dims(img.width(), img.height(), det_max_side_len);
    let resized = if img.width() == target_w && img.height() == target_h {
        img.clone()
    } else {
        resize(img, target_w, target_h, FilterType::Triangle)
    };

    let h = target_h as usize;
    let w = target_w as usize;
    let mut tensor = Array4::<f32>::zeros((1, 3, h, w));
    for y in 0..h {
        for x in 0..w {
            #[allow(clippy::cast_possible_truncation)]
            let px = resized.get_pixel(x as u32, y as u32);
            for c in 0..3 {
                tensor[[0, c, y, x]] =
                    (f32::from(px[c]) / 255.0 - IMAGENET_MEAN[c]) / IMAGENET_STD[c];
            }
        }
    }
    tensor
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn preprocess_cls(crop: &RgbImage) -> Array4<f32> {
    let aspect = crop.width().max(1) as f32 / crop.height().max(1) as f32;
    let scaled_w = ((CLS_INPUT_HEIGHT as f32 * aspect).ceil() as u32).clamp(1, CLS_INPUT_WIDTH);
    let resized = resize(crop, scaled_w, CLS_INPUT_HEIGHT, FilterType::Triangle);

    let h = CLS_INPUT_HEIGHT as usize;
    let w = CLS_INPUT_WIDTH as usize;
    let mut tensor = Array4::<f32>::zeros((1, 3, h, w));
    for y in 0..h {
        for x in 0..(scaled_w as usize) {
            let px = resized.get_pixel(x as u32, y as u32);
            for c in 0..3 {
                tensor[[0, c, y, x]] =
                    (f32::from(px[c]) / 255.0 - IMAGENET_MEAN[c]) / IMAGENET_STD[c];
            }
        }
    }
    tensor
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub(crate) fn preprocess_rec(crop: &RgbImage) -> Array4<f32> {
    let aspect = crop.width().max(1) as f32 / crop.height().max(1) as f32;
    let target_w = ((REC_IMAGE_HEIGHT as f32 * aspect).ceil() as u32).clamp(1, REC_MAX_WIDTH);
    let resized = resize(crop, target_w, REC_IMAGE_HEIGHT, FilterType::Triangle);

    let h = REC_IMAGE_HEIGHT as usize;
    let tensor_w = target_w.max(REC_MIN_WIDTH) as usize;
    let mut tensor = Array4::<f32>::zeros((1, 3, h, tensor_w));
    for y in 0..h {
        for x in 0..(target_w as usize) {
            let px = resized.get_pixel(x as u32, y as u32);
            for c in 0..3 {
                tensor[[0, c, y, x]] = (f32::from(px[c]) / 255.0 - 0.5) / 0.5;
            }
        }
    }
    tensor
}

fn crop_rgb(img: &RgbImage, bbox: TextBox) -> RgbImage {
    let x0 = bbox.x0.min(img.width());
    let y0 = bbox.y0.min(img.height());
    let x1 = bbox.x1.min(img.width());
    let y1 = bbox.y1.min(img.height());
    let w = x1.saturating_sub(x0);
    let h = y1.saturating_sub(y0);
    crop_imm(img, x0, y0, w, h).to_image()
}

/// Pure-Rust `DBNet` post-processing: binarization (`> DET_THRESH`), 8-connected component
/// extraction, mean-score filtering (`>= DET_BOX_THRESH`), unclip expansion (`UNCLIP_RATIO`),
/// coordinate rescaling to `(orig_w, orig_h)`, and reading-order sorting.
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn dbnet_postprocess(
    prob_map: &[f32],
    map_w: usize,
    map_h: usize,
    orig_w: u32,
    orig_h: u32,
) -> Vec<TextBox> {
    let Some(map_len) = map_w.checked_mul(map_h) else {
        return Vec::new();
    };
    if map_len == 0 || orig_w == 0 || orig_h == 0 || prob_map.len() < map_len {
        return Vec::new();
    }

    let mut visited = vec![false; map_len];
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    let mut candidates: Vec<(TextBox, f32)> = Vec::new();

    let scale_x = orig_w as f32 / map_w as f32;
    let scale_y = orig_h as f32 / map_h as f32;

    for sy in 0..map_h {
        for sx in 0..map_w {
            let start_idx = sy * map_w + sx;
            if visited[start_idx]
                || !prob_map[start_idx].is_finite()
                || prob_map[start_idx] <= DET_THRESH
            {
                continue;
            }

            visited[start_idx] = true;
            queue.push_back((sx, sy));

            let mut min_x = sx;
            let mut max_x = sx;
            let mut min_y = sy;
            let mut max_y = sy;

            while let Some((cx, cy)) = queue.pop_front() {
                min_x = min_x.min(cx);
                max_x = max_x.max(cx);
                min_y = min_y.min(cy);
                max_y = max_y.max(cy);

                let y_lo = cy.saturating_sub(1);
                let y_hi = (cy + 1).min(map_h - 1);
                let x_lo = cx.saturating_sub(1);
                let x_hi = (cx + 1).min(map_w - 1);

                for ny in y_lo..=y_hi {
                    for nx in x_lo..=x_hi {
                        let nidx = ny * map_w + nx;
                        if !visited[nidx]
                            && prob_map[nidx].is_finite()
                            && prob_map[nidx] > DET_THRESH
                        {
                            visited[nidx] = true;
                            queue.push_back((nx, ny));
                        }
                    }
                }
            }

            // Evaluate mean probability over the axis-aligned bounding box (`box_score_fast`),
            // skipping non-finite values so an isolated NaN/+Inf in an empty corner of a concave
            // or diagonal component's AABB does not poison the mean score.
            let mut score_sum = 0.0f64;
            let mut count = 0u64;
            for y in min_y..=max_y {
                let row_off = y * map_w;
                for x in min_x..=max_x {
                    let v = prob_map[row_off + x];
                    if v.is_finite() {
                        score_sum += f64::from(v);
                        count += 1;
                    }
                }
            }
            if count == 0 {
                continue;
            }
            let mean_score = (score_sum / count as f64) as f32;
            if !mean_score.is_finite() || mean_score < DET_BOX_THRESH {
                continue;
            }

            if let Some(bbox) =
                unclip_and_rescale_box(min_x, max_x, min_y, max_y, scale_x, scale_y, orig_w, orig_h)
            {
                candidates.push((bbox, mean_score));
            }
        }
    }

    if candidates.len() > MAX_DET_CANDIDATES {
        candidates.sort_by(|(a_box, a_score), (b_box, b_score)| {
            b_score
                .total_cmp(a_score)
                .then_with(|| a_box.y0.cmp(&b_box.y0))
                .then_with(|| a_box.x0.cmp(&b_box.x0))
                .then_with(|| a_box.y1.cmp(&b_box.y1))
                .then_with(|| a_box.x1.cmp(&b_box.x1))
        });
        candidates.truncate(MAX_DET_CANDIDATES);
    }

    let mut boxes: Vec<TextBox> = candidates.into_iter().map(|(bbox, _)| bbox).collect();
    sort_boxes_reading_order(&mut boxes);
    boxes
}

#[allow(
    clippy::too_many_arguments,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn unclip_and_rescale_box(
    min_x: usize,
    max_x: usize,
    min_y: usize,
    max_y: usize,
    scale_x: f32,
    scale_y: f32,
    orig_w: u32,
    orig_h: u32,
) -> Option<TextBox> {
    let bw = (max_x - min_x + 1) as f32;
    let bh = (max_y - min_y + 1) as f32;
    let perimeter = 2.0 * (bw + bh);
    let expand = if perimeter > 0.0 {
        (bw * bh * UNCLIP_RATIO) / perimeter
    } else {
        0.0
    };

    let x0 = ((min_x as f32 - expand) * scale_x)
        .floor()
        .clamp(0.0, orig_w as f32) as u32;
    let y0 = ((min_y as f32 - expand) * scale_y)
        .floor()
        .clamp(0.0, orig_h as f32) as u32;
    let x1 = (((max_x + 1) as f32 + expand) * scale_x)
        .ceil()
        .clamp(0.0, orig_w as f32) as u32;
    let y1 = (((max_y + 1) as f32 + expand) * scale_y)
        .ceil()
        .clamp(0.0, orig_h as f32) as u32;

    if x1.saturating_sub(x0) >= MIN_BOX_DIM_PX && y1.saturating_sub(y0) >= MIN_BOX_DIM_PX {
        Some(TextBox { x0, y0, x1, y1 })
    } else {
        None
    }
}

/// Sorts detected text boxes in natural reading order (top-to-bottom by line, left-to-right within
/// each line where boxes overlap vertically within `0.5 * min_height`).
#[allow(clippy::cast_precision_loss)]
pub fn sort_boxes_reading_order(boxes: &mut [TextBox]) {
    if boxes.len() <= 1 {
        return;
    }

    // Step 1: Total order by (y_center, x0).
    boxes.sort_by(|a, b| {
        a.y_center()
            .total_cmp(&b.y_center())
            .then_with(|| a.x0.cmp(&b.x0))
            .then_with(|| a.y0.cmp(&b.y0))
    });

    // Step 2: Group into visual lines and sort each line left-to-right by x0.
    let mut start = 0usize;
    while start < boxes.len() {
        let mut line_y_sum = boxes[start].y_center();
        let mut line_count = 1.0f32;
        let mut line_min_h = boxes[start].height().max(1) as f32;
        let mut end = start + 1;

        while end < boxes.len() {
            let line_y = line_y_sum / line_count;
            let candidate = boxes[end];
            let cand_h = candidate.height().max(1) as f32;
            let tol = 0.5 * line_min_h.min(cand_h);
            if (candidate.y_center() - line_y).abs() < tol {
                line_y_sum += candidate.y_center();
                line_count += 1.0;
                line_min_h = line_min_h.min(cand_h);
                end += 1;
            } else {
                break;
            }
        }

        boxes[start..end].sort_by(|a, b| a.x0.cmp(&b.x0).then_with(|| a.y0.cmp(&b.y0)));
        start = end;
    }
}

/// Parses `rec_dict.txt` (one token per line), preserving literal space tokens while stripping
/// `\r`/`\n` line endings.
#[must_use]
pub fn parse_rec_dict(content: &str) -> Vec<String> {
    let mut dict = Vec::new();
    for line in content.split('\n') {
        let token = line.strip_suffix('\r').unwrap_or(line);
        if !token.is_empty() {
            dict.push(token.to_owned());
        }
    }
    dict
}

fn class_probability(row: &[f32], target_idx: usize) -> f32 {
    if row.is_empty() || target_idx >= row.len() {
        return 0.0;
    }
    let mut sum = 0.0f32;
    let mut all_prob_range = true;
    for &v in row {
        if !v.is_finite() || !(-1e-4..=1.0001).contains(&v) {
            all_prob_range = false;
            break;
        }
        sum += v;
    }
    if all_prob_range && (0.99..=1.01).contains(&sum) {
        return row[target_idx].clamp(0.0, 1.0);
    }

    let max_val = row
        .iter()
        .copied()
        .filter(|v| v.is_finite())
        .fold(f32::NEG_INFINITY, f32::max);
    if !max_val.is_finite() {
        return 0.0;
    }
    let denom: f64 = row
        .iter()
        .map(|&v| {
            if v.is_finite() {
                f64::from(v - max_val).exp()
            } else {
                0.0
            }
        })
        .sum();
    if denom <= 0.0 {
        return 0.0;
    }
    let num = f64::from(row[target_idx] - max_val).exp();
    #[allow(clippy::cast_possible_truncation)]
    let prob = (num / denom) as f32;
    prob.clamp(0.0, 1.0)
}

/// Pure-Rust CTC greedy decoder for `PaddleOCR` recognition outputs.
///
/// - Index `0` is CTC blank.
/// - Indices `1..=dict.len()` map to `dict[idx - 1]`.
/// - When `num_classes == dict.len() + 2` and `" "` is not in `dict`, index `dict.len() + 1`
///   decodes as `" "` (`use_space_char = true`).
/// - Collapses consecutive identical indices, skips blank (`0`), computes average token
///   probability (applying softmax if output rows are unnormalized logits), and filters lines
///   with `avg_score < score_thresh`.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn ctc_greedy_decode(
    logits: &[f32],
    time_steps: usize,
    num_classes: usize,
    dict: &[String],
    score_thresh: f32,
) -> Option<(String, f32)> {
    let total_elems = time_steps.checked_mul(num_classes)?;
    if total_elems == 0 || num_classes < 2 || logits.len() < total_elems {
        return None;
    }

    let implicit_space_idx = if num_classes == dict.len() + 2 && !dict.iter().any(|tok| tok == " ")
    {
        Some(dict.len() + 1)
    } else {
        None
    };

    let mut text = String::new();
    let mut prev_idx: Option<usize> = None;
    let mut score_sum = 0.0f32;
    let mut token_count = 0usize;

    for t in 0..time_steps {
        let row = &logits[t * num_classes..(t + 1) * num_classes];
        let mut best_idx = 0usize;
        let mut best_val = f32::NEG_INFINITY;
        for (c, &v) in row.iter().enumerate() {
            if v.is_finite() && v > best_val {
                best_val = v;
                best_idx = c;
            }
        }

        if prev_idx == Some(best_idx) {
            continue;
        }
        prev_idx = Some(best_idx);

        if best_idx == 0 {
            continue;
        }

        let token = if best_idx <= dict.len() {
            dict[best_idx - 1].as_str()
        } else if Some(best_idx) == implicit_space_idx {
            " "
        } else {
            continue;
        };

        let prob = class_probability(row, best_idx);
        text.push_str(token);
        score_sum += prob;
        token_count += 1;
    }

    if token_count == 0 {
        return None;
    }

    let avg_score = score_sum / token_count as f32;
    if avg_score < score_thresh {
        return None;
    }
    Some((text, avg_score))
}
