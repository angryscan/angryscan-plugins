//! Pure-Rust `PaddleOCR` ONNX pipeline (`PP-OCRv5_mobile_det`, optional `cls`, `eslav_PP-OCRv5_mobile_rec`).

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ads_plugin_sdk::{SdkError, SdkResult};
use image::imageops::{FilterType, crop_imm, resize, rotate180};
use image::{GenericImageView, Rgb, RgbImage};
#[cfg(test)]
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
/// Maximum recognition micro-batch size for dynamic-batch ONNX recognition models.
pub const MAX_REC_MICRO_BATCH: usize = 8;

const IMAGENET_MEAN: [f32; 3] = [0.485, 0.456, 0.406];
const IMAGENET_STD: [f32; 3] = [0.229, 0.224, 0.225];
const MIN_BOX_DIM_PX: u32 = 3;
const CROP_CANCEL_CHECK_INTERVAL: usize = 8;
/// Maximum total horizontal pixels (`batch_size * tensor_w`) per recognition micro-batch,
/// keeping per-batch input tensors L2/L3-cache friendly (`<= 884 KiB`).
const MAX_REC_BATCH_WIDTH_BUDGET: usize = 1_536;
/// Maximum `f32` capacity retained across pages in the detector normalization scratch buffer
/// (`3 * 1024 * 1024` floats = `12 MiB`, covering default `960x960` without reallocation).
const MAX_RETAINED_DET_FLOATS: usize = 3 * 1024 * 1024;

const fn build_norm_lut(mean: f32, std: f32) -> [f32; 256] {
    let mut lut = [0.0f32; 256];
    let mut i = 0usize;
    while i < 256 {
        #[allow(clippy::cast_precision_loss)]
        let v = i as f32;
        lut[i] = (v / 255.0 - mean) / std;
        i += 1;
    }
    lut
}

const IMAGENET_NORM_LUTS: [[f32; 256]; 3] = [
    build_norm_lut(IMAGENET_MEAN[0], IMAGENET_STD[0]),
    build_norm_lut(IMAGENET_MEAN[1], IMAGENET_STD[1]),
    build_norm_lut(IMAGENET_MEAN[2], IMAGENET_STD[2]),
];
const REC_NORM_LUT: [f32; 256] = build_norm_lut(0.5, 0.5);

/// Reusable `f32` tensor buffer that zeroizes its entire allocated capacity on clear or drop so
/// normalized image/crop pixels never linger in heap memory.
pub(crate) struct ZeroizingF32Buf(Vec<f32>);

impl fmt::Debug for ZeroizingF32Buf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingF32Buf")
            .field("len", &self.0.len())
            .field("capacity", &self.0.capacity())
            .finish()
    }
}

impl ZeroizingF32Buf {
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    pub(crate) fn as_vec_mut(&mut self) -> &mut Vec<f32> {
        &mut self.0
    }

    pub(crate) fn as_slice(&self) -> &[f32] {
        &self.0
    }

    pub(crate) fn zeroize_all(&mut self) {
        let cap = self.0.capacity();
        if cap > 0 {
            self.0.fill(0.0);
            self.0.resize(cap, 0.0);
            black_box(self.0.as_mut_slice());
            self.0.clear();
        }
    }

    fn zeroize_and_trim(&mut self, max_retained_floats: usize) {
        self.zeroize_all();
        if self.0.capacity() > max_retained_floats {
            self.0 = Vec::new();
        }
    }
}

impl Drop for ZeroizingF32Buf {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecCropPlan {
    orig_idx: usize,
    x0: u32,
    y0: u32,
    w: u32,
    h: u32,
    target_w: u32,
    tensor_w: usize,
}

/// Lazily initialized `PaddleOCR` ONNX inference pipeline.
pub struct OcrPipeline {
    det_session: Mutex<(Session, ZeroizingF32Buf)>,
    det_input_name: String,
    cls_session: Option<(Mutex<(Session, ZeroizingF32Buf)>, String)>,
    rec_session: Mutex<Session>,
    rec_input_name: String,
    rec_batch_cap: usize,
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
            .field("rec_batch_cap", &self.rec_batch_cap)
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
            Some((Mutex::new((sess, ZeroizingF32Buf::new())), name))
        } else {
            None
        };

        let rec_session = build_ocr_cpu_session(&env, &artifacts.rec_model_path, threads)?;
        let rec_input_name = first_input_name(&rec_session, "x");
        let rec_batch_cap = detect_rec_batch_cap(&rec_session);

        Ok(Self {
            det_session: Mutex::new((det_session, ZeroizingF32Buf::new())),
            det_input_name,
            cls_session,
            rec_session: Mutex::new(rec_session),
            rec_input_name,
            rec_batch_cap,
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

        let mut plans = build_rec_crop_plans(&boxes, img.width(), img.height());
        if plans.is_empty() {
            return Ok(String::new());
        }

        // Group identical-width (`tensor_w`) crops into bounded micro-batches when the recognition
        // model declares a dynamic batch axis (`rec_batch_cap > 1`). We intentionally avoid
        // right-padding unequal widths together because `eslav_PP-OCRv5_mobile_rec` includes
        // unmasked SVTR global self-attention and SE GlobalAveragePool layers where right-padding
        // shifts CTC confidences and token predictions.
        if self.rec_batch_cap > 1 && plans.len() > 1 {
            plans.sort_by_key(|p| p.tensor_w);
        }

        let h = REC_IMAGE_HEIGHT as usize;
        let max_batch_floats = max_rec_batch_floats(&plans, self.rec_batch_cap);
        let mut tensor_buf = ZeroizingF32Buf::with_capacity(max_batch_floats);
        let mut recognized_by_idx: Vec<Option<String>> = vec![None; boxes.len()];
        let mut prepared_crops = 0usize;

        let mut cursor = 0usize;
        while cursor < plans.len() {
            let tensor_w = plans[cursor].tensor_w;
            let mut run_end = cursor + 1;
            if self.rec_batch_cap > 1 {
                while run_end < plans.len() && plans[run_end].tensor_w == tensor_w {
                    run_end += 1;
                }
            }
            let chunk_cap = effective_rec_batch_size(tensor_w, self.rec_batch_cap);

            for chunk in plans[cursor..run_end].chunks(chunk_cap) {
                let batch_size = chunk.len();
                let single_elems = 3 * h * tensor_w;
                let batch_elems = batch_size * single_elems;
                tensor_buf.as_vec_mut().resize(batch_elems, 0.0);

                for (slot, plan) in chunk.iter().enumerate() {
                    if prepared_crops % CROP_CANCEL_CHECK_INTERVAL == 0 && is_cancelled() {
                        return Err(SdkError::cancelled("OCR extraction cancelled"));
                    }
                    prepared_crops += 1;

                    let slot_dst = &mut tensor_buf.as_vec_mut()
                        [slot * single_elems..(slot + 1) * single_elems];
                    let view = crop_imm(img, plan.x0, plan.y0, plan.w, plan.h);
                    if self.cls_session.is_some() {
                        let mut crop = view.to_image();
                        if self.is_upside_down(&crop)? {
                            crop = rotate180(&crop);
                        }
                        write_rec_crop_chw(&crop, plan.target_w, plan.tensor_w, slot_dst);
                    } else {
                        write_rec_crop_chw(&*view, plan.target_w, plan.tensor_w, slot_dst);
                    }
                }

                self.run_rec_micro_batch(
                    chunk,
                    tensor_w,
                    &tensor_buf.as_slice()[..batch_elems],
                    &mut recognized_by_idx,
                )?;
            }

            cursor = run_end;
        }

        let lines: Vec<String> = recognized_by_idx.into_iter().flatten().collect();
        Ok(lines.join("\n"))
    }

    fn detect_boxes(&self, img: &RgbImage) -> SdkResult<Vec<TextBox>> {
        let mut det_guard = self
            .det_session
            .lock()
            .map_err(|_| SdkError::io("det ORT session mutex poisoned"))?;
        let (session, det_buf) = &mut *det_guard;
        let (h, w) = preprocess_det_into(img, self.det_max_side_len, det_buf.as_vec_mut());
        let total_len = 3 * h * w;

        let result = (|| -> SdkResult<Vec<TextBox>> {
            let tensor_ref = TensorRef::from_array_view((
                [1usize, 3, h, w],
                &det_buf.as_slice()[..total_len],
            ))
            .map_err(|err| SdkError::io(format!("failed to wrap det input tensor: {err}")))?;
            let inputs = ort::inputs![self.det_input_name.as_str() => tensor_ref];
            let outputs = session
                .run(inputs)
                .map_err(|err| SdkError::io(format!("det ORT inference failed: {err}")))?;

            if outputs.len() == 0 {
                return Err(SdkError::io("det ORT session returned 0 outputs"));
            }
            let (shape, data) = outputs[0].try_extract_tensor::<f32>().map_err(|err| {
                SdkError::io(format!("failed to extract det output tensor: {err}"))
            })?;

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
        })();

        det_buf.zeroize_and_trim(MAX_RETAINED_DET_FLOATS);
        result
    }

    fn is_upside_down(&self, crop: &RgbImage) -> SdkResult<bool> {
        let Some((cls_mutex, cls_input_name)) = self.cls_session.as_ref() else {
            return Ok(false);
        };

        let mut cls_guard = cls_mutex
            .lock()
            .map_err(|_| SdkError::io("cls ORT session mutex poisoned"))?;
        let (session, cls_buf) = &mut *cls_guard;
        let h = CLS_INPUT_HEIGHT as usize;
        let w = CLS_INPUT_WIDTH as usize;
        let total_len = 3 * h * w;
        preprocess_cls_into(crop, cls_buf.as_vec_mut());

        let result = (|| -> SdkResult<bool> {
            let tensor_ref = TensorRef::from_array_view((
                [1usize, 3, h, w],
                &cls_buf.as_slice()[..total_len],
            ))
            .map_err(|err| SdkError::io(format!("failed to wrap cls input tensor: {err}")))?;
            let inputs = ort::inputs![cls_input_name.as_str() => tensor_ref];
            let outputs = session
                .run(inputs)
                .map_err(|err| SdkError::io(format!("cls ORT inference failed: {err}")))?;

            if outputs.len() == 0 {
                return Err(SdkError::io("cls ORT session returned 0 outputs"));
            }
            let (_shape, data) = outputs[0].try_extract_tensor::<f32>().map_err(|err| {
                SdkError::io(format!("failed to extract cls output tensor: {err}"))
            })?;

            if data.len() < 2 {
                return Ok(false);
            }
            let prob_180 = class_probability(&data[..2], 1);
            Ok(prob_180 >= CLS_THRESH)
        })();

        cls_buf.zeroize_all();
        result
    }

    fn run_rec_micro_batch(
        &self,
        chunk: &[RecCropPlan],
        tensor_w: usize,
        batch_data: &[f32],
        recognized_by_idx: &mut [Option<String>],
    ) -> SdkResult<()> {
        let batch_size = chunk.len();
        let h = REC_IMAGE_HEIGHT as usize;
        let mut session = self
            .rec_session
            .lock()
            .map_err(|_| SdkError::io("rec ORT session mutex poisoned"))?;

        let tensor_ref = TensorRef::from_array_view(([batch_size, 3, h, tensor_w], batch_data))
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
            3 => {
                let out_batch = usize::try_from(shape[0]).unwrap_or(0);
                if out_batch != batch_size {
                    return Err(SdkError::io(format!(
                        "rec output batch mismatch: got {out_batch}, expected {batch_size}"
                    )));
                }
                (
                    usize::try_from(shape[1]).unwrap_or(0),
                    usize::try_from(shape[2]).unwrap_or(0),
                )
            }
            2 if batch_size == 1 => (
                usize::try_from(shape[0]).unwrap_or(0),
                usize::try_from(shape[1]).unwrap_or(0),
            ),
            rank => {
                return Err(SdkError::io(format!(
                    "unexpected rec output rank {rank} for batch_size={batch_size}"
                )));
            }
        };

        let per_item = time_steps
            .checked_mul(num_classes)
            .ok_or_else(|| SdkError::io("rec logits dimensions overflow"))?;
        let expected = batch_size
            .checked_mul(per_item)
            .ok_or_else(|| SdkError::io("rec batch logits dimensions overflow"))?;
        if per_item == 0 || data.len() < expected {
            return Err(SdkError::io(format!(
                "rec output buffer too short: {} < {expected} ({batch_size}x{time_steps}x{num_classes})",
                data.len()
            )));
        }

        for (slot, plan) in chunk.iter().enumerate() {
            let item_logits = &data[slot * per_item..(slot + 1) * per_item];
            if let Some((line, _score)) = ctc_greedy_decode(
                item_logits,
                time_steps,
                num_classes,
                &self.dict,
                self.rec_score_thresh,
            ) {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    recognized_by_idx[plan.orig_idx] = Some(trimmed.to_owned());
                }
            }
        }

        Ok(())
    }
}

/// Determines the maximum safe recognition micro-batch size from an ONNX input tensor shape.
///
/// Enables micro-batching ([`MAX_REC_MICRO_BATCH`]) only when rank is 4 and axis 0 is dynamic
/// (`< 0`, e.g. `-1`), falling back cleanly to `1` for static-batch models (`[1, 3, H, W]`).
#[must_use]
pub fn rec_batch_cap_for_input_shape(shape: Option<&[i64]>) -> usize {
    match shape {
        Some([batch_dim, _, _, _]) if *batch_dim < 0 => MAX_REC_MICRO_BATCH,
        _ => 1,
    }
}

/// Computes the effective micro-batch size (`1..=batch_cap`) for crops of width `tensor_w`.
#[must_use]
pub fn effective_rec_batch_size(tensor_w: usize, batch_cap: usize) -> usize {
    if batch_cap <= 1 {
        return 1;
    }
    (MAX_REC_BATCH_WIDTH_BUDGET / tensor_w.max(1)).clamp(1, batch_cap)
}

fn detect_rec_batch_cap(session: &Session) -> usize {
    let shape = session
        .inputs()
        .first()
        .and_then(|outlet| outlet.dtype().tensor_shape())
        .map(|s| &**s);
    rec_batch_cap_for_input_shape(shape)
}

fn build_rec_crop_plans(boxes: &[TextBox], img_w: u32, img_h: u32) -> Vec<RecCropPlan> {
    let mut plans = Vec::with_capacity(boxes.len());
    for (orig_idx, bbox) in boxes.iter().enumerate() {
        let x0 = bbox.x0.min(img_w);
        let y0 = bbox.y0.min(img_h);
        let x1 = bbox.x1.min(img_w);
        let y1 = bbox.y1.min(img_h);
        let w = x1.saturating_sub(x0);
        let h = y1.saturating_sub(y0);
        if w == 0 || h == 0 {
            continue;
        }
        let (target_w, tensor_w) = compute_rec_crop_widths(w, h);
        plans.push(RecCropPlan {
            orig_idx,
            x0,
            y0,
            w,
            h,
            target_w,
            tensor_w,
        });
    }
    plans
}

fn max_rec_batch_floats(plans: &[RecCropPlan], batch_cap: usize) -> usize {
    let h = REC_IMAGE_HEIGHT as usize;
    let mut max_floats = 0usize;
    let mut i = 0usize;
    while i < plans.len() {
        let tensor_w = plans[i].tensor_w;
        let mut run_end = i + 1;
        if batch_cap > 1 {
            while run_end < plans.len() && plans[run_end].tensor_w == tensor_w {
                run_end += 1;
            }
        }
        let chunk_len = (run_end - i).min(effective_rec_batch_size(tensor_w, batch_cap));
        max_floats = max_floats.max(chunk_len * 3 * h * tensor_w);
        i = run_end;
    }
    max_floats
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

/// Resizes `img` for `DBNet` detection only when its dimensions differ from
/// [`compute_det_resize_dims`], borrowing `img` via [`Cow::Borrowed`] with zero frame clone when
/// no resize is required.
#[must_use]
pub fn resize_det_cow(img: &RgbImage, det_max_side_len: u32) -> Cow<'_, RgbImage> {
    let (target_w, target_h) = compute_det_resize_dims(img.width(), img.height(), det_max_side_len);
    if img.width() == target_w && img.height() == target_h {
        Cow::Borrowed(img)
    } else {
        Cow::Owned(resize(img, target_w, target_h, FilterType::Triangle))
    }
}

/// Normalizes an RGB image for `DBNet` detection into `out` (`[1, 3, H, W]` CHW layout), reusing
/// `out`'s existing allocation when sufficient and borrowing `img` when no resize is needed.
pub fn preprocess_det_into(
    img: &RgbImage,
    det_max_side_len: u32,
    out: &mut Vec<f32>,
) -> (usize, usize) {
    let resized = resize_det_cow(img, det_max_side_len);
    let h = resized.height() as usize;
    let w = resized.width() as usize;
    let plane_len = h * w;
    let total_len = 3 * plane_len;
    out.resize(total_len, 0.0);

    let (r_plane, rest) = out[..total_len].split_at_mut(plane_len);
    let (g_plane, b_plane) = rest.split_at_mut(plane_len);
    for ((px, r_out), (g_out, b_out)) in resized
        .as_raw()
        .chunks_exact(3)
        .zip(r_plane.iter_mut())
        .zip(g_plane.iter_mut().zip(b_plane.iter_mut()))
    {
        *r_out = IMAGENET_NORM_LUTS[0][px[0] as usize];
        *g_out = IMAGENET_NORM_LUTS[1][px[1] as usize];
        *b_out = IMAGENET_NORM_LUTS[2][px[2] as usize];
    }
    (h, w)
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn preprocess_cls_into(crop: &RgbImage, out: &mut Vec<f32>) {
    let aspect = crop.width().max(1) as f32 / crop.height().max(1) as f32;
    let scaled_w = ((CLS_INPUT_HEIGHT as f32 * aspect).ceil() as u32).clamp(1, CLS_INPUT_WIDTH);
    let resized = resize(crop, scaled_w, CLS_INPUT_HEIGHT, FilterType::Triangle);

    let h = CLS_INPUT_HEIGHT as usize;
    let w = CLS_INPUT_WIDTH as usize;
    let plane_len = h * w;
    let total_len = 3 * plane_len;
    out.resize(total_len, 0.0);

    let sw = scaled_w as usize;
    let (r_plane, rest) = out[..total_len].split_at_mut(plane_len);
    let (g_plane, b_plane) = rest.split_at_mut(plane_len);
    let raw = resized.as_raw();

    for y in 0..h {
        let src_row = &raw[y * sw * 3..(y + 1) * sw * 3];
        let dst_off = y * w;
        let r_row = &mut r_plane[dst_off..dst_off + w];
        let g_row = &mut g_plane[dst_off..dst_off + w];
        let b_row = &mut b_plane[dst_off..dst_off + w];
        for (x, px) in src_row.chunks_exact(3).enumerate() {
            r_row[x] = IMAGENET_NORM_LUTS[0][px[0] as usize];
            g_row[x] = IMAGENET_NORM_LUTS[1][px[1] as usize];
            b_row[x] = IMAGENET_NORM_LUTS[2][px[2] as usize];
        }
        if sw < w {
            r_row[sw..w].fill(0.0);
            g_row[sw..w].fill(0.0);
            b_row[sw..w].fill(0.0);
        }
    }
}

/// Computes `(target_w, tensor_w)` for resizing a recognition crop to [`REC_IMAGE_HEIGHT`] with
/// minimum zero-padded tensor width [`REC_MIN_WIDTH`].
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn compute_rec_crop_widths(crop_w: u32, crop_h: u32) -> (u32, usize) {
    let aspect = crop_w.max(1) as f32 / crop_h.max(1) as f32;
    let target_w = ((REC_IMAGE_HEIGHT as f32 * aspect).ceil() as u32).clamp(1, REC_MAX_WIDTH);
    let tensor_w = target_w.max(REC_MIN_WIDTH) as usize;
    (target_w, tensor_w)
}

/// Resizes `crop` to `(target_w, REC_IMAGE_HEIGHT)` and writes normalized CHW `f32` values into
/// `slot_dst` (`3 * REC_IMAGE_HEIGHT * tensor_w` elements), zero-filling any right-pad columns
/// `target_w..tensor_w`.
pub fn write_rec_crop_chw<I>(crop: &I, target_w: u32, tensor_w: usize, slot_dst: &mut [f32])
where
    I: GenericImageView<Pixel = Rgb<u8>>,
{
    let resized = resize(crop, target_w, REC_IMAGE_HEIGHT, FilterType::Triangle);
    let h = REC_IMAGE_HEIGHT as usize;
    let tw = target_w as usize;
    assert_eq!(
        slot_dst.len(),
        3 * h * tensor_w,
        "slot_dst length must equal 3 * REC_IMAGE_HEIGHT * tensor_w"
    );

    let plane_len = h * tensor_w;
    let (r_plane, rest) = slot_dst.split_at_mut(plane_len);
    let (g_plane, b_plane) = rest.split_at_mut(plane_len);
    let raw = resized.as_raw();

    for y in 0..h {
        let src_row = &raw[y * tw * 3..(y + 1) * tw * 3];
        let dst_off = y * tensor_w;
        let r_row = &mut r_plane[dst_off..dst_off + tensor_w];
        let g_row = &mut g_plane[dst_off..dst_off + tensor_w];
        let b_row = &mut b_plane[dst_off..dst_off + tensor_w];
        for (x, px) in src_row.chunks_exact(3).enumerate() {
            r_row[x] = REC_NORM_LUT[px[0] as usize];
            g_row[x] = REC_NORM_LUT[px[1] as usize];
            b_row[x] = REC_NORM_LUT[px[2] as usize];
        }
        if tw < tensor_w {
            r_row[tw..tensor_w].fill(0.0);
            g_row[tw..tensor_w].fill(0.0);
            b_row[tw..tensor_w].fill(0.0);
        }
    }
}

#[cfg(test)]
pub(crate) fn preprocess_rec(crop: &RgbImage) -> Array4<f32> {
    let (target_w, tensor_w) = compute_rec_crop_widths(crop.width(), crop.height());
    let h = REC_IMAGE_HEIGHT as usize;
    let mut buf = vec![0.0f32; 3 * h * tensor_w];
    write_rec_crop_chw(crop, target_w, tensor_w, &mut buf);
    Array4::from_shape_vec((1, 3, h, tensor_w), buf)
        .expect("3 * REC_IMAGE_HEIGHT * tensor_w matches (1, 3, h, tensor_w)")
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

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::ptr;

    use image::imageops::crop_imm;
    use image::{Rgb, RgbImage};

    use super::{
        IMAGENET_MEAN, IMAGENET_STD, MAX_REC_MICRO_BATCH, REC_IMAGE_HEIGHT, REC_MIN_WIDTH, TextBox,
        ZeroizingF32Buf, build_rec_crop_plans, compute_rec_crop_widths, effective_rec_batch_size,
        max_rec_batch_floats, preprocess_cls_into, preprocess_det_into, preprocess_rec,
        rec_batch_cap_for_input_shape, resize_det_cow, write_rec_crop_chw,
    };

    #[test]
    fn resize_det_cow_borrows_when_dimensions_match_and_resizes_otherwise() {
        let exact = RgbImage::from_pixel(960, 640, Rgb([12, 34, 56]));
        let cow_same = resize_det_cow(&exact, 960);
        assert!(
            matches!(cow_same, Cow::Borrowed(_)),
            "matching multiple-of-32 dimensions <= det_max_side_len must borrow without cloning"
        );
        assert!(ptr::eq(cow_same.as_raw().as_ptr(), exact.as_raw().as_ptr()));

        let unaligned = RgbImage::from_pixel(1000, 500, Rgb([12, 34, 56]));
        let cow_resized = resize_det_cow(&unaligned, 960);
        assert!(matches!(cow_resized, Cow::Owned(_)));
        assert_eq!(cow_resized.dimensions(), (960, 480));
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn preprocess_det_into_is_bit_exact_and_reuses_buffer_allocation() {
        // 32x32 image = 1024 pixels covering all 256 byte values in every channel.
        let mut img = RgbImage::new(32, 32);
        for (idx, px) in img.pixels_mut().enumerate() {
            let r = (idx & 0xFF) as u8;
            let g = ((idx.wrapping_mul(3) + 17) & 0xFF) as u8;
            let b = ((255usize.wrapping_sub(idx)) & 0xFF) as u8;
            *px = Rgb([r, g, b]);
        }

        let mut buf = Vec::new();
        let (h, w) = preprocess_det_into(&img, 960, &mut buf);
        assert_eq!((h, w), (32, 32));
        assert_eq!(buf.len(), 3 * 32 * 32);

        for y in 0..32usize {
            for x in 0..32usize {
                let px = img.get_pixel(x as u32, y as u32);
                for c in 0..3usize {
                    let expected = (f32::from(px[c]) / 255.0 - IMAGENET_MEAN[c]) / IMAGENET_STD[c];
                    let actual = buf[(c * 32 + y) * 32 + x];
                    assert_eq!(
                        actual.to_bits(),
                        expected.to_bits(),
                        "bit mismatch at c={c}, y={y}, x={x}"
                    );
                }
            }
        }

        let ptr_before = buf.as_ptr();
        let cap_before = buf.capacity();
        let (h2, w2) = preprocess_det_into(&img, 960, &mut buf);
        assert_eq!((h2, w2), (32, 32));
        assert_eq!(buf.as_ptr(), ptr_before, "buffer must be reused in-place");
        assert_eq!(buf.capacity(), cap_before);
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn write_rec_crop_chw_matches_preprocess_rec_on_subimage_and_clears_dirty_padding() {
        let mut page = RgbImage::new(200, 200);
        for (y, x, px) in page.enumerate_pixels_mut() {
            *px = Rgb([(x & 0xFF) as u8, (y & 0xFF) as u8, ((x ^ y) & 0xFF) as u8]);
        }

        // 1. Wide crop (`target_w > REC_MIN_WIDTH`) via `crop_imm` view vs owned `preprocess_rec`.
        let wide_view = crop_imm(&page, 10, 20, 140, 24);
        let wide_owned = wide_view.to_image();
        let ref_wide = preprocess_rec(&wide_owned);
        let (tw, tensor_w) = compute_rec_crop_widths(140, 24);
        let mut dirty_buf = vec![99.0f32; 3 * (REC_IMAGE_HEIGHT as usize) * tensor_w];
        write_rec_crop_chw(&*wide_view, tw, tensor_w, &mut dirty_buf);
        let ref_slice = ref_wide.as_slice().expect("standard layout");
        assert_eq!(dirty_buf.len(), ref_slice.len());
        for (a, b) in dirty_buf.iter().zip(ref_slice.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }

        // 2. Narrow vertical crop (`target_w < REC_MIN_WIDTH`) into a dirty non-zero buffer must
        //    overwrite right-pad columns `tw..REC_MIN_WIDTH` with exact 0.0.
        let narrow_view = crop_imm(&page, 5, 5, 4, 120);
        let (ntw, ntensor_w) = compute_rec_crop_widths(4, 120);
        assert!(
            (ntw as usize) < ntensor_w,
            "narrow crop should require right padding"
        );
        assert_eq!(ntensor_w, REC_MIN_WIDTH as usize);
        let mut narrow_buf = vec![-42.0f32; 3 * (REC_IMAGE_HEIGHT as usize) * ntensor_w];
        write_rec_crop_chw(&*narrow_view, ntw, ntensor_w, &mut narrow_buf);
        for c in 0..3usize {
            for y in 0..(REC_IMAGE_HEIGHT as usize) {
                for x in (ntw as usize)..ntensor_w {
                    assert_eq!(
                        narrow_buf[(c * (REC_IMAGE_HEIGHT as usize) + y) * ntensor_w + x].to_bits(),
                        0.0f32.to_bits(),
                        "stale value leaked into right-pad region at c={c}, y={y}, x={x}"
                    );
                }
            }
        }

        // 3. `preprocess_cls_into` into a dirty buffer must also zero right-pad columns.
        let mut cls_dirty = vec![77.0f32; 3 * 80 * 160];
        preprocess_cls_into(&narrow_view.to_image(), &mut cls_dirty);
        assert_eq!(cls_dirty[159].to_bits(), 0.0f32.to_bits());
    }

    #[test]
    fn zeroizing_f32_buf_clears_active_and_spare_capacity() {
        let mut zbuf = ZeroizingF32Buf::with_capacity(64);
        zbuf.as_vec_mut()
            .extend((0..64u8).map(|i| f32::from(i) + 1.0));
        zbuf.as_vec_mut().truncate(8);
        assert_eq!(zbuf.as_slice().len(), 8);
        let cap = zbuf.as_vec_mut().capacity();
        assert!(cap >= 64);

        zbuf.zeroize_all();
        assert_eq!(zbuf.as_slice(), &[] as &[f32]);
        assert_eq!(zbuf.as_vec_mut().capacity(), cap);
    }

    #[test]
    fn rec_micro_batch_shape_detection_and_exact_width_reading_order() {
        // Dynamic axis 0 enables micro-batching; static axis 0 or non-4D falls back to 1.
        assert_eq!(
            rec_batch_cap_for_input_shape(Some(&[-1, 3, 48, -1])),
            MAX_REC_MICRO_BATCH
        );
        assert_eq!(rec_batch_cap_for_input_shape(Some(&[1, 3, 48, -1])), 1);
        assert_eq!(rec_batch_cap_for_input_shape(Some(&[4, 3, 48, -1])), 1);
        assert_eq!(rec_batch_cap_for_input_shape(Some(&[-1, 3, 48])), 1);
        assert_eq!(rec_batch_cap_for_input_shape(None), 1);

        // Width-adaptive batch cap respects both `batch_cap` and cache width budget (1536 px).
        assert_eq!(effective_rec_batch_size(64, 1), 1);
        assert_eq!(effective_rec_batch_size(64, MAX_REC_MICRO_BATCH), 8);
        assert_eq!(effective_rec_batch_size(192, MAX_REC_MICRO_BATCH), 8);
        assert_eq!(effective_rec_batch_size(320, MAX_REC_MICRO_BATCH), 4);
        assert_eq!(effective_rec_batch_size(960, MAX_REC_MICRO_BATCH), 1);

        // Interleaved boxes in reading order: 10 equal-width boxes (w=120, h=24 -> tensor_w=240,
        // effective batch=6) mixed with distinct-width boxes (w=200, w=60, w=300) and a zero-area
        // degenerate box. Verify grouping never mixes unequal widths and reconstructs reading order.
        let mut boxes = Vec::new();
        let widths = [200u32, 120, 60, 120, 120, 300, 120, 120, 120, 60, 120, 120];
        for (i, &w) in widths.iter().enumerate() {
            let y0 = u32::try_from(i * 30).unwrap();
            boxes.push(TextBox {
                x0: 10,
                y0,
                x1: 10 + w,
                y1: y0 + 24,
            });
        }
        // Degenerate zero-width box in the middle
        boxes.insert(
            3,
            TextBox {
                x0: 50,
                y0: 90,
                x1: 50,
                y1: 114,
            },
        );

        let mut plans = build_rec_crop_plans(&boxes, 1000, 1000);
        assert_eq!(plans.len(), widths.len());
        plans.sort_by_key(|p| p.tensor_w);

        let max_floats = max_rec_batch_floats(&plans, MAX_REC_MICRO_BATCH);
        assert!(max_floats > 0);

        let mut results: Vec<Option<String>> = vec![None; boxes.len()];
        let mut cursor = 0usize;
        let mut multi_item_batches = 0usize;
        while cursor < plans.len() {
            let tw = plans[cursor].tensor_w;
            let mut end = cursor + 1;
            while end < plans.len() && plans[end].tensor_w == tw {
                end += 1;
            }
            let cap = effective_rec_batch_size(tw, MAX_REC_MICRO_BATCH);
            for chunk in plans[cursor..end].chunks(cap) {
                assert!(chunk.iter().all(|p| p.tensor_w == tw));
                if chunk.len() > 1 {
                    multi_item_batches += 1;
                }
                for p in chunk {
                    results[p.orig_idx] = Some(format!("line_{}_w{}", p.orig_idx, p.w));
                }
            }
            cursor = end;
        }
        assert!(
            multi_item_batches >= 2,
            "expected equal-width runs to form multi-crop micro-batches"
        );

        let joined: Vec<String> = results.into_iter().flatten().collect();
        let expected: Vec<String> = boxes
            .iter()
            .enumerate()
            .filter(|(_, b)| b.width() > 0 && b.height() > 0)
            .map(|(idx, b)| format!("line_{idx}_w{}", b.width()))
            .collect();
        assert_eq!(joined, expected);
    }
}
