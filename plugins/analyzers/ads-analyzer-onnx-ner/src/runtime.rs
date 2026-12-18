//! ONNX Runtime dynamic loader, CPU-only low-RAM session pool, and sliding-window inference.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use ads_plugin_sdk::{SdkError, SdkResult, SpanFinding};
use ndarray::Array2;
use ort::environment::Environment;
use ort::session::Session;
use ort::value::TensorRef;
use serde::Deserialize;
use tokenizers::Tokenizer;

use crate::config::OnnxNerConfig;
use crate::postprocess::{
    DecodedSpan, LabelMap, decode_window_spans, deduplicate_overlapping_spans,
    route_span_to_finding, sliding_window_ranges,
};
use crate::prefilter::should_skip_chunk;

/// Platform-specific ONNX Runtime shared library filename strictly inside `module_dir`.
#[cfg(target_os = "linux")]
pub const ORT_DYLIB_FILENAME: &str = "libonnxruntime.so";
/// Platform-specific ONNX Runtime shared library filename strictly inside `module_dir`.
#[cfg(target_os = "windows")]
pub const ORT_DYLIB_FILENAME: &str = "onnxruntime.dll";
/// Platform-specific ONNX Runtime shared library filename strictly inside `module_dir`.
#[cfg(target_os = "macos")]
pub const ORT_DYLIB_FILENAME: &str = "libonnxruntime.dylib";

/// Companion ONNX model filename.
pub const MODEL_FILENAME: &str = "model.int8.onnx";
/// Companion `HuggingFace` tokenizer filename.
pub const TOKENIZER_FILENAME: &str = "tokenizer.json";
/// Companion model config filename containing `id2label`.
pub const CONFIG_FILENAME: &str = "config.json";

/// Process-wide ORT environment cache keyed by canonicalized `libonnxruntime` path.
static ORT_ENV_STATE: Mutex<Option<(PathBuf, Environment)>> = Mutex::new(None);

/// Resolved artifact paths strictly inside `module_dir`.
#[derive(Debug, Clone)]
pub struct ModuleArtifacts {
    /// Path to `libonnxruntime.{so,dylib}` / `onnxruntime.dll` inside `module_dir`.
    pub ort_lib_path: PathBuf,
    /// Path to `model.int8.onnx` inside `module_dir`.
    pub model_path: PathBuf,
    /// Path to `tokenizer.json` inside `module_dir`.
    pub tokenizer_path: PathBuf,
    /// Path to `config.json` inside `module_dir`.
    pub config_path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct ModelConfigJson {
    id2label: HashMap<String, String>,
}

/// Validates `module_dir` and resolves all required companion artifacts strictly inside it.
pub fn resolve_module_artifacts(module_dir: &str) -> SdkResult<ModuleArtifacts> {
    if module_dir.trim().is_empty() {
        return Err(SdkError::invalid_argument(
            "onnx-ner plugin requires non-empty host module_dir_utf8",
        ));
    }
    let dir_path = Path::new(module_dir);
    if dir_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SdkError::invalid_argument(
            "onnx-ner module_dir_utf8 must not contain parent directory traversal ('..')",
        ));
    }
    let canonical_dir = fs::canonicalize(dir_path).map_err(|err| {
        SdkError::invalid_argument(format!(
            "failed to canonicalize onnx-ner module_dir_utf8 '{module_dir}': {err}"
        ))
    })?;
    if !canonical_dir.is_dir() {
        return Err(SdkError::invalid_argument(format!(
            "onnx-ner module_dir_utf8 is not an existing directory: {module_dir}"
        )));
    }

    let resolve_companion = |label: &str| -> SdkResult<PathBuf> {
        let candidate = canonical_dir.join(label);
        let meta = fs::symlink_metadata(&candidate).map_err(|_| {
            SdkError::invalid_argument(format!(
                "missing required companion '{label}' in module_dir: {}",
                candidate.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(SdkError::invalid_argument(format!(
                "companion '{label}' must be a regular file inside module_dir, not a symlink: {}",
                candidate.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(SdkError::invalid_argument(format!(
                "required companion '{label}' is not a regular file: {}",
                candidate.display()
            )));
        }
        let canonical_file = fs::canonicalize(&candidate).map_err(|err| {
            SdkError::io(format!(
                "failed to canonicalize companion '{label}' at '{}': {err}",
                candidate.display()
            ))
        })?;
        if !canonical_file.starts_with(&canonical_dir) {
            return Err(SdkError::invalid_argument(format!(
                "companion '{label}' escapes module_dir: {}",
                canonical_file.display()
            )));
        }
        Ok(canonical_file)
    };

    let ort_lib_path = resolve_companion(ORT_DYLIB_FILENAME)?;
    let model_path = resolve_companion(MODEL_FILENAME)?;
    let tokenizer_path = resolve_companion(TOKENIZER_FILENAME)?;
    let config_path = resolve_companion(CONFIG_FILENAME)?;

    Ok(ModuleArtifacts {
        ort_lib_path,
        model_path,
        tokenizer_path,
        config_path,
    })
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

    // Load strictly from the canonicalized absolute path inside `module_dir` (never system search paths).
    let env = ort::init_from(&canonical)
        .map_err(|err| {
            SdkError::io(format!(
                "failed to dynamically load ONNX Runtime from '{}': {err}",
                ort_lib_path.display()
            ))
        })?
        .with_name("ads-analyzer-onnx-ner")
        .with_telemetry(false)
        .build()
        .map_err(|err| SdkError::io(format!("failed to create ORT environment: {err}")))?;

    *guard = Some((canonical, env.clone()));
    Ok(env)
}

fn build_low_ram_cpu_session(env: &Environment, model_path: &Path) -> SdkResult<Session> {
    let cpu_ep = ort::ep::CPU::default()
        .with_arena_allocator(false)
        .build();

    Session::builder(env)
        .map_err(|err| SdkError::io(format!("failed to create ORT SessionBuilder: {err}")))?
        .with_execution_providers([cpu_ep])
        .map_err(|err| {
            SdkError::io(format!(
                "failed to configure CPU EP with arena allocator disabled: {err}"
            ))
        })?
        .with_intra_threads(1)
        .map_err(|err| SdkError::io(format!("failed to set intra_op threads: {err}")))?
        .with_inter_threads(1)
        .map_err(|err| SdkError::io(format!("failed to set inter_op threads: {err}")))?
        .with_memory_pattern(false)
        .map_err(|err| SdkError::io(format!("failed to disable ORT memory pattern: {err}")))?
        .with_config_entry("session.disable_prepacking", "1")
        .map_err(|err| SdkError::io(format!("failed to disable ORT prepacking: {err}")))?
        .with_config_entry("session.intra_op.allow_spinning", "0")
        .map_err(|err| SdkError::io(format!("failed to disable intra-op spinning: {err}")))?
        .with_config_entry("session.inter_op.allow_spinning", "0")
        .map_err(|err| SdkError::io(format!("failed to disable inter-op spinning: {err}")))?
        .commit_from_file(model_path)
        .map_err(|err| {
            SdkError::io(format!(
                "failed to load ONNX model '{}': {err}",
                model_path.display()
            ))
        })
}

struct SessionPool {
    sessions: Vec<Mutex<Session>>,
    next_slot: AtomicUsize,
}

impl fmt::Debug for SessionPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionPool")
            .field("pool_size", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

impl SessionPool {
    fn new(sessions: Vec<Session>) -> Self {
        Self {
            sessions: sessions.into_iter().map(Mutex::new).collect(),
            next_slot: AtomicUsize::new(0),
        }
    }

    fn acquire(&self) -> SdkResult<MutexGuard<'_, Session>> {
        let len = self.sessions.len();
        if len == 1 {
            return self.sessions[0]
                .lock()
                .map_err(|_| SdkError::io("ORT session mutex poisoned"));
        }
        let start = self.next_slot.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let idx = (start + offset) % len;
            if let Ok(guard) = self.sessions[idx].try_lock() {
                return Ok(guard);
            }
        }
        self.sessions[start]
            .lock()
            .map_err(|_| SdkError::io("ORT session mutex poisoned"))
    }
}

/// Loaded ONNX Runtime inference engine and `WordPiece` tokenizer.
pub struct OnnxNerRuntime {
    tokenizer: Tokenizer,
    label_map: LabelMap,
    pool: SessionPool,
    cls_id: i64,
    sep_id: i64,
    expects_token_type_ids: bool,
}

impl fmt::Debug for OnnxNerRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnnxNerRuntime")
            .field("num_labels", &self.label_map.num_labels())
            .field("pool", &self.pool)
            .field("cls_id", &self.cls_id)
            .field("sep_id", &self.sep_id)
            .field("expects_token_type_ids", &self.expects_token_type_ids)
            .finish_non_exhaustive()
    }
}

impl OnnxNerRuntime {
    /// Initializes ORT strictly from `module_dir`, loads tokenizer, `config.json`, and
    /// `config.max_concurrent_inferences` CPU-only low-RAM sessions.
    pub fn load(module_dir: &str, config: &OnnxNerConfig) -> SdkResult<Self> {
        // Keep tokenizers single-threaded to avoid Rayon thread-pool RSS overhead.
        tokenizers::utils::parallelism::set_parallelism(false);

        let artifacts = resolve_module_artifacts(module_dir)?;

        let cfg_raw = fs::read_to_string(&artifacts.config_path).map_err(|err| {
            SdkError::io(format!(
                "failed to read '{}': {err}",
                artifacts.config_path.display()
            ))
        })?;
        let model_cfg: ModelConfigJson = serde_json::from_str(&cfg_raw).map_err(|err| {
            SdkError::io(format!(
                "failed to parse '{}': {err}",
                artifacts.config_path.display()
            ))
        })?;
        let label_map = LabelMap::from_id2label(&model_cfg.id2label).map_err(|err| {
            SdkError::io(format!("invalid id2label in config.json: {err}"))
        })?;

        let mut tokenizer = Tokenizer::from_file(&artifacts.tokenizer_path).map_err(|err| {
            SdkError::io(format!(
                "failed to load tokenizer '{}': {err}",
                artifacts.tokenizer_path.display()
            ))
        })?;
        // Disable built-in padding and truncation; we slice sliding windows manually.
        tokenizer.with_padding(None);
        let _ = tokenizer.with_truncation(None);

        let cls_id = tokenizer
            .token_to_id("[CLS]")
            .or_else(|| tokenizer.token_to_id("<s>"))
            .map(i64::from)
            .ok_or_else(|| {
                SdkError::io("tokenizer.json is missing required start token '[CLS]' / '<s>'")
            })?;
        let sep_id = tokenizer
            .token_to_id("[SEP]")
            .or_else(|| tokenizer.token_to_id("</s>"))
            .map(i64::from)
            .ok_or_else(|| {
                SdkError::io("tokenizer.json is missing required separator token '[SEP]' / '</s>'")
            })?;

        let env = load_or_reuse_ort_env(&artifacts.ort_lib_path)?;
        let pool_size = usize::from(config.max_concurrent_inferences);
        let mut sessions = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            sessions.push(build_low_ram_cpu_session(&env, &artifacts.model_path)?);
        }

        let expects_token_type_ids = sessions[0]
            .inputs()
            .iter()
            .any(|outlet| outlet.name() == "token_type_ids");

        Ok(Self {
            tokenizer,
            label_map,
            pool: SessionPool::new(sessions),
            cls_id,
            sep_id,
            expects_token_type_ids,
        })
    }

    fn run_window(
        &self,
        text: &str,
        body_ids: &[u32],
        body_tokens: &[String],
        body_offsets: &[(usize, usize)],
        config: &OnnxNerConfig,
    ) -> SdkResult<Vec<DecodedSpan>> {
        let body_len = body_ids.len();
        let seq_len = body_len + 2;

        let mut input_ids_vec = Vec::with_capacity(seq_len);
        input_ids_vec.push(self.cls_id);
        input_ids_vec.extend(body_ids.iter().map(|&id| i64::from(id)));
        input_ids_vec.push(self.sep_id);

        let input_ids = Array2::from_shape_vec((1, seq_len), input_ids_vec)
            .map_err(|err| SdkError::io(format!("failed to build input_ids: {err}")))?;
        let attention_mask = Array2::<i64>::ones((1, seq_len));
        let token_type_ids = if self.expects_token_type_ids {
            Some(Array2::<i64>::zeros((1, seq_len)))
        } else {
            None
        };

        let mut session = self.pool.acquire()?;
        let outputs = if let Some(ref tt_ids) = token_type_ids {
            let inputs = ort::inputs![
                "input_ids" => TensorRef::from_array_view(&input_ids).map_err(|err| {
                    SdkError::io(format!("failed to wrap input_ids tensor: {err}"))
                })?,
                "attention_mask" => TensorRef::from_array_view(&attention_mask).map_err(|err| {
                    SdkError::io(format!("failed to wrap attention_mask tensor: {err}"))
                })?,
                "token_type_ids" => TensorRef::from_array_view(tt_ids).map_err(|err| {
                    SdkError::io(format!("failed to wrap token_type_ids tensor: {err}"))
                })?,
            ];
            session
                .run(inputs)
                .map_err(|err| SdkError::io(format!("ORT inference failed: {err}")))?
        } else {
            let inputs = ort::inputs![
                "input_ids" => TensorRef::from_array_view(&input_ids).map_err(|err| {
                    SdkError::io(format!("failed to wrap input_ids tensor: {err}"))
                })?,
                "attention_mask" => TensorRef::from_array_view(&attention_mask).map_err(|err| {
                    SdkError::io(format!("failed to wrap attention_mask tensor: {err}"))
                })?,
            ];
            session
                .run(inputs)
                .map_err(|err| SdkError::io(format!("ORT inference failed: {err}")))?
        };

        if outputs.len() == 0 {
            return Err(SdkError::io("ORT session returned 0 output tensors"));
        }
        let (shape, logits_data) = outputs[0]
            .try_extract_tensor::<f32>()
            .map_err(|err| SdkError::io(format!("failed to extract logits: {err}")))?;

        if shape.len() != 3 {
            return Err(SdkError::io(format!(
                "unexpected logits rank {}, expected 3 [batch, seq, labels]",
                shape.len()
            )));
        }
        let out_batch = usize::try_from(shape[0]).unwrap_or(0);
        let out_seq = usize::try_from(shape[1]).unwrap_or(0);
        let num_labels = usize::try_from(shape[2]).unwrap_or(0);
        if out_batch != 1 || out_seq < seq_len || num_labels == 0 {
            return Err(SdkError::io(format!(
                "unexpected logits shape [{out_batch}, {out_seq}, {num_labels}] for seq_len {seq_len}"
            )));
        }
        let required_elems = seq_len
            .checked_mul(num_labels)
            .ok_or_else(|| SdkError::io("logits element count overflow"))?;
        if logits_data.len() < required_elems {
            return Err(SdkError::io(format!(
                "logits tensor buffer too short: {} < {required_elems}",
                logits_data.len()
            )));
        }

        let mut logits_rows: Vec<&[f32]> = Vec::with_capacity(body_len);
        for body_idx in 0..body_len {
            let row_start = (body_idx + 1) * num_labels;
            let row_end = row_start + num_labels;
            let row = logits_data.get(row_start..row_end).ok_or_else(|| {
                SdkError::io(format!(
                    "logits slice {row_start}..{row_end} out of bounds (len {})",
                    logits_data.len()
                ))
            })?;
            logits_rows.push(row);
        }

        Ok(decode_window_spans(
            text,
            body_tokens,
            body_offsets,
            &logits_rows,
            &self.label_map,
            config,
        ))
    }

    /// Runs pre-filter, sliding-window tokenization, ORT inference, BIO/LLR decoding,
    /// overlap deduplication, and detector routing on a single UTF-8 chunk.
    pub fn analyze_text(
        &self,
        chunk_id: u64,
        text: &str,
        config: &OnnxNerConfig,
    ) -> SdkResult<Vec<SpanFinding>> {
        if should_skip_chunk(text, config.pre_filter) {
            return Ok(Vec::new());
        }

        let encoding = self
            .tokenizer
            .encode(text, false)
            .map_err(|err| SdkError::io(format!("tokenization failed: {err}")))?;

        let ids = encoding.get_ids();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let tokens = encoding.get_tokens();
        let offsets = encoding.get_offsets();

        let windows = sliding_window_ranges(ids.len());
        let mut all_spans: Vec<DecodedSpan> = Vec::new();

        for (win_start, win_end) in windows {
            let win_spans = self.run_window(
                text,
                &ids[win_start..win_end],
                &tokens[win_start..win_end],
                &offsets[win_start..win_end],
                config,
            )?;
            all_spans.extend(win_spans);
        }

        let deduped = deduplicate_overlapping_spans(all_spans);
        let findings = deduped
            .iter()
            .filter_map(|span| route_span_to_finding(chunk_id, text, span, config))
            .collect();
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{
        CONFIG_FILENAME, MODEL_FILENAME, ORT_DYLIB_FILENAME, TOKENIZER_FILENAME,
        resolve_module_artifacts,
    };

    #[test]
    fn resolve_module_artifacts_returns_canonical_paths_and_rejects_symlinks() {
        let dir = tempfile::tempdir().expect("temp module_dir");
        for name in [
            ORT_DYLIB_FILENAME,
            MODEL_FILENAME,
            TOKENIZER_FILENAME,
            CONFIG_FILENAME,
        ] {
            fs::write(dir.path().join(name), b"stub").expect("write stub companion");
        }

        let dir_str = dir.path().to_str().expect("utf-8 tempdir");
        let artifacts = resolve_module_artifacts(dir_str).expect("resolve regular companions");
        let canonical_dir = fs::canonicalize(dir.path()).expect("canonicalize tempdir");
        assert!(artifacts.ort_lib_path.is_absolute());
        assert!(artifacts.ort_lib_path.starts_with(&canonical_dir));
        assert!(artifacts.model_path.starts_with(&canonical_dir));
        assert!(artifacts.tokenizer_path.starts_with(&canonical_dir));
        assert!(artifacts.config_path.starts_with(&canonical_dir));

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().expect("outside dir");
            let outside_lib = outside.path().join(ORT_DYLIB_FILENAME);
            fs::write(&outside_lib, b"outside").expect("write outside lib");

            let symlink_dir = tempfile::tempdir().expect("symlink module_dir");
            for name in [MODEL_FILENAME, TOKENIZER_FILENAME, CONFIG_FILENAME] {
                fs::write(symlink_dir.path().join(name), b"stub").expect("write stub");
            }
            std::os::unix::fs::symlink(&outside_lib, symlink_dir.path().join(ORT_DYLIB_FILENAME))
                .expect("create symlink");

            let sym_str = symlink_dir.path().to_str().expect("utf-8 symlink dir");
            assert!(
                resolve_module_artifacts(sym_str).is_err(),
                "symlink companion must be rejected"
            );
        }
    }
}
