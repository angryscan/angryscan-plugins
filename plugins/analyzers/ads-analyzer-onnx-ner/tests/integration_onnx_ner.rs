//! Integration tests for `ads-analyzer-onnx-ner` using real ONNX Runtime and `rubert-tiny2-ner-int8-v1`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

use ads_analyzer_onnx_ner::OnnxNerAnalyzer;
use ads_analyzer_onnx_ner::runtime::{
    CONFIG_FILENAME, MODEL_FILENAME, ORT_DYLIB_FILENAME, TOKENIZER_FILENAME,
};
use ads_plugin_sdk::{AnalyzerPlugin, ChunkInput};

fn target_triple_dir() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
}

fn cache_root() -> Option<PathBuf> {
    if let Ok(xdg) = env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg));
    }
    env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".cache"))
}

fn resolve_cached_artifacts() -> Option<(PathBuf, PathBuf)> {
    let ort_lib = env::var_os("ADS_TEST_ORT_LIB")
        .map(PathBuf::from)
        .or_else(|| {
            cache_root().map(|c| {
                c.join("angryscan-onnxruntime")
                    .join("1.20.1")
                    .join(target_triple_dir())
                    .join(ORT_DYLIB_FILENAME)
            })
        })?;

    let model_dir = env::var_os("ADS_TEST_NER_MODEL_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            cache_root().map(|c| {
                c.join("angryscan-ner-model")
                    .join("rubert-tiny2-ner-int8-v1")
            })
        })?;

    if ort_lib.is_file()
        && model_dir.join(MODEL_FILENAME).is_file()
        && model_dir.join(TOKENIZER_FILENAME).is_file()
        && model_dir.join(CONFIG_FILENAME).is_file()
    {
        Some((ort_lib, model_dir))
    } else {
        None
    }
}

fn copy_or_hardlink(src: &Path, dst: &Path) {
    if fs::hard_link(src, dst).is_err() {
        fs::copy(src, dst).expect("copy companion artifact into temp module_dir");
    }
}

fn stage_module_dir(ort_lib: &Path, model_dir: &Path) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("create temp module_dir");
    copy_or_hardlink(ort_lib, &dir.path().join(ORT_DYLIB_FILENAME));
    copy_or_hardlink(
        &model_dir.join(MODEL_FILENAME),
        &dir.path().join(MODEL_FILENAME),
    );
    copy_or_hardlink(
        &model_dir.join(TOKENIZER_FILENAME),
        &dir.path().join(TOKENIZER_FILENAME),
    );
    copy_or_hardlink(
        &model_dir.join(CONFIG_FILENAME),
        &dir.path().join(CONFIG_FILENAME),
    );
    dir
}

#[test]
#[allow(clippy::too_many_lines)]
fn real_inference_utf8_yo_modes_and_prefilter() {
    let Some((ort_lib, model_dir)) = resolve_cached_artifacts() else {
        eprintln!("skipping real_inference_utf8_yo_modes_and_prefilter: cached artifacts absent");
        return;
    };
    let staged = stage_module_dir(&ort_lib, &model_dir);

    let default_plugin = OnnxNerAnalyzer::init_with_module_dir(staged.path(), b"{}")
        .expect("init default onnx-ner plugin");

    // 1. UTF-8 й/ё boundaries and entity categories.
    let yo_text = "Йошкар-Ола, Семён Ёлкин, ООО Газпром";
    let yo_findings = default_plugin
        .analyze_batch(&[ChunkInput {
            chunk_id: 1,
            data: yo_text.as_bytes(),
            field_name: None,
        }])
        .expect("analyze yo_text");

    assert!(
        !yo_findings.is_empty(),
        "expected NER spans on '{yo_text}', got none"
    );
    for f in &yo_findings {
        let s = f.start as usize;
        let e = f.end as usize;
        assert!(s < e && e <= yo_text.len(), "invalid span range {s}..{e}");
        assert!(
            yo_text.is_char_boundary(s) && yo_text.is_char_boundary(e),
            "non-UTF-8 char boundary {s}..{e}"
        );
        let llr = f.external_llr.expect("external_llr must be present");
        assert!(llr.is_finite() && (-12.0..=12.0).contains(&llr));
        assert!(f.confidence_bp <= 10_000);
    }

    let yo_per = yo_findings
        .iter()
        .find(|f| {
            f.detector_key == "ru.full_name"
                && yo_text[f.start as usize..f.end as usize].contains("Ёлкин")
        })
        .unwrap_or_else(|| panic!("expected ru.full_name with Ёлкин in {yo_findings:?}"));
    assert!(!yo_per.is_boost_only(), "PER must be standalone by default");

    // 2. Default modes on Russian sentence: PER standalone, ORG/LOC boost-only.
    let ru_text = "Иван Петров прилетел в г. Москва в ООО Яндекс";
    let ru_findings = default_plugin
        .analyze_batch(&[ChunkInput {
            chunk_id: 2,
            data: ru_text.as_bytes(),
            field_name: None,
        }])
        .expect("analyze ru_text");

    let ru_per = ru_findings
        .iter()
        .find(|f| {
            f.detector_key == "ru.full_name"
                && ru_text[f.start as usize..f.end as usize].contains("Иван Петров")
        })
        .unwrap_or_else(|| panic!("expected Иван Петров in {ru_findings:?}"));
    assert!(!ru_per.is_boost_only(), "PER must not have BOOST_ONLY");

    let ru_org = ru_findings
        .iter()
        .find(|f| {
            f.detector_key == "ru.legal_entity_name"
                && ru_text[f.start as usize..f.end as usize].contains("Яндекс")
        })
        .unwrap_or_else(|| panic!("expected Яндекс ORG in {ru_findings:?}"));
    assert!(
        ru_org.is_boost_only(),
        "ORG must have BOOST_ONLY by default"
    );

    let ru_loc = ru_findings
        .iter()
        .find(|f| {
            f.detector_key == "ru.address"
                && ru_text[f.start as usize..f.end as usize].contains("Москва")
        })
        .unwrap_or_else(|| panic!("expected Москва LOC in {ru_findings:?}"));
    assert!(
        ru_loc.is_boost_only(),
        "LOC must have BOOST_ONLY by default"
    );

    // 3. English sentence routing (us.full_name / us.address).
    let en_text = "John Smith arrived in New York";
    let en_findings = default_plugin
        .analyze_batch(&[ChunkInput {
            chunk_id: 3,
            data: en_text.as_bytes(),
            field_name: None,
        }])
        .expect("analyze en_text");
    for f in &en_findings {
        let s = f.start as usize;
        let e = f.end as usize;
        assert!(en_text.is_char_boundary(s) && en_text.is_char_boundary(e));
    }
    let en_per = en_findings
        .iter()
        .find(|f| {
            f.detector_key == "us.full_name"
                && en_text[f.start as usize..f.end as usize].contains("John")
        })
        .unwrap_or_else(|| panic!("expected us.full_name in {en_findings:?}"));
    assert!(!en_per.is_boost_only());

    // 4. org_mode = "standalone" clears BOOST_ONLY on ORG.
    let org_standalone =
        OnnxNerAnalyzer::init_with_module_dir(staged.path(), br#"{"org_mode": "standalone"}"#)
            .expect("re-init with org_mode=standalone");
    let org_standalone_findings = org_standalone
        .analyze_batch(&[ChunkInput {
            chunk_id: 4,
            data: ru_text.as_bytes(),
            field_name: None,
        }])
        .expect("analyze with org_mode=standalone");
    let org_sa = org_standalone_findings
        .iter()
        .find(|f| {
            f.detector_key == "ru.legal_entity_name"
                && ru_text[f.start as usize..f.end as usize].contains("Яндекс")
        })
        .unwrap_or_else(|| panic!("expected Яндекс ORG standalone in {org_standalone_findings:?}"));
    assert!(
        !org_sa.is_boost_only(),
        "ORG must not have BOOST_ONLY when org_mode=standalone"
    );

    // 5. Hex payload is skipped by pre_filter="auto".
    let hex64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let hex_findings = default_plugin
        .analyze_batch(&[ChunkInput {
            chunk_id: 5,
            data: hex64.as_bytes(),
            field_name: None,
        }])
        .expect("analyze hex64");
    assert_eq!(hex_findings.len(), 0);
}

#[cfg(target_os = "linux")]
fn assert_proc_self_maps_strict_module_dir(module_dir: &Path) {
    let maps = fs::read_to_string("/proc/self/maps").expect("read /proc/self/maps");
    let ort_lines: Vec<&str> = maps
        .lines()
        .filter(|line| line.contains("onnxruntime"))
        .collect();
    assert!(
        !ort_lines.is_empty(),
        "expected libonnxruntime mapping in /proc/self/maps"
    );

    let staged_canonical = fs::canonicalize(module_dir).expect("canonicalize staged dir");
    let expected_lib = staged_canonical.join(ORT_DYLIB_FILENAME);
    let expected_lib_str = expected_lib.to_string_lossy();
    for line in &ort_lines {
        assert!(
            line.contains(expected_lib_str.as_ref()),
            "every onnxruntime mapping must come strictly from '{expected_lib_str}', saw: {line}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "invoked in isolated subprocess by linux_proc_self_maps_loads_ort_strictly_from_module_dir"]
fn maps_worker_entrypoint() {
    let module_dir =
        PathBuf::from(env::var("ADS_MAPS_WORKER_MODULE_DIR").expect("ADS_MAPS_WORKER_MODULE_DIR"));
    let _plugin =
        OnnxNerAnalyzer::init_with_module_dir(&module_dir, b"{}").expect("init onnx-ner plugin");
    assert_proc_self_maps_strict_module_dir(&module_dir);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_proc_self_maps_loads_ort_strictly_from_module_dir() {
    let Some((ort_lib, model_dir)) = resolve_cached_artifacts() else {
        eprintln!("skipping linux_proc_self_maps test: cached artifacts absent");
        return;
    };
    let staged = stage_module_dir(&ort_lib, &model_dir);
    let exe = env::current_exe().expect("current test executable");

    let output = Command::new(exe)
        .args([
            "--exact",
            "maps_worker_entrypoint",
            "--ignored",
            "--nocapture",
        ])
        .env("ADS_MAPS_WORKER_MODULE_DIR", staged.path())
        .output()
        .expect("spawn isolated /proc/self/maps worker subprocess");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "/proc/self/maps worker subprocess failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[cfg(target_os = "linux")]
fn read_vm_hwm_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest
                .split_whitespace()
                .next()
                .expect("VmHWM numeric value")
                .parse::<u64>()
                .expect("parse VmHWM KiB");
            return num;
        }
    }
    panic!("VmHWM not found in /proc/self/status");
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "invoked in isolated subprocess by rss_budget_concurrency_* tests"]
fn rss_worker_entrypoint() {
    let concurrency: u8 = env::var("ADS_RSS_WORKER_CONCURRENCY")
        .expect("ADS_RSS_WORKER_CONCURRENCY")
        .parse()
        .expect("parse concurrency");
    let module_dir =
        PathBuf::from(env::var("ADS_RSS_WORKER_MODULE_DIR").expect("ADS_RSS_WORKER_MODULE_DIR"));

    let cfg = format!(r#"{{"max_concurrent_inferences": {concurrency}}}"#);
    let plugin = OnnxNerAnalyzer::init_with_module_dir(&module_dir, cfg.as_bytes())
        .expect("init worker plugin");

    let long_ru =
        "Иван Петров работает в ООО Яндекс в городе Москва вместе с Семёном Ёлкиным. ".repeat(35);
    let samples = [
        "Йошкар-Ола, Семён Ёлкин, ООО Газпром",
        "Иван Петров прилетел в г. Москва в ООО Яндекс",
        "John Smith arrived in New York yesterday",
        "Анна Сергеевна Смирнова подписала договор с ПАО Сбербанк в Санкт-Петербурге",
        long_ru.as_str(),
    ];

    if concurrency == 2 {
        std::thread::scope(|scope| {
            for worker_id in 0..2u64 {
                let plugin_ref = &plugin;
                let samples_ref = &samples;
                scope.spawn(move || {
                    for (idx, text) in samples_ref.iter().enumerate() {
                        let res = plugin_ref
                            .analyze_batch(&[ChunkInput {
                                chunk_id: worker_id * 100 + idx as u64,
                                data: text.as_bytes(),
                                field_name: None,
                            }])
                            .expect("parallel analyze_batch");
                        assert!(!res.is_empty(), "expected findings on sample {idx}");
                    }
                });
            }
        });
    } else {
        for (idx, text) in samples.iter().enumerate() {
            let res = plugin
                .analyze_batch(&[ChunkInput {
                    chunk_id: idx as u64,
                    data: text.as_bytes(),
                    field_name: None,
                }])
                .expect("sequential analyze_batch");
            assert!(!res.is_empty(), "expected findings on sample {idx}");
        }
    }

    let hwm_kib = read_vm_hwm_kib();
    println!("PEAK_RSS_KIB={hwm_kib}");
}

#[cfg(target_os = "linux")]
fn run_isolated_rss_budget_check(concurrency: u8, max_mib: f64) {
    let Some((ort_lib, model_dir)) = resolve_cached_artifacts() else {
        eprintln!("skipping RSS budget test (concurrency={concurrency}): cached artifacts absent");
        return;
    };
    let staged = stage_module_dir(&ort_lib, &model_dir);
    let exe = env::current_exe().expect("current test executable");

    let output = Command::new(exe)
        .args([
            "--exact",
            "rss_worker_entrypoint",
            "--ignored",
            "--nocapture",
        ])
        .env("ADS_RSS_WORKER_CONCURRENCY", concurrency.to_string())
        .env("ADS_RSS_WORKER_MODULE_DIR", staged.path())
        .output()
        .expect("spawn isolated RSS worker subprocess");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "RSS worker subprocess failed (concurrency={concurrency}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let hwm_kib = stdout
        .lines()
        .find_map(|line| line.strip_prefix("PEAK_RSS_KIB="))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or_else(|| panic!("PEAK_RSS_KIB not found in worker stdout:\n{stdout}"));

    #[allow(clippy::cast_precision_loss)]
    let peak_mib = (hwm_kib as f64) / 1024.0;
    eprintln!(
        "isolated onnx-ner peak RSS (concurrency={concurrency}): {peak_mib:.1} MiB (limit {max_mib:.1} MiB)"
    );
    assert!(
        peak_mib <= max_mib,
        "peak RSS {peak_mib:.1} MiB exceeded budget {max_mib:.1} MiB (concurrency={concurrency})"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn rss_budget_concurrency_1_under_400_mib() {
    run_isolated_rss_budget_check(1, 400.0);
}

#[cfg(target_os = "linux")]
#[test]
fn rss_budget_concurrency_2_under_512_mib() {
    run_isolated_rss_budget_check(2, 512.0);
}
