//! End-to-end integration tests loading the real `libads_engine_vectorscan.{so,dylib,dll}`
//! via `NativeInProcessRuntime` + `PluginEngineAdapter` + `DetectionPlan::from_sources_with_backends`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, OnceLock};

use ads_detect::{
    CandidateBackend, DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget, UserRegexRule,
    UserSigBoundary, scan_text,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_pack::{MaskConfig, Pack, PackSourceKind};
use ads_plugin::NativeTrustOrigin;
use ads_plugin::manifest::PluginKind;
use ads_plugin_runtime::{NativeInProcessRuntime, PluginEngineAdapter};
use ads_types::Severity;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("plugin lives at plugins/engines/ads-engine-vectorscan")
        .to_path_buf()
}

fn cdylib_filename() -> &'static str {
    if cfg!(target_os = "windows") {
        "ads_engine_vectorscan.dll"
    } else if cfg!(target_os = "macos") {
        "libads_engine_vectorscan.dylib"
    } else {
        "libads_engine_vectorscan.so"
    }
}

fn ensure_cdylib_built() -> PathBuf {
    static BUILT_PATH: OnceLock<PathBuf> = OnceLock::new();
    BUILT_PATH
        .get_or_init(|| {
            let ws = workspace_root();
            let target_dir = std::env::var("CARGO_TARGET_DIR")
                .ok()
                .filter(|s| !s.is_empty())
                .map_or_else(
                    || ws.join("target"),
                    |dir| {
                        let p = PathBuf::from(dir);
                        if p.is_absolute() { p } else { ws.join(p) }
                    },
                );
            let is_release = cfg!(not(debug_assertions));
            let profile_dir = if is_release { "release" } else { "debug" };
            let mut cmd = Command::new("cargo");
            cmd.current_dir(&ws)
                .args(["build", "--lib", "-p", "ads-engine-vectorscan"]);
            if is_release {
                cmd.arg("--release");
            }
            let status = cmd
                .status()
                .expect("invoke cargo build --lib -p ads-engine-vectorscan");
            assert!(
                status.success(),
                "cargo build --lib -p ads-engine-vectorscan failed with {status}"
            );
            let path = target_dir.join(profile_dir).join(cdylib_filename());
            assert!(
                path.is_file(),
                "expected cdylib artifact at '{}'",
                path.display()
            );
            path
        })
        .clone()
}

fn parity_plan_options() -> PlanOptions {
    PlanOptions {
        user_regexes: vec![
            UserRegexRule {
                key: String::from("user.email"),
                pattern: String::from(
                    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}",
                ),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::default(),
            },
            UserRegexRule {
                key: String::from("user.cyrillic_token"),
                pattern: String::from(r"паспорт\s{1,4}[0-9]{4}"),
                severity: Severity::High,
                boundary_mode: UserSigBoundary::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::default(),
            },
        ],
        ..PlanOptions::default()
    }
}

fn assert_vectorscan_plan_diagnostics(vs_plan: &DetectionPlan, expected_rules: usize) {
    assert!(
        vs_plan.backend_ids().contains(&"vectorscan"),
        "expected 'vectorscan' in active backend_ids, got: {:?}",
        vs_plan.backend_ids()
    );

    let diag = vs_plan.plan_diagnostics(ScratchBudget::default());
    assert_eq!(
        diag.estimated_rust_fallback_rules, 0,
        "expected 0 Rust fallback rules, got diagnostics: {diag:?}"
    );
    let active_engines = vs_plan.active_engine_meta();
    let (_, _, vs_diag) = active_engines
        .iter()
        .find(|(id, _, _)| id == "vectorscan")
        .expect("expected 'vectorscan' in active_engine_meta");
    assert_eq!(
        vs_diag.claimed_rule_count, expected_rules,
        "expected vectorscan to claim all {expected_rules} rules, got: {vs_diag:?}"
    );
    assert_eq!(
        vs_diag.fallback_rule_count, 0,
        "expected 0 fallback rules for vectorscan, got: {vs_diag:?}"
    );
}

#[test]
fn end_to_end_cdylib_parity_with_pure_rust_and_raii_drop() {
    let cdylib_path = ensure_cdylib_built();
    let module_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::default(),
        128 * 1024 * 1024,
        None,
        4,
    ));

    let loaded = NativeInProcessRuntime::load_from_path(
        &cdylib_path,
        &module_dir,
        PluginKind::Engine,
        b"{}",
        Arc::clone(&governor),
    )
    .expect("load libads_engine_vectorscan via ads_plugin_entry_v1");

    let adapter = PluginEngineAdapter::new(
        Arc::new(loaded),
        "ads-engine-vectorscan",
        "0.1.0",
        NativeTrustOrigin::OfficialRelease,
        64 * 1024 * 1024,
    )
    .expect("create PluginEngineAdapter");

    let opts = parity_plan_options();

    let enabled = BTreeSet::new();
    let empty_packs: [(PackSourceKind, Arc<Pack>); 0] = [];
    let pure_rust_plan =
        DetectionPlan::from_sources_with_backends(empty_packs.clone(), &enabled, &opts, &[])
            .expect("pure-rust plan");

    let backends: Vec<Arc<dyn CandidateBackend>> = vec![Arc::new(adapter)];
    let vs_plan =
        DetectionPlan::from_sources_with_backends(empty_packs, &enabled, &opts, &backends)
            .expect("vectorscan-backed plan");

    assert_vectorscan_plan_diagnostics(&vs_plan, 2);

    let sample = "User alice.smith+42@example.co.uk has паспорт 1234 and bob@test.org.";
    let mut rust_scratch =
        DetectionScratch::new(&pure_rust_plan, ScratchBudget::default()).expect("rust scratch");
    let mut vs_scratch =
        DetectionScratch::new(&vs_plan, ScratchBudget::default()).expect("vs scratch");

    let rust_res = scan_text(&pure_rust_plan, &mut rust_scratch, sample, None).expect("rust scan");
    let vs_res = scan_text(&vs_plan, &mut vs_scratch, sample, None).expect("vs scan");

    assert!(
        !rust_res.findings.is_empty(),
        "expected pure-rust detections on sample"
    );

    let mut rust_tuples: Vec<(&str, usize, usize)> = rust_res
        .findings
        .iter()
        .map(|f| (f.detector_key.as_str(), f.start, f.end))
        .collect();
    let mut vs_tuples: Vec<(&str, usize, usize)> = vs_res
        .findings
        .iter()
        .map(|f| (f.detector_key.as_str(), f.start, f.end))
        .collect();
    rust_tuples.sort_unstable();
    vs_tuples.sort_unstable();

    assert_eq!(
        vs_tuples, rust_tuples,
        "Vectorscan plugin detections must match pure-Rust S1 parity"
    );
    for expected_key in ["user.email", "user.cyrillic_token"] {
        assert!(
            rust_tuples.iter().any(|(k, _, _)| *k == expected_key),
            "expected '{expected_key}' in rust_tuples, got: {rust_tuples:?}"
        );
        assert!(
            vs_tuples.iter().any(|(k, _, _)| *k == expected_key),
            "expected '{expected_key}' in vs_tuples, got: {vs_tuples:?}"
        );
    }

    // Explicitly drop scratches and plans to exercise RAII cleanup of Vectorscan database & scratch.
    drop(vs_scratch);
    drop(vs_plan);
    drop(rust_scratch);
    drop(pure_rust_plan);
}

#[cfg(target_os = "linux")]
#[test]
fn cdylib_has_no_dynamic_libhs_or_usr_local_dependency() {
    let cdylib_path = ensure_cdylib_built();
    let output = Command::new("ldd")
        .arg(&cdylib_path)
        .output()
        .expect("run ldd on libads_engine_vectorscan.so");
    assert!(
        output.status.success(),
        "ldd failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("libhs"),
        "libads_engine_vectorscan.so must statically link libhs.a, found:\n{stdout}"
    );
    assert!(
        !stdout.contains("/usr/local"),
        "libads_engine_vectorscan.so must not depend on /usr/local, found:\n{stdout}"
    );
}
