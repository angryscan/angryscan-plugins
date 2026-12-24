//! CLI entrypoint for `cargo run -p xtask -- ...`.

use std::path::PathBuf;
use std::process::ExitCode;

use ads_plugin::manifest::PluginAbi;
use clap::{Args, Parser, Subcommand};
use xtask::{
    BundleBuildOptions, FetchNerModelOptions, FetchOcrModelsOptions, ModulePackageInput,
    TufBuildOptions, TufInitOptions, build_and_sign_bundle, discover_workspace_plugins,
    fetch_libarchive, fetch_ner_model, fetch_ocr_models, fetch_onnxruntime, fetch_pdfium,
    fetch_vectorscan, generate_keypair, parse_companion_arg, parse_signing_key_hex,
    read_plugin_manifest, read_signing_key_file, resolve_plugin_dir, self_verify_bundle, tuf_build,
    tuf_init, write_keypair_to_dir,
};

#[derive(Debug, Parser)]
#[command(
    name = "xtask",
    about = "Build, Ed25519-sign, and verify .adsbundle plugin archives"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a fresh Ed25519 signing/verifying keypair.
    Keygen {
        /// Optional output directory for `signing.key.hex` and `verifying.pub.hex`.
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Build plugin(s), package companions, and Ed25519-sign an `.adsbundle` archive.
    Bundle(BundleArgs),
    /// Download, SHA-256 verify, and extract pinned BSD-2 `libarchive` 3.8.1 sources into the local cache.
    FetchLibarchive {
        /// Optional destination directory (defaults to `$XDG_CACHE_HOME/angryscan-libarchive/libarchive-3.8.1`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Download (or reuse cached), SHA-256 + byte-size verify, and extract pinned BSD-3 `VectorCamp/vectorscan` 5.4.14 sources into the local cache.
    FetchVectorscan {
        /// Optional destination directory (defaults to `$XDG_CACHE_HOME/angryscan-vectorscan/vectorscan-5.4.14`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Download (or reuse cached), SHA-256 verify, and extract pinned ONNX Runtime v1.20.1 shared library.
    FetchOnnxruntime {
        /// Optional Rust target triple (defaults to current host triple).
        #[arg(long)]
        target: Option<String>,
        /// Optional destination directory (defaults to `$XDG_CACHE_HOME/angryscan-onnxruntime/1.20.1/<target>`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Download (or reuse cached), SHA-256 verify, and extract pinned non-V8/non-XFA `PDFium` (`chromium/8206`) shared library.
    FetchPdfium {
        /// Optional Rust target triple (defaults to current host triple).
        #[arg(long)]
        target: Option<String>,
        /// Optional destination directory (defaults to `$XDG_CACHE_HOME/angryscan-pdfium/chromium-8206/<target>`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Validate OCR `MODEL_PROVENANCE.toml` (commercial license allowlist, size, SHA-256) and fetch/verify `PaddleOCR` ONNX model artifacts.
    FetchOcrModels {
        /// Path to `MODEL_PROVENANCE.toml` (defaults to `plugins/extractors/ads-extractor-ocr/MODEL_PROVENANCE.toml`).
        #[arg(long)]
        provenance: Option<PathBuf>,
        /// Optional local directory containing prebuilt OCR model artifacts.
        #[arg(long)]
        local_dir: Option<PathBuf>,
        /// Optional destination directory to copy/download verified artifacts into.
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Validate `MODEL_PROVENANCE.toml` (commercial license allowlist, size, SHA-256, 0 holdout overlap) and fetch/verify NER model artifacts.
    FetchNerModel {
        /// Path to `MODEL_PROVENANCE.toml` (defaults to `plugins/analyzers/ads-analyzer-onnx-ner/MODEL_PROVENANCE.toml`).
        #[arg(long)]
        provenance: Option<PathBuf>,
        /// Optional local directory containing prebuilt model artifacts.
        #[arg(long)]
        local_dir: Option<PathBuf>,
        /// Optional destination directory to copy verified artifacts into.
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Optional path to `angryscan-benchmarks` root for holdout overlap verification.
        #[arg(long)]
        benchmarks_dir: Option<PathBuf>,
    },
    /// Initialize TUF role keypairs (`root`, `timestamp`, `snapshot`, `targets`) and write `metadata/1.root.json`.
    TufInit(TufInitArgs),
    /// Verify `.adsbundle` archives, sign TUF metadata (`targets`, `snapshot`, `timestamp`), and emit a static TUF repository.
    TufBuild(TufBuildArgs),
}

#[derive(Debug, Args)]
struct TufInitArgs {
    /// Directory where Ed25519 role keypairs (`<role>.key.hex` / `<role>.pub.hex`) are stored.
    #[arg(long)]
    keys_dir: PathBuf,
    /// Output TUF repository directory (`<out_dir>/metadata/1.root.json`).
    #[arg(long)]
    out_dir: PathBuf,
    /// Expiration duration in days for `1.root.json`.
    #[arg(long, default_value_t = 365)]
    expires_days: u64,
    /// Disable `consistent_snapshot` in `1.root.json` (enabled by default).
    #[arg(long)]
    no_consistent_snapshot: bool,
    /// Overwrite existing role keys in `--keys-dir` and root metadata in `--out-dir/metadata`
    /// (removing stale `<N>.root.json` files).
    #[arg(long)]
    force: bool,
    /// Optional explicit Unix timestamp in seconds (for deterministic builds/tests).
    #[arg(long)]
    now_unix: Option<u64>,
}

#[derive(Debug, Args)]
struct TufBuildArgs {
    /// Directory containing role signing keys (`timestamp.key.hex`, `snapshot.key.hex`, `targets.key.hex`).
    #[arg(long)]
    keys_dir: PathBuf,
    /// Directory containing signed `*.adsbundle` files.
    #[arg(long)]
    bundles_dir: PathBuf,
    /// Output TUF repository directory.
    #[arg(long)]
    out_dir: PathBuf,
    /// Optional explicit path to a root metadata JSON file (defaults to `<out_dir>/metadata/<N>.root.json`).
    #[arg(long)]
    root: Option<PathBuf>,
    /// Trusted Ed25519 verifying key for `.adsbundle` `index.sig` (file path or 64-char hex; repeatable).
    #[arg(long = "bundle-pubkey", required = true)]
    bundle_pubkeys: Vec<String>,
    /// Metadata version for `targets`, `snapshot`, and `timestamp`.
    #[arg(long, default_value_t = 1)]
    version: u64,
    /// Expiration duration in days for `targets.json`.
    #[arg(long, default_value_t = 90)]
    targets_expires_days: u64,
    /// Expiration duration in days for `snapshot.json`.
    #[arg(long, default_value_t = 30)]
    snapshot_expires_days: u64,
    /// Expiration duration in days for `timestamp.json`.
    #[arg(long, default_value_t = 7)]
    timestamp_expires_days: u64,
    /// Optional explicit Unix timestamp in seconds (for deterministic builds/tests).
    #[arg(long)]
    now_unix: Option<u64>,
    /// Verify the generated repository end-to-end via `FileTufTransport` + `TufClient` in a staged directory before publishing to `--out-dir`.
    #[arg(long)]
    verify: bool,
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
struct BundleArgs {
    /// Plugin ID or crate directory (repeatable for multi-module bundles).
    #[arg(long = "plugin")]
    plugins: Vec<String>,
    /// Package all discovered plugins under `plugins/*/*`.
    #[arg(long, conflicts_with = "plugins")]
    all_plugins: bool,
    /// Output `.adsbundle` file path.
    #[arg(long, short = 'o')]
    output: PathBuf,
    /// Build plugins in release mode (`cargo build --release`).
    #[arg(long)]
    release: bool,
    /// Optional target triple override for `native-c-abi` plugins.
    #[arg(long)]
    target: Option<String>,
    /// Optional registry target triple override recorded in `index.json` (defaults to `--target` or host triple).
    #[arg(long)]
    registry_target: Option<String>,
    /// Optional prebuilt primary artifact path (only valid when packaging a single plugin).
    #[arg(long)]
    artifact_path: Option<PathBuf>,
    /// Optional registry target triple override for `wasm-wit` plugins (defaults to `wasm32-wasip2`).
    #[arg(long)]
    wasm_target: Option<String>,
    /// Extra companion `<path>[:<install_relpath>]` (repeatable; applies to single-plugin mode).
    #[arg(long = "companion")]
    companions: Vec<String>,
    /// Extra companion `<module_id>=<path>[:<install_relpath>]` for multi-module bundles.
    #[arg(long = "module-companion")]
    module_companions: Vec<String>,
    /// 64-char hex Ed25519 signing key seed.
    #[arg(long, conflicts_with_all = ["signing_key_file", "generate_key_out"])]
    signing_key_hex: Option<String>,
    /// File containing a 64-char hex or 32-byte raw Ed25519 signing key.
    #[arg(long, conflicts_with_all = ["signing_key_hex", "generate_key_out"])]
    signing_key_file: Option<PathBuf>,
    /// Generate a fresh Ed25519 keypair into this directory and sign the bundle with it.
    #[arg(long, conflicts_with_all = ["signing_key_hex", "signing_key_file"])]
    generate_key_out: Option<PathBuf>,
    /// Skip `wasm-tools validate` check on built `.wasm` artifacts.
    #[arg(long)]
    no_validate_wasm: bool,
    /// Run `verify_adsbundle_file_streaming` + `install_adsbundle_to_modules_dir` after signing.
    #[arg(long)]
    verify: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| String::from("could not determine workspace root"))?
        .to_path_buf();

    match cli.command {
        Commands::Keygen { out_dir } => {
            let pair = generate_keypair()?;
            if let Some(dir) = out_dir {
                let (sec, pubp) = write_keypair_to_dir(&dir, &pair)?;
                println!("signing_key_file={}", sec.display());
                println!("verifying_key_file={}", pubp.display());
                println!("verifying_key_hex={}", pair.verifying_key_hex());
            } else {
                println!("signing_key_hex={}", pair.signing_key_hex());
                println!("verifying_key_hex={}", pair.verifying_key_hex());
            }
            Ok(())
        }
        Commands::Bundle(args) => run_bundle(workspace_root, args),
        Commands::FetchLibarchive { out_dir } => {
            let path = fetch_libarchive(out_dir.as_deref())?;
            println!("libarchive_src_dir={}", path.display());
            Ok(())
        }
        Commands::FetchVectorscan { out_dir } => {
            let path = fetch_vectorscan(out_dir.as_deref())?;
            println!("vectorscan_src_dir={}", path.display());
            Ok(())
        }
        Commands::FetchOnnxruntime { target, out_dir } => {
            let lib_path = fetch_onnxruntime(target.as_deref(), out_dir.as_deref())?;
            println!("onnxruntime_lib={}", lib_path.display());
            Ok(())
        }
        Commands::FetchPdfium { target, out_dir } => {
            run_fetch_pdfium(target.as_deref(), out_dir.as_deref())
        }
        Commands::FetchOcrModels {
            provenance,
            local_dir,
            out_dir,
        } => run_fetch_ocr_models(&workspace_root, provenance, local_dir, out_dir),
        Commands::FetchNerModel {
            provenance,
            local_dir,
            out_dir,
            benchmarks_dir,
        } => {
            let provenance_path = provenance.unwrap_or_else(|| {
                workspace_root.join("plugins/analyzers/ads-analyzer-onnx-ner/MODEL_PROVENANCE.toml")
            });
            let report = fetch_ner_model(&FetchNerModelOptions {
                provenance_path,
                local_dir,
                out_dir,
                benchmarks_dir,
                workspace_root,
            })?;
            println!(
                "model_id={} model_dir={} verified_artifacts={} holdout_docs_checked={}",
                report.model_id,
                report.model_dir.display(),
                report.verified_artifacts,
                report.holdout_docs_checked
            );
            Ok(())
        }
        Commands::TufInit(args) => {
            let report = tuf_init(&TufInitOptions {
                keys_dir: args.keys_dir,
                out_dir: args.out_dir,
                expires_days: args.expires_days,
                consistent_snapshot: !args.no_consistent_snapshot,
                force: args.force,
                now_unix_secs: args.now_unix,
            })?;
            println!("root_metadata={}", report.root_metadata_path.display());
            println!("keys_dir={}", report.keys_dir.display());
            println!("root_verifying_key_hex={}", report.root_verifying_key_hex);
            println!("consistent_snapshot={}", report.consistent_snapshot);
            println!("expires_unix_secs={}", report.expires_unix_secs);
            Ok(())
        }
        Commands::TufBuild(args) => run_tuf_build(args),
    }
}

fn run_fetch_pdfium(target: Option<&str>, out_dir: Option<&std::path::Path>) -> Result<(), String> {
    let lib_path = fetch_pdfium(target, out_dir)?;
    let lib_dir = lib_path.parent().ok_or_else(|| {
        format!(
            "could not determine parent directory for '{}'",
            lib_path.display()
        )
    })?;
    println!("pdfium_lib={}", lib_path.display());
    println!("pdfium_lib_dir={}", lib_dir.display());
    Ok(())
}

fn run_fetch_ocr_models(
    workspace_root: &std::path::Path,
    provenance: Option<PathBuf>,
    local_dir: Option<PathBuf>,
    out_dir: Option<PathBuf>,
) -> Result<(), String> {
    let provenance_path = provenance.unwrap_or_else(|| {
        workspace_root.join("plugins/extractors/ads-extractor-ocr/MODEL_PROVENANCE.toml")
    });
    let report = fetch_ocr_models(&FetchOcrModelsOptions {
        provenance_path,
        local_dir,
        out_dir,
    })?;
    println!(
        "model_id={} model_dir={} verified_artifacts={}",
        report.model_id,
        report.model_dir.display(),
        report.verified_artifacts
    );
    Ok(())
}

fn run_tuf_build(args: TufBuildArgs) -> Result<(), String> {
    let report = tuf_build(&TufBuildOptions {
        keys_dir: args.keys_dir,
        bundles_dir: args.bundles_dir,
        out_dir: args.out_dir,
        root_path: args.root,
        bundle_pubkeys: args.bundle_pubkeys,
        version: args.version,
        targets_expires_days: args.targets_expires_days,
        snapshot_expires_days: args.snapshot_expires_days,
        timestamp_expires_days: args.timestamp_expires_days,
        now_unix_secs: args.now_unix,
        verify: args.verify,
    })?;
    println!(
        "tuf_repo={} version={} consistent_snapshot={} targets={} verified={}",
        report.out_dir.display(),
        report.version,
        report.consistent_snapshot,
        report.targets.len(),
        report.verified
    );
    Ok(())
}

fn resolve_bundle_plugin_dirs(
    workspace_root: &std::path::Path,
    args: &BundleArgs,
) -> Result<Vec<PathBuf>, String> {
    if args.all_plugins {
        discover_workspace_plugins(workspace_root)
    } else if !args.plugins.is_empty() {
        args.plugins
            .iter()
            .map(|p| resolve_plugin_dir(workspace_root, p))
            .collect()
    } else {
        Err(String::from(
            "specify at least one `--plugin <id|dir>` or `--all-plugins`",
        ))
    }
}

fn run_bundle(workspace_root: PathBuf, args: BundleArgs) -> Result<(), String> {
    let plugin_dirs = resolve_bundle_plugin_dirs(&workspace_root, &args)?;

    if let Some(reg_target) = &args.registry_target
        && reg_target.trim().is_empty()
    {
        return Err(String::from("`--registry-target` must not be empty"));
    }

    if args.artifact_path.is_some() && plugin_dirs.len() > 1 {
        return Err(String::from(
            "`--artifact-path` applies to a single plugin and cannot be used when packaging multiple plugins",
        ));
    }

    if !args.companions.is_empty() && plugin_dirs.len() > 1 {
        return Err(String::from(
            "`--companion` applies to a single plugin; use `--module-companion <id>=<path>[:<relpath>]` for multi-module bundles",
        ));
    }

    let global_companions = args
        .companions
        .iter()
        .map(|c| parse_companion_arg(c))
        .collect::<Result<Vec<_>, _>>()?;

    let mut scoped_companions: Vec<(String, xtask::CompanionSpec)> = Vec::new();
    for entry in &args.module_companions {
        let (mod_id, spec_str) = entry.split_once('=').ok_or_else(|| {
            format!(
                "invalid --module-companion '{entry}', expected `<module_id>=<path>[:<relpath>]`"
            )
        })?;
        scoped_companions.push((mod_id.to_owned(), parse_companion_arg(spec_str)?));
    }
    let mut matched_scoped = vec![false; scoped_companions.len()];

    let mut modules = Vec::with_capacity(plugin_dirs.len());
    for dir in plugin_dirs {
        let manifest = read_plugin_manifest(&dir)?;
        let dir_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let mut extra = global_companions.clone();
        for (idx, (mod_id, spec)) in scoped_companions.iter().enumerate() {
            if mod_id == &manifest.id || mod_id == &dir_name {
                extra.push(spec.clone());
                matched_scoped[idx] = true;
            }
        }
        let (target_triple, registry_target_triple) = match manifest.abi {
            PluginAbi::NativeCAbi => (args.target.clone(), args.registry_target.clone()),
            PluginAbi::WasmWit => (args.wasm_target.clone(), None),
        };
        modules.push(ModulePackageInput {
            plugin_dir: dir,
            artifact_path: args.artifact_path.clone(),
            target_triple,
            registry_target_triple,
            extra_companions: extra,
        });
    }

    for (idx, matched) in matched_scoped.iter().enumerate() {
        if !matched {
            return Err(format!(
                "--module-companion target '{}' did not match any selected plugin",
                scoped_companions[idx].0
            ));
        }
    }

    let signing_key_bytes = resolve_signing_key(&args)?;

    let report = build_and_sign_bundle(&BundleBuildOptions {
        workspace_root,
        output_path: args.output,
        release: args.release,
        modules,
        signing_key_bytes,
        generated_at: None,
        validate_wasm: !args.no_validate_wasm,
    })?;

    if args.verify {
        let staging = tempfile::TempDir::new()
            .map_err(|err| format!("failed to create verification temp dir: {err}"))?;
        self_verify_bundle(
            &report.output_path,
            &report.verifying_key_bytes,
            staging.path(),
        )?;
    }

    println!(
        "bundle={} modules={} artifacts={} pubkey={}",
        report.output_path.display(),
        report.module_count,
        report.artifact_count,
        hex::encode(report.verifying_key_bytes)
    );
    Ok(())
}

fn resolve_signing_key(args: &BundleArgs) -> Result<[u8; 32], String> {
    if let Some(hex_key) = &args.signing_key_hex {
        parse_signing_key_hex(hex_key)
    } else if let Some(path) = &args.signing_key_file {
        read_signing_key_file(path)
    } else if let Some(dir) = &args.generate_key_out {
        let pair = generate_keypair()?;
        let (sec, pubp) = write_keypair_to_dir(dir, &pair)?;
        println!("generated_signing_key={}", sec.display());
        println!("generated_verifying_key={}", pubp.display());
        Ok(pair.signing_key_bytes)
    } else {
        Err(String::from(
            "specify `--signing-key-hex`, `--signing-key-file`, or `--generate-key-out`",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_artifact_path_with_multiple_plugins() {
        let ws = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let cli = Cli::try_parse_from([
            "xtask",
            "bundle",
            "--all-plugins",
            "--artifact-path",
            "/tmp/fake.so",
            "-o",
            "/tmp/out.adsbundle",
            "--signing-key-hex",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ])
        .expect("parse args");
        let Commands::Bundle(args) = cli.command else {
            panic!("expected bundle command");
        };
        let err =
            run_bundle(ws.clone(), args).expect_err("must reject --artifact-path with >1 plugin");
        assert!(
            err.contains("--artifact-path"),
            "expected error mentioning --artifact-path, got: {err}"
        );

        let cli = Cli::try_parse_from([
            "xtask",
            "bundle",
            "--plugin",
            "ads-engine-vectorscan",
            "--registry-target",
            "   ",
            "-o",
            "/tmp/out.adsbundle",
            "--signing-key-hex",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ])
        .expect("parse args");
        let Commands::Bundle(args) = cli.command else {
            panic!("expected bundle command");
        };
        let err = run_bundle(ws, args).expect_err("must reject blank --registry-target");
        assert!(
            err.contains("--registry-target"),
            "expected error mentioning --registry-target, got: {err}"
        );
    }

    #[test]
    fn parses_tuf_init_and_tuf_build_cli_args() {
        let cli_init = Cli::try_parse_from([
            "xtask",
            "tuf-init",
            "--keys-dir",
            "/tmp/keys",
            "--out-dir",
            "/tmp/repo",
            "--expires-days",
            "180",
            "--no-consistent-snapshot",
            "--force",
            "--now-unix",
            "1767225600",
        ])
        .expect("parse tuf-init");
        let Commands::TufInit(init_args) = cli_init.command else {
            panic!("expected TufInit");
        };
        assert_eq!(init_args.expires_days, 180);
        assert!(init_args.no_consistent_snapshot);
        assert!(init_args.force);
        assert_eq!(init_args.now_unix, Some(1_767_225_600));

        let cli_build = Cli::try_parse_from([
            "xtask",
            "tuf-build",
            "--keys-dir",
            "/tmp/keys",
            "--bundles-dir",
            "/tmp/bundles",
            "--out-dir",
            "/tmp/repo",
            "--bundle-pubkey",
            "/tmp/verifying.pub.hex",
            "--version",
            "2",
            "--verify",
        ])
        .expect("parse tuf-build");
        let Commands::TufBuild(build_args) = cli_build.command else {
            panic!("expected TufBuild");
        };
        assert_eq!(build_args.version, 2);
        assert_eq!(build_args.targets_expires_days, 90);
        assert_eq!(build_args.snapshot_expires_days, 30);
        assert_eq!(build_args.timestamp_expires_days, 7);
        assert!(build_args.verify);
        assert_eq!(build_args.bundle_pubkeys, vec!["/tmp/verifying.pub.hex"]);
    }

    #[test]
    fn parses_fetch_pdfium_and_fetch_ocr_models_cli_args() {
        let cli_pdfium = Cli::try_parse_from([
            "xtask",
            "fetch-pdfium",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/pdfium",
        ])
        .expect("parse fetch-pdfium");
        let Commands::FetchPdfium { target, out_dir } = cli_pdfium.command else {
            panic!("expected FetchPdfium");
        };
        assert_eq!(target.as_deref(), Some("aarch64-apple-darwin"));
        assert_eq!(out_dir, Some(PathBuf::from("/tmp/pdfium")));

        let cli_ocr = Cli::try_parse_from([
            "xtask",
            "fetch-ocr-models",
            "--provenance",
            "/tmp/MODEL_PROVENANCE.toml",
            "--local-dir",
            "/tmp/local-ocr",
            "--out-dir",
            "/tmp/out-ocr",
        ])
        .expect("parse fetch-ocr-models");
        let Commands::FetchOcrModels {
            provenance,
            local_dir,
            out_dir,
        } = cli_ocr.command
        else {
            panic!("expected FetchOcrModels");
        };
        assert_eq!(
            provenance,
            Some(PathBuf::from("/tmp/MODEL_PROVENANCE.toml"))
        );
        assert_eq!(local_dir, Some(PathBuf::from("/tmp/local-ocr")));
        assert_eq!(out_dir, Some(PathBuf::from("/tmp/out-ocr")));
    }
}
