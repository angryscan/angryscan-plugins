//! CLI entrypoint for `cargo run -p xtask -- ...`.

use std::path::PathBuf;
use std::process::ExitCode;

use ads_plugin::manifest::PluginAbi;
use clap::{Args, Parser, Subcommand};
use xtask::{
    BundleBuildOptions, FetchNerModelOptions, ModulePackageInput, build_and_sign_bundle,
    discover_workspace_plugins, fetch_libarchive, fetch_ner_model, fetch_onnxruntime,
    generate_keypair, parse_companion_arg, parse_signing_key_hex, read_plugin_manifest,
    read_signing_key_file, resolve_plugin_dir, self_verify_bundle, write_keypair_to_dir,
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
    /// Download (or reuse cached), SHA-256 verify, and extract pinned ONNX Runtime v1.20.1 shared library.
    FetchOnnxruntime {
        /// Optional Rust target triple (defaults to current host triple).
        #[arg(long)]
        target: Option<String>,
        /// Optional destination directory (defaults to `$XDG_CACHE_HOME/angryscan-onnxruntime/1.20.1/<target>`).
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
        Commands::FetchOnnxruntime { target, out_dir } => {
            let lib_path = fetch_onnxruntime(target.as_deref(), out_dir.as_deref())?;
            println!("onnxruntime_lib={}", lib_path.display());
            Ok(())
        }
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
    }
}

fn run_bundle(workspace_root: PathBuf, args: BundleArgs) -> Result<(), String> {
    let plugin_dirs = if args.all_plugins {
        discover_workspace_plugins(&workspace_root)?
    } else if !args.plugins.is_empty() {
        args.plugins
            .iter()
            .map(|p| resolve_plugin_dir(&workspace_root, p))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        return Err(String::from(
            "specify at least one `--plugin <id|dir>` or `--all-plugins`",
        ));
    };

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
        let target_triple = match manifest.abi {
            PluginAbi::NativeCAbi => args.target.clone(),
            PluginAbi::WasmWit => args.wasm_target.clone(),
        };
        modules.push(ModulePackageInput {
            plugin_dir: dir,
            artifact_path: None,
            target_triple,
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
