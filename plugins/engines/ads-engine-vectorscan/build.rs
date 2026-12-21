//! Builds the pinned BSD-3 `VectorCamp/vectorscan` 5.4.14 static library (`libhs.a`) offline
//! from a local source tree.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const VECTORSCAN_VERSION_DIR: &str = "vectorscan-5.4.14";

fn main() {
    println!("cargo:rerun-if-env-changed=ADS_VECTORSCAN_SRC_DIR");
    println!("cargo:rerun-if-env-changed=XDG_CACHE_HOME");
    println!("cargo:rerun-if-env-changed=HOME");
    println!("cargo:rerun-if-env-changed=LOCALAPPDATA");
    println!("cargo:rerun-if-env-changed=CMAKE_GENERATOR");

    let src_dir = resolve_vectorscan_src_dir();
    println!(
        "cargo:rerun-if-changed={}",
        src_dir.join("CMakeLists.txt").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        src_dir.join("src").join("hs.h").display()
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let target = env::var("TARGET").expect("TARGET not set");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    let mut config = cmake::Config::new(&src_dir);
    config
        // Release profile is mandatory: FAT_RUNTIME=ON fails under Debug builds in Vectorscan.
        .profile("Release")
        .define("BUILD_SHARED_LIBS", "OFF")
        .define("BUILD_STATIC_LIBS", "ON")
        .define("CMAKE_POSITION_INDEPENDENT_CODE", "ON")
        .define("USE_CPU_NATIVE", "OFF")
        .define("NO_SIMDE_IN_FAT", "ON")
        .define("BUILD_UNIT", "OFF")
        .define("BUILD_TOOLS", "OFF")
        .define("BUILD_EXAMPLES", "OFF")
        .define("BUILD_BENCHMARKS", "OFF")
        .define("BUILD_DOC", "OFF")
        .build_target("hs");

    configure_target_cmake(&mut config, &target, &target_os, &target_arch);

    let _ = config.build();

    let build_dir = out_dir.join("build");
    println!(
        "cargo:rustc-link-search=native={}",
        build_dir.join("lib").display()
    );
    println!("cargo:rustc-link-search=native={}", build_dir.display());
    if target.contains("windows") && target.contains("msvc") {
        println!(
            "cargo:rustc-link-search=native={}",
            build_dir.join("lib").join("Release").display()
        );
        println!(
            "cargo:rustc-link-search=native={}",
            build_dir.join("Release").display()
        );
    }

    println!("cargo:rustc-link-lib=static=hs");

    if target.contains("linux") {
        println!("cargo:rustc-link-lib=stdc++");
        println!("cargo:rustc-link-lib=m");
    } else if target.contains("apple-darwin") {
        println!("cargo:rustc-link-lib=c++");
        println!("cargo:rustc-link-lib=m");
    } else if target.contains("windows") && target.contains("gnullvm") {
        println!("cargo:rustc-link-arg=-Wl,-Bstatic");
        println!("cargo:rustc-link-arg=-lc++");
        println!("cargo:rustc-link-arg=-lunwind");
        println!("cargo:rustc-link-arg=-Wl,-Bdynamic");
    } else if target.contains("windows") && target.contains("gnu") {
        println!("cargo:rustc-link-lib=stdc++");
    }
}

fn configure_target_cmake(
    config: &mut cmake::Config,
    target: &str,
    target_os: &str,
    target_arch: &str,
) {
    if target_os == "linux" || target.contains("linux") {
        match target_arch {
            "x86_64" | "x86" => {
                config.define("FAT_RUNTIME", "ON");
            }
            "aarch64" => {
                config
                    .define("FAT_RUNTIME", "OFF")
                    .define("BUILD_NEON", "ON");
            }
            _ => {
                config.define("FAT_RUNTIME", "OFF");
            }
        }
    } else if target.contains("apple-darwin") {
        if target_arch == "aarch64" || target.contains("aarch64") {
            config
                .define("FAT_RUNTIME", "OFF")
                .define("BUILD_NEON", "ON");
        } else {
            config.define("FAT_RUNTIME", "ON");
        }
    } else if target.contains("windows") && target.contains("gnullvm") {
        // FAT_RUNTIME is not supported on PE/COFF (Windows), so build the Windows bundle
        // without unconditional AVX/AVX2/AVX-512 instructions.
        config
            .define("FAT_RUNTIME", "OFF")
            .define("BUILD_AVX2", "OFF")
            .define("BUILD_AVX512", "OFF")
            .define("BUILD_AVX512VBMI", "OFF")
            .cflag("-mssse3")
            .cxxflag("-mssse3");
        if let Ok(generator) = env::var("CMAKE_GENERATOR")
            && !generator.trim().is_empty()
        {
            config.generator(generator.trim());
        } else if command_exists("ninja") {
            config.generator("Ninja");
        }
    } else {
        config.define("FAT_RUNTIME", "OFF");
    }
}

fn command_exists(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn is_valid_vectorscan_tree(dir: &Path) -> bool {
    dir.join("CMakeLists.txt").is_file() && dir.join("src").join("hs.h").is_file()
}

fn resolve_vectorscan_src_dir() -> PathBuf {
    let mut searched = Vec::new();

    if let Ok(env_dir) = env::var("ADS_VECTORSCAN_SRC_DIR")
        && !env_dir.trim().is_empty()
    {
        let candidate = PathBuf::from(env_dir.trim());
        if is_valid_vectorscan_tree(&candidate) {
            return candidate;
        }
        searched.push(candidate);
    }

    if let Some(cache_dir) = default_cache_vectorscan_dir() {
        if is_valid_vectorscan_tree(&cache_dir) {
            return cache_dir;
        }
        searched.push(cache_dir);
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let vendor_dir = manifest_dir.join("vendor").join("vectorscan");
    if is_valid_vectorscan_tree(&vendor_dir) {
        return vendor_dir;
    }
    searched.push(vendor_dir);

    panic!(
        "Vectorscan 5.4.14 sources not found (searched: {searched:?}). \
         Run 'cargo run -p xtask -- fetch-vectorscan' or set ADS_VECTORSCAN_SRC_DIR."
    );
}

fn default_cache_vectorscan_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Ok(local_app_data) = env::var("LOCALAPPDATA")
            && !local_app_data.trim().is_empty()
        {
            return Some(
                PathBuf::from(local_app_data)
                    .join("angryscan-vectorscan")
                    .join(VECTORSCAN_VERSION_DIR),
            );
        }
    }

    if let Ok(xdg) = env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(
            PathBuf::from(xdg)
                .join("angryscan-vectorscan")
                .join(VECTORSCAN_VERSION_DIR),
        );
    }

    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(
            PathBuf::from(home)
                .join(".cache")
                .join("angryscan-vectorscan")
                .join(VECTORSCAN_VERSION_DIR),
        );
    }

    None
}
