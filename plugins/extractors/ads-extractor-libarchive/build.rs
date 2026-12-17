//! Builds the pinned BSD-2 `libarchive` 3.8.1 static library offline from a local source tree
//! with all GPL/LGPL/non-OSI optional dependencies strictly disabled (`ENABLE_LZO=OFF`,
//! `ENABLE_NETTLE=OFF`, `ENABLE_ACL=OFF`, `ENABLE_XATTR=OFF`, `ENABLE_ICONV=OFF`, etc.).

use std::env;
use std::fs;
use std::path::PathBuf;

const LIBARCHIVE_VERSION_DIR: &str = "libarchive-3.8.1";

fn main() {
    println!("cargo:rerun-if-env-changed=ADS_LIBARCHIVE_SRC_DIR");
    println!("cargo:rerun-if-env-changed=XDG_CACHE_HOME");
    println!("cargo:rerun-if-env-changed=HOME");
    println!("cargo:rerun-if-env-changed=LOCALAPPDATA");

    let src_dir = resolve_libarchive_src_dir();
    println!(
        "cargo:rerun-if-changed={}",
        src_dir.join("CMakeLists.txt").display()
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let target = env::var("TARGET").expect("TARGET not set");

    let mut config = cmake::Config::new(&src_dir);
    config
        .define("BUILD_SHARED_LIBS", "OFF")
        .define("CMAKE_POSITION_INDEPENDENT_CODE", "ON")
        .define("ENABLE_TEST", "OFF")
        .define("ENABLE_TAR", "OFF")
        .define("ENABLE_CPIO", "OFF")
        .define("ENABLE_CAT", "OFF")
        .define("ENABLE_UNZIP", "OFF")
        .define("ENABLE_INSTALL", "OFF")
        .define("ENABLE_WERROR", "OFF")
        // Strictly disable GPL/LGPL/system-coupled optional features:
        .define("ENABLE_LZO", "OFF")
        .define("ENABLE_NETTLE", "OFF")
        .define("ENABLE_ACL", "OFF")
        .define("ENABLE_XATTR", "OFF")
        .define("ENABLE_ICONV", "OFF")
        .define("ENABLE_LIBXML2", "OFF")
        .define("ENABLE_EXPAT", "OFF")
        .define("ENABLE_OPENSSL", "OFF")
        .define("ENABLE_MBEDTLS", "OFF")
        .define("ENABLE_LIBB2", "OFF")
        .define("ENABLE_PCREPOSIX", "OFF")
        .define("ENABLE_PCRE2POSIX", "OFF")
        .define("ENABLE_CNG", "OFF")
        .define("ENABLE_WIN32_XMLLITE", "OFF")
        .define("LIBMD_FOUND", "FALSE")
        // Permissive compression codecs (CMake enables whichever are installed on the host):
        .define("ENABLE_ZLIB", "ON")
        .define("ENABLE_BZip2", "ON")
        .define("ENABLE_LZMA", "ON")
        .define("ENABLE_ZSTD", "ON")
        .define("ENABLE_LZ4", "ON")
        .build_target("archive_static");

    let _ = config.build();

    let build_dir = out_dir.join("build");
    if target.contains("windows") && target.contains("msvc") {
        println!(
            "cargo:rustc-link-search=native={}/libarchive/Debug",
            build_dir.display()
        );
        println!(
            "cargo:rustc-link-search=native={}/libarchive/Release",
            build_dir.display()
        );
        println!(
            "cargo:rustc-link-search=native={}/libarchive",
            build_dir.display()
        );
        println!("cargo:rustc-link-lib=static=archive");
    } else {
        println!(
            "cargo:rustc-link-search=native={}/libarchive",
            build_dir.display()
        );
        println!("cargo:rustc-link-lib=static=archive");
    }

    // Link only permissive compression libraries that CMake actually enabled in `config.h`.
    let config_h = fs::read_to_string(build_dir.join("config.h")).unwrap_or_default();
    let has_define = |sym: &str| {
        config_h
            .lines()
            .any(|line| line.trim() == format!("#define {sym} 1"))
    };

    if has_define("HAVE_LIBZ") {
        println!("cargo:rustc-link-lib=z");
    }
    if has_define("HAVE_LIBBZ2") {
        println!("cargo:rustc-link-lib=bz2");
    }
    if has_define("HAVE_LIBLZMA") {
        println!("cargo:rustc-link-lib=lzma");
    }
    if has_define("HAVE_LIBZSTD") {
        println!("cargo:rustc-link-lib=zstd");
    }
    if has_define("HAVE_LIBLZ4") {
        println!("cargo:rustc-link-lib=lz4");
    }
}

fn resolve_libarchive_src_dir() -> PathBuf {
    let mut searched = Vec::new();

    if let Ok(env_dir) = env::var("ADS_LIBARCHIVE_SRC_DIR")
        && !env_dir.trim().is_empty()
    {
        let candidate = PathBuf::from(env_dir.trim());
        if candidate.join("CMakeLists.txt").is_file() {
            return candidate;
        }
        searched.push(candidate);
    }

    if let Some(cache_dir) = default_cache_libarchive_dir() {
        if cache_dir.join("CMakeLists.txt").is_file() {
            return cache_dir;
        }
        searched.push(cache_dir);
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let vendor_dir = manifest_dir.join("vendor").join("libarchive");
    if vendor_dir.join("CMakeLists.txt").is_file() {
        return vendor_dir;
    }
    searched.push(vendor_dir);

    panic!(
        "libarchive 3.8.1 sources not found (searched: {searched:?}). \
         Run 'cargo run -p xtask -- fetch-libarchive' or set ADS_LIBARCHIVE_SRC_DIR."
    );
}

fn default_cache_libarchive_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Ok(local_app_data) = env::var("LOCALAPPDATA")
            && !local_app_data.trim().is_empty()
        {
            return Some(
                PathBuf::from(local_app_data)
                    .join("angryscan-libarchive")
                    .join(LIBARCHIVE_VERSION_DIR),
            );
        }
    }

    if let Ok(xdg) = env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(
            PathBuf::from(xdg)
                .join("angryscan-libarchive")
                .join(LIBARCHIVE_VERSION_DIR),
        );
    }

    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(
            PathBuf::from(home)
                .join(".cache")
                .join("angryscan-libarchive")
                .join(LIBARCHIVE_VERSION_DIR),
        );
    }

    None
}
