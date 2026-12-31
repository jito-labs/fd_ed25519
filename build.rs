//! Compiles the vendored Firedancer code with the same feature detection, file selection and
//! optimization flags as Firedancer's own `native` build (`config/` and the `Local.mk` files
//! upstream), then generates the bindings. Only its optional s2n-bignum library is left out, which
//! the functions of this crate wouldn't use.

use std::{
    collections::HashMap,
    env, fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};

/// The Firedancer commit that `vendor/` is an exact copy of.
const FIREDANCER_COMMIT: &str = "63411f99db70ccd22ab605d6ac2e4f41d0b9a7d9";

/// Firedancer's feature flags and the compiler macros that enable them, from
/// `config/machine/native.mk`.
const FEATURES: &[(&str, &str)] = &[
    ("FD_HAS_SHANI", "__SHA__"),
    ("FD_HAS_INT128", "__SIZEOF_INT128__"),
    ("FD_HAS_X86", "__x86_64__"),
    ("FD_HAS_SSE", "__SSE4_2__"),
    ("FD_HAS_AVX", "__AVX2__"),
    ("FD_HAS_AVX512", "__AVX512IFMA__"),
    ("FD_HAS_GFNI", "__GFNI__"),
    ("FD_IS_X86_64", "__x86_64__"),
    ("FD_HAS_AESNI", "__AES__"),
    ("FD_HAS_ARM", "__aarch64__"),
    ("FD_IS_ARM", "__aarch64__"),
    ("FD_HAS_NEON", "__ARM_NEON"),
    ("FD_HAS_SVE2", "__ARM_FEATURE_SVE2"),
    ("FD_HAS_ARM_SHA256", "__ARM_FEATURE_SHA2"),
    ("FD_HAS_ARM_SHA512", "__ARM_FEATURE_SHA512"),
    ("FD_HAS_THREADS", "__linux__"),
    ("FD_HAS_HOSTED", "__linux__"),
];

/// The Ed25519 and SHA-512 code, and the parts of `util` it links against (mostly the logger).
const SOURCES: &[&str] = &[
    "ballet/ed25519/crc/fd_ed25519_cache.c",
    "ballet/ed25519/crc/fd_ed25519_crc_inv.c",
    "ballet/ed25519/crc/fd_ed25519_sign.c",
    "ballet/ed25519/crc/fd_ed25519_sign_batch.c",
    "ballet/ed25519/crc/fd_ed25519_verify.c",
    "ballet/ed25519/fd_curve25519.c",
    "ballet/ed25519/fd_curve25519_scalar.c",
    "ballet/ed25519/fd_ed25519_user.c",
    "ballet/ed25519/fd_f25519.c",
    "ballet/hex/fd_hex.c",
    "ballet/sha512/fd_sha512.c",
    "util/cstr/fd_cstr.c",
    "util/env/fd_env.c",
    "util/fd_hash.c",
    "util/fd_util.c",
    "util/fd_version.c",
    "util/io/fd_io.c",
    "util/log/fd_log.c",
    "util/shmem/fd_shmem_admin.c",
    "util/tile/fd_tile.c",
];

const LINUX_SOURCES: &[&str] = &["util/shmem/fd_numa_linux.c", "util/tile/fd_tile_threads.c"];

const NON_LINUX_SOURCES: &[&str] = &["util/shmem/fd_numa_stub.c", "util/tile/fd_tile_nothreads.c"];

const AVX_SOURCES: &[&str] = &[
    "ballet/sha512/fd_sha512_batch_avx.c",
    "ballet/sha512/fd_sha512_core_avx2.S",
];

const AVX512_SOURCES: &[&str] = &[
    "ballet/ed25519/avx512/fd_r43x6.c",
    "ballet/ed25519/avx512/fd_r43x6_ge.c",
    "ballet/sha512/fd_sha512_batch_avx512.c",
];

fn main() {
    println!("cargo:rerun-if-changed=vendor");

    let vendor_dir = env::current_dir().unwrap().join("vendor");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    // Firedancer's makefiles generate this header. The version is from
    // `src/app/firedancer/version.mk`: 0.1.1 on main, the release's version on release tags.
    fs::write(
        out_dir.join("fd_version_generated.h"),
        format!(
            "#define FIREDANCER_COMMIT_REF_CSTR \"{FIREDANCER_COMMIT}\"\n\
             #define FD_VERSION_MAJOR 0\n\
             #define FD_VERSION_MINOR 1\n\
             #define FD_VERSION_PATCH 1\n"
        ),
    )
    .unwrap();

    // Upstream includes some assembly by its path from Firedancer's root, as `src/ballet/...`.
    let src_link = out_dir.join("src");
    let _ = fs::remove_file(&src_link);
    symlink(&vendor_dir, &src_link).unwrap();

    compile(&vendor_dir, &out_dir);
    generate_bindings(&vendor_dir, &out_dir);
}

fn compile(vendor_dir: &Path, out_dir: &Path) {
    let mut build = cc::Build::new();
    build
        .include(vendor_dir)
        .include(out_dir)
        .warnings(false)
        .opt_level(3)
        .std("c17")
        .flag("-ffp-contract=off")
        .flag("-fno-math-errno")
        .flag("-fno-strict-overflow")
        .flag("-fno-omit-frame-pointer")
        .flag("-fstack-protector-strong")
        .define("_FORTIFY_SOURCE", "2")
        .define("_XOPEN_SOURCE", "700")
        .define("FD_HAS_OPTIMIZATION", "1")
        .define("FD_HAS_ALLOCA", "1")
        .define("FD_HAS_ATOMIC", "1")
        .define("FD_HAS_BACKTRACE", "0")
        .define("FD_HAS_DOUBLE", "1");
    if env::var("CARGO_CFG_TARGET_OS").unwrap() == "macos" {
        // Runs on every Apple Silicon Mac.
        build.flag("-mcpu=apple-m1");
        // uint64_t and Firedancer's ulong are different types on macOS, but the same size. The
        // code uses pointers to one as pointers to the other.
        build.flag("-Wno-incompatible-pointer-types");
        build.flag("-fno-strict-aliasing");
    } else if env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "aarch64" {
        build.flag("-mcpu=native");
    } else {
        build.flag("-march=native").flag("-mtune=native");
    }

    let macros = compiler_macros(&build);
    let version = ["__GNUC__", "__GNUC_MINOR__", "__GNUC_PATCHLEVEL__"].map(|name| {
        macros
            .get(name)
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    });
    let is_clang = macros.contains_key("__clang__");
    // Like upstream, no AVX-512 with GCC older than 10, which doesn't fully support it.
    let no_avx512 = !is_clang && version[0] < 10;
    let has = |name: &str| macros.contains_key(name) && !(no_avx512 && name == "__AVX512IFMA__");
    assert!(
        is_clang || version != [15, 2, 0],
        "GCC 15.2.0 miscompiles this code (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=123002). \
         Use another GCC version or CC=clang."
    );

    for (feature, name) in FEATURES {
        if has(name) {
            build.define(feature, "1");
        }
    }
    if is_clang {
        build.define("FD_USING_CLANG", "1");
    } else {
        build.define("FD_USING_GCC", "1");
    }
    if has("__x86_64__") {
        build.flag("-mfpmath=sse").flag("-falign-functions=32");
        if is_clang {
            build.flag("-Xclang").flag("-target-feature");
            build.flag("-Xclang").flag("+fast-vector-fsqrt");
        } else {
            build.flag("-mbranch-cost=5").flag("-falign-jumps=32");
            build.flag("-falign-labels=32").flag("-falign-loops=32");
        }
    }

    let mut sources = SOURCES.to_vec();
    if has("__linux__") {
        sources.extend(LINUX_SOURCES);
    } else {
        // Like `config/machine/macos_clang_m1.mk`.
        sources.extend(NON_LINUX_SOURCES);
        build
            .define("FD_ENV_STYLE", "0")
            .define("FD_IO_STYLE", "0")
            .define("FD_LOG_STYLE", "0");
    }
    if has("__AVX2__") {
        sources.extend(AVX_SOURCES);
    }

    // The Ed25519 implementation, chosen like `ballet/ed25519/crc/Local.mk`.
    if has("__AVX512IFMA__") {
        build.define("FD_ED25519_CRC_IMPL_AVX512", "1");
        sources.extend(AVX512_SOURCES);
        sources.extend([
            "ballet/ed25519/crc/avx512/fd_ed25519_avx512_curve25519.c",
            "ballet/ed25519/crc/avx512/fd_ed25519_avx512_lane_verify.c",
            "ballet/ed25519/crc/avx512/fd_ed25519_avx512_shared.c",
            "ballet/ed25519/crc/avx512/fd_ed25519_avx512_sign.c",
            "ballet/ed25519/crc/avx512/fd_ed25519_avx512_sign_batch.c",
        ]);
    } else if has("__ADX__") && has("__BMI2__") {
        build.define("FD_ED25519_CRC_IMPL_ADX", "1");
        sources.push("ballet/ed25519/crc/adx/fd_ed25519_adx_curve25519.c");
    } else {
        build.define("FD_ED25519_CRC_IMPL_REF", "1");
        sources.push("ballet/ed25519/crc/ref/fd_ed25519_ref_curve25519.c");
    }
    if has("__x86_64__") {
        // Where the assembler finds the files that the C code includes with `.include`.
        let asm_dir = vendor_dir.join("ballet/ed25519/crc/adx/asm");
        build.flag(format!("-Wa,-I{}", asm_dir.display()));
        build.flag(format!("-Wa,-I{}", out_dir.display()));
    }

    // For `tests/upstream.rs`.
    let compiler = build.get_compiler();
    let mut command = vec![compiler.path().display().to_string()];
    command.extend(
        compiler
            .args()
            .iter()
            .map(|arg| arg.to_str().unwrap().to_owned()),
    );
    fs::write(out_dir.join("compiler.txt"), command.join("\n")).unwrap();

    build
        .files(sources.iter().map(|source| vendor_dir.join(source)))
        .compile("ballet_ed25519");
}

/// The macros that the compiler predefines with the flags of `build`.
fn compiler_macros(build: &cc::Build) -> HashMap<String, String> {
    let mut command = build.get_compiler().to_command();
    let output = command
        .args(["-E", "-dM", "-x", "c", "/dev/null"])
        .output()
        .expect("Cannot run the C compiler");
    assert!(output.status.success(), "{command:?} failed: {output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("#define "))
        .map(|line| line.split_once(' ').unwrap_or((line, "")))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

fn generate_bindings(vendor_dir: &Path, out_dir: &Path) {
    // The declarations don't depend on the CPU features, so none are set here.
    bindgen::Builder::default()
        .header("wrapper.h")
        .clang_arg(format!("-I{}", vendor_dir.display()))
        // For macOS, see `compile`.
        .clang_arg("-Wno-incompatible-pointer-types")
        .allowlist_function("fd_ed25519_public_from_private")
        .allowlist_function("fd_ed25519_sign")
        .allowlist_function("fd_ed25519_sign_batch8")
        .allowlist_function("fd_ed25519_verify")
        .allowlist_function("fd_ed25519_verify_batch8")
        .allowlist_function("fd_ed25519_verify_cached")
        .allowlist_function("fd_ed25519_cache_.*")
        .allowlist_function("fd_ed25519_point_validate")
        .allowlist_function("fd_ed25519_strerror")
        .allowlist_function("fd_sha512_init")
        .allowlist_var("FD_ED25519_(SUCCESS|ERR_.*|SIGN_BATCH_MSG_MAX)")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("Unable to generate bindings")
        .write_to_file(out_dir.join("bindings.rs"))
        .expect("Couldn't write bindings!");
}
