//! Firedancer's own unit tests from `vendor/`, compiled with the library's flags and linked with
//! the library.
#![cfg(target_os = "linux")]

use std::{path::Path, process::Command};

const COMPILER: &str = include_str!(concat!(env!("OUT_DIR"), "/compiler.txt"));

fn run(test: &str) {
    let out_dir = Path::new(env!("OUT_DIR"));
    let program = out_dir.join(test.replace('/', "_"));
    let mut compiler = COMPILER.lines();
    let status = Command::new(compiler.next().unwrap())
        .args(compiler)
        .arg(format!("src/ballet/{test}.c"))
        .args(["-L.", "-lballet_ed25519", "-lm", "-lpthread", "-o"])
        .arg(&program)
        .current_dir(out_dir)
        .status()
        .unwrap();
    assert!(status.success(), "{test} doesn't compile");

    let output = Command::new(&program)
        .args(["--log-path", ""])
        .current_dir(out_dir)
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{test} failed:\n{log}");
}

/// Includes all Wycheproof and CCTV vectors.
#[test]
fn ed25519() {
    run("ed25519/test_ed25519");
}

#[test]
fn ed25519_verify_batch8() {
    run("ed25519/test_ed25519_verify_batch8");
}

#[test]
fn ed25519_signature_malleability() {
    run("ed25519/test_ed25519_signature_malleability");
}

#[test]
fn sha512() {
    run("sha512/test_sha512");
}

#[test]
fn r43x6() {
    if COMPILER.contains("FD_ED25519_CRC_IMPL_AVX512") {
        run("ed25519/avx512/test_r43x6");
    }
}
