use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion};
use ed25519_dalek::{Keypair, PublicKey, Signature, Signer};
use fd_ed25519::{
    fd_ed25519_public_from_private, fd_ed25519_sign, fd_ed25519_sign_batch8, fd_ed25519_verify,
    fd_ed25519_verify_batch8, fd_ed25519_verify_cached, fd_sha512_t, Ed25519BatchVerificationItem,
    Ed25519Cache, FD_ED25519_BATCH_MAX_SIZE,
};

fn new_sha_context() -> fd_sha512_t {
    unsafe { std::mem::zeroed() }
}

fn bench_sigverify(c: &mut Criterion) {
    let mut sha = new_sha_context();
    let private_key = [1; 32];
    let public_key = fd_ed25519_public_from_private(&private_key, &mut sha);
    let msg = [2; 300].as_slice();
    let signature = fd_ed25519_sign(msg, &public_key, &private_key, &mut sha);

    c.bench_function("dalek_sigverify", |b| {
        b.iter(|| {
            let signature = Signature::from_bytes(&signature).unwrap();
            let public_key = PublicKey::from_bytes(&public_key).unwrap();
            public_key
                .verify_strict(black_box(msg), &signature)
                .unwrap()
        });
    });
    c.bench_function("fd_sigverify", |b| {
        b.iter(|| fd_ed25519_verify(black_box(msg), &signature, &public_key, &mut sha).unwrap());
    });

    let mut shas = [new_sha_context(); FD_ED25519_BATCH_MAX_SIZE];
    let mut items = shas
        .each_mut()
        .map(|sha_context| Ed25519BatchVerificationItem {
            msg,
            signature: &signature,
            public_key: &public_key,
            sha_context,
        });
    c.bench_function("fd_sigverify_batch_of_8", |b| {
        b.iter(|| {
            let mut results = [Err(0); FD_ED25519_BATCH_MAX_SIZE];
            fd_ed25519_verify_batch8(black_box(&mut items), &mut results);
            assert_eq!(results, [Ok(()); FD_ED25519_BATCH_MAX_SIZE]);
        });
    });

    let mut cache = Ed25519Cache::new(64, 0).unwrap();
    c.bench_function("fd_sigverify_cached_key", |b| {
        b.iter(|| {
            fd_ed25519_verify_cached(
                black_box(msg),
                &signature,
                &public_key,
                &mut sha,
                &mut cache,
            )
            .unwrap()
        });
    });

    let keypair = Keypair::from_bytes(&[private_key, public_key].concat()).unwrap();
    assert_eq!(keypair.sign(msg).to_bytes(), signature);
    c.bench_function("dalek_sign", |b| {
        b.iter(|| keypair.sign(black_box(msg)));
    });
    c.bench_function("fd_sign", |b| {
        b.iter(|| fd_ed25519_sign(black_box(msg), &public_key, &private_key, &mut sha));
    });
    c.bench_function("fd_sign_batch_of_8", |b| {
        b.iter(|| {
            let mut signatures = [[0; 64]; FD_ED25519_BATCH_MAX_SIZE];
            fd_ed25519_sign_batch8(
                &mut signatures,
                black_box(&[msg; FD_ED25519_BATCH_MAX_SIZE]),
                &public_key,
                &private_key,
                &mut sha,
            );
            signatures
        });
    });
}

criterion_group!(benches, bench_sigverify);
criterion_main!(benches);
