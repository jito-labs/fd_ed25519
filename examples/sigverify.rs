//! Signs and verifies one message, then verifies 8 signatures at once, one of them damaged.

use fd_ed25519::*;

fn main() {
    // Scratch space for hashing, its contents never matter.
    let mut sha: fd_sha512_t = unsafe { std::mem::zeroed() };

    let private_key = [1; 32];
    let public_key = fd_ed25519_public_from_private(&private_key, &mut sha);
    let msg = b"hello";
    let signature = fd_ed25519_sign(msg, &public_key, &private_key, &mut sha);
    let result = fd_ed25519_verify(msg, &signature, &public_key, &mut sha);
    println!("one signature: {result:?}");
    assert_eq!(result, Ok(()));

    // Messages and keys can all be different, here only the messages are.
    let msgs: [[u8; 100]; 8] = std::array::from_fn(|i| [i as u8; 100]);
    let mut signatures = msgs.map(|msg| fd_ed25519_sign(&msg, &public_key, &private_key, &mut sha));
    signatures[3][0] ^= 1;

    // Each signature of a batch needs its own scratch space.
    let mut shas = [sha; 8];
    let mut items: Vec<_> = shas
        .iter_mut()
        .enumerate()
        .map(|(i, sha_context)| Ed25519BatchVerificationItem {
            msg: &msgs[i],
            signature: &signatures[i],
            public_key: &public_key,
            sha_context,
        })
        .collect();
    let mut results = [Ok(()); 8];
    fd_ed25519_verify_batch8(&mut items, &mut results);
    for (i, result) in results.iter().enumerate() {
        match result {
            Ok(()) => println!("batch {i}: valid"),
            Err(code) => println!("batch {i}: {}", fd_ed25519_strerror(*code)),
        }
        assert_eq!(result.is_ok(), i != 3);
    }
}
