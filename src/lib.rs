#![doc = include_str!("../README.md")]

use std::{
    alloc::{alloc, dealloc, handle_alloc_error, Layout},
    ffi::CStr,
    ptr::{null, NonNull},
};

#[allow(non_camel_case_types)]
mod raw_bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

/// Scratch space for the functions below, its contents never matter.
pub use raw_bindings::fd_sha512_t;
use raw_bindings::ulong;

pub const FD_ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const FD_ED25519_PRIVATE_KEY_LEN: usize = 32;
pub const FD_ED25519_SIGNATURE_LEN: usize = 64;

pub const FD_ED25519_SUCCESS: i32 = raw_bindings::FD_ED25519_SUCCESS as i32;
pub const FD_ED25519_ERR_SIG: i32 = raw_bindings::FD_ED25519_ERR_SIG;
pub const FD_ED25519_ERR_PUBKEY: i32 = raw_bindings::FD_ED25519_ERR_PUBKEY;
pub const FD_ED25519_ERR_MSG: i32 = raw_bindings::FD_ED25519_ERR_MSG;

/// Prepares a SHA-512 context for a new hash.
pub fn fd_sha512_init(sha: &mut fd_sha512_t) -> &mut fd_sha512_t {
    unsafe { raw_bindings::fd_sha512_init(sha) };
    sha
}

/// Returns the public key of a private key (the 32-byte seed of RFC 8032).
pub fn fd_ed25519_public_from_private(
    private_key: &[u8; FD_ED25519_PRIVATE_KEY_LEN],
    sha: &mut fd_sha512_t,
) -> [u8; FD_ED25519_PUBLIC_KEY_LEN] {
    let mut public_key_out = [0u8; FD_ED25519_PUBLIC_KEY_LEN];
    unsafe {
        raw_bindings::fd_ed25519_public_from_private(
            public_key_out.as_mut_ptr(),
            private_key.as_ptr(),
            sha,
        );
    }
    public_key_out
}

/// Signs a message. `public_key` must belong to `private_key`: a signature made with another public
/// key can reveal the private key.
pub fn fd_ed25519_sign(
    msg: &[u8],
    public_key: &[u8; FD_ED25519_PUBLIC_KEY_LEN],
    private_key: &[u8; FD_ED25519_PRIVATE_KEY_LEN],
    sha: &mut fd_sha512_t,
) -> [u8; FD_ED25519_SIGNATURE_LEN] {
    let mut sig_out = [0u8; FD_ED25519_SIGNATURE_LEN];
    unsafe {
        raw_bindings::fd_ed25519_sign(
            sig_out.as_mut_ptr(),
            msg.as_ptr(),
            msg.len() as ulong,
            public_key.as_ptr(),
            private_key.as_ptr(),
            sha,
        );
    }
    sig_out
}

/// Verifies a signature with the rules of Solana (`verify_strict` of ed25519-dalek).
///
/// Fails with `FD_ED25519_ERR_SIG`, `FD_ED25519_ERR_PUBKEY` or `FD_ED25519_ERR_MSG`.
pub fn fd_ed25519_verify(
    msg: &[u8],
    sig: &[u8; FD_ED25519_SIGNATURE_LEN],
    public_key: &[u8; FD_ED25519_PUBLIC_KEY_LEN],
    sha: &mut fd_sha512_t,
) -> Result<(), i32> {
    to_result(unsafe {
        raw_bindings::fd_ed25519_verify(
            msg.as_ptr(),
            msg.len() as ulong,
            sig.as_ptr(),
            public_key.as_ptr(),
            sha,
        )
    })
}

/// Most signatures that one `fd_ed25519_verify_batch8` or `fd_ed25519_sign_batch8` call takes.
pub const FD_ED25519_BATCH_MAX_SIZE: usize = 8;

/// Longest message that `fd_ed25519_sign_batch8` takes.
pub const FD_ED25519_SIGN_BATCH_MSG_MAX: usize =
    raw_bindings::FD_ED25519_SIGN_BATCH_MSG_MAX as usize;

/// One signature for `fd_ed25519_verify_batch8`.
pub struct Ed25519BatchVerificationItem<'a> {
    pub msg: &'a [u8],
    pub signature: &'a [u8; FD_ED25519_SIGNATURE_LEN],
    pub public_key: &'a [u8; FD_ED25519_PUBLIC_KEY_LEN],
    /// Scratch space, its contents don't matter.
    pub sha_context: &'a mut fd_sha512_t,
}

/// Verifies 1 to `FD_ED25519_BATCH_MAX_SIZE` independent signatures together.
///
/// `results[i]` is set to exactly what `fd_ed25519_verify` returns for `items[i]`.
///
/// # Panics
/// If the number of items is out of range or differs from the number of results.
pub fn fd_ed25519_verify_batch8(
    items: &mut [Ed25519BatchVerificationItem],
    results: &mut [Result<(), i32>],
) {
    let n = items.len();
    // The C code ends the process if this doesn't hold.
    assert!((1..=FD_ED25519_BATCH_MAX_SIZE).contains(&n));
    assert_eq!(n, results.len());

    let mut msgs = [null(); FD_ED25519_BATCH_MAX_SIZE];
    let mut msg_szs = [0; FD_ED25519_BATCH_MAX_SIZE];
    let mut signatures = [null(); FD_ED25519_BATCH_MAX_SIZE];
    let mut public_keys = [null(); FD_ED25519_BATCH_MAX_SIZE];
    let mut sha_contexts = [std::ptr::null_mut(); FD_ED25519_BATCH_MAX_SIZE];
    for (i, item) in items.iter_mut().enumerate() {
        msgs[i] = item.msg.as_ptr();
        msg_szs[i] = item.msg.len() as ulong;
        signatures[i] = item.signature.as_ptr();
        public_keys[i] = item.public_key.as_ptr();
        sha_contexts[i] = item.sha_context as *mut fd_sha512_t;
    }
    let mut codes = [FD_ED25519_ERR_SIG; FD_ED25519_BATCH_MAX_SIZE];
    unsafe {
        raw_bindings::fd_ed25519_verify_batch8(
            msgs.as_ptr(),
            msg_szs.as_ptr(),
            signatures.as_ptr(),
            public_keys.as_ptr(),
            sha_contexts.as_mut_ptr(),
            codes.as_mut_ptr(),
            n as ulong,
        );
    }
    for (result, code) in results.iter_mut().zip(codes) {
        *result = to_result(code);
    }
}

/// Signs 1 to `FD_ED25519_BATCH_MAX_SIZE` messages with one key pair. As in `fd_ed25519_sign`,
/// `public_key` must belong to `private_key`.
///
/// `signatures[i]` is set to exactly what `fd_ed25519_sign` returns for `msgs[i]`.
///
/// # Panics
/// If the number of messages is out of range or differs from the number of signatures, or if a
/// message is longer than `FD_ED25519_SIGN_BATCH_MSG_MAX`.
pub fn fd_ed25519_sign_batch8(
    signatures: &mut [[u8; FD_ED25519_SIGNATURE_LEN]],
    msgs: &[&[u8]],
    public_key: &[u8; FD_ED25519_PUBLIC_KEY_LEN],
    private_key: &[u8; FD_ED25519_PRIVATE_KEY_LEN],
    sha: &mut fd_sha512_t,
) {
    let n = msgs.len();
    // The C code ends the process if this doesn't hold.
    assert!((1..=FD_ED25519_BATCH_MAX_SIZE).contains(&n));
    assert!(msgs
        .iter()
        .all(|msg| msg.len() <= FD_ED25519_SIGN_BATCH_MSG_MAX));
    assert_eq!(n, signatures.len());

    let mut msg_ptrs = [null(); FD_ED25519_BATCH_MAX_SIZE];
    let mut msg_szs = [0; FD_ED25519_BATCH_MAX_SIZE];
    for (i, msg) in msgs.iter().enumerate() {
        msg_ptrs[i] = msg.as_ptr();
        msg_szs[i] = msg.len() as ulong;
    }
    // Only the first context is used.
    let mut sha_contexts = [sha as *mut fd_sha512_t; FD_ED25519_BATCH_MAX_SIZE];
    unsafe {
        raw_bindings::fd_ed25519_sign_batch8(
            signatures.as_mut_ptr().cast(),
            msg_ptrs.as_ptr(),
            msg_szs.as_ptr(),
            public_key.as_ptr(),
            private_key.as_ptr(),
            sha_contexts.as_mut_ptr(),
            n as ulong,
        );
    }
}

/// Precomputed tables for public keys that sign often, for `fd_ed25519_verify_cached`.
pub struct Ed25519Cache {
    cache: NonNull<raw_bindings::fd_ed25519_cache_t>,
    layout: Layout,
}

// The cache isn't tied to the thread that created it.
unsafe impl Send for Ed25519Cache {}

impl Ed25519Cache {
    /// Creates a cache for `entries` public keys (about 5 KiB each). Returns `None` if `entries`
    /// isn't a power of 2 from 4 to 2^20.
    ///
    /// `seed` randomizes where keys are placed. Use a random one if others choose the keys, so
    /// that they can't pick keys that push each other out.
    pub fn new(entries: usize, seed: u64) -> Option<Self> {
        unsafe {
            let size = raw_bindings::fd_ed25519_cache_footprint(entries as ulong) as usize;
            if size == 0 {
                return None;
            }
            let align = raw_bindings::fd_ed25519_cache_align() as usize;
            let layout = Layout::from_size_align(size, align).ok()?;
            let mem = alloc(layout);
            if mem.is_null() {
                handle_alloc_error(layout);
            }
            let mem =
                raw_bindings::fd_ed25519_cache_new(mem.cast(), entries as ulong, seed as ulong);
            let cache = NonNull::new(raw_bindings::fd_ed25519_cache_join(mem))
                .expect("the size and alignment are right");
            Some(Self { cache, layout })
        }
    }

    /// Number of lookups that found their public key.
    pub fn hits(&self) -> u64 {
        unsafe { raw_bindings::fd_ed25519_cache_hit_cnt(self.cache.as_ptr()) as u64 }
    }

    /// Number of lookups that didn't find their public key.
    pub fn misses(&self) -> u64 {
        unsafe { raw_bindings::fd_ed25519_cache_miss_cnt(self.cache.as_ptr()) as u64 }
    }

    /// Number of public keys that were added.
    pub fn inserts(&self) -> u64 {
        unsafe { raw_bindings::fd_ed25519_cache_insert_cnt(self.cache.as_ptr()) as u64 }
    }
}

impl Drop for Ed25519Cache {
    fn drop(&mut self) {
        unsafe {
            let mem = raw_bindings::fd_ed25519_cache_leave(self.cache.as_ptr());
            raw_bindings::fd_ed25519_cache_delete(mem);
            dealloc(mem.cast(), self.layout);
        }
    }
}

/// Same as `fd_ed25519_verify`, but faster for public keys in `cache`.
///
/// Adds a public key when its second signature within a short time verifies.
pub fn fd_ed25519_verify_cached(
    msg: &[u8],
    sig: &[u8; FD_ED25519_SIGNATURE_LEN],
    public_key: &[u8; FD_ED25519_PUBLIC_KEY_LEN],
    sha: &mut fd_sha512_t,
    cache: &mut Ed25519Cache,
) -> Result<(), i32> {
    to_result(unsafe {
        raw_bindings::fd_ed25519_verify_cached(
            msg.as_ptr(),
            msg.len() as ulong,
            sig.as_ptr(),
            public_key.as_ptr(),
            sha,
            cache.cache.as_ptr(),
        )
    })
}

fn to_result(code: i32) -> Result<(), i32> {
    if code == FD_ED25519_SUCCESS {
        Ok(())
    } else {
        Err(code)
    }
}

/// Returns whether the bytes decode to a point on the curve. Points of small order and non-canonical
/// encodings pass, `fd_ed25519_verify` checks for small order itself.
pub fn fd_ed25519_point_validate(public_key_bytes: &[u8; FD_ED25519_PUBLIC_KEY_LEN]) -> bool {
    unsafe { raw_bindings::fd_ed25519_point_validate(public_key_bytes.as_ptr()) != 0 }
}

/// Describes an error code, `"unknown"` if there is no such code.
pub fn fd_ed25519_strerror(err: i32) -> &'static str {
    let text = unsafe { CStr::from_ptr(raw_bindings::fd_ed25519_strerror(err)) };
    text.to_str().unwrap()
}

/// `tests/upstream.rs` tests the C code, these test the wrappers.
#[cfg(test)]
mod tests {
    use ed25519_dalek::{PublicKey, Signature};
    use hex_literal::hex;

    use super::*;

    const PRIVATE_KEY: [u8; 32] =
        hex!("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");

    fn new_sha_context() -> fd_sha512_t {
        unsafe { std::mem::zeroed() }
    }

    #[test]
    fn test_sign_and_verify() {
        // RFC 8032, section 7.1, test 2.
        let sha = &mut new_sha_context();
        let public_key = fd_ed25519_public_from_private(&PRIVATE_KEY, sha);
        let expected_key = hex!("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        assert_eq!(public_key, expected_key);
        let sig = fd_ed25519_sign(&[0x72], &public_key, &PRIVATE_KEY, sha);
        let expected_sig = hex!("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        assert_eq!(sig, expected_sig);
        assert_eq!(fd_ed25519_verify(&[0x72], &sig, &public_key, sha), Ok(()));
    }

    /// All ways to verify return the same, and accept what ed25519-dalek accepts.
    #[test]
    fn test_verify_functions_agree() {
        let sha = &mut new_sha_context();
        let public_key = fd_ed25519_public_from_private(&PRIVATE_KEY, sha);
        let bytes = [7; 3_000];
        let mut cases = Vec::new();
        // The batch copies messages up to 1,232 bytes.
        for msg in [0, 1, 200, 1_232, 3_000].map(|len| &bytes[..len]) {
            let sig = fd_ed25519_sign(msg, &public_key, &PRIVATE_KEY, sha);
            let mut bad_sig = sig;
            bad_sig[63] = 0xff;
            cases.push((msg, sig, public_key, Ok(())));
            cases.push((msg, bad_sig, public_key, Err(FD_ED25519_ERR_SIG)));
            cases.push((msg, sig, [0; 32], Err(FD_ED25519_ERR_PUBKEY)));
            cases.push((b"other", sig, public_key, Err(FD_ED25519_ERR_MSG)));
        }

        let mut cache = Ed25519Cache::new(4, 1).unwrap();
        for (msg, sig, public_key, expected) in &cases {
            assert_eq!(fd_ed25519_verify(msg, sig, public_key, sha), *expected);
            for _ in 0..3 {
                let result = fd_ed25519_verify_cached(msg, sig, public_key, sha, &mut cache);
                assert_eq!(result, *expected);
            }
            let dalek = Signature::from_bytes(sig)
                .and_then(|sig| PublicKey::from_bytes(public_key)?.verify_strict(msg, &sig));
            assert_eq!(dalek.is_ok(), expected.is_ok());
        }
        assert!(cache.hits() > 0 && cache.misses() > 0 && cache.inserts() > 0);

        for n in 1..=FD_ED25519_BATCH_MAX_SIZE {
            for cases in cases.windows(n) {
                let mut shas = [new_sha_context(); FD_ED25519_BATCH_MAX_SIZE];
                let mut items: Vec<_> = cases
                    .iter()
                    .zip(&mut shas)
                    .map(|((msg, signature, public_key, _), sha_context)| {
                        Ed25519BatchVerificationItem {
                            msg,
                            signature,
                            public_key,
                            sha_context,
                        }
                    })
                    .collect();
                let mut results = vec![Ok(()); n];
                fd_ed25519_verify_batch8(&mut items, &mut results);
                let expected: Vec<_> = cases.iter().map(|case| case.3).collect();
                assert_eq!(results, expected);
            }
        }
    }

    #[test]
    fn test_sign_batch_matches_single_sign() {
        let sha = &mut new_sha_context();
        let public_key = fd_ed25519_public_from_private(&PRIVATE_KEY, sha);
        let bytes = [5; FD_ED25519_SIGN_BATCH_MSG_MAX];
        let msgs = [0, 1, 63, 64, 111, 112, 1_232, bytes.len()].map(|len| &bytes[..len]);
        for n in 1..=FD_ED25519_BATCH_MAX_SIZE {
            let mut sigs = vec![[0; FD_ED25519_SIGNATURE_LEN]; n];
            fd_ed25519_sign_batch8(&mut sigs, &msgs[..n], &public_key, &PRIVATE_KEY, sha);
            for (msg, sig) in msgs.iter().zip(sigs) {
                assert_eq!(sig, fd_ed25519_sign(msg, &public_key, &PRIVATE_KEY, sha));
            }
        }
    }

    #[test]
    fn test_cache_size() {
        for entries in [0, 2, 5, 1 << 21] {
            assert!(Ed25519Cache::new(entries, 0).is_none(), "{entries}");
        }
        assert!(Ed25519Cache::new(4, 0).is_some());
    }

    #[test]
    fn test_point_validate_and_strerror() {
        let sha = &mut new_sha_context();
        let public_key = fd_ed25519_public_from_private(&PRIVATE_KEY, sha);
        assert!(fd_ed25519_point_validate(&public_key));
        let mut off_curve = [0; 32];
        off_curve[0] = 2;
        assert!(!fd_ed25519_point_validate(&off_curve));
        assert_eq!(fd_ed25519_strerror(FD_ED25519_ERR_PUBKEY), "bad public key");
        assert_eq!(fd_ed25519_strerror(-100), "unknown");
    }
}
