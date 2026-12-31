# fd_ed25519

Rust bindings for [Firedancer](https://github.com/firedancer-io/firedancer)'s Ed25519. It accepts the same signatures as Solana, and verifies about 2.4x as fast as `ed25519-dalek` 1.0.1, or 10x in batches of 8.

## Getting started

You need gcc or clang, and libclang. On Ubuntu: `apt install build-essential libclang-dev`.

```toml
[dependencies]
fd_ed25519 = { git = "https://github.com/jito-labs/fd_ed25519" }
```

```rust
use fd_ed25519::*;

// Scratch space for hashing. Reuse it, one per thread.
let mut sha: fd_sha512_t = unsafe { std::mem::zeroed() };

let private_key = [1; 32];
let public_key = fd_ed25519_public_from_private(&private_key, &mut sha);
let signature = fd_ed25519_sign(b"hello", &public_key, &private_key, &mut sha);

assert_eq!(fd_ed25519_verify(b"hello", &signature, &public_key, &mut sha), Ok(()));
assert_eq!(fd_ed25519_verify(b"other", &signature, &public_key, &mut sha), Err(FD_ED25519_ERR_MSG));
```

The [example](./examples/sigverify.rs) also verifies a batch, run it with `cargo run --example sigverify`.

## Which function to use

| Function | For | Time per signature | `ed25519-dalek` |
|---|---|---|---|
| `fd_ed25519_verify` | one signature | 12.8 µs | 31.2 µs |
| `fd_ed25519_verify_batch8` | up to 8 signatures at once | 3.0 µs | 31.2 µs |
| `fd_ed25519_verify_cached` | keys that sign often | 4.9 µs | 31.2 µs |
| `fd_ed25519_sign` | one message | 3.9 µs | 10.5 µs |
| `fd_ed25519_sign_batch8` | up to 8 messages with one key | 1.3 µs | 10.5 µs |

Measured on an AMD EPYC 9575F with 300-byte messages and `ed25519-dalek` 1.0.1. Solana's current `solana-signature` 3.6 takes 27.0 µs to verify. The cached time is for a single key, with hundreds or thousands of keys it's 5.5 to 6.5 µs. Run `cargo bench` for your CPU.

## Building for another CPU

**We highly recommend a CPU with AVX-512** (with IFMA: AMD Zen 4 or newer, Intel Xeon Ice Lake or newer). Without it, a batch takes 17.9 µs per signature instead of 3.0, and one signature 19.2 µs instead of 12.8, on the same CPU. Any other x86-64 or ARM CPU works, only slower.

The build targets the CPU it runs on, and the program can crash on an older one. So if you build on a different machine than you run on, set `CFLAGS` to the CPU you run on, for example `CFLAGS=-march=znver4` (on ARM, `-mcpu=`). This also turns on AVX-512 when the build machine doesn't have it.

GCC 15.2.0 is refused because it [miscompiles](https://gcc.gnu.org/bugzilla/show_bug.cgi?id=123002) this code. Intel Macs aren't supported.

## Updating Firedancer

`vendor/` holds exact copies of Firedancer's files, so don't edit them. To update, set `FIREDANCER_COMMIT` in [build.rs](./build.rs) and run this with a Firedancer checkout next to this one:

```bash
COMMIT=$(grep -oE '[0-9a-f]{40}' build.rs)
git -C ../firedancer archive $COMMIT LICENSE NOTICE $(git ls-files vendor | sed 's/^vendor/src/') | tar -x --transform 's/^src/vendor/'
```

An error here or in the build names files that moved or are new. Then compare the files and flags in `build.rs` with upstream's `Local.mk` files and `config/`, and run `cargo test`. On Linux it also runs Firedancer's own tests.
