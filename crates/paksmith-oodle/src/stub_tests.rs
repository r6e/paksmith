//! Tests that load the `oodle_stub` example library through the OS loader
//! with [`Decoder::load`], on every OS CI runs.

use std::env::consts::{DLL_PREFIX, DLL_SUFFIX};
use std::fs;
use std::num::NonZeroUsize;
use std::path::PathBuf;

use crate::copy::verified_copy_of;
use crate::{DecodeError, Decoder, SLACK_LEN};

/// What to do when the stub is missing.
const BUILD_HINT: &str = "build the examples first: run `cargo test` or `cargo build -p paksmith-oodle --examples`; `cargo test --lib`, `--tests` and a plain `cargo llvm-cov` do not build them, and under cargo llvm-cov build them in its `show-env` environment, as CI's Coverage job does";

/// The stub cargo built beside this test binary: `examples/` in the nearest
/// ancestor that has one, the profile directory cargo uplifts example
/// artifacts into, whether the test binary sits in `deps/` or, from cargo
/// 1.100, in `build/<package>/<hash>/out/`. That assumes cargo's build
/// directory is its default, the target directory. A stub left there by an
/// earlier build is used as found.
fn stub_path() -> PathBuf {
    let exe = std::env::current_exe().expect("the test binary has a path");
    let profile = exe
        .ancestors()
        .find(|d| d.join("examples").is_dir())
        .unwrap_or_else(|| {
            panic!(
                "no ancestor of {} has an `examples` directory; {BUILD_HINT}",
                exe.display()
            )
        });
    profile
        .join("examples")
        .join(format!("{DLL_PREFIX}oodle_stub{DLL_SUFFIX}"))
}

/// Loads the stub from a tempdir that is dropped on return; the loaded library outlives it.
fn stub_decoder() -> Decoder {
    let path = stub_path();
    let bytes = fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read the stub at {}: {e}; {BUILD_HINT}",
            path.display()
        )
    });
    let dir = tempfile::tempdir().expect("a tempdir for the stub's copy");
    Decoder::load(verified_copy_of(dir.path(), &bytes)).expect("the stub loads")
}

/// Decodes `src` as a block of `raw_len` bytes through a freshly loaded stub.
fn stub_decode(src: &[u8], raw_len: usize) -> (Result<(), DecodeError>, Vec<u8>) {
    let mut out = vec![0_u8; raw_len + SLACK_LEN];
    let len = NonZeroUsize::new(raw_len).expect("raw_len is not zero");
    let result = stub_decoder().decompress(src, len, &mut out);
    (result, out)
}

#[test]
fn stub_round_trips_an_xor_block_byte_exact() {
    let payload: Vec<u8> = (0..=u8::MAX).collect();
    let compressed = [b"X".as_slice(), &payload].concat();

    let (result, out) = stub_decode(&compressed, payload.len());

    assert_eq!(result, Ok(()));
    let expected: Vec<u8> = payload.iter().map(|b| b ^ 0x5A).collect();
    assert_eq!(out[..payload.len()], expected[..]);
}

#[test]
fn short_marker_is_size_mismatch() {
    assert_eq!(
        stub_decode(b"S", 16).0,
        Err(DecodeError::SizeMismatch {
            expected: 16,
            returned: 15
        })
    );
}

#[test]
fn zero_marker_is_decode_failed() {
    assert_eq!(stub_decode(b"Z", 16).0, Err(DecodeError::DecodeFailed));
}

#[test]
fn slack_write_is_canary_overwritten() {
    assert_eq!(
        stub_decode(&[b'W', 0, 63], 16).0,
        Err(DecodeError::CanaryOverwritten { reach: 64 })
    );
}
