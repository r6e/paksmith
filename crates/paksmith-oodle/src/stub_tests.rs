//! Tests that load the test stub example libraries through the OS loader
//! with [`Decoder::load`], on every OS CI runs.

use std::env::consts::{DLL_PREFIX, DLL_SUFFIX};
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use crate::copy::verified_copy_of;
use crate::{DecodeError, Decoder, LoadError, SLACK_LEN};

/// What to do when the stub is missing.
const BUILD_HINT: &str = "build the examples first: run `cargo test` or `cargo build -p paksmith-oodle --examples`; `cargo test --lib`, `--tests` and a plain `cargo llvm-cov` do not build them, and under cargo llvm-cov build them in its `show-env` environment, as CI's Coverage job does";

/// The `oodle_stub` `[[example]]`, which exports `OodleLZ_Decompress`.
pub(crate) const STUB: &str = "oodle_stub";

/// The `oodle_stub_no_export` `[[example]]`, which exports nothing.
pub(crate) const STUB_NO_EXPORT: &str = "oodle_stub_no_export";

/// The example library `name` that cargo built beside this test binary:
/// `examples/` in the nearest ancestor that has one, the profile directory
/// cargo uplifts example artifacts into, whether the test binary sits in
/// `deps/` or, from cargo 1.100, in `build/<package>/<hash>/out/`. That
/// assumes cargo's build directory is its default, the target directory. A
/// stub left there by an earlier build is used as found.
fn stub_path(name: &str) -> PathBuf {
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
        .join(format!("{DLL_PREFIX}{name}{DLL_SUFFIX}"))
}

/// The bytes of the example library `name`, read from [`stub_path`].
pub(crate) fn stub_bytes(name: &str) -> Vec<u8> {
    let path = stub_path(name);
    fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read the stub at {}: {e}; {BUILD_HINT}",
            path.display()
        )
    })
}

/// Loads a verified copy of the example library `name`, planted under `base`.
fn load_stub_in(base: &Path, name: &str) -> Result<Decoder, LoadError> {
    Decoder::load(verified_copy_of(base, &stub_bytes(name)))
}

/// [`load_stub_in`] under a tempdir that is dropped on return; a loaded
/// library outlives it.
fn load_stub(name: &str) -> Result<Decoder, LoadError> {
    let dir = tempfile::tempdir().expect("a tempdir for the stub's copy");
    load_stub_in(dir.path(), name)
}

/// Decodes `src` as a block of `raw_len` bytes through a freshly loaded stub.
fn stub_decode(src: &[u8], raw_len: usize) -> (Result<(), DecodeError>, Vec<u8>) {
    let mut out = vec![0_u8; raw_len + SLACK_LEN];
    let len = NonZeroUsize::new(raw_len).expect("raw_len is not zero");
    let result = load_stub(STUB)
        .expect("the stub loads")
        .decompress(src, len, &mut out);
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

#[test]
fn no_symbol_variant_is_symbol_missing() {
    let result = load_stub(STUB_NO_EXPORT);

    assert!(
        matches!(result, Err(LoadError::SymbolMissing)),
        "{result:?}"
    );
}

/// Decision 4's `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR` needs a fully qualified
/// path, and Microsoft documents backslashes. Everything below the base is
/// joined with `\`, so the loader gets the mixed spelling a config dir set
/// with `/` would give it.
#[cfg(windows)]
#[test]
fn forward_slash_config_base_loads() {
    let dir = tempfile::tempdir().expect("a tempdir for the stub's copy");
    let base = dir
        .path()
        .to_str()
        .expect("the tempdir's path is UTF-8")
        .replace('\\', "/");

    let result = load_stub_in(Path::new(&base), STUB);

    assert!(result.is_ok(), "{result:?}");
}
