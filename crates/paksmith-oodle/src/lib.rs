//! Runtime loader for a user-supplied Oodle library, for paksmith.
//!
//! docs/adr/0001-oodle-runtime-loading.md records this crate's decisions.

#![cfg_attr(not(test), warn(clippy::unwrap_used, clippy::expect_used))]

mod copy;
mod decoder;
mod digest;
mod error;
#[allow(
    unsafe_code,
    reason = "ADR 0001, Decision 2: the FFI is this crate's only unsafe code"
)]
mod ffi;
mod path;
#[cfg(test)]
mod stub_tests;

pub use copy::{CopyDir, VerifiedCopy};
pub use decoder::Decoder;
pub use digest::{DigestParseError, Sha256Digest};
pub use error::{DecodeError, LoadError};
pub use ffi::SLACK_LEN;
pub use path::LibraryPath;
