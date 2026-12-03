//! Runtime loader for a user-supplied Oodle library, for paksmith.
//!
//! docs/adr/0001-oodle-runtime-loading.md records this crate's decisions.

#![cfg_attr(not(test), warn(clippy::unwrap_used, clippy::expect_used))]

mod copy;
mod digest;
mod error;
mod path;

pub use copy::{CopyDir, VerifiedCopy};
pub use digest::{DigestParseError, Sha256Digest};
pub use error::LoadError;
pub use path::LibraryPath;
