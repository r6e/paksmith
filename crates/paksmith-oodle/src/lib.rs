//! Runtime loader for a user-supplied Oodle library, for paksmith.
//!
//! docs/adr/0001-oodle-runtime-loading.md records this crate's decisions.

mod error;
mod path;

pub use error::LoadError;
pub use path::LibraryPath;
