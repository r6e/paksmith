use std::io;

use crate::Sha256Digest;

/// Why paksmith cannot use an Oodle library.
///
/// It is exhaustive, so a `match` with no wildcard arm stops compiling
/// when a variant is added. No variant carries the path; the caller adds
/// it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoadError {
    /// The path is relative. A bare file name is relative too.
    #[error("the Oodle library path is not absolute")]
    NotAbsolute,
    /// The path contains a NUL byte.
    #[error("the Oodle library path contains a NUL byte")]
    InteriorNul,
    /// The path does not name a file, after following symlinks. What counts
    /// as a file is std's [`std::fs::Metadata::is_file`]: on Unix a regular
    /// file; on Windows anything that is neither a directory nor a symlink.
    #[error("the Oodle library path does not name a file")]
    NotAFile,
    /// Reading the path's metadata failed. [`io::Error`] is neither
    /// `Clone` nor `PartialEq`, so its [`io::ErrorKind`] and Display
    /// string are kept rather than the error itself.
    #[error("cannot read the Oodle library path's metadata: {message}")]
    Metadata {
        /// Kind of the underlying [`io::Error`].
        kind: io::ErrorKind,
        /// Display string of the underlying error.
        message: String,
    },
    /// The paksmith config directory is relative, so the private copy's
    /// path would be too (ADR 0001, Decision 4).
    #[error("the paksmith config directory is not absolute")]
    ConfigDirNotAbsolute,
    /// The paksmith config directory contains a NUL byte.
    #[error("the paksmith config directory contains a NUL byte")]
    ConfigDirInteriorNul,
    /// Creating the private copy directory or a missing parent, or reading
    /// the directory's metadata, failed.
    #[error("cannot prepare the Oodle library's private copy directory: {message}")]
    CopyDirIo {
        /// Kind of the underlying [`io::Error`].
        kind: io::ErrorKind,
        /// Display string of the underlying error.
        message: String,
    },
    /// The private copy directory is a symlink, a junction or not a
    /// directory.
    #[error(
        "the Oodle library's private copy directory is a symlink, a junction or not a directory"
    )]
    CopyDirNotADirectory,
    /// The private copy directory's permission bits are not exactly 0700.
    /// Only Unix raises it.
    #[error("the Oodle library's private copy directory has mode {mode:03o}, not 700")]
    CopyDirWrongMode {
        /// Its permission bits.
        mode: u32,
    },
    /// Reading the private copy's metadata, opening it or reading it
    /// failed. A missing copy is kind NotFound.
    #[error("I/O error on the Oodle library's private copy: {message}")]
    CopyIo {
        /// Kind of the underlying [`io::Error`].
        kind: io::ErrorKind,
        /// Display string of the underlying error.
        message: String,
    },
    /// The private copy's bytes do not hash to the digest it is named for.
    #[error("the Oodle library's private copy has SHA-256 {found}, not {expected}")]
    CopyMismatch {
        /// The digest the copy is named for.
        expected: Sha256Digest,
        /// SHA-256 of the copy's bytes.
        found: Sha256Digest,
    },
    /// What is at the private copy's name is not a regular file.
    #[error("the Oodle library's private copy is not a regular file")]
    CopyNotAFile,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_error_display_is_wire_stable() {
        let cases = [
            (
                LoadError::NotAbsolute,
                "the Oodle library path is not absolute",
            ),
            (
                LoadError::InteriorNul,
                "the Oodle library path contains a NUL byte",
            ),
            (
                LoadError::NotAFile,
                "the Oodle library path does not name a file",
            ),
            (
                LoadError::Metadata {
                    kind: io::ErrorKind::NotFound,
                    message: "No such file or directory (os error 2)".to_owned(),
                },
                "cannot read the Oodle library path's metadata: \
                 No such file or directory (os error 2)",
            ),
            (
                LoadError::ConfigDirNotAbsolute,
                "the paksmith config directory is not absolute",
            ),
            (
                LoadError::ConfigDirInteriorNul,
                "the paksmith config directory contains a NUL byte",
            ),
            (
                LoadError::CopyDirIo {
                    kind: io::ErrorKind::PermissionDenied,
                    message: "Permission denied (os error 13)".to_owned(),
                },
                "cannot prepare the Oodle library's private copy directory: \
                 Permission denied (os error 13)",
            ),
            (
                LoadError::CopyDirNotADirectory,
                "the Oodle library's private copy directory is a symlink, a junction or not a directory",
            ),
            (
                LoadError::CopyDirWrongMode { mode: 0o057 },
                "the Oodle library's private copy directory has mode 057, not 700",
            ),
            (
                LoadError::CopyIo {
                    kind: io::ErrorKind::NotFound,
                    message: "No such file or directory (os error 2)".to_owned(),
                },
                "I/O error on the Oodle library's private copy: \
                 No such file or directory (os error 2)",
            ),
            (
                LoadError::CopyMismatch {
                    expected: "22".repeat(32).parse().unwrap(),
                    found: "11".repeat(32).parse().unwrap(),
                },
                "the Oodle library's private copy has SHA-256 \
                 1111111111111111111111111111111111111111111111111111111111111111, \
                 not 2222222222222222222222222222222222222222222222222222222222222222",
            ),
            (
                LoadError::CopyNotAFile,
                "the Oodle library's private copy is not a regular file",
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected);
        }
    }
}
