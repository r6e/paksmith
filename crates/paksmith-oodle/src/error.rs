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

/// Why paksmith cannot decode an Oodle block.
///
/// It is exhaustive, so a `match` with no wildcard arm stops compiling
/// when a variant is added. No variant carries a path or output bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The output buffer is not exactly the block's decoded length plus
    /// [`SLACK_LEN`](crate::SLACK_LEN), so the library was not called.
    #[error(
        "the Oodle output buffer is {len} bytes, not {raw_len} plus {} bytes of canary slack",
        crate::SLACK_LEN
    )]
    OutputLen {
        /// The block's decoded length.
        raw_len: usize,
        /// The output buffer's length.
        len: usize,
    },
    /// The library returned 0.
    #[error("the Oodle library failed to decode the block")]
    DecodeFailed,
    /// The library returned something other than 0 or the block's decoded
    /// length.
    #[error("the Oodle library returned {returned} for a block of {expected} bytes")]
    SizeMismatch {
        /// The block's decoded length.
        expected: usize,
        /// What the library returned.
        returned: isize,
    },
    /// The library changed a byte of the canary slack past the block.
    #[error("the Oodle library wrote into the canary slack, at least as far as slack byte {reach}")]
    CanaryOverwritten {
        /// How far past the block the furthest changed slack byte lies,
        /// counting the first slack byte as 1. A write beyond the slack is
        /// not seen, so it is at most `SLACK_LEN`.
        reach: usize,
    },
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

    #[test]
    fn decode_error_display_is_wire_stable() {
        let cases = [
            (
                DecodeError::OutputLen {
                    raw_len: 37,
                    len: 100,
                },
                "the Oodle output buffer is 100 bytes, not 37 plus 64 bytes of canary slack",
            ),
            (
                DecodeError::DecodeFailed,
                "the Oodle library failed to decode the block",
            ),
            (
                DecodeError::SizeMismatch {
                    expected: 256,
                    returned: -1,
                },
                "the Oodle library returned -1 for a block of 256 bytes",
            ),
            (
                DecodeError::CanaryOverwritten { reach: 64 },
                "the Oodle library wrote into the canary slack, at least as far as slack byte 64",
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected);
        }
    }
}
