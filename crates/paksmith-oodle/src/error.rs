use std::io;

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
        ];
        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected);
        }
    }
}
