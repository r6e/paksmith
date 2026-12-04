use std::cmp::Reverse;
use std::fs;
use std::io;
use std::path::Path;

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
    /// The paksmith config directory contains a `$`. Only Unix raises it:
    /// glibc's dlopen expands `$ORIGIN`, `$LIB` and `$PLATFORM` in the path
    /// it is given, so it would load a file other than the private copy.
    /// paksmith refuses `$` on every Unix rather than track which loaders
    /// expand it.
    #[error("the paksmith config directory contains a '$'")]
    ConfigDirDollar,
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
    /// The OS loader refused the private copy. `message` is libloading's
    /// error and its sources, with the copy's path replaced by
    /// `<private copy>` and its directory by `<private copy dir>`, in every
    /// spelling paksmith derives: the path as given and as
    /// `fs::canonicalize` resolves it, the directory of each, and the
    /// directory as `fs::canonicalize` resolves it. The root is never
    /// replaced.
    #[error("cannot load the Oodle library's private copy: {message}")]
    LoadFailed {
        /// The loader's text, without the copy's path or directory.
        message: String,
    },
    /// The library loaded but does not export `OodleLZ_Decompress`, or the
    /// export's address is null.
    #[error("the Oodle library does not export OodleLZ_Decompress")]
    SymbolMissing,
}

const PRIVATE_COPY: &str = "<private copy>";
const PRIVATE_COPY_DIR: &str = "<private copy dir>";

/// [`LoadError::LoadFailed`] for `e`, a failed load of `path`, which must
/// be a private copy's absolute path.
pub(crate) fn load_failed(e: &dyn std::error::Error, path: &Path) -> LoadError {
    let resolved = fs::canonicalize(path).ok();
    let dir = path.parent();
    let resolved_dir = dir.and_then(|d| fs::canonicalize(d).ok());
    let spellings: Vec<(&Path, &str)> = [
        (Some(path), PRIVATE_COPY),
        (resolved.as_deref(), PRIVATE_COPY),
        (dir, PRIVATE_COPY_DIR),
        (resolved_dir.as_deref(), PRIVATE_COPY_DIR),
        (resolved.as_deref().and_then(Path::parent), PRIVATE_COPY_DIR),
    ]
    .into_iter()
    .filter_map(|(spelling, placeholder)| spelling.map(|s| (s, placeholder)))
    .collect();
    LoadError::LoadFailed {
        message: loader_text(e, &spellings),
    }
}

/// `e`'s Display, then each of its sources' in turn, joined by ": ", with
/// every occurrence of each spelling replaced by its placeholder, longest
/// spelling first, so that one which contains another is replaced whole.
/// A spelling with no parent is skipped: replacing the root would rewrite
/// every separator, and replacing an empty path would put the placeholder
/// between every character.
fn loader_text(e: &dyn std::error::Error, spellings: &[(&Path, &str)]) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        text.push_str(": ");
        text.push_str(&s.to_string());
        source = s.source();
    }
    let mut spellings = spellings.to_vec();
    spellings.sort_by_key(|(spelling, _)| Reverse(spelling.to_string_lossy().len()));
    for (spelling, placeholder) in spellings {
        if spelling.parent().is_none() {
            continue;
        }
        text = text.replace(spelling.to_string_lossy().as_ref(), placeholder);
    }
    text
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
                LoadError::ConfigDirDollar,
                "the paksmith config directory contains a '$'",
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
            (
                LoadError::LoadFailed {
                    message: "<private copy>: invalid ELF header".into(),
                },
                "cannot load the Oodle library's private copy: <private copy>: invalid ELF header",
            ),
            (
                LoadError::SymbolMissing,
                "the Oodle library does not export OodleLZ_Decompress",
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected);
        }
    }

    #[test]
    fn loader_text_replaces_every_occurrence_of_the_copy_path() {
        let p = Path::new("/cfg/paksmith/oodle/abc.dylib");
        let text = "dlopen(/cfg/paksmith/oodle/abc.dylib, 0x0006): tried: \
                    '/cfg/paksmith/oodle/abc.dylib' (not a mach-o file), \
                    '/System/Volumes/Preboot/Cryptexes/OS/cfg/paksmith/oodle/abc.dylib' \
                    (no such file)";

        assert_eq!(
            loader_text(&io::Error::other(text), &[(p, "<private copy>")]),
            "dlopen(<private copy>, 0x0006): tried: '<private copy>' (not a mach-o file), \
             '/System/Volumes/Preboot/Cryptexes/OS<private copy>' (no such file)"
        );

        let pathless = "dlopen failed, but system did not report the error";
        assert_eq!(
            loader_text(&io::Error::other(pathless), &[(p, "<private copy>")]),
            pathless
        );
    }

    #[test]
    fn loader_text_names_a_dependency_by_the_copy_dir() {
        let copy = Path::new("/cfg/paksmith/oodle/abc.dylib");
        let dir = Path::new("/cfg/paksmith/oodle");
        let text = "dlopen(/cfg/paksmith/oodle/abc.dylib, 0x0006): \
                    Library not loaded: @loader_path/libdep.dylib\n  \
                    Referenced from: <UUID> /cfg/paksmith/oodle/abc.dylib\n  \
                    Reason: tried: '/cfg/paksmith/oodle/libdep.dylib' (no such file)";

        assert_eq!(
            loader_text(
                &io::Error::other(text),
                &[(copy, "<private copy>"), (dir, "<private copy dir>")],
            ),
            "dlopen(<private copy>, 0x0006): \
             Library not loaded: @loader_path/libdep.dylib\n  \
             Referenced from: <UUID> <private copy>\n  \
             Reason: tried: '<private copy dir>/libdep.dylib' (no such file)"
        );
    }

    #[test]
    fn loader_text_replaces_a_spelling_that_contains_another_whole() {
        let given = Path::new("/var/x/abc.dylib");
        let resolved = Path::new("/private/var/x/abc.dylib");
        let text = "dlopen(/var/x/abc.dylib, 0x0006): tried: \
                    '/var/x/abc.dylib' (slice is not valid mach-o file), \
                    '/private/var/x/abc.dylib' (slice is not valid mach-o file)";

        assert_eq!(
            loader_text(
                &io::Error::other(text),
                &[(given, "<private copy>"), (resolved, "<private copy>")]
            ),
            "dlopen(<private copy>, 0x0006): tried: \
             '<private copy>' (slice is not valid mach-o file), \
             '<private copy>' (slice is not valid mach-o file)"
        );
    }

    #[test]
    fn loader_text_skips_a_root_or_empty_spelling() {
        let text = "dlopen(/cfg/oodle/abc.dylib): tried: '/usr/lib/x.dylib'";

        assert_eq!(
            loader_text(
                &io::Error::other(text),
                &[
                    (Path::new("/"), "<private copy dir>"),
                    (Path::new(""), "<private copy dir>"),
                    (Path::new("/cfg/oodle/abc.dylib"), "<private copy>"),
                ]
            ),
            "dlopen(<private copy>): tried: '/usr/lib/x.dylib'"
        );
    }

    #[test]
    fn loader_text_appends_the_source_chain() {
        #[derive(Debug, thiserror::Error)]
        #[error("LoadLibraryExW failed")]
        struct Outer(#[source] Middle);

        #[derive(Debug, thiserror::Error)]
        #[error("middle")]
        struct Middle(#[source] io::Error);

        let e = Outer(Middle(io::Error::other("inner")));

        assert_eq!(
            loader_text(
                &e,
                &[(Path::new("/cfg/paksmith/oodle/abc.dll"), "<private copy>")]
            ),
            "LoadLibraryExW failed: middle: inner"
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_failed_redacts_the_copy_dir_as_given_and_as_resolved() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("real").join("oodle")).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("real"), tmp.path().join("link")).unwrap();
        let copy = tmp.path().join("link").join("oodle").join("abc.dylib");
        let given_dep = tmp.path().join("link").join("oodle").join("libdep.dylib");
        let resolved_dep = fs::canonicalize(tmp.path().join("real").join("oodle"))
            .unwrap()
            .join("libdep.dylib");
        let text = format!(
            "dlopen({}): tried: '{}' (no such file), '{}' (no such file)",
            copy.display(),
            given_dep.display(),
            resolved_dep.display()
        );

        assert_eq!(
            load_failed(&io::Error::other(text), &copy),
            LoadError::LoadFailed {
                message: "dlopen(<private copy>): \
                          tried: '<private copy dir>/libdep.dylib' (no such file), \
                          '<private copy dir>/libdep.dylib' (no such file)"
                    .into(),
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_failed_redacts_a_copy_name_that_resolves_outside_its_dir() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join("oodle")).unwrap();
        fs::create_dir(tmp.path().join("elsewhere")).unwrap();
        let target = tmp.path().join("elsewhere").join("real.dylib");
        fs::write(&target, b"library bytes").unwrap();
        let copy = tmp.path().join("oodle").join("abc.dylib");
        std::os::unix::fs::symlink(&target, &copy).unwrap();
        let resolved = fs::canonicalize(&copy).unwrap();
        let resolved_dep = resolved.parent().unwrap().join("libdep.dylib");
        let text = format!(
            "tried: '{}' (slice is not valid mach-o file)\n  \
             Referenced from: <UUID> {}\n  \
             Reason: tried: '{}' (no such file)",
            resolved.display(),
            resolved.display(),
            resolved_dep.display()
        );

        assert_eq!(
            load_failed(&io::Error::other(text), &copy),
            LoadError::LoadFailed {
                message: "tried: '<private copy>' (slice is not valid mach-o file)\n  \
                          Referenced from: <UUID> <private copy>\n  \
                          Reason: tried: '<private copy dir>/libdep.dylib' (no such file)"
                    .into(),
            }
        );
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
