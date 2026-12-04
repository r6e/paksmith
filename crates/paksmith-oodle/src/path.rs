use std::fs;
use std::path::{Path, PathBuf};

use crate::LoadError;

/// The path of an Oodle library paksmith may load.
///
/// Only an absolute path to a file is accepted (ADR 0001, Decision 4). A
/// relative path is refused as given, never absolutized or searched for.
/// The check reflects the file system when [`LibraryPath::new`] runs; it
/// does not judge the file's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibraryPath(PathBuf);

impl LibraryPath {
    /// Accepts `path` if it is absolute, has no NUL byte and names a file
    /// (see [`LoadError::NotAFile`]).
    pub fn new(path: &Path) -> Result<Self, LoadError> {
        if contains_nul(path) {
            return Err(LoadError::InteriorNul);
        }
        if !path.is_absolute() {
            return Err(LoadError::NotAbsolute);
        }
        let metadata = fs::metadata(path).map_err(|e| LoadError::Metadata {
            kind: e.kind(),
            message: e.to_string(),
        })?;
        if !metadata.is_file() {
            return Err(LoadError::NotAFile);
        }
        Ok(Self(path.to_path_buf()))
    }

    /// The accepted path, as given to [`LibraryPath::new`].
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Whether `path` contains a NUL byte.
pub(crate) fn contains_nul(path: &Path) -> bool {
    contains_byte(path, 0)
}

/// Whether `path` contains a `$`.
#[cfg(unix)]
pub(crate) fn contains_dollar(path: &Path) -> bool {
    contains_byte(path, b'$')
}

fn contains_byte(path: &Path, byte: u8) -> bool {
    path.as_os_str().as_encoded_bytes().contains(&byte)
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    fn assert_not_found(path: &Path) {
        let message = fs::metadata(path).unwrap_err().to_string();
        assert_eq!(
            LibraryPath::new(path),
            Err(LoadError::Metadata {
                kind: io::ErrorKind::NotFound,
                message,
            })
        );
    }

    #[test]
    fn relative_path_is_refused() {
        let path = PathBuf::from("lib").join("oo2core_9_win64.dll");
        assert_eq!(LibraryPath::new(&path), Err(LoadError::NotAbsolute));
    }

    #[test]
    fn bare_name_is_refused() {
        let path = PathBuf::from("oo2core_9_win64.dll");
        assert_eq!(LibraryPath::new(&path), Err(LoadError::NotAbsolute));
    }

    #[test]
    fn interior_nul_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oo2core\0.dll");
        assert_eq!(LibraryPath::new(&path), Err(LoadError::InteriorNul));
    }

    #[test]
    fn directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(LibraryPath::new(dir.path()), Err(LoadError::NotAFile));
    }

    #[test]
    fn missing_file_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        assert_not_found(&dir.path().join("missing.dll"));
    }

    #[test]
    fn absolute_regular_file_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oo2core_9_win64.dll");
        fs::write(&path, b"not a library").unwrap();
        let library = LibraryPath::new(&path).unwrap();
        assert_eq!(library.as_path(), path.as_path());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_to_a_file_is_accepted_as_given() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("oo2core_9_win64.dll");
        fs::write(&target, b"not a library").unwrap();
        let link = dir.path().join("link.dll");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let library = LibraryPath::new(&link).unwrap();
        assert_eq!(library.as_path(), link.as_path());
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link.dll");
        std::os::unix::fs::symlink(dir.path().join("missing.dll"), &link).unwrap();
        assert_not_found(&link);
    }

    #[cfg(unix)]
    #[test]
    fn device_is_refused() {
        assert_eq!(
            LibraryPath::new(Path::new("/dev/null")),
            Err(LoadError::NotAFile)
        );
    }

    #[cfg(windows)]
    #[test]
    fn root_relative_and_drive_relative_paths_are_refused() {
        for path in [r"\oo2core_9_win64.dll", r"C:oo2core_9_win64.dll"] {
            assert_eq!(
                LibraryPath::new(Path::new(path)),
                Err(LoadError::NotAbsolute),
                "{path}"
            );
        }
    }
}
