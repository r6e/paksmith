use std::env::consts::DLL_SUFFIX;
use std::path::{Path, PathBuf};

use crate::path::contains_nul;
use crate::{LoadError, Sha256Digest};

/// `<config_dir>/paksmith/oodle`, the directory that holds paksmith's
/// private copies of Oodle libraries (ADR 0001, Decision 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyDir(PathBuf);

impl CopyDir {
    /// Accepts `paksmith_dir`, `<config_dir>/paksmith`, only if it is
    /// absolute (ADR 0001, Decision 4) and contains no NUL byte. Nothing
    /// on disk is read or written.
    pub fn new(paksmith_dir: &Path) -> Result<Self, LoadError> {
        if contains_nul(paksmith_dir) {
            return Err(LoadError::ConfigDirInteriorNul);
        }
        if !paksmith_dir.is_absolute() {
            return Err(LoadError::ConfigDirNotAbsolute);
        }
        Ok(Self(paksmith_dir.join("oodle")))
    }

    /// `<config_dir>/paksmith/oodle`.
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// The path for the private copy of the library whose SHA-256 is
    /// `digest`: its 64 lowercase hex digits and the platform's library
    /// suffix, in [`Self::path`].
    pub fn copy_path(&self, digest: Sha256Digest) -> PathBuf {
        self.0.join(format!("{digest}{DLL_SUFFIX}"))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn relative_config_base_is_refused_for_the_copy() {
        for path in ["", "paksmith", "cfg/paksmith"] {
            assert_eq!(
                CopyDir::new(Path::new(path)),
                Err(LoadError::ConfigDirNotAbsolute),
                "{path:?}"
            );
        }
    }

    #[test]
    fn config_base_with_a_nul_is_refused() {
        let tempdir = tempfile::tempdir().unwrap();
        let base = tempdir.path().join("cfg\0paksmith");
        assert_eq!(CopyDir::new(&base), Err(LoadError::ConfigDirInteriorNul));
    }

    #[cfg(windows)]
    #[test]
    fn root_relative_and_drive_relative_config_bases_are_refused() {
        for path in [r"\cfg\paksmith", r"C:cfg\paksmith"] {
            assert_eq!(
                CopyDir::new(Path::new(path)),
                Err(LoadError::ConfigDirNotAbsolute),
                "{path}"
            );
        }
    }

    #[test]
    fn copies_live_under_oodle_named_by_their_digest() {
        let tempdir = tempfile::tempdir().unwrap();
        let base = tempdir.path().join("cfg").join("paksmith");
        let dir = CopyDir::new(&base).unwrap();
        assert_eq!(dir.path(), base.join("oodle"));

        let digest: Sha256Digest = "AB".repeat(32).parse().unwrap();
        assert_eq!(
            dir.copy_path(digest),
            dir.path().join(format!("{}{DLL_SUFFIX}", "ab".repeat(32)))
        );

        assert!(fs::read_dir(tempdir.path()).unwrap().next().is_none());
    }
}
