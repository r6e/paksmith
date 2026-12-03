use std::env::consts::DLL_SUFFIX;
use std::fs::{self, DirBuilder};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::path::contains_nul;
use crate::{LoadError, Sha256Digest};

#[cfg(unix)]
const OWNER_ONLY: u32 = 0o700;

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

    /// Creates [`Self::path`] if it is absent, asking for mode 0700 on Unix,
    /// and any missing parent with the default mode, then checks it: it must
    /// be a directory, not a symlink or junction, and on Unix have permission
    /// bits exactly 0700, so one the umask narrowed is refused. ACLs and the
    /// owner are not checked, and no directory's mode is ever changed.
    pub fn ensure(&self) -> Result<(), LoadError> {
        if let Some(parent) = self.0.parent() {
            fs::create_dir_all(parent).map_err(copy_dir_io)?;
        }
        let builder = &mut DirBuilder::new();
        #[cfg(unix)]
        let _ = builder.mode(OWNER_ONLY);
        match builder.create(&self.0) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(copy_dir_io(e)),
        }
        let metadata = fs::symlink_metadata(&self.0).map_err(copy_dir_io)?;
        if !metadata.is_dir() {
            return Err(LoadError::CopyDirNotADirectory);
        }
        #[cfg(unix)]
        {
            let mode = metadata.permissions().mode() & 0o777;
            if mode != OWNER_ONLY {
                return Err(LoadError::CopyDirWrongMode { mode });
            }
        }
        Ok(())
    }
}

#[allow(clippy::needless_pass_by_value)] // by value so callers write `map_err(copy_dir_io)`
fn copy_dir_io(e: io::Error) -> LoadError {
    LoadError::CopyDirIo {
        kind: e.kind(),
        message: e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A [`CopyDir`] under `<tempdir>/cfg/paksmith`, whose parents are
    /// missing.
    fn copy_dir_in(tempdir: &Path) -> CopyDir {
        CopyDir::new(&tempdir.join("cfg").join("paksmith")).unwrap()
    }

    /// A [`CopyDir`] whose parent exists and whose leaf does not.
    fn copy_dir_with_parent(tempdir: &Path) -> CopyDir {
        let dir = copy_dir_in(tempdir);
        fs::create_dir_all(dir.path().parent().unwrap()).unwrap();
        dir
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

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

    #[test]
    fn missing_copy_dir_and_parents_are_created() {
        let tempdir = tempfile::tempdir().unwrap();
        let dir = copy_dir_in(tempdir.path());
        assert_eq!(dir.ensure(), Ok(()));
        assert!(fs::symlink_metadata(dir.path()).unwrap().is_dir());
        assert_eq!(dir.ensure(), Ok(()));
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_is_0700() {
        let tempdir = tempfile::tempdir().unwrap();
        let dir = copy_dir_in(tempdir.path());
        for call in ["first", "second"] {
            assert_eq!(dir.ensure(), Ok(()), "{call} ensure");
            assert_eq!(mode_of(dir.path()), 0o700, "{call} ensure");
        }
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_with_another_mode_is_refused_unchanged() {
        let tempdir = tempfile::tempdir().unwrap();
        let dir = copy_dir_in(tempdir.path());
        fs::create_dir_all(dir.path()).unwrap();
        for mode in [
            0o740, 0o720, 0o710, 0o704, 0o702, 0o701, 0o777, 0o600, 0o500, 0o300,
        ] {
            set_mode(dir.path(), mode);
            assert_eq!(
                dir.ensure(),
                Err(LoadError::CopyDirWrongMode { mode }),
                "mode {mode:03o}"
            );
            assert_eq!(mode_of(dir.path()), mode, "mode {mode:03o}");
        }
        set_mode(dir.path(), 0o700);
    }

    #[cfg(unix)]
    const UMASK_CHILD_BASE: &str = "PAKSMITH_OODLE_TEST_UMASK_CHILD_BASE";

    #[cfg(unix)]
    #[test]
    fn created_copy_dir_narrowed_by_the_umask_is_refused() {
        // The child this test starts below, under umask 0200, takes this branch.
        if let Some(base) = std::env::var_os(UMASK_CHILD_BASE) {
            let dir = CopyDir::new(Path::new(&base)).unwrap();
            assert_eq!(
                dir.ensure(),
                Err(LoadError::CopyDirWrongMode { mode: 0o500 })
            );
            return;
        }
        let tempdir = tempfile::tempdir().unwrap();
        let dir = copy_dir_with_parent(tempdir.path());
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                "umask 0200 && exec \"$0\" --exact \
                 copy::tests::created_copy_dir_narrowed_by_the_umask_is_refused",
            ])
            .arg(std::env::current_exe().unwrap())
            .env(UMASK_CHILD_BASE, dir.path().parent().unwrap())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // Only a child that ran ensure can have made the directory.
        assert_eq!(mode_of(dir.path()), 0o500);
    }

    #[cfg(unix)]
    #[test]
    fn special_bits_beside_0700_are_ignored() {
        let tempdir = tempfile::tempdir().unwrap();
        let dir = copy_dir_in(tempdir.path());
        fs::create_dir_all(dir.path()).unwrap();
        set_mode(dir.path(), 0o1700);

        assert_eq!(dir.ensure(), Ok(()));
        let mode = fs::symlink_metadata(dir.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o1700, "mode {mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_copy_dir_is_refused() {
        let tempdir = tempfile::tempdir().unwrap();
        let dir = copy_dir_with_parent(tempdir.path());
        let target = tempdir.path().join("elsewhere");
        fs::create_dir(&target).unwrap();
        set_mode(&target, OWNER_ONLY);
        std::os::unix::fs::symlink(&target, dir.path()).unwrap();

        assert_eq!(dir.ensure(), Err(LoadError::CopyDirNotADirectory));
        assert!(fs::symlink_metadata(dir.path()).unwrap().is_symlink());
    }

    #[cfg(windows)]
    #[test]
    fn junction_copy_dir_is_refused() {
        let tempdir = tempfile::tempdir().unwrap();
        let dir = copy_dir_with_parent(tempdir.path());
        let parent = dir.path().parent().unwrap();
        fs::create_dir(parent.join("elsewhere")).unwrap();
        // Relative names keep the temp path, which cmd would parse, off its command line.
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J", "oodle", "elsewhere"])
            .current_dir(parent)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed: {status}");
        assert!(fs::symlink_metadata(dir.path()).unwrap().is_symlink());
        assert!(fs::metadata(dir.path()).unwrap().is_dir());

        assert_eq!(dir.ensure(), Err(LoadError::CopyDirNotADirectory));
    }

    #[test]
    fn file_at_the_copy_dir_is_refused() {
        let tempdir = tempfile::tempdir().unwrap();
        let dir = copy_dir_with_parent(tempdir.path());
        fs::write(dir.path(), b"not a directory").unwrap();

        assert_eq!(dir.ensure(), Err(LoadError::CopyDirNotADirectory));
        assert_eq!(fs::read(dir.path()).unwrap(), b"not a directory");
    }

    #[cfg(unix)]
    #[test]
    fn unwritable_base_is_copy_dir_io() {
        let tempdir = tempfile::tempdir().unwrap();
        let dir = copy_dir_with_parent(tempdir.path());
        let base = dir.path().parent().unwrap();
        set_mode(base, 0o500);

        let probe = fs::create_dir(dir.path());
        let result = dir.ensure();

        let expected = probe.unwrap_err();
        assert_eq!(expected.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            result,
            Err(LoadError::CopyDirIo {
                kind: expected.kind(),
                message: expected.to_string(),
            })
        );
    }
}
