use std::env::consts::DLL_SUFFIX;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use crate::path::contains_dollar;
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
    /// absolute (ADR 0001, Decision 4), contains no NUL byte and, on Unix,
    /// no `$`. Nothing on disk is read or written.
    pub fn new(paksmith_dir: &Path) -> Result<Self, LoadError> {
        if contains_nul(paksmith_dir) {
            return Err(LoadError::ConfigDirInteriorNul);
        }
        #[cfg(unix)]
        if contains_dollar(paksmith_dir) {
            return Err(LoadError::ConfigDirDollar);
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

    /// Opens the copy named for `digest` and hashes it through the handle,
    /// which a [`VerifiedCopy`] keeps if the bytes match. A file check before
    /// the open stops a FIFO already at the name from blocking the open, but
    /// on Unix a FIFO swapped in after that check still blocks it. On Windows
    /// the open does not follow a symlink, so a symlink to a file is refused.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "CopyDir::verified_copy calls it from the next slice"
        )
    )]
    fn open_verified(&self, digest: Sha256Digest) -> Result<VerifiedCopy, LoadError> {
        let path = self.copy_path(digest);
        if !fs::metadata(&path).map_err(copy_io)?.is_file() {
            return Err(LoadError::CopyNotAFile);
        }
        let mut options = OpenOptions::new();
        let _ = options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Windows SDK values; std does not export them.
            const FILE_SHARE_READ: u32 = 0x1;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            let _ = options.share_mode(FILE_SHARE_READ);
            let _ = options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut handle = options.open(&path).map_err(copy_io)?;
        if !handle.metadata().map_err(copy_io)?.is_file() {
            return Err(LoadError::CopyNotAFile);
        }
        let found = Sha256Digest::of_reader(&mut handle).map_err(copy_io)?;
        if found != digest {
            return Err(LoadError::CopyMismatch {
                expected: digest,
                found,
            });
        }
        Ok(VerifiedCopy {
            _handle: handle,
            path,
            digest,
        })
    }
}

/// A private copy whose bytes hashed to the expected digest through the
/// handle this value holds. On Windows that handle is on the file at the
/// copy's name and shares only read access, so while it is held, opens that
/// ask for write or delete access to that file fail. On Unix it does not bind
/// what a later open by path maps (ADR 0001, Decision 5).
#[derive(Debug)]
#[must_use = "dropping it releases the handle the copy was verified through"]
pub struct VerifiedCopy {
    _handle: File,
    path: PathBuf,
    digest: Sha256Digest,
}

impl VerifiedCopy {
    /// The copy's path, as [`CopyDir::copy_path`] names it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// SHA-256 of the bytes read through the held handle.
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }
}

#[allow(clippy::needless_pass_by_value)] // by value so callers write `map_err(copy_dir_io)`
fn copy_dir_io(e: io::Error) -> LoadError {
    LoadError::CopyDirIo {
        kind: e.kind(),
        message: e.to_string(),
    }
}

#[allow(clippy::needless_pass_by_value)] // by value so callers write `map_err(copy_io)`
fn copy_io(e: io::Error) -> LoadError {
    LoadError::CopyIo {
        kind: e.kind(),
        message: e.to_string(),
    }
}

/// A [`CopyDir`] under `<tempdir>/cfg/paksmith`, whose parents are missing.
#[cfg(test)]
fn copy_dir_in(tempdir: &Path) -> CopyDir {
    CopyDir::new(&tempdir.join("cfg").join("paksmith")).unwrap()
}

#[cfg(test)]
fn digest_of(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::of_reader(&mut &bytes[..]).unwrap()
}

/// An ensured [`CopyDir`] under `tempdir`, with the digest of `bytes`.
#[cfg(test)]
fn ensured_dir_for(tempdir: &Path, bytes: &[u8]) -> (CopyDir, Sha256Digest) {
    let dir = copy_dir_in(tempdir);
    dir.ensure().unwrap();
    (dir, digest_of(bytes))
}

/// [`ensured_dir_for`], with `bytes` written as the copy named for their
/// digest.
#[cfg(test)]
fn plant(tempdir: &Path, bytes: &[u8]) -> (CopyDir, Sha256Digest) {
    let (dir, digest) = ensured_dir_for(tempdir, bytes);
    fs::write(dir.copy_path(digest), bytes).unwrap();
    (dir, digest)
}

/// A [`VerifiedCopy`] of `bytes`, planted under their digest in an ensured
/// [`CopyDir`] under `tempdir`.
#[cfg(test)]
pub(crate) fn verified_copy_of(tempdir: &Path, bytes: &[u8]) -> VerifiedCopy {
    let (dir, digest) = plant(tempdir, bytes);
    dir.open_verified(digest).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stub_tests::{STUB, STUB_NO_EXPORT, stub_bytes};

    const LIBRARY: &[u8] = b"library bytes";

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

    fn ensured_dir_in(tempdir: &Path) -> (CopyDir, Sha256Digest) {
        ensured_dir_for(tempdir, LIBRARY)
    }

    fn planted_in(tempdir: &Path) -> (CopyDir, Sha256Digest) {
        plant(tempdir, LIBRARY)
    }

    fn assert_missing(dir: &CopyDir, digest: Sha256Digest) {
        let message = fs::metadata(dir.copy_path(digest)).unwrap_err().to_string();
        assert_eq!(
            dir.open_verified(digest).unwrap_err(),
            LoadError::CopyIo {
                kind: io::ErrorKind::NotFound,
                message,
            }
        );
    }

    fn assert_verified(dir: &CopyDir, digest: Sha256Digest) {
        let verified = dir.open_verified(digest).unwrap();
        assert_eq!(verified.path(), dir.copy_path(digest));
        assert_eq!(verified.digest(), digest);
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

    #[cfg(unix)]
    #[test]
    fn config_base_with_a_dollar_is_refused() {
        let tempdir = tempfile::tempdir().unwrap();
        for base in ["$LIB/cfg", "${ORIGIN}/cfg", "a$b"] {
            assert_eq!(
                CopyDir::new(&tempdir.path().join(base)),
                Err(LoadError::ConfigDirDollar),
                "{base}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn config_base_with_a_dollar_is_accepted() {
        let tempdir = tempfile::tempdir().unwrap();
        let base = tempdir.path().join("a$b").join("cfg");
        assert_eq!(
            CopyDir::new(&base).map(|dir| dir.path().to_path_buf()),
            Ok(base.join("oodle"))
        );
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

    #[test]
    fn matching_copy_verifies_through_its_handle() {
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = planted_in(tempdir.path());

        assert_verified(&dir, digest);
    }

    #[test]
    fn tampered_copy_is_refused() {
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = planted_in(tempdir.path());
        drop(dir.open_verified(digest).unwrap());
        let path = dir.copy_path(digest);
        fs::write(&path, b"tampered").unwrap();

        assert_eq!(
            dir.open_verified(digest).unwrap_err(),
            LoadError::CopyMismatch {
                expected: digest,
                found: digest_of(b"tampered"),
            }
        );
        assert_eq!(fs::read(&path).unwrap(), b"tampered");
    }

    /// The swapped-in bytes load, so a skipped check would fail at the load as `SymbolMissing`.
    #[test]
    fn tampered_stub_copy_is_refused_before_load() {
        let tempdir = tempfile::tempdir().unwrap();
        let no_export = stub_bytes(STUB_NO_EXPORT);
        let (dir, stub_digest) = plant(tempdir.path(), &stub_bytes(STUB));
        fs::write(dir.copy_path(stub_digest), &no_export).unwrap();

        assert_eq!(
            dir.open_verified(stub_digest).unwrap_err(),
            LoadError::CopyMismatch {
                expected: stub_digest,
                found: digest_of(&no_export),
            }
        );
    }

    #[test]
    fn missing_copy_is_copy_io_not_found() {
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = ensured_dir_in(tempdir.path());

        assert_missing(&dir, digest);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_at_the_copy_name_reads_as_missing() {
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = ensured_dir_in(tempdir.path());
        let path = dir.copy_path(digest);
        std::os::unix::fs::symlink(tempdir.path().join("missing"), &path).unwrap();

        assert_missing(&dir, digest);
        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_to_a_matching_copy_is_followed() {
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = ensured_dir_in(tempdir.path());
        let real = tempdir.path().join("real");
        fs::write(&real, LIBRARY).unwrap();
        std::os::unix::fs::symlink(&real, dir.copy_path(digest)).unwrap();

        assert_verified(&dir, digest);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_copy_is_copy_io_permission_denied() {
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = planted_in(tempdir.path());
        let path = dir.copy_path(digest);
        set_mode(&path, 0o000);

        let expected = File::open(&path).unwrap_err();
        assert_eq!(expected.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            dir.open_verified(digest).unwrap_err(),
            LoadError::CopyIo {
                kind: expected.kind(),
                message: expected.to_string(),
            }
        );
    }

    #[test]
    fn directory_at_the_copy_name_is_not_a_file() {
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = ensured_dir_in(tempdir.path());
        let path = dir.copy_path(digest);
        fs::create_dir(&path).unwrap();

        assert_eq!(
            dir.open_verified(digest).unwrap_err(),
            LoadError::CopyNotAFile
        );
        assert!(fs::symlink_metadata(&path).unwrap().is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn device_at_the_copy_name_is_not_a_file() {
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = ensured_dir_in(tempdir.path());
        std::os::unix::fs::symlink("/dev/null", dir.copy_path(digest)).unwrap();

        assert_eq!(
            dir.open_verified(digest).unwrap_err(),
            LoadError::CopyNotAFile
        );
    }

    #[cfg(unix)]
    #[test]
    fn fifo_at_the_copy_name_is_not_a_file() {
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;

        const DEADLINE: Duration = Duration::from_secs(10);
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = ensured_dir_in(tempdir.path());
        let path = dir.copy_path(digest);
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo: {status}");

        let (sender, receiver) = mpsc::channel();
        let _ = thread::spawn(move || {
            let _ = sender.send(dir.open_verified(digest).map(|copy| copy.digest()));
        });
        assert_eq!(
            receiver.recv_timeout(DEADLINE),
            Ok(Err(LoadError::CopyNotAFile))
        );
    }

    #[cfg(windows)]
    #[test]
    fn symlink_at_the_copy_name_is_refused() {
        const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = ensured_dir_in(tempdir.path());
        let real = tempdir.path().join("real");
        fs::write(&real, LIBRARY).unwrap();
        let path = dir.copy_path(digest);
        if let Err(e) = std::os::windows::fs::symlink_file(&real, &path) {
            assert_eq!(e.raw_os_error(), Some(ERROR_PRIVILEGE_NOT_HELD), "{e}");
            eprintln!("skipped: this account may not create symlinks ({e})");
            return;
        }

        assert_eq!(
            dir.open_verified(digest).unwrap_err(),
            LoadError::CopyNotAFile
        );
        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
    }

    #[cfg(windows)]
    #[test]
    fn held_copy_admits_readers_only() {
        const ERROR_SHARING_VIOLATION: i32 = 32;
        let tempdir = tempfile::tempdir().unwrap();
        let (dir, digest) = planted_in(tempdir.path());
        let path = dir.copy_path(digest);
        let other = path.with_extension("other");

        let held = dir.open_verified(digest).unwrap();
        let write = OpenOptions::new().write(true).open(&path).unwrap_err();
        assert_eq!(write.raw_os_error(), Some(ERROR_SHARING_VIOLATION));
        assert!(fs::remove_file(&path).is_err());
        assert!(fs::rename(&path, path.with_extension("moved")).is_err());
        fs::write(&other, b"other").unwrap();
        assert!(fs::rename(&other, &path).is_err());
        drop(dir.open_verified(digest).unwrap());
        drop(held);

        assert_eq!(fs::read(&other).unwrap(), b"other");
        drop(OpenOptions::new().write(true).open(&path).unwrap());
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn verified_copy_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<VerifiedCopy>();
    }
}
