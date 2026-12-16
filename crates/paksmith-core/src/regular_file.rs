//! Refusing a path that isn't a regular file before reading it.
//!
//! The mappings loader shares only `require_regular_file`: it wraps its
//! own stat and open errors with the path, where pak open errors keep
//! their raw io shape.

use std::fs::{self, File, Metadata};
use std::io;
use std::path::Path;

use crate::PaksmithError;
use crate::untrusted::clamp_fs_path;

/// Open `path` for reading, refusing anything but a regular file. The
/// stat before the open is advisory: opening a FIFO blocks until a writer
/// appears, so a stable one is refused before `open`. The check on the
/// opened handle is authoritative, covering a path swapped in between; a
/// FIFO swapped in there still blocks, which is the caller's own trust
/// domain.
pub(crate) fn open_regular_file(path: &Path) -> crate::Result<File> {
    require_regular_file(&fs::metadata(path)?, path)?;
    let file = File::open(path)?;
    require_regular_file(&file.metadata()?, path)?;
    Ok(file)
}

/// `Io(InvalidInput)` naming `path` unless `metadata` is a regular file's.
pub(crate) fn require_regular_file(metadata: &Metadata, path: &Path) -> crate::Result<()> {
    if metadata.is_file() {
        return Ok(());
    }
    Err(PaksmithError::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("`{}` is not a regular file", clamp_fs_path(path)),
    )))
}

/// Fixtures for tests of paths that aren't regular files.
#[cfg(test)]
pub(crate) mod test_support {
    /// Make a FIFO at `at`.
    #[cfg(unix)]
    pub(crate) fn make_fifo(at: &std::path::Path) {
        let made = std::process::Command::new("mkfifo").arg(at).status();
        assert!(made.unwrap().success(), "mkfifo {}", at.display());
    }

    /// Make a junction `name` in `dir` to `target`, a directory, relative
    /// to `dir`. A junction needs no privilege to make, unlike a symbolic
    /// link.
    #[cfg(windows)]
    pub(crate) fn make_junction(dir: &std::path::Path, name: &str, target: &str) {
        // Relative names keep the temp path, which cmd would parse, off its command line.
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J", name, target])
            .current_dir(dir)
            .status()
            .unwrap();
        assert!(made.success(), "mklink /J failed: {made}");
    }

    /// Whether `made`, the making of a symbolic link, succeeded: false,
    /// with a note, on a host without the privilege a symbolic link needs.
    #[cfg(windows)]
    pub(crate) fn symlink_made(made: std::io::Result<()>) -> bool {
        const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

        match made {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
                eprintln!("skipped symbolic links: no symbolic link privilege");
                false
            }
            Err(e) => panic!("making a symbolic link failed: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_clamps_a_long_path() {
        use crate::untrusted::test_support::{assert_message_clamps_long_path, long_path};

        let dir = tempfile::tempdir().unwrap();
        let metadata = fs::metadata(dir.path()).unwrap();
        let err = require_regular_file(&metadata, Path::new(&long_path())).unwrap_err();
        assert_message_clamps_long_path(&err);
    }

    #[test]
    fn a_regular_file_passes() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let metadata = fs::metadata(file.path()).unwrap();
        require_regular_file(&metadata, file.path()).unwrap();
    }
}
