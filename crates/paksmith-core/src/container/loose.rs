//! A directory of loose cooked files, read as a container.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "a loose container opens it in a later change")
)]

use std::fs::{self, File};
use std::io;
use std::path::PathBuf;

use super::discover::{LooseFile, identity};
use crate::PaksmithError;
use crate::error::LooseEntryFault;

/// Bytes a loose file may hold for a read to take it, as for a pak entry.
const MAX_LOOSE_ENTRY_BYTES: u64 = 8_589_934_592;

/// Test-only accessor for `MAX_LOOSE_ENTRY_BYTES`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_loose_entry_bytes() -> u64 {
    MAX_LOOSE_ENTRY_BYTES
}

/// A loose container: the files listed under its root, sorted by path.
#[derive(Debug)]
struct LooseReader {
    root: PathBuf,
    files: Vec<LooseFile>,
}

impl LooseReader {
    /// The listed file at `path`.
    fn find(&self, path: &str) -> Option<&LooseFile> {
        let at = self.files.binary_search_by(|f| f.path.as_str().cmp(path));
        at.ok().map(|at| &self.files[at])
    }

    /// The listed file at `path`, open for reading, and its listed size.
    /// The stats before the open don't follow links: no directory above
    /// the file may now be a link, so a link swapped in for one that
    /// stays in place is never read through, and the file must still be
    /// a regular file, so a stable FIFO, whose open would block, is
    /// refused before the open. The check on the opened handle is
    /// authoritative, covering a path swapped in between; a FIFO swapped
    /// in there still blocks the read, and off unix a link swapped in
    /// there is followed, the file it names checked only for type and
    /// length. A process that can write to the tree is the caller's own
    /// trust domain.
    fn open_listed(&self, path: &str) -> crate::Result<(File, u64)> {
        let Some(listed) = self.find(path) else {
            let path = path.to_owned();
            return Err(PaksmithError::EntryNotFound { path });
        };
        check_loose_size(listed.size).map_err(|fault| self.fault(path, fault))?;
        let gone = |error| self.fault(path, gone_or_unreadable(error));
        let mut on_disk = self.root.clone();
        let mut segments = path.split('/');
        let name = segments.next_back().unwrap_or_default();
        for dir in segments {
            on_disk.push(dir);
            if fs::symlink_metadata(&on_disk).map_err(gone)?.is_symlink() {
                return Err(self.fault(path, LooseEntryFault::Replaced));
            }
        }
        on_disk.push(name);
        if !fs::symlink_metadata(&on_disk).map_err(gone)?.is_file() {
            return Err(self.fault(path, LooseEntryFault::Replaced));
        }
        let file = File::open(&on_disk).map_err(gone)?;
        self.check_opened(&file, path, listed)?;
        Ok((file, listed.size))
    }

    /// Refuse `file`, opened for `path`, unless it is the regular file
    /// `listed` names, at its listed size: on unix, the same device and
    /// inode, so neither a link swapped in between the stats and the
    /// open nor another file renamed over it is read.
    fn check_opened(&self, file: &File, path: &str, listed: &LooseFile) -> crate::Result<()> {
        let unreadable = |source| self.fault(path, LooseEntryFault::Unreadable { source });
        let opened = file.metadata().map_err(unreadable)?;
        if !opened.is_file() || identity(&opened) != listed.identity {
            return Err(self.fault(path, LooseEntryFault::Replaced));
        }
        if opened.len() != listed.size {
            let (listed, found) = (listed.size, opened.len());
            return Err(self.fault(path, LooseEntryFault::Resized { listed, found }));
        }
        Ok(())
    }

    fn fault(&self, path: &str, fault: LooseEntryFault) -> PaksmithError {
        PaksmithError::LooseEntry {
            root: self.root.clone(),
            path: path.to_owned(),
            fault,
        }
    }
}

/// Refuse a read of a file listed at `size` bytes, past the cap.
fn check_loose_size(size: u64) -> Result<(), LooseEntryFault> {
    if size > MAX_LOOSE_ENTRY_BYTES {
        let cap = MAX_LOOSE_ENTRY_BYTES;
        return Err(LooseEntryFault::TooLarge { size, cap });
    }
    Ok(())
}

/// `Vanished` for an error saying the file, or a directory above it, is
/// gone; `Unreadable` otherwise.
fn gone_or_unreadable(source: io::Error) -> LooseEntryFault {
    match source.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
            LooseEntryFault::Vanished { source }
        }
        _ => LooseEntryFault::Unreadable { source },
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::super::discover::list_loose;
    use super::*;

    /// A tempdir holding each `(path, bytes)` file.
    fn tree(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (path, bytes) in files {
            let at = dir.path().join(path);
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            fs::write(at, bytes).unwrap();
        }
        dir
    }

    /// A reader over `files` under `root`, with no listing behind it.
    fn bare(root: &Path, files: Vec<LooseFile>) -> LooseReader {
        LooseReader {
            root: root.to_path_buf(),
            files,
        }
    }

    fn reader(root: &Path) -> LooseReader {
        let files = list_loose(root).unwrap().files;
        bare(root, files)
    }

    /// The fault `err` carries, which must be a loose entry's.
    fn loose_fault(err: PaksmithError) -> LooseEntryFault {
        let PaksmithError::LooseEntry { fault, .. } = err else {
            panic!("{err}");
        };
        fault
    }

    /// A listed file at `path`, `size` bytes, with `identity`.
    fn listed(path: &str, size: u64, identity: Option<(u64, u64)>) -> LooseFile {
        let path = path.to_owned();
        LooseFile {
            path,
            size,
            identity,
        }
    }

    /// The fault opening `path` for a read failed with.
    fn read_fault(reader: &LooseReader, path: &str) -> LooseEntryFault {
        let err = reader.open_listed(path).unwrap_err();
        let named = matches!(&err, PaksmithError::LooseEntry { path: at, .. } if at == path);
        assert!(named, "{err}");
        loose_fault(err)
    }

    /// A path the listing doesn't hold is not found, whatever is on disk
    /// now.
    #[test]
    fn an_unlisted_path_is_not_found() {
        let root = tree(&[("a.uasset", b"")]);
        let reader = reader(root.path());
        fs::write(root.path().join("late.uasset"), b"").unwrap();
        for path in ["late.uasset", "A.uasset", "", "../a.uasset"] {
            let err = reader.open_listed(path).unwrap_err();
            assert!(matches!(err, PaksmithError::EntryNotFound { .. }), "{err}");
        }
    }

    /// A file that grew or shrank since it was listed is refused.
    #[test]
    fn a_resized_file_is_refused() {
        let root = tree(&[("grew.uasset", b"ab"), ("shrank.uasset", b"ab")]);
        let reader = reader(root.path());
        fs::write(root.path().join("grew.uasset"), b"abcdef").unwrap();
        fs::write(root.path().join("shrank.uasset"), b"a").unwrap();
        for (path, want) in [("grew.uasset", 6), ("shrank.uasset", 1)] {
            let fault = read_fault(&reader, path);
            let found = match fault {
                LooseEntryFault::Resized { listed: 2, found } => found,
                other => panic!("{other}"),
            };
            assert_eq!(found, want);
        }
    }

    #[test]
    fn a_vanished_file_is_refused() {
        let root = tree(&[("a.uasset", b"a"), ("d/b.uasset", b"b")]);
        let reader = reader(root.path());
        fs::remove_file(root.path().join("a.uasset")).unwrap();
        fs::remove_dir_all(root.path().join("d")).unwrap();
        fs::write(root.path().join("d"), b"").unwrap();
        for path in ["a.uasset", "d/b.uasset"] {
            let fault = read_fault(&reader, path);
            assert!(matches!(fault, LooseEntryFault::Vanished { .. }), "{fault}");
        }
    }

    /// A file replaced by a directory is refused.
    #[test]
    fn a_file_replaced_by_another_kind_is_refused() {
        let root = tree(&[("a.uasset", b"a")]);
        let reader = reader(root.path());
        let a = root.path().join("a.uasset");
        fs::remove_file(&a).unwrap();
        fs::create_dir(&a).unwrap();
        let fault = read_fault(&reader, "a.uasset");
        assert!(matches!(fault, LooseEntryFault::Replaced), "{fault}");
    }

    /// A file replaced by a FIFO is refused before it is opened, since
    /// the open would block. A reader blocked in the open is released by
    /// opening the FIFO for writing, so a regression fails rather than
    /// hangs.
    #[cfg(unix)]
    #[test]
    fn a_file_replaced_by_a_fifo_is_refused_unopened() {
        let root = tree(&[("p.uasset", b"p")]);
        let reader = reader(root.path());
        let fifo = root.path().join("p.uasset");
        fs::remove_file(&fifo).unwrap();
        crate::regular_file::test_support::make_fifo(&fifo);
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = std::thread::spawn(move || tx.send(reader.open_listed("p.uasset").err()));
        let Ok(err) = rx.recv_timeout(std::time::Duration::from_secs(10)) else {
            let _ = fs::OpenOptions::new().write(true).open(&fifo);
            panic!("blocked opening a FIFO");
        };
        let fault = loose_fault(err.expect("a FIFO must not open"));
        assert!(matches!(fault, LooseEntryFault::Replaced), "{fault}");
    }

    /// The check on the opened handle refuses what the stat before the
    /// open let through; unix only, where a directory opens.
    #[cfg(unix)]
    #[test]
    fn an_opened_handle_that_is_no_file_is_replaced() {
        let dir = tree(&[]);
        let file = File::open(dir.path()).unwrap();
        let d = listed("d", 0, identity(&fs::metadata(dir.path()).unwrap()));
        let err = bare(dir.path(), Vec::new())
            .check_opened(&file, "d", &d)
            .unwrap_err();
        let fault = loose_fault(err);
        assert!(matches!(fault, LooseEntryFault::Replaced), "{fault}");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_loose_entry_bytes_is_8_gib() {
        assert_eq!(max_loose_entry_bytes(), 8 * 1024 * 1024 * 1024);
    }

    #[test]
    fn the_loose_size_cap_is_inclusive() {
        assert!(check_loose_size(MAX_LOOSE_ENTRY_BYTES).is_ok());
        let over = check_loose_size(MAX_LOOSE_ENTRY_BYTES + 1).unwrap_err();
        let want = (MAX_LOOSE_ENTRY_BYTES + 1, MAX_LOOSE_ENTRY_BYTES);
        assert!(
            matches!(over, LooseEntryFault::TooLarge { size, cap } if (size, cap) == want),
            "{over}"
        );
    }

    /// A file listed past the cap is refused before anything is opened
    /// or reserved: this one isn't on disk at all.
    #[test]
    fn a_file_listed_past_the_cap_is_refused_unread() {
        let dir = tree(&[]);
        let huge = listed("huge.ubulk", MAX_LOOSE_ENTRY_BYTES + 1, None);
        let fault = read_fault(&bare(dir.path(), vec![huge]), "huge.ubulk");
        assert!(matches!(fault, LooseEntryFault::TooLarge { .. }), "{fault}");
    }

    /// A file swapped for a link to a file of the same size elsewhere is
    /// refused, not read through the link.
    #[cfg(unix)]
    #[test]
    fn a_file_swapped_for_a_link_is_refused() {
        let outside = tree(&[("secret", b"S")]);
        let root = tree(&[("a.uasset", b"a")]);
        let reader = reader(root.path());
        let a = root.path().join("a.uasset");
        fs::remove_file(&a).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), &a).unwrap();
        let fault = read_fault(&reader, "a.uasset");
        assert!(matches!(fault, LooseEntryFault::Replaced), "{fault}");
    }

    /// A file another of the same size was renamed over is refused: the
    /// handle opened isn't the file listed. Unix only, where the listing
    /// records each file's device and inode.
    #[cfg(unix)]
    #[test]
    fn a_file_renamed_over_is_refused() {
        let root = tree(&[("a.uasset", b"a"), ("b.uasset", b"b")]);
        let reader = reader(root.path());
        let at = |name: &str| root.path().join(name);
        fs::rename(at("b.uasset"), at("a.uasset")).unwrap();
        let fault = read_fault(&reader, "a.uasset");
        assert!(matches!(fault, LooseEntryFault::Replaced), "{fault}");
    }

    /// A directory above a file swapped for a link to one holding a file
    /// of the same name and size is refused.
    #[cfg(unix)]
    #[test]
    fn a_directory_swapped_for_a_link_is_refused() {
        let outside = tree(&[("x.uasset", b"x")]);
        let root = tree(&[("d/x.uasset", b"d")]);
        let reader = reader(root.path());
        fs::remove_dir_all(root.path().join("d")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("d")).unwrap();
        let fault = read_fault(&reader, "d/x.uasset");
        assert!(matches!(fault, LooseEntryFault::Replaced), "{fault}");
    }

    /// A file or a directory above it moved out of the tree and linked
    /// back in its place is refused, though the file is still the one
    /// listed: no link is read through.
    #[cfg(unix)]
    #[test]
    fn a_path_moved_out_and_linked_back_is_refused() {
        for moved in ["d/e", "d/e/x.uasset"] {
            let outside = tree(&[]);
            let root = tree(&[("d/e/x.uasset", b"x")]);
            let reader = reader(root.path());
            let away = outside.path().join("away");
            fs::rename(root.path().join(moved), &away).unwrap();
            std::os::unix::fs::symlink(&away, root.path().join(moved)).unwrap();
            let fault = read_fault(&reader, "d/e/x.uasset");
            assert!(
                matches!(fault, LooseEntryFault::Replaced),
                "{moved}: {fault}"
            );
        }
    }
}
