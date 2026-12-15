//! A directory of loose cooked files, read as a container.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "a loose container opens it in a later change")
)]

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::PathBuf;

use super::discover::{LooseFile, identity};
use crate::PaksmithError;
use crate::error::{AllocationContext, IndexParseFault, LooseEntryFault};

/// Bytes offered to a loose file per read: std's `DEFAULT_BUF_SIZE`.
const SCRATCH_BYTES: usize = 8192;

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
    /// The root itself is the caller's: a link there is followed, it
    /// isn't checked again, and a relative root resolves against the
    /// working directory at each read. Below it, the stats before the
    /// open don't follow links: no directory above the file may be a
    /// link, and the file must be a regular file, so a stable FIFO, whose
    /// open would block, is refused. A link swapped in between a read's
    /// stats and its open is followed, and a FIFO swapped in there blocks
    /// the open; [`Self::check_opened`] then decides what is read. A
    /// process that can write to the tree is the caller's own trust
    /// domain.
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

    /// Refuse `file`, opened for `path`, unless it is a regular file at
    /// `listed`'s size and, on unix, its device and inode, so a link or
    /// another file swapped in is refused unless it opens the listed
    /// file; one deleted and recreated at its size can reuse both and
    /// pass. Off unix there is no identity, so a same-size replacement is
    /// read.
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

    /// Write `file`, the listed file at `path`, to `writer`, refusing it
    /// unless it holds `size` bytes: one resized while it is read is
    /// `Resized` with the bytes read by then. No more than `size` bytes
    /// are written; a writer's failure is `Io`.
    fn stream(
        &self,
        path: &str,
        file: impl Read,
        size: u64,
        writer: &mut dyn Write,
    ) -> crate::Result<u64> {
        let mut file = file.take(size.saturating_add(1));
        let mut scratch = [0u8; SCRATCH_BYTES];
        let mut found = 0u64;
        loop {
            let n = match file.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    return Err(self.fault(path, LooseEntryFault::Unreadable { source }));
                }
            };
            found += n as u64;
            if found > size {
                break;
            }
            writer.write_all(&scratch[..n])?;
        }
        if found != size {
            let fault = LooseEntryFault::Resized {
                listed: size,
                found,
            };
            return Err(self.fault(path, fault));
        }
        Ok(found)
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

impl LooseReader {
    fn read_entry_to(&self, path: &str, writer: &mut dyn Write) -> crate::Result<u64> {
        let (file, size) = self.open_listed(path)?;
        self.stream(path, file, size, writer)
    }

    fn read_entry(&self, path: &str) -> crate::Result<Vec<u8>> {
        let (file, size) = self.open_listed(path)?;
        // Under the cap, a size past usize only arises off 64-bit.
        let Ok(len) = usize::try_from(size) else {
            let cap = u64::try_from(usize::MAX).unwrap_or(u64::MAX);
            return Err(self.fault(path, LooseEntryFault::TooLarge { size, cap }));
        };
        let mut out = Vec::new();
        out.try_reserve_exact(len)
            .map_err(|source| PaksmithError::InvalidIndex {
                fault: IndexParseFault::AllocationFailed {
                    context: AllocationContext::EntryPayloadBytes,
                    requested: len,
                    source,
                    path: Some(path.to_owned()),
                },
            })?;
        let _ = self.stream(path, file, size, &mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::super::discover::list_loose;
    use super::*;

    /// A file or a directory above it gone is `Vanished`, any other error
    /// `Unreadable`, each keeping the error.
    #[test]
    fn gone_or_unreadable_maps_by_error_kind() {
        let cases = [
            (io::ErrorKind::NotFound, true),
            (io::ErrorKind::NotADirectory, true),
            (io::ErrorKind::PermissionDenied, false),
        ];
        for (kind, gone) in cases {
            let (vanished, source) = match gone_or_unreadable(io::Error::from(kind)) {
                LooseEntryFault::Vanished { source } => (true, source),
                LooseEntryFault::Unreadable { source } => (false, source),
                other => panic!("{kind:?}: {other:?}"),
            };
            assert_eq!(vanished, gone, "{kind:?}");
            assert_eq!(source.kind(), kind);
        }
    }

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

    /// Whether `a` and `b` are the same fault: one variant with equal
    /// fields, an I/O source compared by its kind.
    fn same_fault(a: &LooseEntryFault, b: &LooseEntryFault) -> bool {
        use LooseEntryFault as F;
        match (a, b) {
            (F::Vanished { source: x }, F::Vanished { source: y })
            | (F::Unreadable { source: x }, F::Unreadable { source: y }) => x.kind() == y.kind(),
            (F::Replaced, F::Replaced) => true,
            (
                F::Resized { listed, found },
                F::Resized {
                    listed: l,
                    found: f,
                },
            ) => (listed, found) == (l, f),
            (F::TooLarge { size, cap }, F::TooLarge { size: s, cap: c }) => (size, cap) == (s, c),
            _ => false,
        }
    }

    /// The fault a read of `path` failed with, through both read paths,
    /// which must agree.
    fn read_fault(reader: &LooseReader, path: &str) -> LooseEntryFault {
        let read = |err: PaksmithError| {
            let named = matches!(&err, PaksmithError::LooseEntry { path: at, .. } if at == path);
            assert!(named, "{err}");
            loose_fault(err)
        };
        let whole = read(reader.read_entry(path).unwrap_err());
        let streamed = read(reader.read_entry_to(path, &mut Vec::new()).unwrap_err());
        assert!(same_fault(&whole, &streamed), "{whole} != {streamed}");
        whole
    }

    #[test]
    fn a_loose_entry_reads_whole_and_streamed() {
        let root = tree(&[("Z/a.uasset", b"upper"), ("a/a.uasset", b"lower")]);
        let reader = reader(root.path());
        for (path, want) in [("Z/a.uasset", b"upper"), ("a/a.uasset", b"lower")] {
            assert_eq!(reader.read_entry(path).unwrap(), want);
            let mut out = Vec::new();
            assert_eq!(reader.read_entry_to(path, &mut out).unwrap(), 5);
            assert_eq!(out, want);
        }
    }

    /// A path the listing doesn't hold is not found, whatever is on disk
    /// now.
    #[test]
    fn an_unlisted_path_is_not_found() {
        let root = tree(&[("a.uasset", b"")]);
        let reader = reader(root.path());
        fs::write(root.path().join("late.uasset"), b"").unwrap();
        for path in ["late.uasset", "A.uasset", "", "../a.uasset"] {
            let err = reader.read_entry(path).unwrap_err();
            assert!(matches!(err, PaksmithError::EntryNotFound { .. }), "{err}");
            let err = reader.read_entry_to(path, &mut io::sink()).unwrap_err();
            assert!(matches!(err, PaksmithError::EntryNotFound { .. }), "{err}");
        }
    }

    /// A file that grew or shrank since it was listed is refused, by
    /// both read paths.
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

    /// A file resized while it is read is refused with the bytes read by
    /// then, at most one past its size, and no more than its size is
    /// written.
    #[test]
    fn a_stream_refuses_a_count_off_its_size() {
        let root = tree(&[("a.uasset", b"abcde")]);
        let loose = bare(root.path(), Vec::new());
        for (size, found, written) in [(2, 3, 0), (6, 5, 5)] {
            let file = File::open(root.path().join("a.uasset")).unwrap();
            let mut out = Vec::new();
            let err = loose.stream("a.uasset", file, size, &mut out).unwrap_err();
            let fault = loose_fault(err);
            let want = LooseEntryFault::Resized {
                listed: size,
                found,
            };
            assert!(same_fault(&fault, &want), "{fault}");
            assert_eq!(out.len(), written);
        }
    }

    /// Yields `script` read by read, then ends. A chunk longer than the
    /// buffer it is read into is yielded over as many reads as it takes.
    struct Scripted {
        script: std::vec::IntoIter<io::Result<&'static [u8]>>,
        rest: &'static [u8],
    }

    impl Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.rest.is_empty() {
                match self.script.next() {
                    Some(Ok(bytes)) => self.rest = bytes,
                    Some(Err(e)) => return Err(e),
                    None => return Ok(0),
                }
            }
            let n = buf.len().min(self.rest.len());
            let (now, later) = self.rest.split_at(n);
            buf[..n].copy_from_slice(now);
            self.rest = later;
            Ok(n)
        }
    }

    /// Stream a reader yielding `script` for a file listed at `size`.
    fn stream_scripted(
        script: Vec<io::Result<&'static [u8]>>,
        size: u64,
    ) -> (crate::Result<u64>, Vec<u8>) {
        let mut out = Vec::new();
        let file = Scripted {
            script: script.into_iter(),
            rest: &[],
        };
        let read = bare(Path::new("Mods"), Vec::new()).stream("a.uasset", file, size, &mut out);
        (read, out)
    }

    /// An interrupted read is retried; any other failure is the file's.
    #[test]
    fn a_stream_retries_an_interrupted_read_only() {
        let interrupted = io::Error::from(io::ErrorKind::Interrupted);
        let (read, out) = stream_scripted(vec![Err(interrupted), Ok(b"abc")], 3);
        assert_eq!(read.unwrap(), 3);
        assert_eq!(out, b"abc");

        let failed = io::Error::from(io::ErrorKind::Other);
        let (read, out) = stream_scripted(vec![Err(failed), Ok(b"abc")], 3);
        let fault = loose_fault(read.unwrap_err());
        assert!(
            matches!(fault, LooseEntryFault::Unreadable { .. }),
            "{fault}"
        );
        assert_eq!(out, b"");
    }

    /// A chunk longer than the scratch buffer is taken over several
    /// reads, and a stream stops one byte past the listed size.
    #[test]
    fn a_stream_takes_a_long_chunk_over_several_reads() {
        let (read, out) = stream_scripted(vec![Ok(b"abcdef")], 3);
        let fault = loose_fault(read.unwrap_err());
        let resized = matches!(
            fault,
            LooseEntryFault::Resized {
                listed: 3,
                found: 4
            }
        );
        assert!(resized, "{fault}");
        assert!(out.len() <= 3, "{out:?}");
        let long: &'static [u8] = (0..=250u8).cycle().take(10_000).collect::<Vec<_>>().leak();
        assert!(long.len() > SCRATCH_BYTES);
        let (read, out) = stream_scripted(vec![Ok(long)], 10_000);
        assert_eq!(read.unwrap(), 10_000);
        assert_eq!(out, long);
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

    /// A listed file at the root or below a directory opens at its
    /// listed size, the handle reading its bytes.
    #[test]
    fn a_listed_file_opens_at_its_listed_size() {
        let root = tree(&[("a.uasset", b"abc"), ("d/e/b.uexp", b"hello")]);
        let reader = reader(root.path());
        for (path, bytes) in [("a.uasset", &b"abc"[..]), ("d/e/b.uexp", b"hello")] {
            let (mut file, size) = reader.open_listed(path).unwrap();
            assert_eq!(size, u64::try_from(bytes.len()).unwrap());
            let mut read = Vec::new();
            let len = io::Read::read_to_end(&mut file, &mut read).unwrap();
            assert_eq!((len, &*read), (bytes.len(), bytes), "{path}");
        }
    }

    /// A file replaced by a FIFO is refused before it is opened, since
    /// the open would block. A reader blocked in the open is released by
    /// opening the FIFO for writing on a thread of its own, so a
    /// regression fails rather than hangs, as does a reader that panics.
    #[cfg(unix)]
    #[test]
    fn a_file_replaced_by_a_fifo_is_refused_unopened() {
        use std::sync::mpsc::RecvTimeoutError;

        let root = tree(&[("p.uasset", b"p")]);
        let reader = reader(root.path());
        let fifo = root.path().join("p.uasset");
        fs::remove_file(&fifo).unwrap();
        crate::regular_file::test_support::make_fifo(&fifo);
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = std::thread::spawn(move || tx.send(reader.open_listed("p.uasset").err()));
        let err = match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(err) => err,
            Err(RecvTimeoutError::Disconnected) => panic!("the reading thread panicked"),
            Err(RecvTimeoutError::Timeout) => {
                let _ = std::thread::spawn(move || fs::OpenOptions::new().write(true).open(&fifo));
                panic!("blocked opening a FIFO");
            }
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

    struct Refusing;

    impl Write for Refusing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("sink full"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A writer's failure is the writer's, not the loose file's.
    #[test]
    fn a_failing_writer_is_an_io_error() {
        let root = tree(&[("a.uasset", b"a")]);
        let err = reader(root.path())
            .read_entry_to("a.uasset", &mut Refusing)
            .unwrap_err();
        let PaksmithError::Io(source) = err else {
            panic!("{err}");
        };
        assert_eq!(source.to_string(), "sink full");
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

    /// A directory above a file swapped for a junction to one holding a
    /// file of the same name and size is refused.
    #[cfg(windows)]
    #[test]
    fn a_directory_swapped_for_a_junction_is_refused() {
        let root = tree(&[("d/x.uasset", b"d"), ("outside/x.uasset", b"x")]);
        let reader = reader(root.path());
        fs::remove_dir_all(root.path().join("d")).unwrap();
        crate::regular_file::test_support::make_junction(root.path(), "d", "outside");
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
