//! A directory of loose cooked files, read as a container.

use std::cmp::Reverse;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use super::discover::{LooseFile, identity, list_loose};
use super::mounted::root_of;
use super::pak::ReadBudget;
use super::{ContainerFormat, ContainerReader, DiscoverNotice, EntryFlags, EntryMetadata, Mount};
use crate::PaksmithError;
use crate::error::{AllocationContext, IndexParseFault, LooseEntryFault, try_reserve_index};
use crate::seams::PakSeam;

/// The mount point a loose container has unless its options name one:
/// its files sit at the virtual root.
const DEFAULT_MOUNT_POINT: &str = "../../../";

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

/// How [`open_loose`] sets up the container it opens.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LooseOptions {
    mount_point: Option<String>,
    read_budget: bool,
}

impl LooseOptions {
    /// The default options: mount point `../../../`, so the files sit at
    /// the virtual root.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mount the files under `mount_point`, which names a virtual root
    /// as a pak's does: under `../../../Game/`, the file at
    /// `Content/A.uasset` below the root is `Game/Content/A.uasset`.
    #[must_use]
    pub fn with_mount_point(mut self, mount_point: impl Into<String>) -> Self {
        self.mount_point = Some(mount_point.into());
        self
    }

    /// Give the container a read budget, as
    /// [`PakReader::with_read_budget`](super::pak::PakReader::with_read_budget)
    /// gives a pak: an entry's first read is charged its listed size
    /// against the bytes the listed files hold, a file reached by several
    /// paths counted once on unix; its second read is free; any later
    /// read is refused. A first read is refused too when its charge would
    /// take the total charged past those bytes: each path charges its
    /// file, so on unix a pass reading every path once fails before it
    /// ends when a non-empty file has several. A refusal is
    /// [`PaksmithError::LooseEntry`] with [`LooseEntryFault::ReadBudget`],
    /// carrying the bound as a pak's budget reports it. A
    /// read refused before it is admitted, its file gone, replaced,
    /// resized or past 8 GiB when opened, isn't counted; one refused once
    /// admitted, as the file changes mid-read, a whole read is too large
    /// for memory (past `usize` off 64-bit) or its buffer can't be
    /// reserved, or the writer fails, is. Listing entries or their
    /// metadata reads nothing.
    #[must_use]
    pub fn with_read_budget(mut self) -> Self {
        self.read_budget = true;
        self
    }
}

/// A directory [`open_loose`] opened.
#[derive(Debug)]
#[non_exhaustive]
pub struct OpenedLoose {
    /// The container, at the virtual root its mount point names.
    pub mount: Mount,
    /// A notice for each entry left out of the listing, sorted by path.
    /// A regular `.pak`, `.utoc` or `.ucas` file is a container, not an
    /// entry, and has none; [`open_loose`] says which notices a directory
    /// left out keeps.
    pub skipped: Vec<DiscoverNotice>,
}

/// Open `root`, a directory, as a container whose entries are the regular
/// files below it, each at its path below `root` joined with `/`.
///
/// The files are listed once, here: a file created later isn't an entry,
/// and a read of one gone, replaced or resized since fails, as does a
/// read of one listed past 8 GiB or, read whole off 64-bit, past `usize`.
/// A file rewritten in place at its listed size is read as it now is. A
/// `.pak`, `.utoc` or `.ucas` (ASCII case ignored) is passed over
/// without a notice: the engine mounts a `.pak`, or a `.utoc` with its
/// `.ucas` partitions, as a container in its own right. A link, special
/// file, or entry whose name isn't UTF-8, holds `\` or `:`, ends in `.`
/// or a space, or is a device name (see
/// [`is_dos_device_name`](super::is_dos_device_name)) is left out with a
/// notice, a directory unread. Win32 reads each otherwise: on Windows
/// `d.` names a sibling `d`, `C:a` a path relative to drive `C`, `a:b`
/// a stream of `a`, and `NUL` or `con.uasset` can open a device. On
/// every platform the same names are refused, so a tree lists the same
/// everywhere. A directory below the root that can't be listed whole
/// keeps none of its files and gets one notice: its subdirectories left
/// out whole keep their notices, and its other entries' notices go
/// with its files. The root must be listed whole.
///
/// No link the listing finds below `root` is listed, opened or read
/// through, and a read refuses a file whose path below `root` is a link
/// when it is read. Off Windows the listing stats a link's target to
/// name its notice: that stat can reach outside `root`, a network mount
/// included, trigger an automount, block, or end the open as
/// [`PaksmithError::LooseListing`] when it fails in a way that says
/// nothing about the link. On Windows the listing classifies a link by
/// its own type, a junction as a directory link, without touching its
/// target. There a link is a name-surrogate reparse point, a symbolic
/// link or a junction; any other reparse point, such as a cloud-files
/// placeholder or a deduplicated file, is listed and read as the file or
/// directory it presents, through its filter, which can fetch its
/// contents from a provider.
/// `root` itself is the caller's: a link there is followed, it isn't
/// checked again, and a relative `root` resolves against the working
/// directory at each read. Some windows remain. A directory swapped for
/// a link while the listing runs is listed through it. A link swapped
/// in between a read's stats and its open is followed. On Windows,
/// following either link can contact its target, a UNC share included.
/// A FIFO swapped in between the stats and the open blocks the read.
/// The check on the opened handle then refuses all but a regular file
/// at the listed size and, on unix, the listed device and inode, so a
/// file deleted and recreated at its size can reuse both and pass, and
/// off unix a same-size replacement is read. A hard link is listed like
/// any file, so a file elsewhere on the same volume can be read through
/// one. A process that can write to the tree is the caller's own trust
/// domain.
///
/// # Errors
///
/// [`PaksmithError::MountPoint`] when the options' mount point names no
/// virtual root, as [`Mount::at_mount_point`] decides, checked before the
/// listing; [`PaksmithError::LooseListing`] when `root` isn't a readable
/// directory, an entry of `root` itself can't be typed or stat'd or its
/// listing fails partway, a read below it fails in a way that says
/// nothing about the entry, or the tree passes 1,048,576 directory
/// entries, 32 levels or 256 MiB of paths; [`PaksmithError::InvalidIndex`]
/// when the index, or a read budget's counts or its scratch of file
/// identities, can't be reserved.
pub fn open_loose(root: &Path, options: &LooseOptions) -> crate::Result<OpenedLoose> {
    let mount_point = options
        .mount_point
        .as_deref()
        .unwrap_or(DEFAULT_MOUNT_POINT);
    let virtual_root = root_of(root, mount_point)?;
    let tree = list_loose(root)?;
    let budget = if options.read_budget {
        Some(read_budget(&tree.files)?)
    } else {
        None
    };
    let reader = LooseReader {
        root: root.to_path_buf(),
        mount_point: mount_point.to_owned(),
        files: tree.files,
        budget,
    };
    Ok(OpenedLoose {
        mount: Mount::under(root, Arc::new(reader), virtual_root),
        skipped: tree.skipped,
    })
}

/// A loose container: the files listed under its root, sorted by path.
#[derive(Debug)]
struct LooseReader {
    root: PathBuf,
    mount_point: String,
    files: Vec<LooseFile>,
    budget: Option<Mutex<ReadBudget>>,
}

impl LooseReader {
    /// The listed file at `path`, and its slot in the listing.
    fn find(&self, path: &str) -> Option<(usize, &LooseFile)> {
        let at = self.files.binary_search_by(|f| f.path.as_str().cmp(path));
        at.ok().map(|at| (at, &self.files[at]))
    }

    /// The listed file at `path`, open for reading, and its listed size.
    /// No-follow stats of each directory above the file and of the file
    /// come first, then the authoritative check on the opened handle;
    /// [`open_loose`] lists the windows that remain.
    fn open_listed(&self, path: &str) -> crate::Result<(File, u64)> {
        let Some((slot, listed)) = self.find(path) else {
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
        if let Some(budget) = &self.budget {
            let mut budget = budget.lock().unwrap_or_else(PoisonError::into_inner);
            budget
                .admit(slot, path, 0..listed.size)
                .map_err(|err| match err {
                    PaksmithError::InvalidIndex { fault } => {
                        let fault = Box::new(fault);
                        self.fault(path, LooseEntryFault::ReadBudget { fault })
                    }
                    other => other,
                })?;
        }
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

/// A read budget for `files`: their distinct bytes, and
/// [`MAX_READS_PER_ENTRY`](super::pak::MAX_READS_PER_ENTRY) reads of
/// each.
fn read_budget(files: &[LooseFile]) -> crate::Result<Mutex<ReadBudget>> {
    let capacity = distinct_bytes(files)?;
    Ok(Mutex::new(ReadBudget::new(capacity, files.len())?))
}

/// The bytes `files` hold, a file listed at several paths counted once,
/// at the largest size it is listed at: on unix, files of one device and
/// inode are one file. A file past the size cap is left out, since its
/// read is refused before admission. With no identity to share, as off
/// unix, the sizes are summed as listed.
fn distinct_bytes(files: &[LooseFile]) -> crate::Result<u64> {
    let admissible = files.iter().filter(|f| check_loose_size(f.size).is_ok());
    if files.iter().all(|f| f.identity.is_none()) {
        return Ok(admissible.fold(0u64, |sum, f| sum.saturating_add(f.size)));
    }
    let mut keyed = Vec::new();
    let (context, seam) = (AllocationContext::LooseIndex, PakSeam::LooseIndex);
    try_reserve_index(&mut keyed, files.len(), context, seam)?;
    keyed.extend(admissible.map(|f| (f.identity, f.size)));
    keyed.sort_unstable_by_key(|&(id, size)| (id, Reverse(size)));
    keyed.dedup_by(|later, first| later.0.is_some() && later.0 == first.0);
    Ok(keyed.iter().fold(0u64, |sum, f| sum.saturating_add(f.1)))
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

/// The entry `file` is: its listed size both stored and read, no flags.
fn metadata(file: &LooseFile) -> EntryMetadata {
    EntryMetadata::new(file.path.clone(), file.size, file.size, EntryFlags::NONE)
}

impl ContainerReader for LooseReader {
    fn entries(&self) -> Box<dyn Iterator<Item = EntryMetadata> + Send + '_> {
        Box::new(self.files.iter().map(metadata))
    }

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

    fn format(&self) -> ContainerFormat {
        ContainerFormat::Loose
    }

    fn mount_point(&self) -> &str {
        &self.mount_point
    }

    fn entry_metadata(&self, path: &str) -> crate::Result<Option<EntryMetadata>> {
        Ok(self.find(path).map(|(_, file)| metadata(file)))
    }
}

/// Loose trees on disk for tests here and elsewhere in the crate.
#[cfg(test)]
pub(crate) mod test_support {
    use std::fs;
    use std::path::Path;

    use super::{LooseOptions, open_loose};
    use crate::container::Mount;

    /// A tempdir holding each `(path, bytes)` file.
    pub(crate) fn tree(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (path, bytes) in files {
            let at = dir.path().join(path);
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            fs::write(at, bytes).unwrap();
        }
        dir
    }

    /// A loose tree at `../../../Game/` over `root`.
    pub(crate) fn mount_game_loose(root: &Path) -> Mount {
        let options = LooseOptions::new().with_mount_point("../../../Game/");
        open_loose(root, &options).unwrap().mount
    }

    /// A loose tree at `Game/` holding `files`, and its directory.
    #[cfg(feature = "__test_utils")]
    pub(crate) fn game_loose_tree(files: &[(&str, &[u8])]) -> (tempfile::TempDir, Mount) {
        let dir = tree(files);
        let mount = mount_game_loose(dir.path());
        (dir, mount)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::MountedSet;
    use super::super::mounted::test_support::{files, game_mount};
    use super::super::pak::MAX_READS_PER_ENTRY;
    use super::test_support::{mount_game_loose, tree};
    use super::*;
    use crate::error::WireField;

    fn opened(root: &Path) -> OpenedLoose {
        open_loose(root, &LooseOptions::new()).unwrap()
    }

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

    /// A reader over `files` under `root`, with no listing behind it.
    fn bare(root: &Path, files: Vec<LooseFile>) -> LooseReader {
        LooseReader {
            root: root.to_path_buf(),
            mount_point: DEFAULT_MOUNT_POINT.to_owned(),
            files,
            budget: None,
        }
    }

    fn reader(root: &Path) -> Arc<dyn ContainerReader> {
        Arc::clone(opened(root).mount.reader())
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
            (F::ReadBudget { fault: x }, F::ReadBudget { fault: y }) => x == y,
            _ => false,
        }
    }

    /// The fault a read of `path` failed with, through both read paths,
    /// which must agree.
    fn read_fault(reader: &dyn ContainerReader, path: &str) -> LooseEntryFault {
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
    fn a_loose_directory_opens_with_its_files_indexed() {
        let root = tree(&[("b/x.uasset", b"xyz"), ("a.uasset", b"a"), ("c.pak", b"")]);
        let opened = opened(root.path());
        assert!(opened.skipped.is_empty());
        assert_eq!(opened.mount.virtual_root(), "");
        let reader = opened.mount.reader();
        assert_eq!(reader.format(), ContainerFormat::Loose);
        assert_eq!(reader.mount_point(), "../../../");
        let sizes: Vec<(String, u64)> = reader
            .entries()
            .map(|e| (e.path().to_owned(), e.uncompressed_size()))
            .collect();
        let want = [("a.uasset".to_owned(), 1), ("b/x.uasset".to_owned(), 3)];
        assert_eq!(sizes, want);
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
            let meta = reader.entry_metadata(path).unwrap().unwrap();
            assert_eq!((meta.path(), meta.compressed_size()), (path, 5));
        }
    }

    /// A path the listing doesn't hold is not found, whatever is on disk
    /// now, and has no metadata.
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
            assert!(reader.entry_metadata(path).unwrap().is_none());
        }
    }

    #[test]
    fn a_mount_point_option_names_the_virtual_root() {
        let root = tree(&[("a.uasset", b"")]);
        let options = LooseOptions::new().with_mount_point("../../../Game/");
        let opened = open_loose(root.path(), &options).unwrap();
        assert_eq!(opened.mount.virtual_root(), "Game/");
        assert_eq!(opened.mount.reader().mount_point(), "../../../Game/");
    }

    /// A bad mount point is refused before the directory is listed, so a
    /// missing root reports the mount point.
    #[test]
    fn a_bad_mount_point_is_refused_before_listing() {
        let missing = tree(&[]).path().join("missing");
        let options = LooseOptions::new().with_mount_point("Game/");
        let err = open_loose(&missing, &options).unwrap_err();
        let PaksmithError::MountPoint {
            archive,
            mount_point,
            ..
        } = err
        else {
            panic!("{err}");
        };
        assert_eq!((archive, mount_point.as_str()), (missing, "Game/"));
    }

    #[test]
    fn a_missing_root_fails_the_listing() {
        let missing = tree(&[]).path().join("missing");
        let err = open_loose(&missing, &LooseOptions::new()).unwrap_err();
        assert!(matches!(err, PaksmithError::LooseListing { .. }), "{err}");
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
            let fault = read_fault(&*reader, path);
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

    /// A loose read running out of memory ends a package read, as a
    /// pak's does, rather than degrading the export reading it.
    #[test]
    fn a_stream_out_of_memory_ends_a_package_read() {
        let oom = io::Error::from(io::ErrorKind::OutOfMemory);
        let (read, _) = stream_scripted(vec![Err(oom)], 3);
        let err = read.unwrap_err();
        assert!(crate::asset::ends_package_read(&err), "{err}");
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
            let fault = read_fault(&*reader, path);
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
        let fault = read_fault(&*reader, "a.uasset");
        assert!(matches!(fault, LooseEntryFault::Replaced), "{fault}");
    }

    /// A listed file at the root or below a directory opens at its
    /// listed size, the handle reading its bytes.
    #[test]
    fn a_listed_file_opens_at_its_listed_size() {
        let root = tree(&[("a.uasset", b"abc"), ("d/e/b.uexp", b"hello")]);
        let reader = bare(root.path(), list_loose(root.path()).unwrap().files);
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
        let reader = bare(root.path(), list_loose(root.path()).unwrap().files);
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

    #[cfg(unix)]
    #[test]
    fn a_loose_open_returns_its_notices() {
        let root = tree(&[("a.uasset", b"")]);
        let link = root.path().join("l.uasset");
        std::os::unix::fs::symlink("a.uasset", &link).unwrap();
        let opened = opened(root.path());
        let [notice]: [DiscoverNotice; 1] = opened.skipped.try_into().unwrap();
        assert_eq!(notice.path(), link);
        assert_eq!(
            notice.reason(),
            crate::container::DiscoverReason::SymlinkedFile
        );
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
        let fault = read_fault(&*reader, "a.uasset");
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
        let fault = read_fault(&*reader, "a.uasset");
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
        let fault = read_fault(&*reader, "d/x.uasset");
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
        let fault = read_fault(&*reader, "d/x.uasset");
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
            let fault = read_fault(&*reader, "d/e/x.uasset");
            assert!(
                matches!(fault, LooseEntryFault::Replaced),
                "{moved}: {fault}"
            );
        }
    }

    fn budgeted(root: &Path) -> Arc<dyn ContainerReader> {
        let options = LooseOptions::new().with_read_budget();
        Arc::clone(open_loose(root, &options).unwrap().mount.reader())
    }

    /// The field of the bound a whole read of `path` was refused at.
    fn refused_at(reader: &dyn ContainerReader, path: &str) -> WireField {
        let fault = loose_fault(reader.read_entry(path).unwrap_err());
        let LooseEntryFault::ReadBudget { fault } = fault else {
            panic!("{fault}");
        };
        let IndexParseFault::BoundsExceeded { field, .. } = *fault else {
            panic!("{fault}");
        };
        field
    }

    /// A budget admits the shared cap's reads of an entry, by either
    /// path, and refuses one more; without one, reads are unbounded.
    #[test]
    fn a_budget_admits_the_capped_reads_of_an_entry() {
        const _: () = assert!(
            MAX_READS_PER_ENTRY >= 2,
            "the test reads once by each path before the loop"
        );
        let cap = MAX_READS_PER_ENTRY;
        let by_each_path = 2;
        let root = tree(&[("a.uasset", b"abc")]);
        let capped = budgeted(root.path());
        assert_eq!(capped.read_entry("a.uasset").unwrap(), b"abc");
        assert_eq!(
            capped.read_entry_to("a.uasset", &mut io::sink()).unwrap(),
            3
        );
        for _ in by_each_path..cap {
            assert_eq!(capped.read_entry("a.uasset").unwrap(), b"abc");
        }
        let refused = capped.read_entry("a.uasset").unwrap_err().to_string();
        let under = crate::untrusted::clamp_fs_path(root.path());
        let over = u16::from(cap) + 1;
        let want = format!(
            "loose file `a.uasset` under `{under}`: refused by the read budget: \
             entry `a.uasset` entry_reads {over} exceeds maximum {cap} items"
        );
        assert_eq!(refused, want);
        let unbudgeted = reader(root.path());
        for _ in 0..=cap {
            assert_eq!(unbudgeted.read_entry("a.uasset").unwrap(), b"abc");
        }
    }

    /// A read refused before it is admitted, its file resized when
    /// opened, isn't counted.
    #[test]
    fn a_refused_read_is_not_counted() {
        let root = tree(&[("a.uasset", b"ab")]);
        let reader = budgeted(root.path());
        let a = root.path().join("a.uasset");
        fs::write(&a, b"abc").unwrap();
        assert!(reader.read_entry("a.uasset").is_err());
        fs::write(&a, b"ab").unwrap();
        for _ in 0..MAX_READS_PER_ENTRY {
            assert_eq!(reader.read_entry("a.uasset").unwrap(), b"ab");
        }
    }

    /// A read refused once admitted, the file growing while it is read,
    /// is counted: the budget is charged before the bytes are read.
    #[test]
    fn a_read_refused_mid_stream_is_counted() {
        let root = tree(&[("a.uasset", b"ab")]);
        let mut reader = bare(root.path(), list_loose(root.path()).unwrap().files);
        reader.budget = Some(Mutex::new(ReadBudget::new(2, 1).unwrap()));
        for _ in 0..MAX_READS_PER_ENTRY {
            let (_, size) = reader.open_listed("a.uasset").unwrap();
            let grown: &[u8] = b"abc";
            let err = reader
                .stream("a.uasset", grown, size, &mut io::sink())
                .unwrap_err();
            assert!(matches!(err, PaksmithError::LooseEntry { .. }), "{err}");
        }
        assert_eq!(refused_at(&reader, "a.uasset"), WireField::EntryReads);
    }

    /// Unix only: a file reached by two paths counts once toward the
    /// budget's bytes, so reading it by both passes them.
    #[cfg(unix)]
    #[test]
    fn a_hard_linked_file_is_budgeted_once() {
        let root = tree(&[("a.uasset", b"abc"), ("c.uasset", b"c")]);
        let at = |name: &str| root.path().join(name);
        fs::hard_link(at("a.uasset"), at("b.uasset")).unwrap();
        let reader = budgeted(root.path());
        assert_eq!(reader.read_entry("a.uasset").unwrap(), b"abc");
        assert_eq!(reader.read_entry("c.uasset").unwrap(), b"c");
        let field = refused_at(&*reader, "b.uasset");
        assert_eq!(field, WireField::PayloadExtentTotal);
    }

    /// Unix only: a file past the cap, whose read is refused before
    /// admission, adds no bytes, so it can't pad the budget past a
    /// hard-linked file's second path.
    #[cfg(unix)]
    #[test]
    fn a_file_past_the_cap_adds_no_budget_bytes() {
        let root = tree(&[("a.uasset", b"abc")]);
        let at = |name: &str| root.path().join(name);
        fs::hard_link(at("a.uasset"), at("b.uasset")).unwrap();
        let mut files = list_loose(root.path()).unwrap().files;
        files.push(listed("huge.ubulk", MAX_LOOSE_ENTRY_BYTES + 1, None));
        let mut reader = bare(root.path(), files);
        reader.budget = Some(read_budget(&reader.files).unwrap());
        assert_eq!(reader.read_entry("a.uasset").unwrap(), b"abc");
        assert_eq!(
            refused_at(&reader, "b.uasset"),
            WireField::PayloadExtentTotal
        );
    }

    #[test]
    fn distinct_bytes_count_each_admissible_identity_once() {
        let files = [
            listed("", 2, None),
            listed("", 3, None),
            listed("", 4, Some((1, 7))),
            listed("", 5, Some((1, 8))),
            listed("", 4, Some((1, 7))),
            listed("", 9, Some((2, 7))),
        ];
        assert_eq!(distinct_bytes(&files).unwrap(), 23);
        let at_cap = listed("", MAX_LOOSE_ENTRY_BYTES, None);
        assert_eq!(
            distinct_bytes(&[at_cap, listed("", MAX_LOOSE_ENTRY_BYTES + 1, None)]).unwrap(),
            MAX_LOOSE_ENTRY_BYTES
        );
    }

    /// Paths to one file listed at different sizes, as when it grew
    /// while the tree was listed, count the largest size a read could
    /// be admitted at, so no admissible read of it is refused for want
    /// of bytes.
    #[test]
    fn distinct_bytes_count_an_identity_at_its_largest_admissible_size() {
        let over = MAX_LOOSE_ENTRY_BYTES + 1;
        let files = [
            listed("", 4, Some((1, 7))),
            listed("", 9, Some((1, 7))),
            listed("", 6, Some((2, 7))),
            listed("", 3, Some((2, 7))),
            listed("", 5, Some((3, 7))),
            listed("", over, Some((3, 7))),
        ];
        assert_eq!(distinct_bytes(&files).unwrap(), 9 + 6 + 5);
    }

    /// Files with no identity are summed as listed, with no scratch to
    /// reserve; any identity takes the scratch, reserved fallibly.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn distinct_bytes_reserve_scratch_only_for_identities() {
        use crate::seams::{PakSeam, SeamSite};

        let over = MAX_LOOSE_ENTRY_BYTES + 1;
        let sum = |files: &[LooseFile]| {
            let _guard = crate::testing::oom::arm_at(SeamSite::Pak(PakSeam::LooseIndex), 0);
            distinct_bytes(files)
        };
        let anonymous = [
            listed("", 2, None),
            listed("", over, None),
            listed("", 3, None),
        ];
        assert_eq!(sum(&anonymous).unwrap(), 5);
        let known = [listed("", 2, None), listed("", 3, Some((1, 7)))];
        let refused = matches!(
            sum(&known),
            Err(PaksmithError::InvalidIndex {
                fault: IndexParseFault::AllocationFailed { .. }
            })
        );
        assert!(refused);
    }

    /// The budget's counts and its scratch of identities are reserved
    /// fallibly, and only when a budget is asked for.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn loose_budget_reservation_failure_is_allocation_fault() {
        use crate::seams::{PakSeam, SeamSite};

        let root = tree(&[("a.uasset", b""), ("b.uasset", b"")]);
        let open = |seam, skip, budget: bool| {
            let _guard = crate::testing::oom::arm_at(SeamSite::Pak(seam), skip);
            let options = LooseOptions::new();
            let options = if budget {
                options.with_read_budget()
            } else {
                options
            };
            match open_loose(root.path(), &options) {
                Ok(_) => None,
                Err(PaksmithError::InvalidIndex {
                    fault:
                        IndexParseFault::AllocationFailed {
                            context, requested, ..
                        },
                }) => Some((context, requested)),
                Err(err) => panic!("{err}"),
            }
        };
        let counts = Some((AllocationContext::EntryReadCounts, 2));
        assert_eq!(open(PakSeam::EntryReadCounts, 0, true), counts);
        assert_eq!(open(PakSeam::EntryReadCounts, 0, false), None);
        #[cfg(unix)]
        let scratch = Some((AllocationContext::LooseIndex, 2));
        #[cfg(not(unix))]
        let scratch = None;
        assert_eq!(open(PakSeam::LooseIndex, 2, true), scratch);
        assert_eq!(open(PakSeam::LooseIndex, 2, false), None);
    }

    /// A loose tree mounted below a pak: the pak serves a path both list,
    /// and the loose tree serves the rest.
    #[test]
    fn a_pak_mounted_above_a_loose_tree_overrides_it() {
        let root = tree(&[("Content/A.uasset", b"loose"), ("Content/B.uasset", b"b")]);
        let (pak, _) = game_mount("x.pak", files(&[("Content/A.uasset", b"pak")]));
        let set = MountedSet::new(vec![mount_game_loose(root.path()), pak]);
        let read = |path| {
            let served = set.read(path).unwrap().unwrap();
            (served.mount().source().to_owned(), served.into_bytes())
        };
        let pak_a = (PathBuf::from("x.pak"), b"pak".to_vec());
        assert_eq!(read("Game/Content/A.uasset"), pak_a);
        let loose_b = (root.path().to_path_buf(), b"b".to_vec());
        assert_eq!(read("Game/Content/B.uasset"), loose_b);
        assert!(set.read("Game/Content/C.uasset").unwrap().is_none());
        let won = set.winning_paths(|_| true).unwrap();
        let want = [["Game/Content/B.uasset"], ["Game/Content/A.uasset"]];
        assert_eq!(won, want);
    }

    /// A loose file gone since the listing fails a read through the set,
    /// rather than reading as absent or falling through to a lower mount.
    #[test]
    fn a_loose_file_gone_fails_the_set_read() {
        let root = tree(&[("Content/A.uasset", b"loose")]);
        let (pak, pak_reader) = game_mount("x.pak", files(&[("Content/A.uasset", b"pak")]));
        let set = MountedSet::new(vec![pak, mount_game_loose(root.path())]);
        fs::remove_file(root.path().join("Content/A.uasset")).unwrap();
        let fault = loose_fault(set.read("Game/Content/A.uasset").unwrap_err());
        assert!(matches!(fault, LooseEntryFault::Vanished { .. }), "{fault}");
        pak_reader.assert_untouched();
    }
}
