//! Finding the archives under a directory.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::PaksmithError;
use crate::error::DiscoveryFault;
use crate::untrusted::{clamp_fs_path, clamp_path};

/// Directory entries [`discover_archives`] reads before it fails.
const MAX_DISCOVERY_ENTRIES: usize = 262_144;

/// Directory levels below the root [`discover_archives`] descends.
const MAX_DISCOVERY_DEPTH: usize = 32;

/// Bytes of paths [`discover_archives`] queues or keeps over the whole
/// walk, in total, before it fails: every subdirectory it queues, even
/// once read, every path it keeps and every notice's path.
const MAX_DISCOVERY_PATH_BYTES: usize = 64 * 1024 * 1024;

/// The last extension of an archive paksmith reads, ASCII case ignored.
const ARCHIVE_EXTENSION: &[u8] = b"pak";

/// The last extension of an IoStore table of contents, ASCII case ignored.
const IOSTORE_TOC_EXTENSION: &[u8] = b"utoc";

/// Test-only accessor for `MAX_DISCOVERY_ENTRIES`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_discovery_entries() -> usize {
    MAX_DISCOVERY_ENTRIES
}

/// Test-only accessor for `MAX_DISCOVERY_DEPTH`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_discovery_depth() -> usize {
    MAX_DISCOVERY_DEPTH
}

/// Test-only accessor for `MAX_DISCOVERY_PATH_BYTES`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_discovery_path_bytes() -> usize {
    MAX_DISCOVERY_PATH_BYTES
}

/// What [`discover_archives`] found under a directory.
#[derive(Debug)]
#[non_exhaustive]
pub struct DiscoveredArchives {
    /// Each regular file under the root whose last extension is `pak`,
    /// ASCII case ignored, as the root joined with the names on disk. In
    /// no particular order: sort them with [`mount_order`](super::mount_order),
    /// then `dedup`, before opening them.
    pub archives: Vec<PathBuf>,
    /// Each IoStore table of contents under the root (last extension
    /// `utoc`, ASCII case ignored, so `.o.utoc` too), which this version
    /// finds but can't read yet. Sorted by path. Not left out for a fault.
    pub unsupported: Vec<PathBuf>,
    /// A notice for each entry left out, sorted by path.
    pub skipped: Vec<DiscoverNotice>,
}

/// Why [`discover_archives`] left an entry out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscoverReason {
    /// The entry, or the directory, couldn't be read.
    Unreadable,
}

impl DiscoverReason {
    /// The reason's token: `unreadable`. Wire vocabulary: renaming one is
    /// a breaking change.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
        }
    }
}

/// An entry [`discover_archives`] left out, and why.
#[derive(Debug)]
#[non_exhaustive]
pub struct DiscoverNotice {
    path: PathBuf,
    reason: DiscoverReason,
    error: Option<io::Error>,
}

impl DiscoverNotice {
    /// The entry's path, the root joined with the names on disk.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Why the entry was left out.
    #[must_use]
    pub fn reason(&self) -> DiscoverReason {
        self.reason
    }

    /// The I/O error that left the entry out, if one did.
    #[must_use]
    pub fn error(&self) -> Option<&io::Error> {
        self.error.as_ref()
    }
}

/// Find the archives under `root`, a directory, descending its
/// subdirectories. Symbolic links and special files below the root are
/// passed over.
///
/// A subdirectory or entry below the root that can't be read is left out
/// with a [`DiscoverReason::Unreadable`] notice, also logged as a
/// warning, when the I/O error's kind is one
/// [`open_archives`](super::open_archives) leaves an archive out for.
/// Archives already found in a subdirectory whose listing then fails are
/// kept.
///
/// # Errors
///
/// [`PaksmithError::Discovery`], at the first problem met, with
/// [`DiscoveryFault::Unreadable`] when `root` can't be read or a read
/// below it fails with an error of another kind (running out of memory
/// or file handles, say), [`DiscoveryFault::NotADirectory`] when `root`
/// isn't a directory, [`DiscoveryFault::TooManyEntries`] past 262,144
/// directory entries, [`DiscoveryFault::TooDeep`] for a directory more
/// than 32 levels below `root`, and [`DiscoveryFault::TooManyPathBytes`]
/// when every subdirectory it queues, every path it keeps and every
/// notice's path, over the whole walk, pass 64 MiB in total. No cap
/// truncates the result.
pub fn discover_archives(root: &Path) -> crate::Result<DiscoveredArchives> {
    discover_within(
        root,
        Limits {
            entries: MAX_DISCOVERY_ENTRIES,
            depth: MAX_DISCOVERY_DEPTH,
            path_bytes: MAX_DISCOVERY_PATH_BYTES,
        },
    )
}

/// The caps a walk applies.
#[derive(Debug, Clone, Copy)]
struct Limits {
    entries: usize,
    depth: usize,
    path_bytes: usize,
}

/// [`discover_archives`] with `limits` for its caps.
fn discover_within(root: &Path, limits: Limits) -> crate::Result<DiscoveredArchives> {
    let metadata = fs::metadata(root).map_err(|source| root_unreadable(root, source))?;
    if !metadata.is_dir() {
        return Err(discovery(root, DiscoveryFault::NotADirectory));
    }
    let entries = fs::read_dir(root).map_err(|source| root_unreadable(root, source))?;
    let mut walk = Walk::new(root, limits);
    walk.read(root, entries, 0)?;
    while let Some((dir, depth)) = walk.pending.pop() {
        match fs::read_dir(&dir) {
            Ok(entries) => walk.read(&dir, entries, depth)?,
            Err(e) => walk.leave_out(dir, e)?,
        }
    }
    Ok(walk.finish())
}

fn discovery(root: &Path, fault: DiscoveryFault) -> PaksmithError {
    PaksmithError::Discovery {
        root: root.to_path_buf(),
        fault,
    }
}

/// `root` itself couldn't be read.
fn root_unreadable(root: &Path, source: io::Error) -> PaksmithError {
    discovery(root, DiscoveryFault::Unreadable { source })
}

/// A depth-first walk, its directories still to read on a stack rather
/// than the call stack.
struct Walk<'a> {
    root: &'a Path,
    limits: Limits,
    entries: usize,
    /// Bytes of every path queued or kept so far, the root's own aside.
    path_bytes: usize,
    pending: Vec<(PathBuf, usize)>,
    found: DiscoveredArchives,
}

impl<'a> Walk<'a> {
    fn new(root: &'a Path, limits: Limits) -> Self {
        Self {
            root,
            limits,
            entries: 0,
            path_bytes: 0,
            pending: Vec::new(),
            found: DiscoveredArchives {
                archives: Vec::new(),
                unsupported: Vec::new(),
                skipped: Vec::new(),
            },
        }
    }

    /// Read `entries`, those of `dir`, `depth` levels below the root,
    /// charging each against the cap before anything is kept.
    fn read(
        &mut self,
        dir: &Path,
        entries: impl IntoIterator<Item = io::Result<fs::DirEntry>>,
        depth: usize,
    ) -> crate::Result<()> {
        for entry in entries {
            self.entries += 1;
            if self.entries > self.limits.entries {
                let cap = self.limits.entries;
                return Err(discovery(self.root, DiscoveryFault::TooManyEntries { cap }));
            }
            // A failed read ends the directory's stream. The root must be
            // read whole.
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) if depth == 0 => return Err(root_unreadable(self.root, e)),
                Err(e) => return self.leave_out(dir.to_path_buf(), e),
            };
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(e) => {
                    self.leave_out(path, e)?;
                    continue;
                }
            };
            if file_type.is_dir() {
                self.descend(path, depth + 1)?;
            } else if file_type.is_file() {
                self.list(path)?;
            } else {
                tracing::debug!(
                    path = clamp_fs_path(&path),
                    "entry not followed during discovery"
                );
            }
        }
        Ok(())
    }

    fn descend(&mut self, dir: PathBuf, depth: usize) -> crate::Result<()> {
        if depth > self.limits.depth {
            let cap = self.limits.depth;
            return Err(discovery(self.root, DiscoveryFault::TooDeep { cap }));
        }
        self.charge(&dir)?;
        self.pending.push((dir, depth));
        Ok(())
    }

    /// Keep `path`, a regular file, if its name says it is an archive or
    /// an IoStore table of contents.
    fn list(&mut self, path: PathBuf) -> crate::Result<()> {
        let Some(extension) = path.extension() else {
            return Ok(());
        };
        let extension = extension.as_encoded_bytes();
        if extension.eq_ignore_ascii_case(ARCHIVE_EXTENSION) {
            self.charge(&path)?;
            self.found.archives.push(path);
        } else if extension.eq_ignore_ascii_case(IOSTORE_TOC_EXTENSION) {
            self.charge(&path)?;
            self.found.unsupported.push(path);
        }
        Ok(())
    }

    /// Charge `path`, about to be queued or kept, against the path-byte
    /// cap. Nothing is refunded once a path is read.
    fn charge(&mut self, path: &Path) -> crate::Result<()> {
        self.path_bytes = self.path_bytes.saturating_add(path.as_os_str().len());
        if self.path_bytes > self.limits.path_bytes {
            let cap = self.limits.path_bytes;
            return Err(discovery(
                self.root,
                DiscoveryFault::TooManyPathBytes { cap },
            ));
        }
        Ok(())
    }

    /// Leave `path` out as unreadable for `error`, or end the walk, naming
    /// the path, when the error says nothing about it.
    fn leave_out(&mut self, path: PathBuf, error: io::Error) -> crate::Result<()> {
        if !super::io_error_describes_the_path(error.kind()) {
            let message = format!("reading `{}`: {error}", clamp_fs_path(&path));
            let source = io::Error::new(error.kind(), message);
            return Err(discovery(self.root, DiscoveryFault::Unreadable { source }));
        }
        self.skip(path, DiscoverReason::Unreadable, Some(error))
    }

    /// Log a warning that `path` is left out, then record its notice.
    fn skip(
        &mut self,
        path: PathBuf,
        reason: DiscoverReason,
        error: Option<io::Error>,
    ) -> crate::Result<()> {
        self.charge(&path)?;
        tracing::warn!(
            path = clamp_fs_path(&path),
            reason = reason.as_str(),
            error = error
                .as_ref()
                .map(|e| clamp_path(&e.to_string()).into_owned()),
            "entry skipped during discovery"
        );
        self.found.skipped.push(DiscoverNotice {
            path,
            reason,
            error,
        });
        Ok(())
    }

    /// What the walk found, its lists sorted as [`DiscoveredArchives`]
    /// says.
    fn finish(self) -> DiscoveredArchives {
        let mut found = self.found;
        found.unsupported.sort();
        found.skipped.sort_by(|a, b| a.path.cmp(&b.path));
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tempdir holding `paths`: a file each, or a directory for a path
    /// ending `/`.
    fn tree(paths: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for path in paths {
            let at = dir.path().join(path);
            if path.ends_with('/') {
                fs::create_dir_all(at).unwrap();
            } else {
                fs::create_dir_all(at.parent().unwrap()).unwrap();
                fs::write(at, b"").unwrap();
            }
        }
        dir
    }

    fn joined(root: &Path, names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(|name| root.join(name)).collect()
    }

    fn limits(entries: usize, depth: usize) -> Limits {
        Limits {
            entries,
            depth,
            path_bytes: MAX_DISCOVERY_PATH_BYTES,
        }
    }

    fn path_budget(path_bytes: usize) -> Limits {
        Limits {
            path_bytes,
            ..limits(8, 8)
        }
    }

    fn fault(err: PaksmithError) -> DiscoveryFault {
        let PaksmithError::Discovery { fault, .. } = err else {
            panic!("{err}");
        };
        fault
    }

    /// The root and source of a [`DiscoveryFault::Unreadable`] error.
    fn unreadable(err: PaksmithError) -> (PathBuf, io::Error) {
        let PaksmithError::Discovery {
            root,
            fault: DiscoveryFault::Unreadable { source },
        } = err
        else {
            panic!("{err}");
        };
        (root, source)
    }

    #[test]
    fn finds_paks_at_every_depth_by_their_last_extension_ignoring_case() {
        let root = tree(&[
            "a.pak",
            "X.PAK",
            "sub/y.Pak",
            "sub/deeper/z.pak",
            "d.pak/w.pak",
            "x.ucas",
            "x.sig",
            "x.pak.bak",
            ".pak",
            "pak",
            "empty/",
        ]);
        let mut found = discover_archives(root.path()).unwrap();
        found.archives.sort();
        let want = [
            "X.PAK",
            "a.pak",
            "d.pak/w.pak",
            "sub/deeper/z.pak",
            "sub/y.Pak",
        ];
        assert_eq!(found.archives, joined(root.path(), &want));
        assert_eq!(found.unsupported, Vec::<PathBuf>::new());
        assert!(found.skipped.is_empty());
    }

    /// `z.utoc` is met before `a/` is read, so the walk finds them out of
    /// order.
    #[test]
    fn lists_iostore_tables_of_contents_as_unsupported_sorted() {
        let root = tree(&["z.utoc", "a/b.UTOC", "a/c.o.utoc", "a/c.ucas"]);
        let found = discover_archives(root.path()).unwrap();
        let want = ["a/b.UTOC", "a/c.o.utoc", "z.utoc"];
        assert_eq!(found.unsupported, joined(root.path(), &want));
        assert_eq!(found.archives, Vec::<PathBuf>::new());
    }

    #[test]
    fn an_empty_directory_finds_nothing() {
        let root = tree(&[]);
        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, Vec::<PathBuf>::new());
        assert_eq!(found.unsupported, Vec::<PathBuf>::new());
        assert!(found.skipped.is_empty());
    }

    /// Linux only: APFS refuses a name that isn't UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn finds_a_pak_whose_name_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;

        let root = tree(&[]);
        let name = std::ffi::OsStr::from_bytes(b"\xff.pak");
        fs::write(root.path().join(name), b"").unwrap();
        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, [root.path().join(name)]);
    }

    #[test]
    fn a_missing_root_is_unreadable() {
        let root = tree(&[]);
        let missing = root.path().join("missing");
        let (named, source) = unreadable(discover_archives(&missing).unwrap_err());
        assert_eq!(named, missing);
        assert_eq!(source.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_long_root_is_clamped_in_the_message() {
        use crate::untrusted::test_support::{assert_message_clamps_long_path, long_path};

        let err = discover_archives(Path::new(&long_path())).unwrap_err();
        assert_message_clamps_long_path(&err);
    }

    #[test]
    fn a_file_root_is_not_a_directory() {
        let root = tree(&["a.pak"]);
        let fault = fault(discover_archives(&root.path().join("a.pak")).unwrap_err());
        assert!(matches!(fault, DiscoveryFault::NotADirectory), "{fault}");
    }

    /// Every entry counts toward the cap, a directory and a file that
    /// isn't an archive included.
    #[test]
    fn the_entry_cap_is_inclusive_and_counts_every_entry() {
        let at_cap = tree(&["a.pak", "b.txt", "c/"]);
        let found = discover_within(at_cap.path(), limits(3, 1)).unwrap();
        assert_eq!(found.archives, joined(at_cap.path(), &["a.pak"]));

        let past_cap = tree(&["a.pak", "b.txt", "c/d.txt"]);
        let fault = fault(discover_within(past_cap.path(), limits(3, 1)).unwrap_err());
        assert!(
            matches!(fault, DiscoveryFault::TooManyEntries { cap: 3 }),
            "{fault}"
        );
    }

    #[test]
    fn the_depth_cap_counts_levels_below_the_root() {
        let at_cap = tree(&["a/x.pak"]);
        let found = discover_within(at_cap.path(), limits(8, 1)).unwrap();
        assert_eq!(found.archives, joined(at_cap.path(), &["a/x.pak"]));

        let past_cap = tree(&["a/b/x.pak"]);
        let fault = fault(discover_within(past_cap.path(), limits(8, 1)).unwrap_err());
        assert!(
            matches!(fault, DiscoveryFault::TooDeep { cap: 1 }),
            "{fault}"
        );
    }

    /// Every path queued or kept over the walk counts toward the cap, in
    /// total: each subdirectory, still counted once read, each archive and
    /// each table of contents, but not the root.
    #[test]
    fn the_path_byte_cap_is_inclusive_and_cumulative() {
        let root = tree(&["d/a.pak", "b.utoc", "c.txt"]);
        let charged = joined(root.path(), &["d", "d/a.pak", "b.utoc"]);
        let total: usize = charged.iter().map(|path| path.as_os_str().len()).sum();

        let found = discover_within(root.path(), path_budget(total)).unwrap();
        assert_eq!(found.archives, [charged[1].clone()]);

        let fault = fault(discover_within(root.path(), path_budget(total - 1)).unwrap_err());
        assert!(
            matches!(fault, DiscoveryFault::TooManyPathBytes { cap } if cap == total - 1),
            "{fault}"
        );
    }

    /// The contract's hand-off: discovery, then `mount_order` and
    /// `dedup`, gives the order a set mounts in, which isn't the paths'
    /// byte order.
    #[test]
    fn found_archives_sort_into_mount_order() {
        let root = tree(&[
            "pakchunk0.pak",
            "pakchunk0_10_P.pak",
            "pakchunk0_2_P.pak",
            "~mods/Mod_P.pak",
        ]);
        let mut archives = discover_archives(root.path()).unwrap().archives;
        super::super::mount_order(&mut archives);
        archives.dedup();
        let want = [
            "pakchunk0.pak",
            "~mods/Mod_P.pak",
            "pakchunk0_2_P.pak",
            "pakchunk0_10_P.pak",
        ];
        assert_eq!(archives, joined(root.path(), &want));
        let mut by_bytes = archives.clone();
        by_bytes.sort();
        assert_ne!(by_bytes, archives);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_discovery_entries_is_262144() {
        assert_eq!(max_discovery_entries(), 262_144);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_discovery_depth_is_32() {
        assert_eq!(max_discovery_depth(), 32);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_discovery_path_bytes_is_64_mib() {
        assert_eq!(max_discovery_path_bytes(), 64 * 1024 * 1024);
    }

    #[test]
    fn reason_tokens_are_distinct_and_stable() {
        assert_eq!(DiscoverReason::Unreadable.as_str(), "unreadable");
    }

    fn walk(root: &Path) -> Walk<'_> {
        Walk::new(root, limits(8, 8))
    }

    /// An error of a kind that describes the path leaves it out with a
    /// notice, and the walk goes on.
    #[test]
    fn an_error_describing_the_path_leaves_it_out() {
        let mut walk = walk(Path::new("Paks"));
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        walk.leave_out("Paks/locked".into(), error).unwrap();
        let [notice]: [DiscoverNotice; 1] = walk.finish().skipped.try_into().unwrap();
        assert_eq!(notice.path(), Path::new("Paks/locked"));
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
        let kind = notice.error().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::PermissionDenied));
    }

    /// An error that says nothing about the path ends the walk, keeping
    /// its kind and naming the path, clamped.
    #[test]
    fn an_error_of_the_process_ends_the_walk() {
        use crate::untrusted::test_support::{assert_message_clamps_long_path, long_path};

        // EMFILE on unix; an unmapped raw code elsewhere.
        for error in [
            io::Error::from(io::ErrorKind::OutOfMemory),
            io::Error::from_raw_os_error(24),
        ] {
            let kind = error.kind();
            let mut walk = walk(Path::new("Paks"));
            let err = walk.leave_out(long_path().into(), error).unwrap_err();
            assert_message_clamps_long_path(&err);
            let (root, source) = unreadable(err);
            assert_eq!(root, Path::new("Paks"));
            assert_eq!(source.kind(), kind);
            assert!(walk.finish().skipped.is_empty());
        }
    }

    /// A failure partway through the root's own listing ends the walk,
    /// unchanged; one partway through a subdirectory's leaves it out.
    #[test]
    fn a_failed_listing_ends_the_walk_only_at_the_root() {
        let failed = || [Err(io::Error::from(io::ErrorKind::PermissionDenied))];
        let mut walk = walk(Path::new("Paks"));
        let err = walk.read(Path::new("Paks"), failed(), 0).unwrap_err();
        let (root, source) = unreadable(err);
        assert_eq!(root, Path::new("Paks"));
        assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
        assert!(source.get_ref().is_none(), "{source}");

        walk.read(Path::new("Paks/sub"), failed(), 1).unwrap();
        let [notice]: [DiscoverNotice; 1] = walk.finish().skipped.try_into().unwrap();
        assert_eq!(notice.path(), Path::new("Paks/sub"));
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
    }

    /// A notice's path counts toward the path-byte cap.
    #[test]
    fn a_notice_is_charged_against_the_path_bytes() {
        let mut walk = Walk::new(Path::new("Paks"), path_budget("Paks/locked".len()));
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        walk.leave_out("Paks/locked".into(), denied()).unwrap();
        let fault = fault(walk.leave_out("Paks/x".into(), denied()).unwrap_err());
        assert!(
            matches!(fault, DiscoveryFault::TooManyPathBytes { cap: 11 }),
            "{fault}"
        );
        assert_eq!(walk.finish().skipped.len(), 1);
    }

    #[test]
    fn notices_are_sorted_by_path() {
        let mut walk = walk(Path::new("Paks"));
        for path in ["Paks/z", "Paks/a/b"] {
            let error = io::Error::from(io::ErrorKind::NotFound);
            walk.leave_out(path.into(), error).unwrap();
        }
        let skipped = walk.finish().skipped;
        let paths: Vec<&Path> = skipped.iter().map(DiscoverNotice::path).collect();
        assert_eq!(paths, [Path::new("Paks/a/b"), Path::new("Paks/z")]);
    }

    #[test]
    #[tracing_test::traced_test]
    fn a_notice_is_logged_with_its_path_clamped() {
        use crate::untrusted::test_support::{hostile_path, lines_clamped};

        let mut walk = walk(Path::new("Paks"));
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        walk.leave_out(hostile_path("D").into(), error).unwrap();
        assert!(logs_contain("reason=\"unreadable\""));
        logs_assert(lines_clamped("entry skipped during discovery", "D"));
    }

    /// Restores a directory's permissions when dropped.
    #[cfg(unix)]
    struct Unlock(PathBuf);

    #[cfg(unix)]
    impl Drop for Unlock {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;

            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    /// A subdirectory that can't be read is left out with a notice, and
    /// the walk finds the archives elsewhere.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_subdirectory_is_left_out_with_a_notice() {
        use std::os::unix::fs::PermissionsExt;

        let root = tree(&["locked/x.pak", "open/y.pak"]);
        let locked = root.path().join("locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let _unlock = Unlock(locked.clone());
        if fs::read_dir(&locked).is_ok() {
            eprintln!("skipped: permissions don't stop this user (root?)");
            return;
        }
        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, joined(root.path(), &["open/y.pak"]));
        let [notice]: [DiscoverNotice; 1] = found.skipped.try_into().unwrap();
        assert_eq!(notice.path(), locked);
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
        let kind = notice.error().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::PermissionDenied));
    }

    /// A subdirectory whose path is longer than the platform's `PATH_MAX`
    /// (1024 bytes on macOS, 4096 on Linux) can't be listed. It is left
    /// out with a notice, and the walk finds the archives elsewhere.
    #[cfg(unix)]
    #[test]
    fn an_over_long_subdirectory_is_left_out_with_a_notice() {
        use std::process::Command;

        const NAME_BYTES: usize = 200;
        const LEVELS: usize = 24;

        let root = tree(&["x.pak"]);
        let name = "d".repeat(NAME_BYTES);
        let shallow = root.path().join(&name);
        fs::create_dir(&shallow).unwrap();
        // A create on a path past PATH_MAX fails, so a shell makes each
        // deep level by name and steps into it.
        let status = Command::new("sh")
            .arg("-c")
            .arg(r#"for _ in $(seq "$1"); do mkdir "$2" && cd -P "$2" || exit 1; done"#)
            .arg("sh")
            .arg((LEVELS - 1).to_string())
            .arg(&name)
            .current_dir(&shallow)
            .status()
            .unwrap();
        assert!(status.success(), "mkdir: {status}");
        let deep = shallow.join(vec![name.as_str(); LEVELS - 1].join("/"));

        let found = discover_archives(root.path()).unwrap();
        assert_eq!(found.archives, joined(root.path(), &["x.pak"]));
        let [notice]: [DiscoverNotice; 1] = found.skipped.try_into().unwrap();
        assert!(
            deep.starts_with(notice.path()),
            "{}",
            notice.path().display()
        );
        assert_eq!(notice.reason(), DiscoverReason::Unreadable);
        let kind = notice.error().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::InvalidFilename));
        root.close().unwrap();
    }
}
