//! Several archives read as one, a later one overriding an earlier one.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{ContainerReader, EntryIntegrity, EntryMetadata};
use crate::PaksmithError;
use crate::error::{AllocationContext, MountPointFault, check_index_reserve, try_reserve_index};
use crate::seams::PakSeam;
use crate::untrusted::clamp_path;

/// Bytes a mount point may hold for [`Mount::at_mount_point`] to apply it.
const MAX_MOUNT_POINT_BYTES: usize = 256;

/// The `..` segments a mount point starts with, climbing from the
/// engine's binaries directory to the root the rest of it names.
const ENGINE_DEPTH: usize = 3;

/// Test-only accessor for `MAX_MOUNT_POINT_BYTES`.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_mount_point_bytes() -> usize {
    MAX_MOUNT_POINT_BYTES
}

/// The virtual root `mount_point`, that of the archive or loose root at
/// `archive`, names.
///
/// # Errors
///
/// [`PaksmithError::MountPoint`], naming `archive`, with the
/// [`MountPointFault`] for the rule `mount_point` breaks.
pub(super) fn root_of(archive: &Path, mount_point: &str) -> crate::Result<Box<str>> {
    virtual_root_of(mount_point).map_err(|fault| PaksmithError::MountPoint {
        archive: archive.to_path_buf(),
        mount_point: clamp_path(mount_point).into_owned(),
        fault,
    })
}

/// The virtual root `mount` names: empty, or segments each followed by
/// `/`. Empty segments are skipped.
fn virtual_root_of(mount: &str) -> Result<Box<str>, MountPointFault> {
    if mount.len() > MAX_MOUNT_POINT_BYTES {
        let (len, max) = (mount.len(), MAX_MOUNT_POINT_BYTES);
        return Err(MountPointFault::TooLong { len, max });
    }
    let mut segments = mount.split('/').filter(|s| !s.is_empty());
    for _ in 0..ENGINE_DEPTH {
        if segments.next() != Some("..") {
            return Err(MountPointFault::NotEngineRelative);
        }
    }
    let mut root = String::new();
    for segment in segments {
        if segment == ".." {
            return Err(MountPointFault::EscapesRoot);
        }
        if segment == "." || segment.contains(['\\', ':']) || segment.chars().any(char::is_control)
        {
            return Err(MountPointFault::InvalidSegment);
        }
        if segment.ends_with(['.', ' ']) {
            return Err(MountPointFault::UnportableSegment);
        }
        root.push_str(segment);
        root.push('/');
    }
    Ok(root.into_boxed_str())
}

/// One archive in a [`MountedSet`]: a reader the caller opened, the file
/// it came from, and the virtual root its paths sit under.
#[derive(Clone)]
pub struct Mount {
    source: PathBuf,
    reader: Arc<dyn ContainerReader>,
    root: Box<str>,
}

impl Mount {
    /// Pairs `reader` with `source` at an empty virtual root, its mount
    /// point unapplied. Opens nothing: the key and the read budget are the
    /// caller's, set when it opened `reader`.
    #[must_use]
    pub fn new(source: impl Into<PathBuf>, reader: Arc<dyn ContainerReader>) -> Self {
        Self {
            source: source.into(),
            reader,
            root: Box::default(),
        }
    }

    /// Pairs `reader` with `source` under the virtual root its
    /// [`ContainerReader::mount_point`] names: the mount point without its
    /// leading `../../../`, empty or ending in `/`. Opens nothing.
    ///
    /// # Errors
    ///
    /// [`PaksmithError::MountPoint`] when the mount point is over 256
    /// bytes, does not start with three `..` segments, or has a further
    /// `..`, a `.`, a segment holding `\`, `:` or a control character, or a
    /// segment ending in `.` or a space.
    pub fn at_mount_point(
        source: impl Into<PathBuf>,
        reader: Arc<dyn ContainerReader>,
    ) -> crate::Result<Self> {
        let source = source.into();
        let root = root_of(&source, reader.mount_point())?;
        Ok(Self::under(source, reader, root))
    }

    /// Pairs `reader` with `source` at `root`, a virtual root
    /// [`root_of`] gave.
    pub(super) fn under(
        source: impl Into<PathBuf>,
        reader: Arc<dyn ContainerReader>,
        root: Box<str>,
    ) -> Self {
        Self {
            source: source.into(),
            reader,
            root,
        }
    }

    /// The virtual root the mount point names: empty, or ending in `/`.
    #[must_use]
    pub fn virtual_root(&self) -> &str {
        &self.root
    }

    /// `path` without [`Self::virtual_root`]: the name this mount's reader
    /// takes, or `None` when `path` is not under the root.
    #[must_use]
    pub fn member_path<'p>(&self, path: &'p str) -> Option<&'p str> {
        path.strip_prefix(&*self.root)
    }

    /// The bytes at `virtual_path`, read by this mount's reader at
    /// [`Self::member_path`].
    ///
    /// # Errors
    ///
    /// [`PaksmithError::EntryNotFound`] naming `virtual_path` when it is
    /// not under [`Self::virtual_root`]; otherwise the reader's error.
    pub fn read_entry(&self, virtual_path: &str) -> crate::Result<Vec<u8>> {
        let Some(member) = self.member_path(virtual_path) else {
            let path = virtual_path.to_owned();
            return Err(PaksmithError::EntryNotFound { path });
        };
        self.reader.read_entry(member)
    }

    /// The file this mount was opened from.
    #[must_use]
    pub fn source(&self) -> &Path {
        &self.source
    }

    /// This mount's reader.
    #[must_use]
    pub fn reader(&self) -> &Arc<dyn ContainerReader> {
        &self.reader
    }
}

impl fmt::Debug for Mount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mount")
            .field("source", &self.source)
            .field("format", &self.reader.format())
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

/// A path's entry in the mount that serves it, from
/// [`MountedSet::resolve`].
#[derive(Debug)]
pub struct Resolved<'a> {
    mount: &'a Mount,
    meta: EntryMetadata,
}

impl<'a> Resolved<'a> {
    /// The mount that serves the path.
    #[must_use]
    pub fn mount(&self) -> &'a Mount {
        self.mount
    }

    /// The entry, as the serving mount's reader lists it. Its path is the
    /// member path: hand it, not the set's path, to that mount's reader.
    #[must_use]
    pub fn meta(&self) -> &EntryMetadata {
        &self.meta
    }

    /// The entry's stored-hash state, classified by the serving mount's
    /// own reader.
    #[must_use]
    pub fn integrity(&self) -> EntryIntegrity {
        self.mount.reader.entry_integrity(&self.meta)
    }
}

/// A path's bytes and the mount that served them, from
/// [`MountedSet::read`].
#[derive(Debug)]
pub struct Served<'a> {
    mount: &'a Mount,
    bytes: Vec<u8>,
}

impl<'a> Served<'a> {
    /// The mount whose reader returned the bytes.
    #[must_use]
    pub fn mount(&self) -> &'a Mount {
        self.mount
    }

    /// The bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The bytes, consuming the read.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Archives in the caller's priority order, a later mount overriding an
/// earlier one on a path both hold.
///
/// Mounts are never re-sorted or deduplicated; sort archive paths with
/// [`super::mount_order`] for UE's conventional order. Paths compare as each
/// mount's [`Mount::virtual_root`] followed by the member's raw
/// [`EntryMetadata::path`], exactly and case-sensitively; a
/// [`Mount::new`] mount's root is empty.
#[derive(Clone, Debug)]
pub struct MountedSet {
    mounts: Vec<Mount>,
}

impl MountedSet {
    /// A set of `mounts`, index 0 the lowest priority. Builds no index.
    #[must_use]
    pub fn new(mounts: Vec<Mount>) -> Self {
        Self { mounts }
    }

    /// The mounts in priority order, index 0 the lowest.
    #[must_use]
    pub fn mounts(&self) -> &[Mount] {
        &self.mounts
    }

    /// For each mount, index-aligned with [`Self::mounts`], the paths
    /// `keep` accepts that no later mount also serves, in that reader's
    /// `entries()` order. Each path is the mount's [`Mount::virtual_root`]
    /// followed by the reader's raw path: pass it through
    /// [`Mount::member_path`] before handing it to that mount's reader.
    ///
    /// A path `keep` rejects shadows nothing, and a path one member lists
    /// twice is kept twice. `keep` is asked only about paths no later
    /// mount serves, from the last mount down and in each reader's
    /// `entries()` order.
    ///
    /// # Errors
    ///
    /// [`crate::PaksmithError::InvalidIndex`] carrying
    /// [`crate::error::IndexParseFault::AllocationFailed`] when a list, a
    /// path's root, or the set of served paths cannot be reserved.
    pub fn winning_paths(
        &self,
        mut keep: impl FnMut(&str) -> bool,
    ) -> crate::Result<Vec<Vec<String>>> {
        const CONTEXT: AllocationContext = AllocationContext::MountedSetWinners;
        const SEAM: PakSeam = PakSeam::MountedSetWinners;
        const ROOT_CONTEXT: AllocationContext = AllocationContext::MountedSetPathBytes;
        const ROOT_SEAM: PakSeam = PakSeam::MountedSetPathBytes;
        let mut won = Vec::new();
        try_reserve_index(&mut won, self.mounts.len(), CONTEXT, SEAM)?;
        won.resize_with(self.mounts.len(), Vec::new);
        let mut served: HashSet<&str> = HashSet::new();
        let walk = self.mounts.iter().zip(won.iter_mut()).enumerate().rev();
        for (idx, (mount, list)) in walk {
            let root_len = mount.root.len();
            for entry in mount.reader.entries() {
                let mut path = entry.into_path();
                let reserve = path.try_reserve(root_len);
                check_index_reserve(reserve, root_len, ROOT_CONTEXT, ROOT_SEAM)?;
                path.insert_str(0, &mount.root);
                if !served.contains(path.as_str()) && keep(&path) {
                    check_index_reserve(list.try_reserve(1), 1, CONTEXT, SEAM)?;
                    list.push(path);
                }
            }
            // A mount's paths join `served` only after its own walk, so a
            // path it lists twice is kept twice. Nothing reads `served`
            // after mount 0.
            if idx > 0 {
                check_index_reserve(served.try_reserve(list.len()), list.len(), CONTEXT, SEAM)?;
                served.extend(list.iter().map(String::as_str));
            }
        }
        Ok(won)
    }

    /// The entry at `path` in the last mount that lists it, or `Ok(None)`
    /// when none does. Agrees with [`Self::winning_paths`] given a `keep`
    /// that accepts every path.
    ///
    /// From the last mount down, probes each reader's
    /// [`ContainerReader::entry_metadata`] with [`Mount::member_path`] of
    /// `path`, skipping a mount whose virtual root `path` is not under.
    /// Reads no payload.
    ///
    /// # Errors
    ///
    /// The first lookup error met, from a mount above any that lists
    /// `path`; a lower mount is never consulted after one. A skipped mount
    /// is never probed, so its reader's errors never surface here.
    pub fn resolve(&self, path: &str) -> crate::Result<Option<Resolved<'_>>> {
        for mount in self.mounts.iter().rev() {
            let Some(member) = mount.member_path(path) else {
                continue;
            };
            if let Some(meta) = mount.reader.entry_metadata(member)? {
                return Ok(Some(Resolved { mount, meta }));
            }
        }
        Ok(None)
    }

    /// The bytes of `path` from the mount [`Self::resolve`] picks, or
    /// `Ok(None)` when no mount lists it. `path` is a virtual path; the
    /// winner's reader is handed its member path and charges its own read
    /// budget, if it has one.
    ///
    /// # Errors
    ///
    /// - [`Self::resolve`]'s lookup error.
    /// - The winner's read error, unchanged,
    ///   [`PaksmithError::EntryNotFound`] included: a mount that lists
    ///   `path` but cannot find it fails the read rather than reading as
    ///   absent.
    pub fn read(&self, path: &str) -> crate::Result<Option<Served<'_>>> {
        let Some(resolved) = self.resolve(path)? else {
            return Ok(None);
        };
        let mount = resolved.mount;
        let bytes = mount.reader.read_entry(resolved.meta.path())?;
        Ok(Some(Served { mount, bytes }))
    }
}

/// Test doubles for code that reads through a [`MountedSet`].
#[cfg(test)]
pub(crate) mod test_support {
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::super::{ContainerFormat, ContainerReader, EntryFlags, EntryMetadata};
    use super::Mount;
    use crate::PaksmithError;

    /// A reader serving `files` under `mount`. A read of `read_fails` errors
    /// with `Io`; `lost` is listed but reads as `EntryNotFound`. Counts
    /// its lookups and records the paths it is asked to read.
    #[derive(Default)]
    pub(crate) struct BytesReader {
        pub(crate) mount: &'static str,
        pub(crate) files: Vec<(&'static str, Vec<u8>)>,
        pub(crate) read_fails: Option<&'static str>,
        pub(crate) lost: Option<&'static str>,
        pub(crate) lookups: AtomicUsize,
        pub(crate) reads: Mutex<Vec<String>>,
    }

    /// The error a reader returns for a `path` it does not hold.
    pub(crate) fn not_found(path: &str) -> PaksmithError {
        let path = path.to_owned();
        PaksmithError::EntryNotFound { path }
    }

    impl BytesReader {
        /// The paths read so far, in order.
        pub(crate) fn read_paths(&self) -> Vec<String> {
            self.reads.lock().unwrap().clone()
        }

        /// The lookups made so far.
        pub(crate) fn lookup_count(&self) -> usize {
            self.lookups.load(Ordering::SeqCst)
        }

        /// Asserts nothing was looked up or read.
        pub(crate) fn assert_untouched(&self) {
            assert_eq!(self.lookup_count(), 0);
            assert_eq!(self.read_paths(), Vec::<String>::new());
        }
    }

    /// A mount at `../../../Game/` named `source` over `reader`, and a
    /// handle to the reader.
    pub(crate) fn game_mount(source: &str, reader: BytesReader) -> (Mount, Arc<BytesReader>) {
        let mount = "../../../Game/";
        let reader = Arc::new(BytesReader { mount, ..reader });
        let erased = Arc::clone(&reader) as _;
        (Mount::at_mount_point(source, erased).unwrap(), reader)
    }

    /// A [`BytesReader`] serving `files`.
    pub(crate) fn files(files: &[(&'static str, &[u8])]) -> BytesReader {
        let files = files.iter().map(|(p, b)| (*p, b.to_vec())).collect();
        BytesReader {
            files,
            ..BytesReader::default()
        }
    }

    impl ContainerReader for BytesReader {
        fn entries(&self) -> Box<dyn Iterator<Item = EntryMetadata> + Send + '_> {
            let sized = self.files.iter().map(|(p, b)| (*p, b.len() as u64));
            let listed = sized.chain(self.lost.map(|p| (p, 0)));
            Box::new(listed.map(|(p, n)| EntryMetadata::new(p.to_owned(), n, n, EntryFlags::NONE)))
        }
        fn entry_metadata(&self, path: &str) -> crate::Result<Option<EntryMetadata>> {
            let _ = self.lookups.fetch_add(1, Ordering::SeqCst);
            Ok(self.entries().find(|m| m.path() == path))
        }
        fn read_entry_to(&self, path: &str, out: &mut dyn Write) -> crate::Result<u64> {
            let bytes = self.read_entry(path)?;
            out.write_all(&bytes)?;
            Ok(bytes.len() as u64)
        }
        fn read_entry(&self, path: &str) -> crate::Result<Vec<u8>> {
            self.reads.lock().unwrap().push(path.to_owned());
            if self.read_fails == Some(path) {
                return Err(std::io::Error::other(path.to_owned()).into());
            }
            let found = self.files.iter().find(|(p, _)| *p == path);
            found.map(|(_, b)| b.clone()).ok_or_else(|| not_found(path))
        }
        fn format(&self) -> ContainerFormat {
            ContainerFormat::Pak
        }
        fn mount_point(&self) -> &str {
            self.mount
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::test_support::{BytesReader, files, game_mount, not_found};
    use super::*;
    use crate::container::{ContainerFormat, EntryFlags};
    use crate::digest::Sha1Digest;

    /// A reader listing `paths` under `mount`, each with a zeroed SHA-1,
    /// in an archive claiming integrity when `claims`. A lookup fails with
    /// `lookup_fails`'s message when set; it reads nothing.
    #[derive(Default)]
    struct PathsReader {
        mount: &'static str,
        paths: Vec<&'static str>,
        claims: bool,
        lookup_fails: Option<&'static str>,
    }

    impl ContainerReader for PathsReader {
        fn entries(&self) -> Box<dyn Iterator<Item = EntryMetadata> + Send + '_> {
            let entry = |p: &&str| {
                EntryMetadata::new((*p).to_owned(), 0, 0, EntryFlags::NONE)
                    .with_sha1(Sha1Digest::ZERO)
            };
            Box::new(self.paths.iter().map(entry))
        }
        fn entry_metadata(&self, path: &str) -> crate::Result<Option<EntryMetadata>> {
            match self.lookup_fails {
                Some(msg) => Err(std::io::Error::other(msg).into()),
                None => Ok(self.entries().filter(|m| m.path() == path).last()),
            }
        }
        fn claims_integrity(&self) -> bool {
            self.claims
        }
        fn read_entry_to(&self, path: &str, _: &mut dyn Write) -> crate::Result<u64> {
            Err(not_found(path))
        }
        fn read_entry(&self, path: &str) -> crate::Result<Vec<u8>> {
            Err(not_found(path))
        }
        fn format(&self) -> ContainerFormat {
            ContainerFormat::Pak
        }
        fn mount_point(&self) -> &str {
            self.mount
        }
    }

    fn mount(source: &str, mount: &'static str, paths: &[&'static str]) -> Mount {
        let paths = paths.to_vec();
        let reader = PathsReader {
            mount,
            paths,
            ..PathsReader::default()
        };
        Mount::new(source, Arc::new(reader))
    }

    fn odd_mount(
        paths: &[&'static str],
        claims: bool,
        lookup_fails: Option<&'static str>,
    ) -> Mount {
        let paths = paths.to_vec();
        let reader = PathsReader {
            paths,
            claims,
            lookup_fails,
            ..PathsReader::default()
        };
        Mount::new("odd.pak", Arc::new(reader))
    }

    fn set(members: &[&[&'static str]]) -> MountedSet {
        MountedSet::new(members.iter().map(|p| mount("m.pak", "", p)).collect())
    }

    /// `members` mounted in turn at each of `roots`, cycling.
    fn rooted(members: &[&[&'static str]], roots: &[&'static str]) -> MountedSet {
        let mounts = members.iter().zip(roots.iter().cycle());
        MountedSet::new(mounts.map(|(p, r)| at("v.pak", r, p).unwrap()).collect())
    }

    fn winners(set: &MountedSet) -> Vec<Vec<String>> {
        set.winning_paths(|p| !p.ends_with("drop")).unwrap()
    }

    type Paths = &'static [&'static [&'static str]];

    const OVERRIDES: &[(&str, Paths, Paths)] = &[
        ("empty", &[], &[]),
        ("disjoint", &[&["a", "b"], &["c"]], &[&["a", "b"], &["c"]]),
        ("later wins", &[&["s", "b"], &["s"]], &[&["b"], &["s"]]),
        (
            "last of 3",
            &[&["x"], &["x"], &["x", "y"]],
            &[&[], &[], &["x", "y"]],
        ),
        (
            "entry order",
            &[&["b", "s", "a"], &["s"]],
            &[&["b", "a"], &["s"]],
        ),
        ("case", &[&["A/B"], &["a/b"]], &[&["A/B"], &["a/b"]]),
        (
            "rejected",
            &[&["drop", "k"], &["drop", "j"]],
            &[&["k"], &["j"]],
        ),
        ("repeat", &[&["q"], &["p", "p"]], &[&["q"], &["p", "p"]]),
    ];

    #[test]
    fn winners_follow_the_override_rule() {
        for (name, members, want) in OVERRIDES {
            assert_eq!(winners(&set(members)), *want, "{name}");
            let under_r = want.iter().map(|w| w.iter().map(|p| format!("R/{p}")));
            let under_r: Vec<Vec<_>> = under_r.map(Iterator::collect).collect();
            assert_eq!(
                winners(&rooted(members, &["../../../R/"])),
                under_r,
                "{name}"
            );
        }
    }

    /// `Game/A` and `B` under `G/`, then `A` under `G/Game/`.
    fn nested() -> MountedSet {
        rooted(
            &[&["Game/A", "B"], &["A"]],
            &["../../../G/", "../../../G/Game/"],
        )
    }

    #[test]
    fn mount_points_apply_when_opted_in() {
        assert_eq!(winners(&nested()), [vec!["G/B"], vec!["G/Game/A"]]);
        let set = rooted(&[&["x"], &["x"]], &["../../../A/", "../../../B/c/"]);
        let mut asked = Vec::new();
        let won = set.winning_paths(|p| {
            asked.push(p.to_owned());
            true
        });
        assert_eq!(won.unwrap(), [vec!["A/x"], vec!["B/c/x"]]);
        assert_eq!(asked, ["B/c/x", "A/x"]);
    }

    #[test]
    fn resolve_hands_the_member_path_to_the_reader() {
        let set = nested();
        let got = set.resolve("G/Game/A").unwrap().unwrap();
        assert_eq!(got.meta().path(), "A");
        assert_eq!(owner(&set, "G/Game/A"), Some(1));
        assert_eq!(owner(&set, "G/B"), Some(0));
        for raw in ["A", "B", "Game/A", "G/GameA"] {
            assert!(set.resolve(raw).unwrap().is_none(), "{raw}");
        }
    }

    #[test]
    fn winning_paths_reach_their_reader_through_member_path() {
        let set = nested();
        let won = set.winning_paths(|_| true).unwrap();
        for (mount, paths) in set.mounts().iter().zip(&won) {
            for path in paths {
                let member = mount.member_path(path).unwrap();
                let meta = mount.reader().entry_metadata(member).unwrap();
                assert_eq!(meta.map(EntryMetadata::into_path).as_deref(), Some(member));
                assert!(mount.reader().entry_metadata(path).unwrap().is_none());
            }
        }
    }

    #[test]
    fn resolve_skips_mounts_outside_the_root() {
        let failing = PathsReader {
            mount: "../../../Other/",
            lookup_fails: Some("top"),
            ..PathsReader::default()
        };
        let top = Mount::at_mount_point("o.pak", Arc::new(failing)).unwrap();
        let low = at("g.pak", "../../../Game/", &["p"]).unwrap();
        let set = MountedSet::new(vec![low, top]);
        assert_eq!(owner(&set, "Game/p"), Some(0));
        assert_eq!(lookup_error(&set, "Other/p"), "top");
    }

    fn owner(set: &MountedSet, path: &str) -> Option<usize> {
        let got = set.resolve(path).unwrap()?;
        set.mounts()
            .iter()
            .position(|m| std::ptr::eq(m, got.mount()))
    }

    #[test]
    fn resolve_agrees_with_winning_paths() {
        for (name, members, _) in OVERRIDES {
            for set in [
                set(members),
                rooted(members, &["../../../R/", "../../../S/t/"]),
            ] {
                for (idx, won) in set.winning_paths(|_| true).unwrap().iter().enumerate() {
                    for path in won {
                        assert_eq!(owner(&set, path), Some(idx), "{name}: {path}");
                    }
                }
            }
        }
    }

    #[test]
    fn resolve_misses_are_ok_none() {
        let set = set(&[&["low"], &["top"]]);
        assert!(set.resolve("absent").unwrap().is_none());
        assert!(set.resolve("Low").unwrap().is_none());
        assert!(MountedSet::new(vec![]).resolve("low").unwrap().is_none());
    }

    fn lookup_error(set: &MountedSet, path: &str) -> String {
        match set.resolve(path) {
            Err(PaksmithError::Io(e)) => e.to_string(),
            other => panic!("{path}: {other:?}"),
        }
    }

    #[test]
    fn resolve_stops_at_the_first_lookup_error() {
        let set = MountedSet::new(vec![
            odd_mount(&["p", "q"], false, None),
            odd_mount(&["p"], false, Some("mid")),
            odd_mount(&["q"], false, Some("top")),
        ]);
        assert_eq!(lookup_error(&set, "p"), "top");
        let set = MountedSet::new(vec![
            odd_mount(&["p"], false, Some("low")),
            odd_mount(&["p"], false, Some("mid")),
            odd_mount(&["q"], false, None),
        ]);
        assert_eq!(lookup_error(&set, "p"), "mid");
        assert_eq!(owner(&set, "q"), Some(2));
    }

    #[test]
    fn resolve_classifies_integrity_with_the_owner() {
        for (low, top, want) in [
            (false, true, EntryIntegrity::Stripped),
            (true, false, EntryIntegrity::NoClaim),
        ] {
            let set = MountedSet::new(vec![
                odd_mount(&["p"], low, None),
                odd_mount(&["p"], top, None),
            ]);
            assert_eq!(set.resolve("p").unwrap().unwrap().integrity(), want);
        }
    }

    #[test]
    fn resolve_finds_a_shared_path_in_the_later_fixture() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        let open = |name: &str| {
            let source = dir.join(name);
            let reader = crate::container::open(&source, None).unwrap();
            Mount::new(source, reader)
        };
        let (v3, v8) = (open("real_v3_minimal.pak"), open("real_v8b_minimal.pak"));
        let path = "Content/Example.uasset";
        for mount in [&v3, &v8] {
            assert!(mount.reader().entries().any(|m| m.path() == path));
        }
        for (low, top) in [(&v3, &v8), (&v8, &v3)] {
            let set = MountedSet::new(vec![low.clone(), top.clone()]);
            let got = set.resolve(path).unwrap().unwrap();
            assert_eq!(got.mount().source(), top.source());
            assert_eq!(got.meta().path(), path);
        }
    }

    #[test]
    fn read_takes_the_last_mount_listing_the_path() {
        let (low, low_reader) = game_mount("low.pak", files(&[("p", b"low")]));
        let (mid, _) = game_mount("mid.pak", files(&[("p", b"mid")]));
        let (top, _) = game_mount("top.pak", files(&[("q", b"top")]));
        let set = MountedSet::new(vec![low, mid, top]);
        let got = set.read("Game/p").unwrap().unwrap();
        assert_eq!(got.mount().source(), Path::new("mid.pak"));
        assert_eq!(got.bytes(), b"mid");
        low_reader.assert_untouched();
    }

    #[test]
    fn read_of_an_unlisted_path_is_none() {
        let (mount, reader) = game_mount("m.pak", files(&[("p", b"p")]));
        let set = MountedSet::new(vec![mount]);
        for path in ["Game/q", "p", "Game/P"] {
            assert!(set.read(path).unwrap().is_none(), "{path}");
        }
        assert_eq!(reader.read_paths(), Vec::<String>::new());
        assert_eq!(reader.lookup_count(), 2);
    }

    #[test]
    fn reads_hand_the_reader_its_member_path() {
        let (mount, reader) = game_mount("m.pak", files(&[("a/p", b"bytes")]));
        let set = MountedSet::new(vec![mount]);
        let got = set.read("Game/a/p").unwrap().unwrap();
        assert_eq!(reader.read_paths(), ["a/p"]);
        assert_eq!(got.mount().source(), Path::new("m.pak"));
        assert_eq!(got.bytes(), b"bytes");
        assert_eq!(got.into_bytes(), b"bytes");
        let mount = &set.mounts()[0];
        assert_eq!(mount.read_entry("Game/a/p").unwrap(), b"bytes");
        match mount.read_entry("a/p") {
            Err(PaksmithError::EntryNotFound { path }) => assert_eq!(path, "a/p"),
            other => panic!("{other:?}"),
        }
        assert_eq!(reader.read_paths(), ["a/p", "a/p"]);
    }

    #[test]
    fn read_propagates_the_winners_read_error() {
        let (low, low_reader) = game_mount("low.pak", files(&[("p", b"low")]));
        let top = BytesReader {
            read_fails: Some("p"),
            ..files(&[("p", b"top")])
        };
        let set = MountedSet::new(vec![low, game_mount("top.pak", top).0]);
        match set.read("Game/p") {
            Err(PaksmithError::Io(e)) => assert_eq!(e.to_string(), "p"),
            other => panic!("{other:?}"),
        }
        low_reader.assert_untouched();
    }

    #[test]
    fn a_listed_path_its_reader_cannot_find_fails_closed() {
        let (low, low_reader) = game_mount("low.pak", files(&[("p", b"low")]));
        let top = BytesReader {
            lost: Some("p"),
            ..BytesReader::default()
        };
        let set = MountedSet::new(vec![low, game_mount("top.pak", top).0]);
        match set.read("Game/p") {
            Err(PaksmithError::EntryNotFound { path }) => assert_eq!(path, "p"),
            other => panic!("{other:?}"),
        }
        low_reader.assert_untouched();
    }

    #[test]
    fn read_propagates_a_lookup_error() {
        let set = MountedSet::new(vec![odd_mount(&["p"], false, Some("lookup"))]);
        match set.read("p") {
            Err(PaksmithError::Io(e)) => assert_eq!(e.to_string(), "lookup"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn keep_sees_unserved_paths_from_the_last_mount_down() {
        let set = set(&[&["a", "s", "t"], &["s", "t"]]);
        let mut calls = Vec::new();
        let got = set
            .winning_paths(|p| {
                calls.push(p.to_owned());
                p != "s" || calls.iter().filter(|c| *c == "s").count() > 1
            })
            .unwrap();
        assert_eq!(got, [vec!["a", "s"], vec!["t"]]);
        assert_eq!(calls, ["s", "t", "a", "s"]);
    }

    #[test]
    fn caller_order_is_not_resorted() {
        let set = MountedSet::new(vec![mount("z.pak", "", &["p"]), mount("a.pak", "", &["p"])]);
        assert_eq!(winners(&set), [vec![], vec!["p"]]);
        assert_eq!(set.mounts()[1].source(), Path::new("a.pak"));
    }

    #[test]
    fn mount_point_is_ignored_when_matching() {
        let set = MountedSet::new(vec![
            mount("base.pak", "../../../", &["A.uasset"]),
            mount("patch.pak", "../../../Game/", &["A.uasset"]),
        ]);
        assert_eq!(winners(&set), [vec![], vec!["A.uasset"]]);
    }

    #[test]
    fn accessors_return_what_new_was_given() {
        let reader: Arc<dyn ContainerReader> = Arc::new(PathsReader::default());
        let first = Mount::new("first.pak", Arc::clone(&reader));
        assert!(Arc::ptr_eq(first.reader(), &reader));
        assert_eq!(first.source(), Path::new("first.pak"));
        assert_eq!(
            format!("{first:?}"),
            r#"Mount { source: "first.pak", format: Pak, root: "", .. }"#
        );

        assert_eq!(first.virtual_root(), "");
        assert_eq!(first.member_path("Game/a"), Some("Game/a"));

        let set = MountedSet::new(vec![first, mount("second.pak", "", &[])]);
        let sources: Vec<_> = set.mounts().iter().map(Mount::source).collect();
        assert_eq!(sources, [Path::new("first.pak"), Path::new("second.pak")]);
    }

    fn at(source: &str, mount: &'static str, paths: &[&'static str]) -> crate::Result<Mount> {
        let paths = paths.to_vec();
        let reader = PathsReader {
            mount,
            paths,
            ..PathsReader::default()
        };
        Mount::at_mount_point(source, Arc::new(reader))
    }

    const MOUNT_POINTS: &[(&str, Result<&str, MountPointFault>)] = {
        use MountPointFault::{EscapesRoot, InvalidSegment, NotEngineRelative, UnportableSegment};
        &[
            ("../../../", Ok("")),
            ("../../..", Ok("")),
            ("../../../Game/Content", Ok("Game/Content/")),
            ("../../..//G//", Ok("G/")),
            ("/../../../G/", Ok("G/")),
            ("../../../.hidden/", Ok(".hidden/")),
            ("", Err(NotEngineRelative)),
            ("/", Err(NotEngineRelative)),
            ("/Game/", Err(NotEngineRelative)),
            ("../../", Err(NotEngineRelative)),
            ("../mount/point/root/", Err(NotEngineRelative)),
            ("..\\..\\..\\G\\", Err(NotEngineRelative)),
            ("C:/x/", Err(NotEngineRelative)),
            ("../../..x/", Err(NotEngineRelative)),
            ("../../../../", Err(EscapesRoot)),
            ("../../../a/../x/", Err(EscapesRoot)),
            ("../../.././G/", Err(InvalidSegment)),
            ("../../../G\\..\\x/", Err(InvalidSegment)),
            ("../../../C:/", Err(InvalidSegment)),
            ("../../../a\u{1}/", Err(InvalidSegment)),
            ("../../../Game./", Err(UnportableSegment)),
            ("../../../G/a /", Err(UnportableSegment)),
            ("../../../.../", Err(UnportableSegment)),
            ("../../../.a/b.c/", Ok(".a/b.c/")),
        ]
    };

    #[test]
    fn mount_points_name_their_virtual_root() {
        for (mount_point, want) in MOUNT_POINTS {
            let got = virtual_root_of(mount_point);
            assert_eq!(got.as_deref(), want.as_ref().map(|r| *r), "{mount_point:?}");
        }
    }

    #[test]
    fn mount_point_length_is_capped_before_other_rules() {
        let max = MAX_MOUNT_POINT_BYTES;
        let fill = |len: usize| format!("../../../{}", "a".repeat(len - 9));
        let at_max = format!("{}/", &fill(max)[9..]);
        assert_eq!(virtual_root_of(&fill(max)).as_deref(), Ok(at_max.as_str()));
        let fault = Err(MountPointFault::TooLong { len: max + 1, max });
        assert_eq!(virtual_root_of(&fill(max + 1)), fault);
        assert_eq!(virtual_root_of(&"/".repeat(max + 1)), fault);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn max_mount_point_bytes_is_256() {
        assert_eq!(max_mount_point_bytes(), 256);
    }

    #[test]
    fn member_paths_strip_only_their_own_root() {
        let game = at("g.pak", "../../../Game/", &[]).unwrap();
        let other = at("o.pak", "../../../Other/x/", &[]).unwrap();
        for (mount, own, foreign) in [(&game, "Game/", "Other/x/"), (&other, "Other/x/", "Game/")] {
            assert_eq!(mount.virtual_root(), own);
            assert_eq!(mount.member_path(&format!("{own}a/b")), Some("a/b"));
            assert_eq!(mount.member_path(own), Some(""));
            assert_eq!(mount.member_path(&format!("{foreign}a/b")), None);
            assert_eq!(mount.member_path(own.trim_end_matches('/')), None);
        }
        assert_eq!(game.member_path("GameA"), None);
    }

    #[test]
    fn at_mount_point_names_archive_and_mount() {
        let long = String::leak(format!("../../../{}", "x".repeat(2000)));
        let (len, max) = (2009, 256);
        let faults = [
            MountPointFault::NotEngineRelative,
            MountPointFault::TooLong { len, max },
        ];
        for (mount_point, want) in ["/Game/", long].into_iter().zip(faults) {
            let Err(PaksmithError::MountPoint {
                archive,
                mount_point: kept,
                fault,
            }) = at("bad.pak", mount_point, &[])
            else {
                panic!("{mount_point:.20}");
            };
            let want = (Path::new("bad.pak"), clamp_path(mount_point), want);
            assert_eq!((archive.as_path(), kept.into(), fault), want);
        }
    }

    /// `winning_paths` over a set mounted at the 3-byte root `Gx/`, with
    /// its `skip`th reservation at `seam` failing: `None` when it
    /// succeeds, else the fault's context and `requested`.
    #[cfg(feature = "__test_utils")]
    fn armed_fault(seam: PakSeam, skip: u64) -> Option<(AllocationContext, usize)> {
        use crate::error::IndexParseFault;

        let set = rooted(&[&["a"], &["a", "drop", "b"]], &["../../../Gx/"]);
        let _guard = crate::testing::oom::arm_at(crate::seams::SeamSite::Pak(seam), skip);
        match set.winning_paths(|p| !p.ends_with("drop")) {
            Ok(_) => None,
            Err(PaksmithError::InvalidIndex {
                fault:
                    IndexParseFault::AllocationFailed {
                        context,
                        requested,
                        path: None,
                        ..
                    },
            }) => Some((context, requested)),
            Err(err) => panic!("skip {skip}: {err:?}"),
        }
    }

    /// Each list and served-set reservation, armed in the order
    /// `winning_paths` makes them, surfaces as a typed fault; `requested`
    /// names the site that failed.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn winner_reservation_failure_is_allocation_fault() {
        // The outer list, mount 1's two pushes, then its served paths;
        // mount 0 pushes nothing and reserves no served paths.
        let w = |requested| Some((AllocationContext::MountedSetWinners, requested));
        let got = (0..5).map(|skip| armed_fault(PakSeam::MountedSetWinners, skip));
        assert_eq!(got.collect::<Vec<_>>(), [w(2), w(1), w(1), w(2), None]);
    }

    /// Every entry's root reservation, one `keep` drops and one a later
    /// mount shadows included, surfaces as a typed fault.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn root_reservation_failure_is_allocation_fault() {
        let root = Some((AllocationContext::MountedSetPathBytes, 3));
        let got = (0..5).map(|skip| armed_fault(PakSeam::MountedSetPathBytes, skip));
        assert_eq!(got.collect::<Vec<_>>(), [root, root, root, root, None]);
    }
}
