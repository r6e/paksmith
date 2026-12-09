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
    /// A [`MountedSet`] does not apply the root yet.
    ///
    /// # Errors
    ///
    /// [`PaksmithError::MountPoint`] when the mount point is over 256
    /// bytes, does not start with three `..` segments, or has a further
    /// `..`, a `.`, or a segment holding `\`, `:` or a control character.
    pub fn at_mount_point(
        source: impl Into<PathBuf>,
        reader: Arc<dyn ContainerReader>,
    ) -> crate::Result<Self> {
        let source = source.into();
        match virtual_root_of(reader.mount_point()) {
            Ok(root) => Ok(Self {
                source,
                reader,
                root,
            }),
            Err(fault) => Err(PaksmithError::MountPoint {
                archive: source,
                mount_point: clamp_path(reader.mount_point()).into_owned(),
                fault,
            }),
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

    /// The entry, as the serving mount's reader lists it.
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

/// Archives in the caller's priority order, a later mount overriding an
/// earlier one on a path both hold.
///
/// Mounts are never re-sorted or deduplicated. Paths compare as each
/// member's raw [`EntryMetadata::path`]: exactly, case-sensitively, with
/// no mount point applied.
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
    /// `entries()` order.
    ///
    /// A path `keep` rejects shadows nothing, and a path one member lists
    /// twice is kept twice. `keep` is asked only about paths no later
    /// mount serves, from the last mount down and in each reader's
    /// `entries()` order.
    ///
    /// # Errors
    ///
    /// [`crate::PaksmithError::InvalidIndex`] carrying
    /// [`crate::error::IndexParseFault::AllocationFailed`] when a list or
    /// the set of served paths cannot be reserved.
    pub fn winning_paths(
        &self,
        mut keep: impl FnMut(&str) -> bool,
    ) -> crate::Result<Vec<Vec<String>>> {
        const CONTEXT: AllocationContext = AllocationContext::MountedSetWinners;
        const SEAM: PakSeam = PakSeam::MountedSetWinners;
        let mut won = Vec::new();
        try_reserve_index(&mut won, self.mounts.len(), CONTEXT, SEAM)?;
        won.resize_with(self.mounts.len(), Vec::new);
        let mut served: HashSet<&str> = HashSet::new();
        let walk = self.mounts.iter().zip(won.iter_mut()).enumerate().rev();
        for (idx, (mount, list)) in walk {
            for entry in mount.reader.entries() {
                if !served.contains(entry.path()) && keep(entry.path()) {
                    check_index_reserve(list.try_reserve(1), 1, CONTEXT, SEAM)?;
                    list.push(entry.into_path());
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
    /// Probes each reader's [`ContainerReader::entry_metadata`] from the
    /// last mount down. Reads no payload.
    ///
    /// # Errors
    ///
    /// The first lookup error met, from a mount above any that lists
    /// `path`; a lower mount is never consulted after one.
    pub fn resolve(&self, path: &str) -> crate::Result<Option<Resolved<'_>>> {
        for mount in self.mounts.iter().rev() {
            if let Some(meta) = mount.reader.entry_metadata(path)? {
                return Ok(Some(Resolved { mount, meta }));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::container::{ContainerFormat, EntryFlags};
    use crate::digest::Sha1Digest;

    /// A reader listing `paths` under `mount`, each with a zeroed SHA-1,
    /// in an archive claiming integrity when `claims`. A lookup fails with
    /// `fails`'s message when set; it reads nothing.
    #[derive(Default)]
    struct PathsReader {
        mount: &'static str,
        paths: Vec<&'static str>,
        claims: bool,
        fails: Option<&'static str>,
    }

    fn not_found(path: &str) -> PaksmithError {
        let path = path.to_owned();
        PaksmithError::EntryNotFound { path }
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
            match self.fails {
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

    fn odd_mount(paths: &[&'static str], claims: bool, fails: Option<&'static str>) -> Mount {
        let paths = paths.to_vec();
        let reader = PathsReader {
            paths,
            claims,
            fails,
            ..PathsReader::default()
        };
        Mount::new("odd.pak", Arc::new(reader))
    }

    fn set(members: &[&[&'static str]]) -> MountedSet {
        MountedSet::new(members.iter().map(|p| mount("m.pak", "", p)).collect())
    }

    fn winners(set: &MountedSet) -> Vec<Vec<String>> {
        set.winning_paths(|p| p != "drop").unwrap()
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
        }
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
            let set = set(members);
            for (idx, won) in set.winning_paths(|_| true).unwrap().iter().enumerate() {
                for path in won {
                    assert_eq!(owner(&set, path), Some(idx), "{name}: {path}");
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
        use MountPointFault::{EscapesRoot, InvalidSegment, NotEngineRelative};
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

    /// Each reservation, armed in the order `winning_paths` makes them,
    /// surfaces as a typed fault; `requested` names the site that failed.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn winner_reservation_failure_is_allocation_fault() {
        use crate::error::IndexParseFault;
        use crate::seams::SeamSite;
        use crate::testing::oom::arm_at;

        let set = set(&[&["a"], &["a", "drop", "b"]]);
        // The outer list, mount 1's two pushes, then its served paths;
        // mount 0 pushes nothing and reserves no served paths.
        let site = SeamSite::Pak(PakSeam::MountedSetWinners);
        {
            let _guard = arm_at(site, 4);
            assert!(set.winning_paths(|p| p != "drop").is_ok());
        }
        for (skip, requested) in [(0, 2), (1, 1), (2, 1), (3, 2)] {
            let _guard = arm_at(site, skip);
            let err = set.winning_paths(|p| p != "drop").unwrap_err();
            assert!(
                matches!(
                    &err,
                    PaksmithError::InvalidIndex {
                        fault: IndexParseFault::AllocationFailed {
                            context: AllocationContext::MountedSetWinners,
                            requested: r,
                            path: None,
                            ..
                        },
                    } if *r == requested
                ),
                "skip {skip}: {err:?}"
            );
        }
    }
}
