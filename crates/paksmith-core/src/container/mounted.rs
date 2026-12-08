//! Several archives read as one, a later one overriding an earlier one.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::ContainerReader;
use crate::error::{AllocationContext, check_index_reserve, try_reserve_index};
use crate::seams::PakSeam;

/// One archive in a [`MountedSet`]: a reader the caller opened, and the
/// file it came from.
#[derive(Clone)]
pub struct Mount {
    source: PathBuf,
    reader: Arc<dyn ContainerReader>,
}

impl Mount {
    /// Pairs `reader` with `source`. Opens nothing: the key and the read
    /// budget are the caller's, set when it opened `reader`.
    #[must_use]
    pub fn new(source: impl Into<PathBuf>, reader: Arc<dyn ContainerReader>) -> Self {
        Self {
            source: source.into(),
            reader,
        }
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
            .finish_non_exhaustive()
    }
}

/// Archives in the caller's priority order, a later mount overriding an
/// earlier one on a path both hold.
///
/// Mounts are never re-sorted or deduplicated. Paths compare as each
/// member's raw [`super::EntryMetadata::path`]: exactly, case-sensitively,
/// with no mount point applied.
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
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::PaksmithError;
    use crate::container::{ContainerFormat, EntryFlags, EntryMetadata};

    /// A reader listing `paths` under `mount`; it reads nothing.
    struct PathsReader {
        mount: &'static str,
        paths: Vec<&'static str>,
    }

    fn not_found(path: &str) -> PaksmithError {
        let path = path.to_owned();
        PaksmithError::EntryNotFound { path }
    }

    impl ContainerReader for PathsReader {
        fn entries(&self) -> Box<dyn Iterator<Item = EntryMetadata> + Send + '_> {
            let entry = |p: &&str| EntryMetadata::new((*p).to_owned(), 0, 0, EntryFlags::NONE);
            Box::new(self.paths.iter().map(entry))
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
        Mount::new(source, Arc::new(PathsReader { mount, paths }))
    }

    fn set(members: &[&[&'static str]]) -> MountedSet {
        MountedSet::new(members.iter().map(|p| mount("m.pak", "", p)).collect())
    }

    fn winners(set: &MountedSet) -> Vec<Vec<String>> {
        set.winning_paths(|p| p != "drop").unwrap()
    }

    type Paths = &'static [&'static [&'static str]];

    #[test]
    fn winners_follow_the_override_rule() {
        let cases: &[(&str, Paths, Paths)] = &[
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
        for (name, members, want) in cases {
            assert_eq!(winners(&set(members)), *want, "{name}");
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
        let reader: Arc<dyn ContainerReader> = Arc::new(PathsReader {
            mount: "",
            paths: vec![],
        });
        let first = Mount::new("first.pak", Arc::clone(&reader));
        assert!(Arc::ptr_eq(first.reader(), &reader));
        assert_eq!(first.source(), Path::new("first.pak"));
        assert_eq!(
            format!("{first:?}"),
            r#"Mount { source: "first.pak", format: Pak, .. }"#
        );

        let set = MountedSet::new(vec![first, mount("second.pak", "", &[])]);
        let sources: Vec<_> = set.mounts().iter().map(Mount::source).collect();
        assert_eq!(sources, [Path::new("first.pak"), Path::new("second.pak")]);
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
