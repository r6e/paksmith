//! Profile-paks source resolution (issue #655): when a command is run
//! WITHOUT an explicit pak path, the `--game`/`--detect` profile's
//! `pak_paths` glob patterns are expanded into the concrete archive
//! list to operate on.
//!
//! Core stores the patterns as opaque strings; all matching happens
//! here with the CLI's existing `glob` dep (user-authored patterns are
//! the same trust level as `--filter` — see `path_util`'s note on the
//! backtracking matcher; never feed it registry-supplied input).

use std::collections::HashSet;
use std::hash::Hash;
use std::path::{Component, Path, PathBuf};

use paksmith_core::PaksmithError;
use paksmith_core::container::{DiscoverNotice, DiscoveredArchives, discover_archives};
use paksmith_core::error::DiscoveryFault;

/// The archives a run reads, and the entries the search of its directory
/// arguments left out.
pub(crate) struct Sources {
    pub(crate) archives: Vec<PathBuf>,
    pub(crate) discovery_skipped: Vec<DiscoverNotice>,
}

/// [`resolve_pak_sources`] over [`expand_directories`]' archives, which
/// puts them all in one mount order in place of the order each directory
/// argument's archives keep where it stands.
///
/// # Errors
///
/// The errors of [`resolve_pak_sources`] and [`expand_directories`].
pub(crate) fn resolve_sources(
    explicit: &[PathBuf],
    game: Option<&str>,
    detect: Option<&Path>,
    quiet: bool,
) -> paksmith_core::Result<Sources> {
    let expanded = expand_directories(explicit, quiet)?;
    Ok(Sources {
        archives: resolve_pak_sources(&expanded.archives, game, detect)?,
        discovery_skipped: expanded.discovery_skipped,
    })
}

/// `explicit` with each directory replaced, where it stands, by the
/// archives [`discover_archives`] finds below it, in mount order, each
/// archive kept only where it first stands, and a note `quiet` drops for
/// the IoStore containers found.
///
/// # Errors
///
/// A search's, and `InvalidArgument` for a directory argument with no
/// archive below it, whatever the others hold.
pub(crate) fn expand_directories(
    explicit: &[PathBuf],
    quiet: bool,
) -> paksmith_core::Result<Sources> {
    let mut archives = Vec::new();
    let mut discovery_skipped = Vec::new();
    let mut iostore = HashSet::new();
    for path in explicit {
        if !path.is_dir() {
            archives.push(path.clone());
            continue;
        }
        let mut found = discover(path)?;
        if found.archives.is_empty() {
            return Err(no_archives_below(path, &found));
        }
        paksmith_core::container::mount_order(&mut found.archives);
        archives.extend(found.archives);
        iostore.extend(found.unsupported);
        discovery_skipped.extend(found.skipped);
    }
    if !iostore.is_empty() {
        let msg = format!(
            "{} IoStore container(s) (.utoc) left unread (#1079)",
            iostore.len()
        );
        crate::output::note(quiet, &msg);
    }
    // Overlapping or repeated arguments find one archive, or search one
    // entry, more than once.
    let archives = first_by(archives, PathBuf::clone);
    let discovery_skipped = first_by(discovery_skipped, |n| {
        (n.path().to_path_buf(), n.reason().as_str())
    });
    Ok(Sources {
        archives,
        discovery_skipped,
    })
}

/// `items` with each one dropped whose `key` an earlier one shares, the
/// rest in their order.
fn first_by<T, K: Eq + Hash>(mut items: Vec<T>, key: impl Fn(&T) -> K) -> Vec<T> {
    let mut seen = HashSet::new();
    items.retain(|item| seen.insert(key(item)));
    items
}

/// Entries [`no_archives_below`] names for each reason; the rest are
/// counted.
const MAX_NAMED_PER_REASON: usize = 3;

/// Characters of a path [`no_archives_below`] keeps before eliding the
/// rest. It mirrors core's crate-private `MAX_UNTRUSTED_PATH_CHARS`, the
/// cap core's own faults clamp a path to.
const MAX_SHOWN_PATH_CHARS: usize = 1024;

/// [`discover_archives`] on `dir`, a cap it trips saying where to point it.
fn discover(dir: &Path) -> paksmith_core::Result<DiscoveredArchives> {
    discover_archives(dir).map_err(say_where_to_point)
}

/// `error`, or for a search that tripped one of its caps, `InvalidArgument`
/// saying to point the directory argument at the game's Content/Paks.
fn say_where_to_point(error: PaksmithError) -> PaksmithError {
    match &error {
        PaksmithError::Discovery {
            fault:
                DiscoveryFault::TooManyEntries { .. }
                | DiscoveryFault::TooDeep { .. }
                | DiscoveryFault::TooManyPathBytes { .. },
            ..
        } => PaksmithError::InvalidArgument {
            arg: "PATH",
            reason: format!("{error}; point it at the game's Content/Paks directory"),
        },
        _ => error,
    }
}

/// The fault for directory argument `dir`, whose search, `found`, holds no
/// archive: it counts the IoStore containers found instead, and what the
/// search left out by reason, naming a few of each, since an unreadable
/// subdirectory, a link or an unportable name may stand where the
/// archives are.
fn no_archives_below(dir: &Path, found: &DiscoveredArchives) -> PaksmithError {
    let iostore = match found.unsupported.len() {
        0 => String::new(),
        n => format!(", only {n} IoStore container(s) (.utoc), which paksmith can't read yet"),
    };
    let skipped = &found.skipped;
    let mut reasons: Vec<&str> = skipped.iter().map(|n| n.reason().as_str()).collect();
    reasons.sort_unstable();
    reasons.dedup();
    let left_out: Vec<String> = reasons
        .into_iter()
        .map(|reason| left_out_for(reason, skipped))
        .collect();
    let left_out = match left_out.as_slice() {
        [] => String::new(),
        groups => format!("; its search left out {}", groups.join(", ")),
    };
    let dir = clamp_display(dir);
    let reason = format!("no .pak archives found below {dir}{iostore}{left_out}");
    PaksmithError::InvalidArgument {
        arg: "PATH",
        reason,
    }
}

/// `<count> <reason> (<path>, …)` for the notices in `skipped` with the
/// token `reason`, naming up to [`MAX_NAMED_PER_REASON`] of them.
fn left_out_for(reason: &str, skipped: &[DiscoverNotice]) -> String {
    let mut paths: Vec<String> = skipped
        .iter()
        .filter(|n| n.reason().as_str() == reason)
        .map(|n| clamp_display(n.path()))
        .collect();
    paths.sort_unstable();
    let mut named = paths[..paths.len().min(MAX_NAMED_PER_REASON)].join(", ");
    if paths.len() > MAX_NAMED_PER_REASON {
        named.push_str(", …");
    }
    format!("{} {reason} ({named})", paths.len())
}

/// `path` as displayed, cut to [`MAX_SHOWN_PATH_CHARS`] characters plus
/// `…`.
fn clamp_display(path: &Path) -> String {
    let shown = path.display().to_string();
    match shown.char_indices().nth(MAX_SHOWN_PATH_CHARS) {
        Some((cut, _)) => format!("{}…", &shown[..cut]),
        None => shown,
    }
}

/// Resolve the archives a command operates on: the explicit pak paths in
/// [`paksmith_core::container::mount_order`], each once, or (when there are
/// none) the selected profile's expanded `pak_paths`.
///
/// # Errors
///
/// Everything `profile_pak_patterns` faults on (no selector, unknown
/// id, detection 0/many, no patterns), plus expansion failures from
/// [`expand_patterns`].
pub(crate) fn resolve_pak_sources(
    explicit: &[PathBuf],
    game: Option<&str>,
    detect: Option<&Path>,
) -> paksmith_core::Result<Vec<PathBuf>> {
    if !explicit.is_empty() {
        let mut paths = explicit.to_vec();
        paksmith_core::container::mount_order(&mut paths);
        paths.dedup();
        return Ok(paths);
    }
    let sel = paksmith_core::profile::resolve::profile_pak_patterns(game, detect)?;
    expand_patterns(&sel.id, &sel.patterns, detect)
}

/// Expand profile `pak_paths` glob patterns into existing archive files.
///
/// Absolute patterns stand alone; relative patterns join against the
/// `--detect` install dir (`base`) through a traversal guard (`..`,
/// root, and prefix components are rejected — same policy as
/// detection's `safe_join`). Matches are filtered to files, put in
/// [`paksmith_core::container::mount_order`] and deduplicated; zero
/// total matches is an error (fail-closed: a profile-paks run that
/// silently operated on nothing would read as success).
fn expand_patterns(
    id: &str,
    patterns: &[String],
    base: Option<&Path>,
) -> paksmith_core::Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = Vec::new();
    for pattern in patterns {
        // An empty string is storable (hand-edited TOML; `glob` even
        // compiles it) but meaningless — reject it by name here, before
        // the absolute/relative split can misattribute it to a missing
        // `--detect` dir or a traversal rejection.
        if pattern.is_empty() {
            return Err(PaksmithError::InvalidArgument {
                arg: "pak_paths",
                reason: format!("profile `{id}` has an empty pak_paths pattern"),
            });
        }
        let effective: String = if Path::new(pattern).is_absolute() {
            pattern.clone()
        } else {
            let Some(dir) = base else {
                return Err(PaksmithError::InvalidArgument {
                    arg: "--detect",
                    reason: format!(
                        "profile `{id}` pattern `{pattern}` is relative and needs \
                         --detect <install-dir> to resolve against"
                    ),
                });
            };
            // The base dir is a LITERAL path, not pattern text — escape
            // its glob metacharacters (`[`, `*`, `?`, …; legal in real
            // install-dir names) so they can't corrupt or misattribute
            // the match. Only the profile's own pattern globs.
            let escaped_dir =
                std::path::PathBuf::from(glob::Pattern::escape(&dir.to_string_lossy()));
            let Some(joined) = safe_join_pattern(&escaped_dir, pattern) else {
                return Err(PaksmithError::InvalidArgument {
                    arg: "pak_paths",
                    reason: format!(
                        "profile `{id}` pattern `{pattern}` escapes the install dir \
                         (`..`, root, or prefix components are not allowed)"
                    ),
                });
            };
            joined.to_string_lossy().into_owned()
        };
        let matches = glob::glob(&effective).map_err(|e| PaksmithError::InvalidArgument {
            arg: "pak_paths",
            reason: format!("profile `{id}` pattern `{pattern}` is not a valid glob: {e}"),
        })?;
        for m in matches {
            // Unreadable match (racing deletion, permission) — skip, same
            // policy as glob itself uses for unreadable directories.
            let Ok(path) = m else { continue };
            if path.is_file() {
                out.push(path);
            }
        }
    }
    paksmith_core::container::mount_order(&mut out);
    out.dedup();
    if out.is_empty() {
        return Err(PaksmithError::InvalidArgument {
            arg: "pak_paths",
            reason: format!("profile `{id}` patterns matched no files"),
        });
    }
    Ok(out)
}

/// Join a RELATIVE pattern onto `dir`, rejecting parent/root/prefix
/// components (mirror of detection's `safe_join`; `.` is harmless).
/// Glob metacharacters pass through untouched — `*`/`?`/`[` are
/// ordinary `Normal` components to `Path`.
///
/// Symlink note (same documented policy as detection's `safe_join`):
/// the component guard bounds the JOINED PATH text, not what the
/// filesystem resolves it to — a symlink inside the install dir can
/// point outside it and the glob walk / archive open will follow it.
/// The profile and the `--detect` dir are the invoking user's own
/// input, so this crosses no privilege boundary (an explicit
/// `<path>` argument already grants the same read access).
fn safe_join_pattern(dir: &Path, pattern: &str) -> Option<PathBuf> {
    if pattern.is_empty() {
        return None;
    }
    let mut out = dir.to_path_buf();
    for comp in Path::new(pattern).components() {
        match comp {
            // Windows-only prefix re-parse guard; mechanism documented on
            // detection's `safe_join` (#658). `expand_patterns` promises
            // escaping patterns are rejected; the postcondition below keeps
            // that for every `dir` shape but a bare drive, where this is.
            Component::Normal(c) => {
                if !matches!(Path::new(c).components().next(), Some(Component::Normal(_))) {
                    return None;
                }
                out.push(c);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    // Same postcondition as `extract::safe_path::safe_join`, deliberately:
    // `starts_with` is lexical and accepts a `..` tail.
    out.strip_prefix(dir)
        .is_ok_and(|tail| tail.components().all(|c| matches!(c, Component::Normal(_))))
        .then_some(out)
}

/// The display form of each path, one element per path.
pub(crate) fn display_all(paths: &[PathBuf]) -> Vec<String> {
    paths.iter().map(|p| p.display().to_string()).collect()
}

/// Render a path list for human-facing labels/messages ("a, b, c").
pub(crate) fn join_display(paths: &[PathBuf]) -> String {
    display_all(paths).join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn discovery(fault: DiscoveryFault) -> PaksmithError {
        PaksmithError::Discovery {
            root: PathBuf::from("Game"),
            fault,
        }
    }

    /// Each of the search's caps says where to point the argument; any
    /// other search fault is passed on as it is.
    #[test]
    fn every_search_cap_says_where_to_point() {
        let caps = [
            DiscoveryFault::TooManyEntries { cap: 7 },
            DiscoveryFault::TooDeep { cap: 7 },
            DiscoveryFault::TooManyPathBytes { cap: 7 },
        ];
        for fault in caps {
            let error = discovery(fault);
            let shown = error.to_string();
            let PaksmithError::InvalidArgument { arg, reason } = say_where_to_point(error) else {
                panic!("{shown}");
            };
            assert_eq!(arg, "PATH");
            let want = format!("{shown}; point it at the game's Content/Paks directory");
            assert_eq!(reason, want);
        }
        let io = std::io::Error::other("gone");
        let unreadable = discovery(DiscoveryFault::Unreadable { source: io });
        let passed = say_where_to_point(unreadable);
        assert!(
            matches!(passed, PaksmithError::Discovery { .. }),
            "{passed}"
        );
    }

    /// Only a later item with an earlier one's key is dropped, and the
    /// rest keep their order.
    #[test]
    fn first_by_keeps_the_first_of_each_key_in_order() {
        let items = vec![("b", 1), ("a", 2), ("b", 3), ("c", 4), ("a", 5)];
        let kept = first_by(items, |&(k, _)| k);
        assert_eq!(kept, [("b", 1), ("a", 2), ("c", 4)]);
    }

    /// A path past 1,024 characters keeps its first 1,024, cut between
    /// characters even with multibyte ones on both sides of the cut, then
    /// `…`; a path of exactly 1,024 comes back whole.
    #[test]
    fn clamp_display_keeps_1024_characters() {
        let kept = format!("{}é", "a".repeat(1023));
        let long = format!("{kept}üb");
        let clamped = clamp_display(Path::new(&long));
        assert_eq!(clamped, format!("{kept}…"));
        assert_eq!(clamped.chars().count(), 1025);
        assert_eq!(clamp_display(Path::new(&kept)), kept);
    }

    fn touch(p: &Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"x").unwrap();
    }

    #[test]
    fn absolute_pattern_expands_without_base() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("Paks/a.pak"));
        touch(&dir.path().join("Paks/b.pak"));
        let pat = dir.path().join("Paks/*.pak").to_string_lossy().into_owned();
        let got = expand_patterns("hero", &[pat], None).unwrap();
        assert_eq!(got.len(), 2);
    }

    /// Matches come out in `mount_order`: a `_P` patch after a plain archive
    /// that sorts after it by path.
    #[test]
    fn expand_patterns_follows_mount_order() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("a_P.pak"));
        touch(&dir.path().join("b.pak"));
        let pat = dir.path().join("*.pak").to_string_lossy().into_owned();
        let got = expand_patterns("hero", &[pat], None).unwrap();
        assert_eq!(got, ["b.pak", "a_P.pak"].map(|n| dir.path().join(n)));
    }

    #[test]
    fn relative_pattern_joins_against_detect_base() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("Content/Paks/a.pak"));
        let got = expand_patterns(
            "hero",
            &["Content/Paks/*.pak".to_string()],
            Some(dir.path()),
        )
        .unwrap();
        assert_eq!(got, vec![dir.path().join("Content/Paks/a.pak")]);
    }

    #[test]
    fn relative_pattern_without_base_is_invalid_argument() {
        let err = expand_patterns("hero", &["Content/*.pak".to_string()], None).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidArgument {
                    arg: "--detect",
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn base_dir_with_glob_metacharacters_still_matches() {
        // The --detect dir is literal path text: a bracketed dir name
        // (real-world edition tags) must neither fail the glob compile
        // nor silently become a character class.
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Game [2014]");
        touch(&dir.join("Paks/a.pak"));
        let got = expand_patterns("hero", &["Paks/*.pak".to_string()], Some(&dir)).unwrap();
        assert_eq!(got, vec![dir.join("Paks/a.pak")]);
    }

    /// The prefix re-parse guard, which nothing else pins. `expand_patterns`
    /// promises escaping patterns are rejected; on Windows a non-leading `C:`
    /// segment would otherwise make `push` replace the buffer.
    #[cfg(windows)]
    #[test]
    fn drive_prefix_pattern_is_rejected() {
        // BARE-DRIVE base first: the only shape the postcondition cannot
        // backstop, so it is what pins the LOOP guard. Deleting the guard makes
        // this `Some("C:x")`. Not `a/C:..` — this copy's all-`Normal` tail
        // catches that one regardless, which is why it cannot discriminate.
        assert_eq!(safe_join_pattern(std::path::Path::new("C:"), "a/C:x"), None);
        for evil in ["a/C:x", "a/C:..", "a/C:/Paks/*.pak"] {
            assert_eq!(
                safe_join_pattern(std::path::Path::new("C:/games/hero"), evil),
                None,
                "accepted {evil}"
            );
        }
    }

    #[test]
    fn parent_traversal_pattern_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let err = expand_patterns("hero", &["../outside/*.pak".to_string()], Some(dir.path()))
            .unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidArgument {
                    arg: "pak_paths",
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn zero_matches_is_an_error_not_empty_success() {
        let dir = tempfile::tempdir().unwrap();
        let pat = dir.path().join("nope/*.pak").to_string_lossy().into_owned();
        let err = expand_patterns("hero", &[pat], None).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidArgument {
                    arg: "pak_paths",
                    ..
                }
            ),
            "a run over nothing must be LOUD, got {err:?}"
        );
    }

    #[test]
    fn duplicate_matches_across_patterns_dedupe() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("Paks/a.pak"));
        let p1 = dir.path().join("Paks/*.pak").to_string_lossy().into_owned();
        let p2 = dir.path().join("Paks/a.pak").to_string_lossy().into_owned();
        let got = expand_patterns("hero", &[p1, p2], None).unwrap();
        assert_eq!(got.len(), 1, "same file via two patterns appears once");
    }

    #[test]
    fn directories_matching_the_glob_are_filtered_out() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("Paks/real.pak"));
        std::fs::create_dir_all(dir.path().join("Paks/fake.pak")).unwrap();
        let pat = dir.path().join("Paks/*.pak").to_string_lossy().into_owned();
        let got = expand_patterns("hero", &[pat], None).unwrap();
        assert_eq!(got, vec![dir.path().join("Paks/real.pak")]);
    }

    #[test]
    fn empty_pattern_is_a_clear_invalid_argument() {
        // With OR without a base dir the message names the real
        // problem — never the traversal guard or the missing-detect
        // branch an empty string would otherwise fall into.
        for base in [None, Some(Path::new("/tmp"))] {
            let err = expand_patterns("hero", &[String::new()], base).unwrap_err();
            match &err {
                PaksmithError::InvalidArgument { arg, reason } => {
                    assert_eq!(*arg, "pak_paths");
                    assert!(
                        reason.contains("empty pak_paths pattern"),
                        "the message names the defect: {reason}"
                    );
                }
                other => panic!("got {other:?}"),
            }
        }
    }

    #[test]
    fn invalid_glob_syntax_is_invalid_argument() {
        // Built from a tempdir so the pattern is ABSOLUTE on every
        // platform — `/x/[` is relative on Windows (no drive prefix)
        // and would take the needs-`--detect` branch there instead.
        let dir = tempfile::tempdir().unwrap();
        let pat = dir.path().join("[").to_string_lossy().into_owned();
        let err = expand_patterns("hero", &[pat], None).unwrap_err();
        assert!(
            matches!(
                &err,
                PaksmithError::InvalidArgument {
                    arg: "pak_paths",
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn explicit_path_bypasses_profiles_entirely() {
        // resolve_pak_sources with an explicit path never touches the
        // store — a nonexistent profile setup cannot interfere.
        let got = resolve_pak_sources(&[PathBuf::from("/x/y.pak")], None, None).unwrap();
        assert_eq!(got, vec![PathBuf::from("/x/y.pak")]);
    }
}
