//! `paksmith inspect [PATH]... <ASSET>` — or `inspect <ASSET>` with a
//! `--game`/`--detect` profile supplying the archives — dump a uasset's parsed
//! shape as JSON.
//!
//! The output covers the structural header (summary, name table,
//! imports, exports, custom versions, engine version) PLUS each
//! export's typed [`paksmith_core::Asset`] payload under an
//! `"asset"` field. Phase 3 ships only the `Generic` variant, so
//! the per-export shape is
//! `"asset": {"Generic": {"kind": "tree", "properties": [...]}}`
//! for decoded property streams and
//! `"asset": {"Generic": {"kind": "opaque", "bytes": N}}` for
//! iterator-failure fallbacks (byte count only — raw bytes are
//! omitted to keep CLI output bounded). Phase 3 sub-phases (3d-3h)
//! add typed variants — `"asset": {"DataTable": {...}}`,
//! `"asset": {"Texture2D": {...}}`, etc. — under the same
//! externally-tagged shape.
//!
//! Pass `--mappings <file.usmap>` to decode `.usmap`-driven
//! unversioned assets that would otherwise reject with
//! `UnversionedWithoutMappings` — or select a mappings-bearing profile
//! with `--game`/`--detect` (an explicit `--mappings` wins; see
//! `mappings_resolve`).

use std::io;
use std::path::{Path, PathBuf};

use clap::Args;

use paksmith_core::PaksmithError;
use paksmith_core::asset::Package;
use paksmith_core::container::{LooseOptions, Mount, OpenOptions};

use crate::archive_set::{
    Inputs, Mode, OpenedSet, Selectors, SetArgs, SkippedRecord, mount_sources,
};
use crate::mappings_resolve::run_usmap;
use crate::output::{OutputFormat, log_json, write_notices};

#[derive(Args)]
#[command(override_usage = "paksmith inspect [OPTIONS] [PATH]... <ASSET>")]
pub(crate) struct InspectArgs {
    // One positional takes every value so a flag may stand between the
    // archive paths and the asset; `[PATH]... <ASSET>` as two positionals
    // would bind a path followed by a flag to ASSET.
    /// Archive paths, then ASSET, the asset's path under the root its
    /// archive's mount point names, as `list` prints it:
    /// `Game/Content/A.uasset` for `Content/A.uasset` in an archive
    /// mounting at `../../../Game/`. Archive paths and directories are
    /// read as `list` reads them; give ASSET alone to search the archives
    /// of the profile `--game`/`--detect` selects. In a set, the archive
    /// mounted last serves the asset, or the one `--archive` names; the
    /// document's `archive` names it. An archive that won't open is left
    /// out under `skipped`, with exit 1.
    #[arg(value_name = "PATH|ASSET", required = true, num_args = 1..)]
    pub(crate) inputs: Vec<PathBuf>,
    /// Optional `.usmap` mappings file. Required for assets whose
    /// `PKG_UnversionedProperties` flag is set (UE 4.25+ cooked
    /// content; common in both UE4 and UE5 shipping games).
    /// Versioned (tagged-property) assets parse without it. Wins over
    /// the mappings source of a `--game`/`--detect`-selected profile.
    #[arg(long, value_name = "PATH")]
    pub(crate) mappings: Option<PathBuf>,
    /// Emit only the value at this dotted path (e.g. `summary.guid`,
    /// `exports.0.asset`). Implies structured output; cannot combine with
    /// `--format table`. Prints only the value it drills to; the run's
    /// `skipped`, `mount_fallbacks` and `discovery_skipped` records go to
    /// stderr as the table's lines, except under `--log-json`, and a skipped
    /// archive still makes the run exit 1.
    #[arg(long, value_name = "DOTTED")]
    pub(crate) path: Option<String>,
    /// Emit only a single export: a numeric export-table index, or an export
    /// object name. Errors on an unknown/ambiguous name or out-of-range index.
    #[arg(long, value_name = "IDX|NAME")]
    pub(crate) export: Option<String>,
    /// Read the asset from this archive rather than the one mounted last:
    /// the archive whose path is PATH as the run spells it, unresolved, or
    /// else the one whose file name is NAME exactly. Its `.uexp` and bulk
    /// companions still come from another archive when it holds none. A
    /// NAME no archive has, or that two share, or an archive left out, is
    /// an error naming the archives or why it was left out.
    #[arg(long, value_name = "NAME|PATH")]
    pub(crate) archive: Option<PathBuf>,

    #[command(flatten)]
    pub(crate) set: SetArgs,
}

/// Run the `inspect` subcommand.
///
/// Opens the archives as `list` does, with the run's usmap (explicit
/// `--mappings` wins, see [`crate::mappings_resolve`]), parses the asset
/// from the archive that serves it, its companions falling back across
/// the set, then delegates all output assembly to [`crate::inspect::emit`].
/// Returns 1 when an archive may be missing from the run, else 0.
pub(crate) fn run(
    args: &InspectArgs,
    format: OutputFormat,
    selectors: Selectors<'_>,
    quiet: bool,
) -> paksmith_core::Result<u8> {
    let Selectors { game, detect, .. } = selectors;
    let Some((asset, paths)) = args.inputs.split_last() else {
        unreachable!("clap requires one value");
    };
    let asset = asset
        .to_str()
        .ok_or_else(|| PaksmithError::InvalidArgument {
            arg: "ASSET",
            reason: "not valid UTF-8".to_owned(),
        })?;
    // The classic forgot-the-asset slip (`paksmith inspect Foo.pak`)
    // would otherwise surface core's "no pak path given" message —
    // confusing, since the user DID type a path (it was read as the
    // asset). Name both forms instead.
    if paths.is_empty() && game.is_none() && detect.is_none() {
        return Err(PaksmithError::InvalidArgument {
            arg: "PATH|ASSET",
            reason: "expected `inspect <PATH>... <ASSET>`, or `--game <ID>`/`--detect <DIR>` \
                     with `inspect <ASSET>` to search a profile's archives"
                .to_string(),
        });
    }
    let inputs = Inputs {
        positionals: paths,
        set: &args.set,
        selectors,
    };
    let opened = inputs.open(
        &OpenOptions::new(),
        &LooseOptions::new(),
        quiet,
        |profile| run_usmap(args.mappings.as_deref(), profile, game),
    )?;
    let shown = show(&opened, asset, args, format, quiet);
    if (shown.is_err() || args.path.is_some()) && !log_json() {
        // Stdout carries no records here, and an archive left out may be
        // why the run failed: say which, even under `--quiet`, as the
        // table's lines do. Best-effort, like the error line that follows.
        // `--log-json` keeps stderr to log records, the opener's warnings
        // naming each archive left out.
        let _ = write_notices(&mut io::stderr().lock(), &opened.notices, "");
    }
    shown?;
    Ok(u8::from(opened.notices.incomplete()))
}

/// Parse the asset from the archive `--archive` names, or else the one
/// that serves it, and emit it.
fn show(
    opened: &OpenedSet,
    asset: &str,
    args: &InspectArgs,
    format: OutputFormat,
    quiet: bool,
) -> paksmith_core::Result<()> {
    let owner = match args.archive.as_deref() {
        Some(wanted) => named_mount(opened, wanted)?,
        None => winning_mount(opened, asset)?,
    };
    let options = opened.inputs.read_options();
    let pkg = Package::read_from_mounted_with(&opened.set, owner, asset, &options)?;
    let archive = (opened.mode == Mode::Set).then(|| owner.source().display().to_string());
    let envelope = crate::inspect::Envelope {
        archive: archive.as_deref(),
        notices: &opened.notices,
    };
    crate::inspect::emit(&pkg, args, format, quiet, &envelope)
}

/// The mount of `opened` that serves `asset`.
///
/// # Errors
///
/// `EntryNotFound` when no mount holds it, and
/// [`paksmith_core::container::MountedSet::resolve`]'s.
fn winning_mount<'s>(opened: &'s OpenedSet, asset: &str) -> paksmith_core::Result<&'s Mount> {
    let Some(resolved) = opened.set.resolve(asset)? else {
        let path = asset.to_owned();
        return Err(PaksmithError::EntryNotFound { path });
    };
    Ok(resolved.mount())
}

/// The mount of `opened` whose source is `wanted`, or else the one whose
/// source's file name is `wanted`.
///
/// # Errors
///
/// `InvalidArgument` on `--archive` naming the skip when `wanted` names only
/// an archive the run left out, and otherwise listing the archives when
/// none or several match.
fn named_mount<'s>(opened: &'s OpenedSet, wanted: &Path) -> paksmith_core::Result<&'s Mount> {
    let mounts = opened.set.mounts();
    if let Some(mount) = mounts.iter().find(|m| m.source() == wanted) {
        return Ok(mount);
    }
    let invalid = |reason| PaksmithError::InvalidArgument {
        arg: "--archive",
        reason,
    };
    let left_out = |s: &SkippedRecord| {
        let reason = format!("`{}` was left out: {}: {}", s.archive, s.reason, s.error);
        Err(invalid(reason))
    };
    let skips = &opened.notices.skipped;
    if let Some(s) = skips.iter().find(|s| s.source == wanted) {
        return left_out(s);
    }
    let named = |path: &Path| path.file_name() == Some(wanted.as_os_str());
    let matched: Vec<&Mount> = mounts.iter().filter(|m| named(m.source())).collect();
    let skipped: Vec<_> = skips.iter().filter(|s| named(&s.source)).collect();
    let how_many = match (&matched[..], &skipped[..]) {
        ([mount], []) => return Ok(mount),
        ([], [s]) => return left_out(s),
        ([], []) => "none",
        _ => "several",
    };
    let mut archives = mount_sources(&opened.set);
    archives.extend(skipped.iter().map(|s| s.source.clone()));
    let archives = crate::profile_paks::join_display(&archives);
    let reason = format!(
        "`{}` names {how_many} of the archives: {archives}",
        wanted.display()
    );
    Err(invalid(reason))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;

    use crate::commands::Command;

    /// A set with nothing mounted that left out each of `paths`, its error
    /// naming its place in `paths`.
    #[cfg(unix)]
    fn left_out(paths: &[PathBuf]) -> crate::archive_set::OpenedSet {
        let skip = |(i, source): (usize, &PathBuf)| crate::archive_set::SkippedRecord {
            source: source.clone(),
            archive: source.display().to_string(),
            reason: "unreadable",
            guid: None,
            error: format!("e{i}"),
        };
        crate::archive_set::OpenedSet {
            mode: crate::archive_set::Mode::Set,
            inputs: paksmith_core::asset::ParseInputs::default(),
            set: std::sync::Arc::new(paksmith_core::container::MountedSet::new(Vec::new())),
            notices: crate::archive_set::RunNotices {
                skipped: paths.iter().enumerate().map(skip).collect(),
                ..Default::default()
            },
        }
    }

    /// `--archive` matches a skipped archive by its own path or file name,
    /// not its lossy display: a non-UTF-8 name says why it was left out, and
    /// one that displays the same as another matches neither.
    #[cfg(unix)]
    #[test]
    fn archive_matches_a_non_utf8_skipped_archive_exactly() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        use paksmith_core::PaksmithError;

        let name = |bytes: &[u8]| PathBuf::from(OsStr::from_bytes(bytes));
        let (first, second) = (name(b"Paks/x\xff.pak"), name(b"Paks/x\xfe.pak"));
        let opened = left_out(&[first.clone(), second]);
        let reason = |wanted: &PathBuf| match super::named_mount(&opened, wanted) {
            Err(PaksmithError::InvalidArgument { reason, .. }) => reason,
            other => panic!("{:?}", other.map(|m| m.source().to_path_buf())),
        };
        assert!(reason(&first).ends_with("left out: unreadable: e0"));
        assert!(reason(&name(b"x\xfe.pak")).ends_with("left out: unreadable: e1"));
        assert!(reason(&name(b"x\xfd.pak")).contains("names none of"));
        assert!(reason(&PathBuf::from("x\u{FFFD}.pak")).contains("names none of"));
    }

    /// The archive paths and the asset `inspect` parses from `args`.
    fn parse(args: &[&str]) -> Result<(Vec<PathBuf>, String), clap::Error> {
        let command_line = ["paksmith", "inspect"].iter().chain(args);
        match crate::Cli::try_parse_from(command_line)?.command {
            Command::Inspect(a) => {
                let (asset, paths) = a.inputs.split_last().unwrap();
                Ok((paths.to_vec(), asset.to_str().unwrap().to_owned()))
            }
            _ => unreachable!("parsed as inspect"),
        }
    }

    fn paths(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    /// One argument is the asset; any before the last are archive paths,
    /// with flags before, between or after them.
    #[test]
    fn the_last_positional_is_the_asset() {
        let asset = "Game/A.uasset".to_owned();
        assert_eq!(parse(&["Game/A.uasset"]).unwrap(), (vec![], asset.clone()));
        let one = (paths(&["a.pak"]), asset.clone());
        assert_eq!(parse(&["a.pak", "Game/A.uasset"]).unwrap(), one);
        let flags_after = [
            "a.pak",
            "Game/A.uasset",
            "--mappings",
            "m",
            "--format",
            "json",
        ];
        assert_eq!(parse(&flags_after).unwrap(), one);
        assert_eq!(
            parse(&["--mappings", "m", "a.pak", "Game/A.uasset"]).unwrap(),
            one
        );
        let two = (paths(&["a.pak", "b.pak"]), asset.clone());
        assert_eq!(parse(&["a.pak", "b.pak", "Game/A.uasset"]).unwrap(), two);
        assert_eq!(
            parse(&["Game/A.uasset", "--game", "hero"]).unwrap(),
            (vec![], asset)
        );
        let between = ["a.pak", "--mappings", "m", "Game/A.uasset"];
        assert_eq!(parse(&between).unwrap(), one);
        assert!(parse(&[]).is_err());
    }
}
