use std::path::PathBuf;

use clap::Args;

use crate::archive_set::{Inputs, Selectors};
use crate::commands::print_entries_of;
use crate::output::OutputFormat;

#[derive(Args)]
pub(crate) struct ListArgs {
    /// Paths to .pak files. Optional when `--game`/`--detect` selects a
    /// profile with `pak_paths` patterns — then every matching archive
    /// is listed, and one that won't open is left out: it is logged as a
    /// warning, listed under `skipped`, and the run exits 1. When none
    /// opens, the run fails with the first one's error. Several archive
    /// paths, or a directory, are read as such a set: they mount in UE
    /// patch order (a path given twice, spelled the same, is read once),
    /// and rows name their archive. The profile then supplies keys only.
    ///
    /// Rows and --filter use each entry's path under the root its
    /// archive's mount point names; an archive whose mount point is
    /// refused keeps its raw paths and is recorded under
    /// `mount_fallbacks`.
    ///
    /// A directory stands for every .pak archive below it, so point it at
    /// the game's Content/Paks rather than its install root; one with no
    /// archive below it fails the run. Its search stops past 262,144
    /// directory entries. Entries it leaves out are listed under
    /// `discovery_skipped`, and one it couldn't read makes the run exit 1.
    /// Off Windows a link to an archive below the directory is read at the
    /// link's path, so a link and its target there are both read; on
    /// Windows no link is followed, and a file link named like an archive
    /// is left out as `symlinked_file`.
    #[arg(value_name = "PATH")]
    pub(crate) paths: Vec<PathBuf>,

    /// Filter entries by glob pattern
    #[arg(long)]
    pub(crate) filter: Option<String>,

    /// With a set of archives (a profile's, several paths or a directory),
    /// fail the run on the first one that won't open instead of leaving it
    /// out, and on one the profile has no key for even when its index isn't
    /// encrypted. One archive path given alone always fails this way.
    #[arg(long)]
    pub(crate) fail_fast: bool,
}

pub(crate) fn run(
    args: &ListArgs,
    format: OutputFormat,
    selectors: Selectors<'_>,
    quiet: bool,
) -> paksmith_core::Result<u8> {
    let pattern = crate::path_util::compile_opt_glob_arg("--filter", args.filter.as_deref())?;
    let inputs = Inputs {
        positionals: &args.paths,
        fail_fast: args.fail_fast,
        selectors,
    };
    print_entries_of(&inputs, format, quiet, |e| {
        pattern.as_ref().is_none_or(|pat| pat.matches(&e.path))
    })
}
