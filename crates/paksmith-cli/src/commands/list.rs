use std::path::PathBuf;

use clap::Args;

use crate::archive_set::Selectors;
use crate::commands::EntryRun;
use crate::output::OutputFormat;

#[derive(Args)]
pub(crate) struct ListArgs {
    /// Path to .pak file. Optional when `--game`/`--detect` selects a
    /// profile with `pak_paths` patterns — then every matching archive
    /// is listed.
    pub(crate) path: Option<PathBuf>,

    /// Filter entries by glob pattern
    #[arg(long)]
    pub(crate) filter: Option<String>,
}

pub(crate) fn run(
    args: &ListArgs,
    format: OutputFormat,
    selectors: Selectors<'_>,
    quiet: bool,
) -> paksmith_core::Result<u8> {
    let pattern = crate::path_util::compile_opt_glob_arg("--filter", args.filter.as_deref())?;
    let run = EntryRun {
        positionals: args.path.as_slice(),
        selectors,
    };
    run.print(format, quiet, |e| {
        pattern.as_ref().is_none_or(|pat| pat.matches(&e.path))
    })
}
