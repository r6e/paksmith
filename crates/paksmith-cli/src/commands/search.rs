//! `paksmith search [<path>...]` — query archive entries by extension, name
//! (basename glob), full-path regex, and uncompressed size range. Index-only;
//! no asset parsing.

use std::path::PathBuf;

use clap::Args;
use paksmith_core::PaksmithError;

use crate::archive_set::{Inputs, Selectors};
use crate::commands::print_entries_of;
use crate::output::OutputFormat;
use crate::search::Predicates;

#[derive(Args)]
pub(crate) struct SearchArgs {
    /// Paths to .pak files. Optional when `--game`/`--detect` selects
    /// a profile with `pak_paths` patterns — then every matching
    /// archive is searched, and one that won't open is left out as
    /// `list` leaves it out. Several archive paths, or a directory of
    /// them, are a set, as for `list`.
    ///
    /// Rows, --filter and --regex use each entry's path under the root its
    /// archive's mount point names; an archive whose mount point is
    /// refused keeps its raw paths and is recorded under
    /// `mount_fallbacks`.
    #[arg(value_name = "PATH")]
    pub(crate) paths: Vec<PathBuf>,

    /// Match entries whose file extension is any of these (repeatable,
    /// case-insensitive, no leading dot). e.g. `--type uasset --type umap`.
    #[arg(long, value_name = "EXT")]
    pub(crate) r#type: Vec<String>,

    /// Glob matched against the FULL virtual path (like list/extract's
    /// `--filter`), e.g. `Game/**`.
    #[arg(long, value_name = "GLOB")]
    pub(crate) filter: Option<String>,

    /// Glob matched against the entry BASENAME (filename), e.g. `Hero*`.
    #[arg(long, value_name = "GLOB")]
    pub(crate) name: Option<String>,

    /// Regex matched against the FULL virtual path (unanchored).
    #[arg(long, value_name = "RE")]
    pub(crate) regex: Option<String>,

    /// Minimum uncompressed size (e.g. `1MB`, `512KiB`, `1048576`).
    #[arg(long, value_name = "SIZE")]
    pub(crate) min_size: Option<String>,

    /// Maximum uncompressed size (e.g. `10MB`).
    #[arg(long, value_name = "SIZE")]
    pub(crate) max_size: Option<String>,

    /// With a set of archives, fail the run on the first one that won't
    /// open, as `list --fail-fast` does.
    #[arg(long)]
    pub(crate) fail_fast: bool,
}

pub(crate) fn run(
    args: &SearchArgs,
    format: OutputFormat,
    selectors: Selectors<'_>,
    quiet: bool,
) -> paksmith_core::Result<u8> {
    let predicates = Predicates::from_args(args)
        .map_err(|(arg, reason)| PaksmithError::InvalidArgument { arg, reason })?;

    let inputs = Inputs {
        positionals: &args.paths,
        fail_fast: args.fail_fast,
        selectors,
    };
    print_entries_of(&inputs, format, quiet, |e| predicates.matches(e))
}
