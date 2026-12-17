//! `paksmith extract [<path>...] -o <dir>` — batch export pak contents.

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use clap::Args;
use indicatif::{ProgressBar, ProgressStyle};

use paksmith_core::PaksmithError;
use paksmith_core::container::LooseOptions;
use paksmith_core::export::HandlerRegistry;

use crate::archive_set::{Inputs, Mode, Selectors, SetArgs, UsmapResult};
use crate::extract::summary::ExtractSummary;
use crate::extract::{ExtractConfig, ExtractJob};
use crate::output::OutputFormat;

// Re-export the format enums so other modules (tests, etc.) can reach them via
// `commands::extract::{AudioFormat, DataTableFormat}`. Definitions live in
// `extract::select` (logic layer); the command layer is a thin re-exporter.
pub(crate) use crate::extract::select::{AudioFormat, DataTableFormat, FormatPrefs};

/// What `--loose` does under extract beyond [`SetArgs`]' help.
const LOOSE_HELP: &str = "Each file is read under a read budget, and the summary's \
                          `sources` and `pak` name each DIR beside the archives";

/// What `--fail-fast` does under extract beyond [`SetArgs`]' help.
const FAIL_FAST_HELP: &str = "The run fails before anything is written";

/// `arg` with the sentence `more` after its help, which clap holds without
/// its final period.
fn with_more_help(arg: clap::Arg, more: &str) -> clap::Arg {
    let help = arg.get_help().map(ToString::to_string).unwrap_or_default();
    arg.help(format!("{help}. {more}"))
}

/// Ceiling on `--jobs`, enforced at parse time. The pool spawns every worker
/// up front, so a mistyped value in the thousands would otherwise spend
/// seconds to minutes creating threads before the OS refused one, or run a
/// pool that large.
pub(crate) const MAX_JOBS: i64 = 1024;

#[derive(Args)]
#[command(mut_arg("loose", |a| with_more_help(a, LOOSE_HELP)))]
#[command(mut_arg("fail_fast", |a| with_more_help(a, FAIL_FAST_HELP)))]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent clap flag"
)]
pub(crate) struct ExtractArgs {
    /// Paths to .pak files. Optional when `--game`/`--detect` selects
    /// a profile with `pak_paths` patterns — then every matching
    /// archive is extracted. Several paths or a directory of archives, as
    /// for `list`, make a set, read as a profile's archives are; a profile
    /// then supplies only keys, mappings and the engine version. Archives
    /// mount in UE patch order (`_P` patches after base archives, a higher
    /// `_N_P` after a lower one, otherwise path order); a path given twice,
    /// spelled the same, is read once. Each archive's entries sit under the
    /// virtual root its mount point names, or, when that mount point is
    /// refused, at their raw paths with a `mount_fallbacks` record. A
    /// virtual path present in several archives extracts from the LAST
    /// one only; shadowed copies are skipped, not collisions.
    ///
    /// A matching archive that won't open is left out: it is logged as a
    /// warning, listed under `skipped` in the summary, and the run exits 1.
    /// Its copies of shared paths are then not served, so an older copy
    /// from another archive may be. An archive the profile has no key for
    /// is opened without one and left out only if its index is encrypted;
    /// if it mounts, its encrypted entries fail as entries (under
    /// `failures`) and don't fall back to another archive's copy. When none
    /// opens, the run fails with the first one's error.
    ///
    /// Each archive is read under a read budget: an entry's first read is
    /// charged the part of the archive it can touch. A read whose charge
    /// would take the total past the archive's size, or a read of an entry
    /// after its second, fails the entry being extracted with a
    /// `payload_extent_total` or `entry_reads` error.
    #[arg(value_name = "PATH")]
    pub(crate) paths: Vec<PathBuf>,

    /// Output directory (refused if too deep or too long for the containment
    /// check, or on Windows if its last component ends in a space or in a run
    /// of two or more dots and spaces; otherwise created if absent; a path
    /// that is itself a symlink is followed, so create it yourself in shared
    /// locations). An entry whose
    /// containing directory resolves outside it through a symlink is
    /// refused; a symlink, FIFO, socket or device node at an entry's
    /// destination is refused, or with `--overwrite` replaced rather than
    /// written through.
    #[arg(short, long)]
    pub(crate) output: PathBuf,

    /// Only extract entries whose path matches this glob.
    #[arg(long)]
    pub(crate) filter: Option<String>,

    /// Strip directories; write basenames into the output root.
    #[arg(long)]
    pub(crate) flat: bool,

    /// Parse and report would-be outputs without writing anything.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Overwrite existing output files (and resolve --flat collisions
    /// last-writer-wins). Without it, an existing target is an error.
    #[arg(long)]
    pub(crate) overwrite: bool,

    /// Output format for USoundWave assets.
    #[arg(long, value_enum, default_value_t = AudioFormat::Ogg)]
    pub(crate) audio_format: AudioFormat,

    /// Output format for UDataTable assets.
    #[arg(long, value_enum, default_value_t = DataTableFormat::Csv)]
    pub(crate) datatable_format: DataTableFormat,

    /// Output format for .locres localization tables.
    #[arg(long, value_enum, default_value_t = DataTableFormat::Csv)]
    pub(crate) locres_format: DataTableFormat,

    /// Worker-thread cap (default: CPU count; at most 1024).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=MAX_JOBS))]
    pub(crate) jobs: Option<u32>,

    /// Optional `.usmap` mappings file. Required for assets whose
    /// `PKG_UnversionedProperties` flag is set (UE 4.25+ cooked
    /// content; common in both UE4 and UE5 shipping games) — without
    /// it every such asset is a per-entry failure. Wins over the
    /// mappings source of a `--game`/`--detect`-selected profile.
    #[arg(long, value_name = "PATH")]
    pub(crate) mappings: Option<PathBuf>,

    #[command(flatten)]
    pub(crate) set: SetArgs,
}

pub(crate) fn run(
    args: &ExtractArgs,
    format: OutputFormat,
    selectors: Selectors<'_>,
    quiet: bool,
) -> paksmith_core::Result<u8> {
    let pattern = crate::path_util::compile_opt_glob_arg("--filter", args.filter.as_deref())?;

    let registry = HandlerRegistry::all_default_handlers();
    let inputs = Inputs {
        positionals: &args.paths,
        set: &args.set,
        selectors,
    };
    let opened = inputs.open(
        &extract_open_options(),
        &extract_loose_options(),
        quiet,
        |profile| extract_usmap(args.mappings.as_deref(), profile, selectors.game),
    )?;
    let winning = opened
        .set
        .winning_paths(|p| pattern.as_ref().is_none_or(|pat| pat.matches(p)))?;
    // Every argument the run can be rejected on settles before `prepare`
    // creates the output root, or an exit-2 rejection leaves it behind.
    let pool = args
        .jobs
        .map(|n| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(n as usize)
                .build()
                .map_err(|e| PaksmithError::InvalidArgument {
                    arg: "--jobs",
                    reason: e.to_string(),
                })
        })
        .transpose()?;

    let cfg = ExtractConfig::prepare(
        &args.output,
        crate::extract::ExtractFlags {
            flat: args.flat,
            dry_run: args.dry_run,
            overwrite: args.overwrite,
        },
        FormatPrefs {
            audio: args.audio_format,
            datatable: args.datatable_format,
            locres: args.locres_format,
        },
    )
    .map_err(|e| PaksmithError::InvalidArgument {
        arg: "--output",
        reason: format!("{}: {e}", args.output.display()),
    })?;
    // FIX 6: hide progress when stderr is not a TTY (e.g. CI, piped
    // output) so non-interactive callers get clean stderr without ANSI
    // escape sequences. --quiet hides it even on a TTY: the bar is
    // advisory chatter (#652). One bar spans every archive.
    let target = if show_progress(
        std::io::stderr().is_terminal(),
        quiet,
        crate::output::log_json(),
    ) {
        indicatif::ProgressDrawTarget::stderr()
    } else {
        indicatif::ProgressDrawTarget::hidden()
    };
    let total: u64 = winning.iter().map(|v| v.len() as u64).sum();
    let progress = ProgressBar::with_draw_target(Some(total), target);
    progress.set_style(
        ProgressStyle::with_template("{bar:40} {pos}/{len} {msg}")
            .unwrap_or_else(|_| ProgressStyle::default_bar()),
    );
    let mut all_outcomes = Vec::new();
    for (mount, entries) in opened.set.mounts().iter().zip(&winning) {
        let job = ExtractJob {
            owner: mount,
            set: &opened.set,
            registry: &registry,
            cfg: &cfg,
            inputs: &opened.inputs,
        };
        let outcomes = match &pool {
            Some(p) => p.install(|| job.run_with_progress(entries, &progress)),
            None => job.run_with_progress(entries, &progress),
        };
        all_outcomes.extend(outcomes);
    }

    // One explicit archive path keeps its label, the path; a set, which a
    // `--loose` root always makes, labels the summary with every archive
    // and loose root that mounted and carries the machine-readable
    // `sources` array.
    let mounted: Vec<PathBuf> = opened
        .set
        .mounts()
        .iter()
        .map(|m| m.source().to_path_buf())
        .collect();
    let mut summary = ExtractSummary::from_outcomes(
        crate::profile_paks::join_display(&mounted),
        cfg.output_dir().display().to_string(),
        args.dry_run,
        all_outcomes,
    );
    if opened.mode == Mode::Set {
        summary.sources = crate::profile_paks::display_all(&mounted);
    }
    summary.notices = opened.notices;

    let resolved = format.resolve_with_notice(quiet);
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    summary.render(resolved, &mut out)?;
    out.flush()?;

    Ok(u8::from(
        summary.had_failures() || summary.notices.incomplete(),
    ))
}

/// How extract lists a `--loose` root: each file is read under a read
/// budget, as [`extract_open_options`]' archives are.
fn extract_loose_options() -> LooseOptions {
    LooseOptions::new().with_read_budget()
}

/// How extract opens an archive. Index entries can alias one payload, so
/// an archive is read under its read budget (#848).
fn extract_open_options() -> paksmith_core::container::OpenOptions {
    paksmith_core::container::OpenOptions::new().with_read_budget()
}

/// The run's usmap: `--mappings` over the profile's `mappings`, with
/// `game` naming the flag that selected the profile.
fn extract_usmap(
    mappings_arg: Option<&std::path::Path>,
    profile: Option<&paksmith_core::MappingsSource>,
    game: Option<&str>,
) -> UsmapResult {
    crate::mappings_resolve::resolve_usmap(
        mappings_arg,
        profile,
        crate::mappings_resolve::mappings_selector(game),
    )
}

/// Whether the extract progress bar draws: stderr must be a real TTY
/// (piped/CI stderr stays clean), `--quiet` must be off (advisory
/// chatter), and `--log-json` must be off (bar redraws would interleave
/// with the JSON records on a pty). Pure because a black-box test's
/// captured stderr is never a TTY; the truth table lives below.
fn show_progress(stderr_is_tty: bool, quiet: bool, log_json: bool) -> bool {
    stderr_is_tty && !quiet && !log_json
}

#[cfg(test)]
mod progress_tests {
    use super::show_progress;

    /// No integration test can see these legs (captured stderr is never
    /// a TTY), so the full truth table lives here.
    #[test]
    fn show_progress_truth_table() {
        assert!(show_progress(true, false, false), "TTY, loud → bar");
        assert!(!show_progress(true, true, false), "TTY, quiet → hidden");
        assert!(
            !show_progress(true, false, true),
            "TTY, --log-json → hidden (redraws would corrupt the records)"
        );
        assert!(!show_progress(false, false, false), "piped, loud → hidden");
        assert!(!show_progress(false, true, false), "piped, quiet → hidden");
        assert!(
            !show_progress(false, false, true),
            "piped, --log-json → hidden"
        );
        assert!(!show_progress(false, true, true), "piped, both → hidden");
        assert!(!show_progress(true, true, true), "TTY, both → hidden");
    }
}

#[cfg(test)]
mod set_args_tests {
    use super::*;

    #[test]
    fn extract_loose_options_carry_a_read_budget() {
        assert_ne!(extract_loose_options(), LooseOptions::new());
    }

    /// extract's shared flags' help is the shared text, then extract's own
    /// sentence.
    #[test]
    fn extract_adds_its_own_sentence_to_the_shared_flags() {
        let help = |args: clap::Command, id: &str| {
            let arg = args.get_arguments().find(|a| a.get_id() == id).cloned();
            arg.and_then(|a| a.get_help().map(ToString::to_string))
                .unwrap()
        };
        let extract = ExtractArgs::augment_args(clap::Command::new("extract"));
        let shared = SetArgs::augment_args(clap::Command::new("set"));
        let own = [
            ("loose", LOOSE_HELP, "read under a read budget"),
            ("fail_fast", FAIL_FAST_HELP, "before anything is written"),
        ];
        for (id, more, says) in own {
            assert!(more.contains(says), "{more}");
            let want = format!("{}. {more}", help(shared.clone(), id));
            assert_eq!(help(extract.clone(), id), want);
        }
    }
}
