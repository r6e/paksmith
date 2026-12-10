//! `paksmith extract [pak] -o <dir>` — batch export pak contents.

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;

use clap::Args;
use indicatif::{ProgressBar, ProgressStyle};

use paksmith_core::AesKey;
use paksmith_core::PaksmithError;
use paksmith_core::container::{Mount, MountedSet, SkipNotice, open_archives};
use paksmith_core::export::HandlerRegistry;
use paksmith_core::profile::resolve::resolve_set_context;

use crate::extract::summary::{ExtractSummary, SkippedRecord};
use crate::extract::{ExtractConfig, ExtractJob};
use crate::output::OutputFormat;

// Re-export the format enums so other modules (tests, etc.) can reach them via
// `commands::extract::{AudioFormat, DataTableFormat}`. Definitions live in
// `extract::select` (logic layer); the command layer is a thin re-exporter.
pub(crate) use crate::extract::select::{AudioFormat, DataTableFormat, FormatPrefs};

/// Ceiling on `--jobs`, enforced at parse time. The pool spawns every worker
/// up front, so a mistyped value in the thousands would otherwise spend
/// seconds to minutes creating threads before the OS refused one, or run a
/// pool that large.
pub(crate) const MAX_JOBS: i64 = 1024;

#[derive(Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent clap flag"
)]
pub(crate) struct ExtractArgs {
    /// Path to the .pak file. Optional when `--game`/`--detect` selects
    /// a profile with `pak_paths` patterns — then every matching
    /// archive is extracted. Archives mount in UE patch order (`_P`
    /// patches after base archives, a higher `_N_P` after a lower one,
    /// otherwise path order), and a virtual path present in several
    /// archives extracts from the LAST one only; shadowed copies are
    /// skipped, not collisions.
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
    pub(crate) pak: Option<PathBuf>,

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

    /// With a profile's archives, fail the run on the first one that won't
    /// open, before anything is written, instead of leaving it out. As
    /// before, an archive the profile has no key for fails the run even when
    /// its index isn't encrypted. An explicit pak path always fails this way.
    #[arg(long)]
    pub(crate) fail_fast: bool,
}

pub(crate) fn run(
    args: &ExtractArgs,
    format: OutputFormat,
    aes_key: Option<&AesKey>,
    game: Option<&str>,
    detect: Option<&std::path::Path>,
    quiet: bool,
) -> paksmith_core::Result<u8> {
    let sources = crate::profile_paks::resolve_pak_sources(args.pak.as_deref(), game, detect)?;
    let pattern = crate::path_util::compile_opt_glob_arg("--filter", args.filter.as_deref())?;

    let registry = HandlerRegistry::all_default_handlers();
    let opened = if args.pak.is_some() || args.fail_fast {
        open_sources(&sources, args.mappings.as_deref(), aes_key, game, detect)?
    } else {
        open_profile_set(&sources, args.mappings.as_deref(), aes_key, game, detect)?
    };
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

    // Explicit-path invocations keep the pre-#655 label (the one path);
    // profile-paks runs label the summary with every archive that mounted
    // and carry the machine-readable `sources` array.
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
    if args.pak.is_none() {
        summary.sources = crate::profile_paks::display_all(&mounted);
    }
    summary.skipped = opened.skipped.iter().map(SkippedRecord::from).collect();

    let resolved = format.resolve_with_notice(quiet);
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    summary.render(resolved, &mut out)?;
    out.flush()?;

    Ok(u8::from(
        summary.had_failures() || !summary.skipped.is_empty(),
    ))
}

/// Phase 1's yield: the archives that opened, mounted in `sources` order
/// (`mount_order` for a profile's archives; a later one overrides), the
/// ones left out, and the once-resolved parse inputs — the usmap and the
/// engine-version hint (#656).
struct OpenedSources {
    inputs: paksmith_core::asset::ParseInputs,
    set: Arc<MountedSet>,
    skipped: Vec<SkipNotice>,
}

/// Phase 1 of an explicit-path or `--fail-fast` extract: resolve and open
/// EVERY source before any writes.
/// A bad archive (missing key, corrupt index) fails the whole run
/// cleanly at exit 2 with nothing partial on disk, instead of
/// discarding a half-finished run's summary. Every reader (open file
/// handle + parsed index) is held simultaneously — the memory price of
/// the all-open-before-write guarantee. Per-source context resolution
/// repeats the store load / detection sweep; the usmap and the
/// engine-version hint are profile-derived and pak-independent, so both
/// are resolved — and the usmap parsed — exactly once.
fn open_sources(
    sources: &[std::path::PathBuf],
    mappings_arg: Option<&std::path::Path>,
    aes_key: Option<&AesKey>,
    game: Option<&str>,
    detect: Option<&std::path::Path>,
) -> paksmith_core::Result<OpenedSources> {
    let mut inputs = paksmith_core::asset::ParseInputs::default();
    let mut mounts = Vec::with_capacity(sources.len());
    let options = extract_open_options();
    for (i, pak) in sources.iter().enumerate() {
        let ctx = crate::commands::key_resolve::resolve_pak_context(pak, aes_key, game, detect)?;
        if i == 0 {
            inputs = ctx.parse_inputs(extract_usmap(mappings_arg, ctx.mappings.as_ref(), game)?);
        }
        let reader = paksmith_core::container::open_with(pak, ctx.key.as_ref(), &options)?;
        mounts.push(Mount::new(pak.clone(), reader));
    }
    Ok(OpenedSources {
        inputs,
        set: Arc::new(MountedSet::new(mounts)),
        skipped: Vec::new(),
    })
}

/// Phase 1 of a profile-paks extract: resolve the keys and parse inputs
/// once, then open every source before any writes, leaving out the ones
/// that won't open (`open_archives` logs each). When none opens, the run
/// fails with the first one's error before the output root exists.
fn open_profile_set(
    sources: &[PathBuf],
    mappings_arg: Option<&std::path::Path>,
    aes_key: Option<&AesKey>,
    game: Option<&str>,
    detect: Option<&std::path::Path>,
) -> paksmith_core::Result<OpenedSources> {
    let ctx = crate::block_on(resolve_set_context(aes_key, game, detect))?;
    let inputs = ctx.parse_inputs(extract_usmap(mappings_arg, ctx.mappings.as_ref(), game)?);
    let opened = open_archives(sources, &extract_open_options(), |_, guid| {
        ctx.key_for(guid)
    })?;
    let mut skipped = opened.skipped;
    if opened.mounts.is_empty() && !skipped.is_empty() {
        return Err(skipped.swap_remove(0).into_error());
    }
    Ok(OpenedSources {
        inputs,
        set: Arc::new(MountedSet::new(opened.mounts)),
        skipped,
    })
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
) -> paksmith_core::Result<Option<Arc<paksmith_core::asset::Usmap>>> {
    crate::commands::mappings_resolve::resolve_usmap(
        mappings_arg,
        profile,
        crate::commands::mappings_resolve::mappings_selector(game),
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
