//! Paksmith CLI — explore and extract Unreal Engine game assets.

mod archive_set;
mod commands;
mod extract;
mod inspect;
mod key_resolve;
mod mappings_resolve;
mod output;
mod path_util;
mod profile_paks;
mod search;
mod version;

use std::io::{self, Write as _};
use std::process::ExitCode;

use clap::Parser;
use paksmith_core::PaksmithError;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "paksmith",
    version = version::VERSION.as_str(),
    about = "Explore and extract Unreal Engine game assets"
)]
struct Cli {
    #[command(subcommand)]
    command: commands::Command,

    /// Output format
    #[arg(long, global = true, default_value = "auto")]
    format: output::OutputFormat,

    /// AES-256 key as 64 hex chars (optional 0x prefix) for encrypted paks
    #[arg(long, global = true, value_name = "HEX")]
    aes_key: Option<String>,

    /// Resolve the AES key — and, for inspect/extract, the profile's
    /// mappings and engine version — from a stored profile id (see
    /// `paksmith profile`). With `--aes-key` the explicit key wins but
    /// the profile still supplies whatever parse inputs it carries,
    /// and the id must exist. A registry-sourced profile supplies an
    /// engine version, but never mappings or `pak_paths`. When the pak
    /// path is omitted, the profile's `pak_paths` patterns select the
    /// archives to operate on.
    #[arg(long, global = true, value_name = "ID")]
    game: Option<String>,

    /// Auto-detect the game from an install directory: the AES key,
    /// and for inspect/extract the matched profile's mappings and
    /// engine version. `--game` wins over `--detect`; with `--aes-key`
    /// detection is best-effort and supplies whatever parse inputs the
    /// matched profile carries, but not the key. When the pak path is
    /// omitted, the detected profile's `pak_paths` select the
    /// archives, and relative patterns resolve against this directory.
    #[arg(long, global = true, value_name = "DIR")]
    detect: Option<std::path::PathBuf>,

    /// Verbose logging (debug-level). If `RUST_LOG` is set, it
    /// takes precedence — use it for per-module targeting like
    /// `RUST_LOG=paksmith_core::container::pak=trace`.
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Emit log records as line-delimited JSON on stderr instead of the
    /// human-readable format, and suppress advisory `note:` lines (which
    /// would corrupt the JSON stream). Orthogonal to `--format`, which
    /// governs the command's stdout payload; this governs diagnostics.
    // #666; clap renders the doc comment above into --help, so the issue
    // ref lives here (the #712 convention: no maintainer refs in help text).
    #[arg(long, global = true)]
    log_json: bool,

    /// Quiet mode: error-level logging only, and no advisory notes
    /// (e.g. the piped-auto "emitting JSON" note). Errors still print.
    /// If `RUST_LOG` is set, it takes precedence (same contract as
    /// `--verbose`).
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    quiet: bool,
}

/// Drive an async future to completion on a new current-thread tokio runtime.
///
/// Commands that need async I/O (e.g. `profile fetch`) call this helper instead
/// of pulling in a full multi-thread runtime. The runtime is created fresh each
/// call — acceptable for the few CLI commands that need async, where startup
/// latency is dominated by network I/O anyway.
pub(crate) fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current-thread tokio runtime")
        .block_on(fut)
}

/// Decode a 64-hex-char (optional `0x`/`0X` prefix) AES-256 key string into
/// a [`paksmith_core::AesKey`].  Returns [`PaksmithError::InvalidArgument`] on any parse
/// failure; key material is never included in the error message.
fn parse_aes_key(s: &str) -> paksmith_core::Result<paksmith_core::AesKey> {
    paksmith_core::AesKey::from_hex(s).map_err(|e| paksmith_core::PaksmithError::InvalidArgument {
        arg: "--aes-key",
        reason: e.to_string(),
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Honor RUST_LOG when set so users can target specific modules
    // (e.g. `RUST_LOG=paksmith_core::container::pak=trace`) without
    // recompiling. Falls through to the --verbose-derived default
    // when RUST_LOG is unset or unparsable — issue #140.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(if cli.quiet {
            "error"
        } else if cli.verbose {
            "debug"
        } else {
            "warn"
        })
    });

    // `try_init`, not `init`: a host that already installed a global
    // subscriber must not panic CLI startup. Internal-error logging is off
    // because it reports a failed event write with `eprintln!`, which
    // panics when stderr's reader is gone; the same switch also drops the
    // notice for an event that fails to format.
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .log_internal_errors(false);
    if cli.log_json {
        let _ = builder
            .json()
            .with_writer(|| output::JsonTerminalSafe(io::stderr()))
            .try_init();
    } else {
        let _ = builder.try_init();
    }
    output::set_log_json(cli.log_json);

    let result = cli
        .aes_key
        .as_deref()
        .map(parse_aes_key)
        .transpose()
        .and_then(|key| {
            cli.command.run(
                cli.format,
                key.as_ref(),
                cli.game.as_deref(),
                cli.detect.as_deref(),
                cli.quiet,
            )
        });
    match result {
        Ok(code) => ExitCode::from(code),
        // The reader on the other end of our stdout went away (e.g. piped to
        // `head`). That's a normal CLI outcome, not an error — exit cleanly so
        // shell pipelines don't surface a misleading non-zero status.
        Err(PaksmithError::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            // Issue #93 design note: this line is the user-facing
            // top-level error summary, deliberately NOT routed through
            // `tracing::error!` despite CLAUDE.md's tracing discipline.
            // Two reasons:
            //   1. Unix CLI convention is `progname: error: msg`
            //      (lowercase, colon-prefixed) — what `git`/`cargo`/
            //      `rustc` all ship. Tracing's default formatter emits
            //      `<timestamp> ERROR <module>: msg` and even with
            //      `.with_target(false).without_time()` the level
            //      prefix is uppercase `ERROR ` — visually a log line,
            //      not a CLI error.
            //   2. The dual-print concern (a deep code path emitting
            //      `tracing::error!` AND propagating the error up to
            //      this final-print) is real but bounded — call sites
            //      generally do one or the other, not both, and the
            //      two messages serve distinct purposes (contextual
            //      mid-flight log vs top-level user summary). A
            //      log-aggregation user filtering for the top-level
            //      summary can grep stderr for `^paksmith: error:`
            //      while letting tracing handle the rest.
            //
            // If a future paksmith ships as a library to be embedded
            // in a host with its own logging, the host can suppress
            // this print by intercepting the `Err(_)` before
            // `main()` returns.
            //
            // Best-effort, like `output::note`.
            let _ = writeln!(io::stderr(), "{}", output::error_line(&e.to_string()));
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_aes_key;

    /// `--jobs` is capped at parse time, so an out-of-range value is refused
    /// before any thread is spawned, and the help states the live ceiling
    /// (#807).
    #[test]
    fn jobs_is_capped_at_parse_time() {
        use clap::{CommandFactory, Parser};

        use super::commands::extract::MAX_JOBS;

        let parse = |jobs: i64| {
            let jobs = jobs.to_string();
            super::Cli::try_parse_from([
                "paksmith", "extract", "x.pak", "-o", "out", "--jobs", &jobs,
            ])
        };
        assert!(parse(MAX_JOBS).is_ok());
        let err = parse(MAX_JOBS + 1)
            .err()
            .expect("above the cap must be refused");
        assert!(
            err.to_string().contains(&format!("1..={MAX_JOBS}")),
            "got {err}"
        );

        let help = super::Cli::command()
            .find_subcommand("extract")
            .and_then(|extract| extract.get_arguments().find(|a| a.get_id() == "jobs"))
            .and_then(clap::Arg::get_help)
            .map(ToString::to_string)
            .expect("extract --jobs has help");
        assert!(
            help.contains(&format!("at most {MAX_JOBS}")),
            "got {help:?}"
        );
    }

    #[test]
    fn parse_aes_key_accepts_64_hex_no_prefix() {
        let k = parse_aes_key(&"ab".repeat(32)).unwrap();
        let _ = k;
    }

    #[test]
    fn parse_aes_key_accepts_64_hex_0x_prefix() {
        let key_str = format!("0x{}", "ab".repeat(32));
        let _ = parse_aes_key(&key_str).unwrap();
    }

    #[test]
    fn parse_aes_key_accepts_64_hex_0x_upper_prefix() {
        let key_str = format!("0X{}", "AB".repeat(32));
        let _ = parse_aes_key(&key_str).unwrap();
    }

    #[test]
    fn parse_aes_key_accepts_uppercase_hex() {
        let _ = parse_aes_key(&"AB".repeat(32)).unwrap();
    }

    #[test]
    fn parse_aes_key_known_vector_all_zeros() {
        // AesKey has no byte accessor — construction success is the invariant.
        let _ = parse_aes_key(&"00".repeat(32)).unwrap();
    }

    #[test]
    fn parse_aes_key_known_vector_fixture_key() {
        // The real_v8b_encrypted_index.pak AES key.
        let _ = parse_aes_key("94d25bc3aeb420e0be914edc9d5435a1eaab5f2864e09e94019ac205b727a7de")
            .unwrap();
    }

    #[test]
    fn parse_aes_key_rejects_63_chars() {
        // One hex char short → 31.5 bytes.
        let short = format!("{}{}", "ab".repeat(31), "a");
        assert!(parse_aes_key(&short).is_err());
    }

    #[test]
    fn parse_aes_key_rejects_65_chars() {
        let long = format!("{}{}", "ab".repeat(32), "a");
        assert!(parse_aes_key(&long).is_err());
    }

    #[test]
    fn parse_aes_key_rejects_non_hex_char() {
        // 'g' is not a valid hex digit.
        let bad = format!("g{}", "0".repeat(63));
        assert!(parse_aes_key(&bad).is_err());
    }

    #[test]
    fn parse_aes_key_rejects_empty() {
        assert!(parse_aes_key("").is_err());
    }

    #[test]
    fn parse_aes_key_error_contains_no_key_material() {
        // Error message must not echo back key chars — verify for a known-bad input.
        let bad = format!("zz{}", "00".repeat(31));
        let err = parse_aes_key(&bad).unwrap_err().to_string();
        // The raw `zz` should not appear verbatim in the error.
        assert!(
            !err.contains("zz"),
            "error message must not echo key material: {err}"
        );
    }
}
