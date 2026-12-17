use std::collections::HashSet;
use std::io::{self, IsTerminal, Write};

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{Attribute, Cell, Color, Table};
use serde::Serialize;

use paksmith_core::container::{EntryMetadata, Mount, MountedSet};

use crate::archive_set::{Mode, RunNotices};

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub(crate) enum OutputFormat {
    Auto,
    Json,
    Table,
}

impl OutputFormat {
    /// Resolve against the real stdout, noting on stderr when `Auto` became
    /// JSON because stdout isn't a TTY, so users piping into head/jq aren't
    /// surprised. The only way to resolve outside this module, so no command
    /// can skip the note; `--quiet` (#652) and `--log-json` suppress it.
    pub(crate) fn resolve_with_notice(self, quiet: bool) -> ResolvedFormat {
        let resolved = self.resolve_with_tty(std::io::stdout().is_terminal());
        if self.auto_resolved_to_json(resolved) {
            note(
                quiet,
                "stdout is not a terminal — emitting JSON. Pass --format table to force table output.",
            );
        }
        resolved
    }

    /// Pure resolution logic, taking the TTY signal as an explicit
    /// argument so the Auto branch is testable without touching
    /// stdout. [`Self::resolve_with_notice`] wires in the real
    /// `is_terminal()` probe.
    fn resolve_with_tty(self, is_tty: bool) -> ResolvedFormat {
        match self {
            Self::Json => ResolvedFormat::Json,
            Self::Table => ResolvedFormat::Table,
            Self::Auto => {
                if is_tty {
                    ResolvedFormat::Table
                } else {
                    ResolvedFormat::Json
                }
            }
        }
    }

    /// Whether resolution was an `Auto` that became JSON, the one case the
    /// note announces. Split out so the decision is unit-pinned, including
    /// the TTY leg no integration test can reach.
    fn auto_resolved_to_json(self, resolved: ResolvedFormat) -> bool {
        matches!(self, Self::Auto) && matches!(resolved, ResolvedFormat::Json)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ResolvedFormat {
    Json,
    Table,
}

/// Emit an advisory `note:` line to stderr unless `--quiet` or `--log-json`
/// (a bare line would corrupt the JSON stream). Every advisory note must
/// route through this single guarded site. `msg` is one line, written through
/// [`sanitize_for_display`]. The write is best-effort: unlike `eprintln!`, a
/// closed stderr does not panic, so the command still exits with its own
/// code.
pub(crate) fn note(quiet: bool, msg: &str) {
    if !quiet && !log_json() {
        let _ = writeln!(io::stderr(), "note: {}", sanitize_for_display(msg));
    }
}

static LOG_JSON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Record `--log-json` for [`note`]'s suppression. Set once in `main`.
pub(crate) fn set_log_json(active: bool) {
    LOG_JSON.store(active, std::sync::atomic::Ordering::Relaxed);
}

/// Whether `--log-json` is active.
pub(crate) fn log_json() -> bool {
    LOG_JSON.load(std::sync::atomic::Ordering::Relaxed)
}

/// Coerce `serde_json::Error` to `io::Error` preserving the wrapped
/// `ErrorKind`, notably `BrokenPipe`, so `main.rs`'s pipe-clean-exit
/// handler keeps working when writing JSON to stdout closed by the
/// downstream reader (e.g. `paksmith inspect ... | head -1`).
///
/// Takes its argument by value because the canonical call site is
/// `.map_err(serde_json_to_io)`, whose closure receives the error
/// owned. A `&Error` signature would force every caller into a
/// `|e| serde_json_to_io(&e)` shim, defeating the helper.
#[allow(clippy::needless_pass_by_value)]
pub(crate) fn serde_json_to_io(e: serde_json::Error) -> io::Error {
    e.io_error_kind()
        .map_or_else(|| io::Error::other(e.to_string()), io::Error::from)
}

/// Pretty-print `value` as JSON to `w` through [`JsonTerminalSafe`], then a
/// newline: DEL, C1 and the Bidi_Control characters come out as `\uXXXX`
/// escapes, and the decoded value is unchanged.
pub(crate) fn write_json<T: Serialize + ?Sized>(w: &mut dyn Write, value: &T) -> io::Result<()> {
    serde_json::to_writer_pretty(JsonTerminalSafe(&mut *w), value).map_err(serde_json_to_io)?;
    writeln!(w)
}

/// Write `value` as pretty JSON to stdout, then a newline.
///
/// Streaming to a locked `BufWriter` rather than `println!("{}",
/// to_string_pretty(..)?)` is load-bearing, not stylistic: `println!`
/// PANICS when the downstream reader closes the pipe (`… | head -1`),
/// exiting 101 — a code the shipped scheme does not contain (SPEC: "0
/// success, including BrokenPipe on stdout"). [`write_json`] instead
/// yields `Io(BrokenPipe)`, which `main.rs` maps to a clean 0.
///
/// In the field the bug is payload-size dependent: a document smaller than
/// the 64 KiB pipe buffer lands before the reader exits and appears to work.
/// A test only sees the panic when the reader is closed before the write.
/// Reach for this helper for any new JSON surface that owns stdout for the
/// whole command.
///
/// Not for a caller that already holds a stdout `BufWriter`, as
/// `print_entries` does: the stdout lock is reentrant, so a second one
/// interleaves the output instead of deadlocking. Such a caller uses
/// [`write_json`] directly.
pub(crate) fn print_json<T: Serialize>(value: &T) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    write_json(&mut out, value)?;
    // Explicit: `BufWriter::drop` also flushes but SWALLOWS the error, so
    // without this the pipe-closed signal is lost before `?` can see it.
    out.flush()
}

/// Write one human-readable line to stdout, through [`sanitize_for_display`],
/// so `line` must not hold line breaks, tabs or other controls of its own.
///
/// Exists for the same reason as [`print_json`] — a bare `println!` panics
/// with exit 101 on a closed pipe instead of routing `BrokenPipe` to
/// `main.rs`'s clean-exit handler. The table renderers in `output.rs`
/// already write through a `BufWriter`; the `profile` family did not, so its
/// single-line messages panicked — e.g. `no profiles` on an empty store, or a
/// mutation's confirmation. (`profile list` with rows goes through `list()`'s
/// own `BufWriter`, not this helper.)
pub(crate) fn print_line(line: &str) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    writeln!(out, "{}", sanitize_for_display(line))?;
    out.flush()
}

/// Write `notices`' table lines to `out`, each after `indent`, their
/// archive-derived text sanitized: `SKIPPED <archive>: <reason>: <error>`
/// for each archive left out, then ``MOUNT FALLBACK <archive>: invalid
/// mount point `<mount point>`: <error>`` for each refused mount point, and
/// `DISCOVERY SKIPPED <path>: <reason>[: <error>]` for each entry a
/// directory argument's search or a `--loose` listing left out.
pub(crate) fn write_notices(
    out: &mut dyn Write,
    notices: &RunNotices,
    indent: &str,
) -> io::Result<()> {
    for s in &notices.skipped {
        let archive = sanitize_for_display(&s.archive);
        let error = sanitize_for_display(&s.error);
        writeln!(out, "{indent}SKIPPED {archive}: {}: {error}", s.reason)?;
    }
    for f in &notices.mount_fallbacks {
        let archive = sanitize_for_display(&f.archive);
        let mount_point = sanitize_for_display(&f.mount_point);
        let error = sanitize_for_display(&f.error);
        writeln!(
            out,
            "{indent}MOUNT FALLBACK {archive}: invalid mount point `{mount_point}`: {error}"
        )?;
    }
    for d in &notices.discovery_skipped {
        let path = sanitize_for_display(&d.path);
        let error = d.error.as_deref().map(sanitize_for_display);
        let error = error.map(|e| format!(": {e}")).unwrap_or_default();
        let reason = d.reason.as_str();
        writeln!(out, "{indent}DISCOVERY SKIPPED {path}: {reason}{error}")?;
    }
    Ok(())
}

/// The `paksmith: error:` line for `message`. Each of its lines goes through
/// [`sanitize_for_display`] on its own, so a multi-line message such as a
/// regex diagnostic keeps its layout, and every line after the first is
/// indented, so a line break inside quoted archive text cannot start a line
/// that reads as another error.
pub(crate) fn error_line(message: &str) -> String {
    let lines: Vec<_> = message.split('\n').map(sanitize_for_display).collect();
    format!("paksmith: error: {}", lines.join("\n  "))
}

/// `list`/`search` JSON schema version (#652). COMMAND-SHARED on
/// purpose, unlike `inspect`/`extract`'s command-local versions: both
/// commands emit the same `EntryRow` shape through the same
/// `print_entries` writer, so the schema IS shared — versioning it
/// twice would let the numbers drift apart while describing identical
/// bytes. Bump on a BREAKING change to `EntryRow` or the envelope.
/// Additive optional keys don't bump it: each row's `source` (#655) and
/// `shadowed` (#1084), and the envelope's `skipped`, `mount_fallbacks` and
/// `discovery_skipped` (#1084), each absent when empty or false. 2 since
/// #1084: an archive's `path` values sit under its mount point.
const ENTRIES_SCHEMA_VERSION: u32 = 2;

/// The `{"schema_version": 2, "entries": [...]}` envelope for
/// `list`/`search` JSON (SPEC: "JSON output is stable and structured").
/// A NAMED `entries` key rather than inspect's `#[serde(flatten)]`
/// trick — an array cannot flatten into an object. `schema_version` is
/// declared first so serde emits it first (raw-byte ordering is pinned
/// by `list_and_search_json_carry_schema_version_envelope`).
#[derive(Serialize)]
struct EntriesOutput<'a> {
    schema_version: u32,
    entries: Vec<EntryRow<'a>>,
    #[serde(flatten)]
    notices: &'a RunNotices,
}

#[derive(Serialize)]
struct EntryRow<'a> {
    path: &'a str,
    size: u64,
    compressed_size: u64,
    compressed: bool,
    encrypted: bool,
    /// Which archive the entry came from, present whenever the run reads
    /// a set of archives ([`Mode::Set`]). One archive path's rows carry
    /// none, so ENTRIES_SCHEMA_VERSION doesn't bump for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'a str>,
    /// A later archive in the set serves this path. Present, as `true`,
    /// only in grouped output.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    shadowed: bool,
}

/// The fields the entry writers actually render, owned.
///
/// `list`/`search` retain one of these per entry for the whole run, so
/// what the CLI carries is bounded by what it prints (#662).
/// Retaining [`EntryMetadata`] instead would also carry the GUI-facing
/// detail fields — offset, compression-method name, stored SHA-1 —
/// which no CLI writer reads; on a multi-archive `list` that is tens of
/// megabytes of never-read payload per million entries. Built during
/// [`entry_groups`], so the core value is dropped as the iterator
/// advances.
#[derive(Debug, Clone)]
pub(crate) struct EntryRowData {
    pub(crate) path: String,
    pub(crate) uncompressed_size: u64,
    pub(crate) compressed_size: u64,
    pub(crate) is_compressed: bool,
    pub(crate) is_encrypted: bool,
    pub(crate) shadowed: bool,
}

impl EntryRowData {
    /// Consumes the metadata so the path `entries()` already allocated
    /// is MOVED, not copied — narrowing must not cost an allocation per
    /// entry to save bytes per entry.
    pub(crate) fn from_metadata(e: EntryMetadata) -> Self {
        Self {
            uncompressed_size: e.uncompressed_size(),
            compressed_size: e.compressed_size(),
            is_compressed: e.is_compressed(),
            is_encrypted: e.is_encrypted(),
            shadowed: false,
            path: e.into_path(),
        }
    }
}

/// Each mount's rows, in mount order, that `keep` accepts: every copy of a
/// path, each at its mount's virtual root. For JSON, the only output that
/// renders `shadowed`, a row is marked shadowed when a later mount also
/// serves its path; table rows are never marked.
///
/// JSON over several mounts first collects every winning path of every
/// mount, so it holds each path twice over while the rows are built,
/// whatever `keep` accepts. One mount shadows nothing, and a table never
/// reads the mark, so both skip that.
///
/// # Errors
///
/// The errors of [`MountedSet::winning_paths`].
pub(crate) fn entry_groups(
    set: &MountedSet,
    format: ResolvedFormat,
    keep: impl Fn(&EntryRowData) -> bool,
) -> paksmith_core::Result<Vec<(std::path::PathBuf, Vec<EntryRowData>)>> {
    let renders_shadowed = match format {
        ResolvedFormat::Json => true,
        ResolvedFormat::Table => false,
    };
    let shadow = renders_shadowed && set.mounts().len() > 1;
    let winning = if shadow {
        set.winning_paths(|_| true)?
    } else {
        Vec::new()
    };
    let rows = |mount: &Mount, winners: Option<&Vec<String>>| {
        let won: Option<HashSet<&str>> = winners.map(|w| w.iter().map(String::as_str).collect());
        let root = mount.virtual_root();
        let all_rows = mount.reader().entries().map(|e| {
            let mut row = EntryRowData::from_metadata(e);
            row.path.insert_str(0, root);
            row.shadowed = won.as_ref().is_some_and(|w| !w.contains(row.path.as_str()));
            row
        });
        all_rows.filter(|row| keep(row)).collect()
    };
    let groups = set.mounts().iter().enumerate();
    Ok(groups
        .map(|(i, m)| (m.source().to_path_buf(), rows(m, winning.get(i))))
        .collect())
}

impl<'a> EntryRow<'a> {
    fn new(e: &'a EntryRowData, source: Option<&'a str>) -> Self {
        Self {
            path: &e.path,
            size: e.uncompressed_size,
            compressed_size: e.compressed_size,
            compressed: e.is_compressed,
            encrypted: e.is_encrypted,
            shadowed: e.shadowed,
            source,
        }
    }
}

fn print_entries(
    entries: &[EntryRowData],
    notices: &RunNotices,
    format: ResolvedFormat,
) -> io::Result<()> {
    let stdout = io::stdout();
    let stdout_lock = stdout.lock();
    // Wrap stdout in a `BufWriter` so per-entry writes coalesce into
    // 8 KiB batches before hitting the kernel. On a pipe (the JSON path's
    // typical caller is a pipe to `jq` or similar), an unbuffered
    // `StdoutLock` issues one write syscall per `serde_json` field —
    // tens of thousands per large pak. The explicit `flush()` below
    // preserves BrokenPipe routing through `?`; `BufWriter::drop` also
    // flushes but swallows errors, so callers would lose pipe-closed
    // signalling without the explicit pass.
    let mut out = io::BufWriter::new(stdout_lock);
    match format {
        ResolvedFormat::Json => {
            let envelope = EntriesOutput {
                schema_version: ENTRIES_SCHEMA_VERSION,
                entries: entries.iter().map(|e| EntryRow::new(e, None)).collect(),
                notices,
            };
            write_json(&mut out, &envelope)?;
        }
        ResolvedFormat::Table => {
            let table = build_entries_table(entries, styling_enabled(std::env::var_os("NO_COLOR")));
            writeln!(out, "{table}")?;
            write_notices(&mut out, notices, "")?;
        }
    }
    out.flush()?;
    Ok(())
}

/// Whether to ATTACH styles to the entries table, per the `NO_COLOR`
/// convention (<https://no-color.org>): enabled iff the variable is
/// absent or present-but-empty. Pure and polarity-complete in ONE fn
/// (like [`OutputFormat::resolve_with_tty`], and for the same reason):
/// a black-box test cannot see this decision — comfy-table suppresses
/// ANSI off-TTY whichever way it goes — so the whole contract is
/// unit-pinned here. `print_entries` wires in the real env read.
fn styling_enabled(no_color: Option<std::ffi::OsString>) -> bool {
    no_color.is_none_or(|v| v.is_empty())
}

/// Route entry output for a command that may span archives (#655): one
/// explicit archive path ([`Mode::Single`]) keeps the ungrouped writer,
/// whose rows carry no `source`; a set renders grouped.
pub(crate) fn print_entry_groups(
    groups: &[(std::path::PathBuf, Vec<EntryRowData>)],
    mode: Mode,
    notices: &RunNotices,
    format: ResolvedFormat,
) -> io::Result<()> {
    match (mode, groups) {
        (Mode::Single, [(_, entries)]) => print_entries(entries, notices, format),
        _ => print_entries_grouped(groups, notices, format),
    }
}

/// Multi-archive variant of [`print_entries`] for a set of archives
/// (#655): entries grouped by source archive.
///
/// JSON keeps the same `{schema_version, entries}` envelope with each
/// row carrying an additive `source` key (the archive path, display
/// form). Table mode is rendered by [`render_entry_groups`]. One archive
/// path given alone ([`Mode::Single`]) never routes here, so its rows
/// carry no `source`.
fn print_entries_grouped(
    groups: &[(std::path::PathBuf, Vec<EntryRowData>)],
    notices: &RunNotices,
    format: ResolvedFormat,
) -> io::Result<()> {
    let stdout = io::stdout();
    let stdout_lock = stdout.lock();
    let mut out = io::BufWriter::new(stdout_lock);
    match format {
        ResolvedFormat::Json => {
            // Owned display strings must outlive the rows that
            // borrow them — this vec exists for the lifetime, not
            // for iteration convenience.
            let sources: Vec<String> = groups
                .iter()
                .map(|(p, _)| p.display().to_string())
                .collect();
            let envelope = EntriesOutput {
                schema_version: ENTRIES_SCHEMA_VERSION,
                entries: groups
                    .iter()
                    .zip(&sources)
                    .flat_map(|((_, entries), src)| {
                        entries
                            .iter()
                            .map(move |e| EntryRow::new(e, Some(src.as_str())))
                    })
                    .collect(),
                notices,
            };
            write_json(&mut out, &envelope)?;
        }
        ResolvedFormat::Table => {
            let styled = styling_enabled(std::env::var_os("NO_COLOR"));
            write!(out, "{}", render_entry_groups(groups, styled))?;
            write_notices(&mut out, notices, "")?;
        }
    }
    out.flush()?;
    Ok(())
}

/// Pure renderer for the grouped TABLE view: one sanitized
/// `pak: <path>` header per group, that group's table (newline-
/// terminated), and a blank line between groups. Split from the writer
/// so the frame is unit-pinned — a black-box test cannot see the
/// styling decision, and the integration suites only exercise JSON.
fn render_entry_groups(groups: &[(std::path::PathBuf, Vec<EntryRowData>)], style: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (i, (pak, entries)) in groups.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let _ = writeln!(
            out,
            "pak: {}",
            sanitize_for_display(&pak.display().to_string())
        );
        let _ = writeln!(out, "{}", build_entries_table(entries, style));
    }
    out
}

/// Build the `list`/`search` entries table (SPEC Design Principles:
/// "column alignment and color when TTY-attached, plain when piped").
///
/// `style = true` attaches the colors/attributes; comfy-table then
/// applies them ONLY when stdout is a TTY (`should_style`), so piped
/// output stays plain with no extra gating here. `style = false`
/// (the `NO_COLOR` path) builds plain cells outright, so not even a
/// TTY gets ANSI. The split keeps the styling decision unit-testable:
/// tests render with `enforce_styling()` — which would override a
/// `force_no_tty()`-based gate but cannot conjure styles that were
/// never attached.
// `unused_results` allow: comfy-table's builder returns `&mut Table`
// for chaining; discarding is the documented call shape.
#[allow(unused_results)]
fn build_entries_table(entries: &[EntryRowData], style: bool) -> Table {
    let header = |text: &str| {
        if style {
            Cell::new(text)
                .add_attribute(Attribute::Bold)
                .fg(Color::Cyan)
        } else {
            Cell::new(text)
        }
    };
    // "yes" is the signal state in both flag columns; color it so the
    // eye can scan a big table for encrypted/compressed entries.
    let flag_cell = |val: bool, yes_color: Color| {
        if val {
            let cell = Cell::new("yes");
            if style { cell.fg(yes_color) } else { cell }
        } else {
            Cell::new("no")
        }
    };

    let mut table = Table::new();
    table.load_style(UTF8_FULL_CONDENSED);
    table.set_header(vec![
        header("Path"),
        header("Size"),
        header("Compressed"),
        header("Encrypted"),
    ]);
    for entry in entries {
        table.add_row(vec![
            Cell::new(sanitize_for_display(&entry.path)),
            Cell::new(format_size(entry.uncompressed_size)),
            flag_cell(entry.is_compressed, Color::Green),
            flag_cell(entry.is_encrypted, Color::Yellow),
        ]);
    }
    table
}

/// Replace each [`is_terminal_hazard`] character (ESC, BEL, the U+009B
/// CSI, a bidi override, ...) with U+FFFD in untrusted text bound for human
/// display, whether or not the output is a terminal: a piped table gets
/// paged into one later. Every line the CLI writes itself that interpolates
/// archive-, registry- or store-derived text goes through this: the tables,
/// [`note`], [`print_line`] and [`error_line`]. Log records do not: tracing's
/// text format Debug-escapes plain `String` fields instead (see core's
/// `tests/no_display_sigil.rs`), and `--log-json` writes through
/// [`JsonTerminalSafe`].
///
/// JSON on stdout does not either: fields such as `path` and `id` are fed
/// back into later commands and must round-trip, so [`write_json`] writes
/// these characters, wherever a value holds one, as JSON escapes instead,
/// which decode to the exact text.
pub(crate) fn sanitize_for_display(s: &str) -> std::borrow::Cow<'_, str> {
    if s.chars().any(is_terminal_hazard) {
        std::borrow::Cow::Owned(
            s.chars()
                .map(|c| if is_terminal_hazard(c) { '\u{FFFD}' } else { c })
                .collect(),
        )
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

/// Whether `c` must not reach a terminal raw: a Unicode control (C0, DEL,
/// C1) or one of the 12 Bidi_Control characters, which reorder the text
/// around them on screen.
#[must_use]
pub(crate) fn is_terminal_hazard(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// `io::Write` over serialized JSON that rewrites DEL, C1 and the
/// Bidi_Control characters as `\uXXXX`. Lossless: outside strings JSON holds
/// none of them, and inside a string the escape decodes to the same
/// character. C0 passes through, because serde_json already escapes it
/// inside strings and outside them it is structural whitespace. Each `write`
/// makes at most one inner `write_all`, so over `Stderr`, whose `write_all`
/// holds its lock throughout, a record handed to one `write` is not
/// interleaved with another thread's writes through `io::stderr()`. Input
/// that is not whole UTF-8 is rejected with `InvalidData`, and nothing is
/// written. It must be the outermost writer: an error after a partial inner
/// write reports nothing written, so a buffering wrapper such as `BufWriter`
/// would send that part again.
pub(crate) struct JsonTerminalSafe<W>(pub(crate) W);

impl<W: Write> Write for JsonTerminalSafe<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text =
            std::str::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.0.write_all(escape_json_hazards(text).as_bytes())?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// A terminal hazard that serde_json leaves raw: DEL, C1 or a Bidi_Control
/// character. It escapes C0 itself.
#[must_use]
fn is_json_hazard(c: char) -> bool {
    c >= '\u{7f}' && is_terminal_hazard(c)
}

/// `s` with each [`is_json_hazard`] character written as `\uXXXX`.
#[must_use]
fn escape_json_hazards(s: &str) -> std::borrow::Cow<'_, str> {
    use std::fmt::Write as _;

    let Some(first) = s.find(is_json_hazard) else {
        return std::borrow::Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len());
    out.push_str(&s[..first]);
    for c in s[first..].chars() {
        if is_json_hazard(c) {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

// `bytes as f64` loses precision past 2^53, but the output is `{:.1}`
// (one decimal place) — any precision past `f64`'s 52-bit mantissa is
// rounded away before display. Even at TiB scale, the worst-case
// display error is ~1 KiB in 1 TiB, far below display resolution. The
// widening cast on the divisor (`KIB`/`MIB`/.. `u64 → f64`) is
// similarly bounded by the constants themselves being well within
// f64's exact-integer range.
//
// Issue #93: ladder extends past MiB to GiB and TiB. Entries can be
// up to `MAX_UNCOMPRESSED_ENTRY_BYTES = 8 GiB` (per pak/mod.rs); pre-
// fix the table printed "8192.0 MiB" instead of "8.0 GiB" at the cap.
// TiB tier is forward-compat for any future cap loosening.
#[allow(clippy::cast_precision_loss)]
fn format_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    const TIB: u64 = GIB * 1024;
    if bytes < KIB {
        format!("{bytes} B")
    } else if bytes < MIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else if bytes < GIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes < TIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{:.1} TiB", bytes as f64 / TIB as f64)
    }
}

#[cfg(test)]
mod grouped_render_tests {
    use paksmith_core::container::{EntryFlags, EntryMetadata};

    use super::*;

    pub(super) fn one_entry(path: &str) -> Vec<EntryRowData> {
        vec![EntryRowData::from_metadata(EntryMetadata::new(
            path.into(),
            10,
            20,
            EntryFlags::NONE,
        ))]
    }

    /// The two-hop path from a core `EntryMetadata` to the JSON row
    /// crosses two pairs of adjacent same-typed `u64` fields
    /// (uncompressed/compressed size) — once in
    /// `EntryRowData::from_metadata`, once in `EntryRow::new` — and
    /// neither hop had any test asserting the VALUES, so a swap at
    /// either would ship a JSON contract that reports each size as the
    /// other. Distinct values make a swap fail here.
    #[test]
    fn entry_row_data_carries_each_size_to_its_own_json_field() {
        let meta = EntryMetadata::new(
            "Game/a.uasset".into(),
            300,
            1000,
            EntryFlags::NONE.compressed(),
        );
        let row = EntryRowData::from_metadata(meta);
        assert_eq!(row.uncompressed_size, 1000, "hop 1: uncompressed");
        assert_eq!(row.compressed_size, 300, "hop 1: compressed");

        let json = serde_json::to_value(EntryRow::new(&row, None)).unwrap();
        assert_eq!(json["size"], 1000, "hop 2: `size` is the UNCOMPRESSED size");
        assert_eq!(json["compressed_size"], 300, "hop 2: compressed");
        assert_eq!(json["compressed"], true);
        assert_eq!(json["encrypted"], false);
        assert_eq!(json["path"], "Game/a.uasset");
    }

    /// The grouped frame: one `pak:` header per group, each table
    /// newline-terminated, ONE blank line between groups, and the whole
    /// render ends with a newline. (The integration suites only
    /// exercise JSON; this is the sole pin on the grouped layout, and
    /// `unstyled_table_renders_condensed_utf8_frame` pins the table's own
    /// box frame.)
    #[test]
    fn grouped_frame_headers_separator_and_trailing_newline() {
        let groups = vec![
            (
                std::path::PathBuf::from("/a/base.pak"),
                one_entry("Game/a.txt"),
            ),
            (
                std::path::PathBuf::from("/a/patch.pak"),
                one_entry("Game/b.txt"),
            ),
        ];
        let out = render_entry_groups(&groups, false);
        assert!(out.starts_with("pak: /a/base.pak\n"), "first header: {out}");
        assert!(
            out.contains("\n\npak: /a/patch.pak\n"),
            "one blank line between groups: {out}"
        );
        assert!(out.ends_with('\n'), "newline-terminated: {out:?}");
        assert!(
            !out.ends_with("\n\n"),
            "no trailing blank line after the last group: {out:?}"
        );
        assert_eq!(out.matches("pak: ").count(), 2, "one header per group");
    }

    /// A hostile pak path (C0 controls from a crafted store/dir name)
    /// is neutralized in the human header, same policy as entry paths.
    #[test]
    fn grouped_header_sanitizes_control_chars() {
        let groups = vec![(
            std::path::PathBuf::from("/a/evil\x1b[31m.pak"),
            one_entry("Game/a.txt"),
        )];
        let out = render_entry_groups(&groups, false);
        assert!(
            !out.contains('\x1b'),
            "escape byte must not reach the terminal: {out:?}"
        );
        assert!(out.contains('\u{FFFD}'), "replacement char instead: {out}");
    }
}

#[cfg(test)]
mod table_style_tests {
    use paksmith_core::container::{EntryFlags, EntryMetadata};

    use super::*;

    fn entries() -> Vec<EntryRowData> {
        [
            EntryMetadata::new(
                "Game/enc.uasset".into(),
                10,
                20,
                EntryFlags::NONE.encrypted(),
            ),
            EntryMetadata::new(
                "Game/comp.uasset".into(),
                10,
                20,
                EntryFlags::NONE.compressed(),
            ),
            EntryMetadata::new("Game/plain.txt".into(), 10, 20, EntryFlags::NONE),
        ]
        .into_iter()
        .map(EntryRowData::from_metadata)
        .collect()
    }

    /// `enforce_styling()` renders the attached styles even off-TTY, so
    /// the test can observe the ANSI bytes the SPEC's "color when
    /// TTY-attached" clause produces on a real terminal.
    #[test]
    fn styled_table_attaches_ansi_when_forced() {
        let mut table = build_entries_table(&entries(), true);
        let _ = table.enforce_styling();
        let rendered = table.to_string();
        assert!(
            rendered.contains("\u{1b}[1m"),
            "header must be bold: {rendered}"
        );
        assert!(
            rendered.contains("\u{1b}[38;5;14m"),
            "header must be cyan: {rendered}"
        );
        // 4 headers + the encrypted-yes + compressed-yes cells all carry
        // a foreground color — dropping .fg from flag_cell would fail
        // this count even with the header styles intact.
        assert!(
            rendered.matches("\u{1b}[38;5;").count() >= 6,
            "the two 'yes' flag cells must be colored too: {rendered}"
        );
    }

    /// `style = false` (the NO_COLOR path) attaches nothing — even
    /// `enforce_styling()` cannot conjure escapes that were never set.
    #[test]
    fn unstyled_table_has_no_ansi_even_when_forced() {
        let mut table = build_entries_table(&entries(), false);
        let _ = table.enforce_styling();
        let rendered = table.to_string();
        assert!(
            !rendered.contains('\u{1b}'),
            "NO_COLOR table must be ANSI-free: {rendered}"
        );
        // Content survives unstyled.
        assert!(rendered.contains("Game/enc.uasset") && rendered.contains("yes"));
    }

    /// Hostile pak paths cannot inject terminal escapes through the
    /// table: every control char (ESC, BEL, C1 CSI, …) is replaced
    /// before the cell is built — even under forced styling.
    #[test]
    fn hostile_path_control_chars_are_neutralized() {
        let hostile = vec![EntryRowData::from_metadata(EntryMetadata::new(
            "Game/\u{1b}]0;pwned\u{7}/\u{9b}2Jx.uasset".into(),
            10,
            20,
            EntryFlags::NONE,
        ))];
        // Unstyled: the ONLY possible ESC source would be the hostile
        // path, so the render must be entirely control-char-free.
        let plain = build_entries_table(&hostile, false).to_string();
        assert!(
            !plain.contains('\u{1b}') && !plain.contains('\u{7}') && !plain.contains('\u{9b}'),
            "control chars from the pak path must be neutralized: {plain:?}"
        );
        assert!(
            plain.contains('\u{FFFD}'),
            "replacement char must mark the stripped spots: {plain:?}"
        );
        // The harmless residue stays visible — only the control bytes
        // are stripped, so the user can still SEE something was there.
        assert!(
            plain.contains("]0;pwned"),
            "non-control residue must stay visible: {plain:?}"
        );

        // Styled: the table's own ANSI is present, but the hostile BEL /
        // C1-CSI still cannot survive.
        let mut styled_table = build_entries_table(&hostile, true);
        let _ = styled_table.enforce_styling();
        let styled = styled_table.to_string();
        assert!(
            !styled.contains('\u{7}') && !styled.contains('\u{9b}'),
            "hostile BEL/CSI must not survive styled rendering: {styled:?}"
        );
    }

    /// Each range edge from both sides: Cc (C0, DEL, C1) and the 12
    /// Bidi_Control characters are hazards; their neighbours are not.
    #[test]
    fn is_terminal_hazard_matches_controls_and_bidi_controls() {
        let hazards = [
            '\u{0}', '\u{1f}', '\u{7f}', '\u{80}', '\u{9f}', '\u{61c}', '\u{200e}', '\u{200f}',
            '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ];
        let safe = [
            ' ', '~', '\u{a0}', '\u{61b}', '\u{61d}', '\u{200d}', '\u{2010}', '\u{2029}',
            '\u{202f}', '\u{2065}', '\u{206a}', 'é', '日',
        ];
        for c in hazards {
            assert!(is_terminal_hazard(c), "{c:?} must be a hazard");
        }
        for c in safe {
            assert!(!is_terminal_hazard(c), "{c:?} must not be a hazard");
        }
    }

    #[test]
    fn sanitize_replaces_bidi_overrides() {
        assert_eq!(sanitize_for_display("a\u{202e}b"), "a\u{FFFD}b");
        assert!(matches!(
            sanitize_for_display("plain/path.uasset"),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    /// A right-to-left override in a pak path would reorder the rest of
    /// the row on screen; the table shows U+FFFD in its place.
    #[test]
    fn entries_table_neutralizes_a_bidi_override() {
        let hostile = vec![EntryRowData::from_metadata(EntryMetadata::new(
            "Game/\u{202e}txt.exe".into(),
            10,
            20,
            EntryFlags::NONE,
        ))];
        let rendered = build_entries_table(&hostile, false).to_string();
        assert!(!rendered.contains('\u{202e}'), "{rendered:?}");
        assert!(rendered.contains("Game/\u{FFFD}txt.exe"), "{rendered:?}");
    }

    /// Pins the exact frame: `UTF8_FULL_CONDENSED` (no row separators,
    /// `┆` column dividers). The tests above only probe substrings, so a
    /// dropped or swapped preset would otherwise pass unnoticed.
    #[test]
    fn unstyled_table_renders_condensed_utf8_frame() {
        let expected = [
            "┌──────────────────┬──────┬────────────┬───────────┐",
            "│ Path             ┆ Size ┆ Compressed ┆ Encrypted │",
            "╞══════════════════╪══════╪════════════╪═══════════╡",
            "│ Game/enc.uasset  ┆ 20 B ┆ no         ┆ yes       │",
            "│ Game/comp.uasset ┆ 20 B ┆ yes        ┆ no        │",
            "│ Game/plain.txt   ┆ 20 B ┆ no         ┆ no        │",
            "└──────────────────┴──────┴────────────┴───────────┘",
        ]
        .join("\n");
        assert_eq!(build_entries_table(&entries(), false).to_string(), expected);
    }

    /// `set_width` stands in for a narrow terminal. The table keeps
    /// comfy-table's default `Disabled` arrangement, which ignores it, so a
    /// long path is neither wrapped nor cut short with a truncation indicator.
    #[test]
    fn long_path_is_not_wrapped_or_truncated_at_narrow_width() {
        let long = format!("Game/{}.uasset", "a".repeat(200));
        let mut table = build_entries_table(&grouped_render_tests::one_entry(&long), false);
        let _ = table.set_width(40);
        let rendered = table.to_string();
        assert!(
            rendered.contains(&long),
            "path must render whole: {rendered}"
        );
    }

    /// no-color.org contract, full polarity: absent or empty → styled;
    /// present-and-non-empty → plain. This IS the whole NO_COLOR
    /// decision (nothing else composes on top), so an inversion cannot
    /// hide from the suite.
    #[test]
    fn styling_enabled_no_color_contract() {
        assert!(styling_enabled(None));
        assert!(styling_enabled(Some("".into())));
        assert!(!styling_enabled(Some("1".into())));
        assert!(!styling_enabled(Some("anything".into())));
    }
}

#[cfg(test)]
mod resolve_tests {
    use super::{OutputFormat, ResolvedFormat};

    #[test]
    fn explicit_json_ignores_tty() {
        assert!(matches!(
            OutputFormat::Json.resolve_with_tty(true),
            ResolvedFormat::Json
        ));
        assert!(matches!(
            OutputFormat::Json.resolve_with_tty(false),
            ResolvedFormat::Json
        ));
    }

    #[test]
    fn explicit_table_ignores_tty() {
        assert!(matches!(
            OutputFormat::Table.resolve_with_tty(true),
            ResolvedFormat::Table
        ));
        assert!(matches!(
            OutputFormat::Table.resolve_with_tty(false),
            ResolvedFormat::Table
        ));
    }

    #[test]
    fn auto_picks_table_on_tty() {
        assert!(matches!(
            OutputFormat::Auto.resolve_with_tty(true),
            ResolvedFormat::Table
        ));
    }

    #[test]
    fn auto_picks_json_when_piped() {
        assert!(matches!(
            OutputFormat::Auto.resolve_with_tty(false),
            ResolvedFormat::Json
        ));
    }

    /// The TTY leg of the auto-JSON note: `assert_cmd` always pipes stdout,
    /// so no integration test reaches `Auto` on a terminal.
    #[test]
    fn only_auto_off_a_tty_is_announced() {
        for (format, is_tty, announced) in [
            (OutputFormat::Auto, false, true),
            (OutputFormat::Auto, true, false),
            (OutputFormat::Json, false, false),
            (OutputFormat::Json, true, false),
            (OutputFormat::Table, false, false),
            (OutputFormat::Table, true, false),
        ] {
            assert_eq!(
                format.auto_resolved_to_json(format.resolve_with_tty(is_tty)),
                announced,
                "{format:?} with tty={is_tty}"
            );
        }
    }
}

#[cfg(test)]
mod error_line_tests {
    use super::error_line;

    #[test]
    fn a_one_line_message_follows_the_prefix_neutralized() {
        assert_eq!(
            error_line("entry not found: `a\u{1b}[2Jb`"),
            "paksmith: error: entry not found: `a\u{FFFD}[2Jb`"
        );
    }

    /// Each line is neutralized on its own and every continuation line is
    /// indented by the same two spaces, so a caret under a column stays
    /// under it.
    #[test]
    fn a_multi_line_message_keeps_its_lines_indented() {
        assert_eq!(
            error_line("bad pattern:\n    a(\x1b\n     ^\nerror: unclosed"),
            "paksmith: error: bad pattern:\n      a(\u{FFFD}\n       ^\n  error: unclosed"
        );
    }
}

#[cfg(test)]
mod format_size_tests {
    use super::format_size;

    /// Issue #93: pin every tier boundary so a regression that
    /// reorders the ladder or off-by-ones a comparator surfaces here
    /// instead of in user-facing `paksmith list` output.
    #[test]
    fn each_tier_renders_correctly() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1024), "1.0 KiB");
        assert_eq!(format_size(1024 * 1024 - 1), "1024.0 KiB");
        assert_eq!(format_size(1024 * 1024), "1.0 MiB");
        assert_eq!(format_size(1024 * 1024 * 1024 - 1), "1024.0 MiB");
        assert_eq!(format_size(1024 * 1024 * 1024), "1.0 GiB");
        // Pin the MAX_UNCOMPRESSED_ENTRY_BYTES = 8 GiB case explicitly:
        // pre-#93 this rendered as "8192.0 MiB", not "8.0 GiB".
        assert_eq!(format_size(8 * 1024 * 1024 * 1024), "8.0 GiB");
        assert_eq!(format_size(1024_u64.pow(4) - 1), "1024.0 GiB");
        assert_eq!(format_size(1024_u64.pow(4)), "1.0 TiB");
        // Beyond TiB: stays in TiB tier (no PiB tier — wildly beyond
        // anything realistic for a single pak entry).
        assert_eq!(format_size(2 * 1024_u64.pow(4)), "2.0 TiB");
    }
}

#[cfg(test)]
mod json_terminal_safe_tests {
    use std::borrow::Cow;

    use super::*;

    /// Records the escaper's `write` calls, taking at most `accept` bytes
    /// from each.
    struct RecordingWriter {
        accept: usize,
        writes: usize,
        bytes: Vec<u8>,
    }

    impl RecordingWriter {
        fn accepting(accept: usize) -> Self {
            Self {
                accept,
                writes: 0,
                bytes: Vec::new(),
            }
        }
    }

    impl Write for RecordingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let taken = buf.len().min(self.accept);
            self.writes += 1;
            self.bytes.extend_from_slice(&buf[..taken]);
            Ok(taken)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn escape_json_hazards_escapes_del_c1_and_bidi_only() {
        assert_eq!(
            escape_json_hazards("a\u{7f}b\u{9b}c\u{202e}d\n\u{1b}é"),
            "a\\u007fb\\u009bc\\u202ed\n\u{1b}é"
        );
        assert!(matches!(escape_json_hazards("plain é\n"), Cow::Borrowed(_)));
    }

    /// DEL, the 32 C1 controls and the 12 Bidi_Control characters, every
    /// one inside the BMP, so the four hex digits of `\uXXXX` reach each.
    #[test]
    fn json_hazards_are_del_c1_and_bidi_all_in_the_bmp() {
        let hazards: Vec<char> = (char::MIN..=char::MAX)
            .filter(|&c| is_json_hazard(c))
            .collect();
        assert_eq!(hazards.len(), 1 + 32 + 12, "{hazards:?}");
        assert!(hazards.iter().all(|&c| u32::from(c) <= 0xFFFF));
    }

    #[test]
    fn json_terminal_safe_writes_once_and_reports_the_input_length() {
        let line = "{\"m\":\"a\u{9b}b\"}\n";
        let mut w = JsonTerminalSafe(RecordingWriter::accepting(usize::MAX));

        assert_eq!(w.write(line.as_bytes()).unwrap(), line.len());
        assert_eq!(w.0.writes, 1);
        assert_eq!(w.0.bytes, b"{\"m\":\"a\\u009bb\"}\n");
    }

    /// A sink that takes a few bytes per `write` still receives the whole
    /// escaped record from one call.
    #[test]
    fn json_terminal_safe_finishes_the_record_on_a_short_writing_sink() {
        let line = "{\"m\":\"a\u{9b}b\"}\n";
        let mut w = JsonTerminalSafe(RecordingWriter::accepting(3));

        assert_eq!(w.write(line.as_bytes()).unwrap(), line.len());
        assert_eq!(w.0.bytes, b"{\"m\":\"a\\u009bb\"}\n");
    }

    #[test]
    fn json_terminal_safe_rejects_split_utf8() {
        let mut w = JsonTerminalSafe(Vec::new());

        let err = w.write(&[0xC2]).unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(w.0, [] as [u8; 0]);
    }

    /// DEL, C1 CSI, a right-to-left override and ESC, in a key and a value.
    #[test]
    fn write_json_round_trips_hostile_strings_exactly() {
        let value = serde_json::json!({
            "k\u{7f}\u{9b}\u{202e}\u{1b}": ["v\u{7f}\u{9b}\u{202e}\u{1b}", 1]
        });
        let mut out = Vec::new();

        write_json(&mut out, &value).unwrap();

        let text = String::from_utf8(out.clone()).unwrap();
        assert!(
            !text.contains(['\u{7f}', '\u{9b}', '\u{202e}', '\u{1b}']),
            "{text:?}"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out).unwrap(),
            value
        );
        let plain = serde_json::to_vec_pretty(&value).unwrap();
        assert!(
            plain.windows(2).any(|w| w == [0xC2, 0x9B]),
            "serde_json alone leaves C1 raw"
        );
    }

    #[test]
    fn write_json_matches_serde_pretty_layout_on_clean_input() {
        let value = serde_json::json!({
            "a": [],
            "b": {},
            "c": [1, {"d": "e"}],
            "f": {"g": [true, null]}
        });
        let mut out = Vec::new();

        write_json(&mut out, &value).unwrap();

        assert_eq!(
            String::from_utf8(out).unwrap(),
            serde_json::to_string_pretty(&value).unwrap() + "\n"
        );
    }

    #[test]
    fn json_terminal_safe_forwards_flush() {
        let mut w = JsonTerminalSafe(io::BufWriter::new(Vec::new()));
        w.write_all(b"{}\n").unwrap();
        assert_eq!(*w.0.get_ref(), [] as [u8; 0]);

        w.flush().unwrap();

        assert_eq!(w.0.get_ref(), b"{}\n");
    }
}

#[cfg(test)]
mod shadow_tests {
    use std::path::Path;

    use paksmith_core::testing::oom::{PakSeam, SeamSite, arm_at};

    use super::*;

    /// Only JSON over a set of several mounts collects its winning paths:
    /// with that collection made to fail, one mount still lists, two
    /// don't, and two in a table do.
    #[test]
    fn only_json_over_several_mounts_pays_for_the_shadow_check() {
        let pak =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/real_v8b_multi.pak");
        let mount = Mount::new(&pak, paksmith_core::container::open(&pak, None).unwrap());
        let one = MountedSet::new(vec![mount.clone()]);
        let two = MountedSet::new(vec![mount.clone(), mount]);
        let seam = SeamSite::Pak(PakSeam::MountedSetWinners);
        let json = ResolvedFormat::Json;
        let _one = arm_at(seam, 0);
        assert!(entry_groups(&one, json, |_| true).is_ok());
        let _two = arm_at(seam, 0);
        assert!(entry_groups(&two, json, |_| true).is_err());
        let _table = arm_at(seam, 0);
        assert!(entry_groups(&two, ResolvedFormat::Table, |_| true).is_ok());
    }
}
