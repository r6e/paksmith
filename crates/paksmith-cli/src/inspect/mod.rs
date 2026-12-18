//! `inspect` output assembly: selection and format dispatch.
//!
//! Owns the emit path for `paksmith inspect` output. Phase 4b Task 1
//! contains only a thin delegation wrapper producing byte-identical output
//! to the former inline serializer in `commands/inspect.rs`. Tasks 2–5
//! layer in a versioned JSON wrapper, field selection, and the table
//! renderer.

pub(crate) mod select;
pub(crate) mod tree;

use std::io::{self, Write};

use serde::Serialize;

use paksmith_core::asset::Package;

use crate::archive_set::RunNotices;
use crate::commands::inspect::InspectArgs;
use crate::output::{
    OutputFormat, ResolvedFormat, print_json, sanitize_for_display, serde_json_to_io, write_notices,
};

/// Schema version emitted as the first key of every `paksmith inspect` JSON
/// response. Bump when the output shape changes in a backward-incompatible way.
///
/// This is COMMAND-LOCAL to `inspect`'s JSON schema. `extract`'s summary
/// `schema_version` is an independent value — the two version separately.
const SCHEMA_VERSION: u32 = 1;

/// Top-level JSON envelope for `paksmith inspect` output.
///
/// `schema_version` is always the first key, then a set's `archive`. `body`
/// is flattened inline so package fields appear at the top level after
/// them, followed by the run's notices, each absent when empty.
#[derive(Serialize)]
struct InspectOutput<'a, T: Serialize> {
    schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive: Option<&'a str>,
    #[serde(flatten)]
    body: T,
    #[serde(flatten)]
    notices: &'a RunNotices,
}

/// What a run reports beside the package: the archive that served it,
/// named only when the run reads a set, and the run's notices.
pub(crate) struct Envelope<'a> {
    pub(crate) archive: Option<&'a str>,
    pub(crate) notices: &'a RunNotices,
}

impl<'a> Envelope<'a> {
    /// Wrap `body` in an [`InspectOutput`] with the current schema version.
    fn wrap<T: Serialize>(&self, body: T) -> InspectOutput<'a, T> {
        InspectOutput {
            schema_version: SCHEMA_VERSION,
            archive: self.archive,
            body,
            notices: self.notices,
        }
    }
}

/// Assemble and emit inspect output for `pkg` per `args` + `format`.
///
/// `--export` narrows the body to a single export subtree before any further
/// processing. `--path` then drills into whichever body is active (full
/// package or the selected export). `--path` is incompatible with
/// `--format table` (returns `InvalidArgument`).
pub(crate) fn emit(
    pkg: &Package,
    args: &InspectArgs,
    format: OutputFormat,
    quiet: bool,
    envelope: &Envelope<'_>,
) -> paksmith_core::Result<()> {
    // Whether the caller asked for table EXPLICITLY (`--format table`).
    // This is intentionally the UNRESOLVED format: the `--path` rejection
    // and the table-render dispatch both key off the explicit request, not
    // the TTY-resolved value, so `--path` under `--format auto` on a TTY
    // still emits JSON rather than rejecting or rendering a tree.
    let explicit_table = matches!(format, OutputFormat::Table);

    // `--export` narrows the body to one export subtree.  Serialize `pkg` to
    // a `Value` exactly ONCE for the index resolution, then cache it so the
    // JSON subtree slice and any `--path` drill can reuse it without a second
    // `to_value` call.  The table renderer doesn't use `pkg_val` at all
    // (it walks the typed `Package` directly via `export_idx`).
    let (export_idx, cached_pkg_val): (Option<usize>, Option<serde_json::Value>) =
        match args.export.as_deref() {
            Some(sel) => {
                let pkg_val = serde_json::to_value(pkg).map_err(serde_json_to_io)?;
                let idx = select::resolve_export(&pkg_val["exports"], sel)
                    .map_err(|reason| arg_error("--export", reason))?;
                (Some(idx), Some(pkg_val))
            }
            None => (None, None),
        };

    if let Some(path) = args.path.as_deref() {
        if explicit_table {
            return Err(arg_error(
                "--format",
                "--path cannot be combined with --format table",
            ));
        }
        // Wrap whichever body is active, then drill. `--path` always emits
        // JSON regardless of the resolved format.
        let doc = match (export_idx, cached_pkg_val) {
            (Some(idx), Some(pkg_val)) => {
                serde_json::to_value(envelope.wrap(pkg_val["exports"][idx].clone()))
                    .map_err(serde_json_to_io)?
            }
            _ => serde_json::to_value(envelope.wrap(pkg)).map_err(serde_json_to_io)?,
        };
        let found = select::navigate(&doc, path).map_err(|reason| arg_error("--path", reason))?;
        return Ok(print_json(found)?);
    }

    match format.resolve_with_notice(quiet) {
        ResolvedFormat::Table => render_table(pkg, export_idx, envelope),
        // JSON: wrapped full package (direct, order-preserved) or wrapped
        // export subtree.  `OutputFormat::Auto` resolves here based on the
        // TTY — piped output stays JSON.
        ResolvedFormat::Json => match (export_idx, cached_pkg_val) {
            (Some(idx), Some(pkg_val)) => {
                Ok(print_json(&envelope.wrap(pkg_val["exports"][idx].clone()))?)
            }
            _ => Ok(print_json(&envelope.wrap(pkg))?),
        },
    }
}

/// Render the human tree view to stdout through a `BufWriter`, mirroring
/// [`print_json`]'s explicit `flush()` so `BrokenPipe` routes through `?`
/// (a `BufWriter` drop would swallow it): a set's `pak: <archive>` line,
/// the tree, then the notices' lines.
fn render_table(
    pkg: &Package,
    export_idx: Option<usize>,
    envelope: &Envelope<'_>,
) -> paksmith_core::Result<()> {
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    if let Some(archive) = envelope.archive {
        writeln!(out, "pak: {}", sanitize_for_display(archive))?;
    }
    tree::render(pkg, export_idx, &mut out)?;
    write_notices(&mut out, envelope.notices, "")?;
    out.flush()?;
    Ok(())
}

/// Build a [`paksmith_core::PaksmithError::InvalidArgument`] for a CLI flag.
fn arg_error(arg: &'static str, reason: impl Into<String>) -> paksmith_core::PaksmithError {
    paksmith_core::PaksmithError::InvalidArgument {
        arg,
        reason: reason.into(),
    }
}
