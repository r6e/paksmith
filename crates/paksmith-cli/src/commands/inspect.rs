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

use std::path::PathBuf;

use clap::Args;

use paksmith_core::asset::Package;
use paksmith_core::{AesKey, PaksmithError};

use crate::archive_set::Selectors;
use crate::output::OutputFormat;

#[derive(Args)]
#[command(override_usage = "paksmith inspect [OPTIONS] [PATH]... <ASSET>")]
pub(crate) struct InspectArgs {
    // One positional takes every value so a flag may stand between the
    // archive paths and the asset; `[PATH]... <ASSET>` as two positionals
    // would bind a path followed by a flag to ASSET.
    /// Paths to .pak files, then ASSET, the asset's path inside its
    /// archive without the root its mount point names: `Content/A.uasset`,
    /// not the `Game/Content/A.uasset` `list` prints for an archive
    /// mounting at `../../../Game/`. Give ASSET alone to search the
    /// archives of the profile `--game`/`--detect` selects. Several paths
    /// are searched for the asset as a profile's archives are: one must
    /// hold it, and several holding it is an error.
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
    /// `--format table`.
    #[arg(long, value_name = "DOTTED")]
    pub(crate) path: Option<String>,
    /// Emit only a single export: a numeric export-table index, or an export
    /// object name. Errors on an unknown/ambiguous name or out-of-range index.
    #[arg(long, value_name = "IDX|NAME")]
    pub(crate) export: Option<String>,
}

/// Run the `inspect` subcommand.
///
/// Resolves the pak-open context (key + the profile's parse inputs:
/// mappings source and engine version), loads the effective usmap
/// (explicit `--mappings` wins — see
/// [`crate::mappings_resolve`]), parses the package, then
/// delegates all output assembly — format resolution, `--export`
/// selection, `--path` drilling, and the `--format table` human tree
/// view — to [`crate::inspect::emit`].
pub(crate) fn run(
    args: &InspectArgs,
    format: OutputFormat,
    selectors: Selectors<'_>,
    quiet: bool,
) -> paksmith_core::Result<()> {
    let Selectors {
        aes_key,
        game,
        detect,
    } = selectors;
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
    let sources = crate::profile_paks::resolve_pak_sources(paths, game, detect)?;
    let pak = select_containing_pak(sources, asset, aes_key, game, detect)?;
    let ctx = crate::key_resolve::resolve_pak_context(&pak, aes_key, game, detect)?;
    let usmap = crate::mappings_resolve::resolve_usmap(
        args.mappings.as_deref(),
        ctx.mappings.as_ref(),
        crate::mappings_resolve::mappings_selector(game),
    )?;
    let reader = paksmith_core::container::open(&pak, ctx.key.as_ref())?;
    // #656: the profile's declared engine version rides along, so gates
    // the wire leaves ambiguous (UE 5.2 vs 5.3 `bSerializeMipData`)
    // resolve the way the selected game actually serializes.
    let inputs = ctx.parse_inputs(usmap);
    let pkg = Package::read_from_reader_with(&reader, asset, &inputs.read_options())?;
    crate::inspect::emit(&pkg, args, format, quiet)
}

/// The single archive containing `asset`. One source (one archive path)
/// passes through untouched — the subsequent read reports a
/// missing asset exactly as pre-#655. Across several archives the
/// policy is fail-closed: found in none is `EntryNotFound`, found in
/// several is an error naming them (pass one archive path to pick one).
fn select_containing_pak(
    mut sources: Vec<PathBuf>,
    asset: &str,
    aes_key: Option<&AesKey>,
    game: Option<&str>,
    detect: Option<&std::path::Path>,
) -> paksmith_core::Result<PathBuf> {
    if sources.len() == 1 {
        return Ok(sources.remove(0));
    }
    let mut containing = Vec::new();
    for pak in sources {
        let key = crate::key_resolve::resolve_pak_key(&pak, aes_key, game, detect)?;
        let reader = paksmith_core::container::open(&pak, key.as_ref())?;
        if reader.entry_metadata(asset)?.is_some() {
            containing.push(pak);
        }
    }
    match containing.len() {
        1 => Ok(containing.remove(0)),
        0 => Err(paksmith_core::PaksmithError::EntryNotFound {
            path: asset.to_string(),
        }),
        _ => Err(paksmith_core::PaksmithError::InvalidArgument {
            arg: "asset",
            reason: format!(
                "`{asset}` exists in multiple archives ({}); pass one archive path",
                crate::profile_paks::join_display(&containing)
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;

    use crate::commands::Command;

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
