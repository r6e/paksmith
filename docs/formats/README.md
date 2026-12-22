# Paksmith format reference

This directory documents every Unreal-Engine-specific binary format paksmith
parses (or intends to parse). Each format gets one document, layered for two
readers from the same content:

- **External UE-format researchers** building a parser in any language. Read
  the `Versions`, `Wire layout`, `Variants`, and `Caps & limits` sections.
- **Paksmith contributors**. Read the same wire content for orientation, then
  the `Paksmith implementation` sidebar for parser module, fixtures, and
  caps.

See `docs/design/2026-05-19-ue-format-docs.md` for the design that produced
this directory. See `TEMPLATE.md` for the per-doc skeleton and `CONVENTIONS.md`
for hex-anchor + citation conventions.

## Families

- [`container/`](container/README.md) — archive formats (`.pak`, IoStore)
- [`asset/`](asset/README.md) — package format (`.uasset`, `.uexp`, `.ubulk`)
- [`property/`](property/README.md) — tagged and unversioned property
  serialization
- [`primitive/`](primitive/README.md) — `FString`, `FName`, `FGuid`,
  `FPackageIndex`, custom-version / engine-version records
- [`texture/`](texture/README.md) — `Texture2D`, pixel formats, mips
- [`mesh/`](mesh/README.md) — static / skeletal mesh, skeleton, vertex
  formats
- [`audio/`](audio/README.md) — `SoundWave`, audio codec framing
- [`animation/`](animation/README.md) — `AnimSequence`
- [`material/`](material/README.md) — `Material`, `MaterialInstance`
- [`data/`](data/README.md) — `DataAsset`, `DataTable`, `Locres`
- [`compression/`](compression/README.md) — pak block framing, zlib, LZ4, Zstd, Gzip, Oodle
- [`crypto/`](crypto/README.md) — AES-256 pak encryption

## Inventory

The table below is the single source of truth for which formats have docs,
which docs are complete, and which parsers are wired up. Rows ship as
`stub | not impl` placeholders for the full planned corpus; per-family PRs
UPDATE existing rows rather than appending new ones. See the design spec
section "Format inventory" for column semantics.

| Doc | Doc status | Parser status | Parser module | Reference oracle | Last verified |
|-----|------------|---------------|----------------|-------------------|---------------|
| `container/pak.md` | complete | complete | `container/pak/` | repak @ `355b5f62f51959c7cc6dd5a51708646ef483065d` + CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` + CUE4Parse @ `77b94fa26cde08d34e80be2ced29c8f8885ff0a7` + CUE4Parse @ `431b529168d05c04a6738ce3afc3de303dde5179` + CUE4Parse @ `db6929e215a07a42bbf9027ab1c92e7d4366d0e6` + UEViewer @ `a0bfb468d42be831b126632fd8a0ae6b3614f981` + retoc @ `885a8dae740cb1ce1e41ff2e74f67f9f0c118237` + FModel @ `83e39a4268daca51502b01490644e2bcf78fe0b7` + CUE4Parse @ `1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` | `ca487b7` |
| `container/loose-files.md` | complete | complete | `container/loose.rs` | CUE4Parse @ `1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` + FModel @ `83e39a4268daca51502b01490644e2bcf78fe0b7` | `b29ee3a` |
| `container/iostore-utoc.md` | complete | not impl | — | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` + CUE4Parse @ `77b94fa26cde08d34e80be2ced29c8f8885ff0a7` + retoc @ `885a8dae740cb1ce1e41ff2e74f67f9f0c118237` | `4e81b15` |
| `container/iostore-ucas.md` | complete | not impl | — | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` + CUE4Parse @ `77b94fa26cde08d34e80be2ced29c8f8885ff0a7` + retoc @ `885a8dae740cb1ce1e41ff2e74f67f9f0c118237` | `4e81b15` |
| `container/iostore-directory-index.md` | complete | not impl | — | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` + CUE4Parse @ `77b94fa26cde08d34e80be2ced29c8f8885ff0a7` | `3545dc0` |
| `asset/uasset.md` | complete | complete | `asset/` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` + UEViewer @ `a0bfb468d42be831b126632fd8a0ae6b3614f981` | `9f153b8` |
| `asset/uexp.md` | complete | complete | `asset/package.rs` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` + unreal_asset @ `f4df5d8e75b1e184832384d1865f0b696b90a614` | `72a41fa` |
| `asset/ubulk.md` | complete | complete | `asset/bulk_data.rs` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` | `84af998` |
| `asset/companion-resolution.md` | complete | complete | `asset/package.rs` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` + CUE4Parse @ `1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` + retoc @ `885a8dae740cb1ce1e41ff2e74f67f9f0c118237` | `e757041` |
| `asset/bulk-data.md` | complete | complete | `asset/bulk_data.rs` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` + CUE4Parse @ `c7e78422ec4858036c9bba5d9d3c55eb197f93c9` + UEViewer @ `a0bfb468d42be831b126632fd8a0ae6b3614f981` | `65cc3fc` |
| `property/tagged.md` | complete | complete | `asset/property/tag.rs` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` + CUE4Parse @ `77b94fa26cde08d34e80be2ced29c8f8885ff0a7` | `18769d0` |
| `property/unversioned.md` | complete | partial | `asset/property/unversioned.rs` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` + CUE4Parse @ `77b94fa26cde08d34e80be2ced29c8f8885ff0a7` + unreal_asset @ `f4df5d8e75b1e184832384d1865f0b696b90a614` + UEViewer @ `a0bfb468d42be831b126632fd8a0ae6b3614f981` + UAssetAPI @ `b4e8a012939295a6fd890ddc64e57ea78b709b95` + CUE4Parse @ `18d2b8bce789143dbd30fe67c35e28c394ff05f4` | `1279eb9` |
| `property/primitives.md` | complete | complete | `asset/property/primitives.rs` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` | `8f56038` |
| `property/containers.md` | complete | complete | `asset/property/containers.rs` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` | `91456be` |
| `property/struct.md` | complete | partial | `asset/property/containers.rs` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` | `8f56038` |
| `property/text.md` | complete | partial | `asset/property/text.rs` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` | `8f56038` |
| `primitive/fstring.md` | complete | complete | `container/pak/index/fstring.rs` | CUE4Parse @ `380d005380d166a3fc19a8bb6940a61af8261e8a` | `5d8b6d5` |
| `primitive/fname.md` | complete | complete | `asset/name_table.rs` | CUE4Parse @ `380d005380d166a3fc19a8bb6940a61af8261e8a` | `a35c183` |
| `primitive/fguid.md` | complete | complete | `asset/guid.rs` | CUE4Parse @ `380d005380d166a3fc19a8bb6940a61af8261e8a` | `8f56038` |
| `primitive/fpackage-index.md` | complete | complete | `asset/package_index.rs` | CUE4Parse @ `380d005380d166a3fc19a8bb6940a61af8261e8a` | `8f56038` |
| `primitive/fcustom-version.md` | complete | complete | `asset/custom_version.rs` | CUE4Parse @ `380d005380d166a3fc19a8bb6940a61af8261e8a` + CUE4Parse @ `77b94fa26cde08d34e80be2ced29c8f8885ff0a7` | `a35c183` |
| `primitive/fengine-version.md` | complete | complete | `asset/engine_version.rs` | CUE4Parse @ `380d005380d166a3fc19a8bb6940a61af8261e8a` + unreal_asset @ `f4df5d8e75b1e184832384d1865f0b696b90a614` | `b2cdbc6` |
| `texture/texture2d.md` | complete | partial | `asset/exports/texture/texture2d.rs` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `a35c183` |
| `texture/pixel-formats.md` | complete | partial | `asset/exports/texture/pixel_format.rs` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `8f56038` |
| `texture/mips-and-streaming.md` | complete | partial | `asset/exports/texture/texture2d.rs` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` + CUE4Parse @ `1bb6ec4f878baa97f2b5dbf372b18b9970efd8ca` | `7066ec9` |
| `texture/virtual-textures.md` | complete | complete | `asset/exports/texture/virtual_textures.rs` | CUE4Parse @ `b26351df6e4dfe5cf68f1aa83a85353eb8c961fa` | `2960ec2` |
| `mesh/static-mesh.md` | complete | partial | `asset/exports/mesh/` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` + CUE4Parse @ `77b94fa26cde08d34e80be2ced29c8f8885ff0a7` + UEViewer @ `a0bfb468d42be831b126632fd8a0ae6b3614f981` + CUE4Parse @ `18d2b8bce789143dbd30fe67c35e28c394ff05f4` | `1279eb9` |
| `mesh/skeletal-mesh.md` | complete | partial | `asset/exports/mesh/skeletal_mesh.rs` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` + CUE4Parse @ `18d2b8bce789143dbd30fe67c35e28c394ff05f4` | `1279eb9` |
| `mesh/skeleton.md` | complete | partial | `asset/exports/mesh/skeleton.rs` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `bef03f1` |
| `mesh/vertex-formats.md` | complete | partial | `asset/exports/mesh/` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `1279eb9` |
| `mesh/nanite-resources.md` | complete | not impl | — | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` + CUE4Parse @ `77b94fa26cde08d34e80be2ced29c8f8885ff0a7` | `89cc861` |
| `audio/sound-wave.md` | complete | partial | `asset/exports/audio/` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `a35c183` |
| `audio/audio-codecs.md` | complete | partial | `export/audio.rs` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `8f56038` |
| `animation/anim-sequence.md` | complete | not impl | — | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `579255b` |
| `material/material.md` | complete | not impl | — | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `ee88bae` |
| `material/material-instance.md` | complete | not impl | — | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `ee88bae` |
| `material/static-parameter-set.md` | complete | not impl | — | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `a10b273` |
| `material/parameter-values.md` | complete | not impl | — | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `3ad5234` |
| `data/data-asset.md` | complete | not impl | — | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `8f56038` |
| `data/data-table.md` | complete | complete | `asset/exports/data_table.rs` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `8f56038` |
| `data/locres.md` | complete | complete | `localization/locres.rs` | CUE4Parse @ `cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` | `a35c183` |
| `compression/pak-block-framing.md` | complete | complete | `container/pak/index/compression.rs` | repak @ `355b5f62f51959c7cc6dd5a51708646ef483065d` | `b6c0b7e` |
| `compression/zlib.md` | complete | complete | `container/pak/mod.rs` | repak @ `355b5f62f51959c7cc6dd5a51708646ef483065d` | `b6c0b7e` |
| `compression/lz4.md` | complete | complete | `container/pak/mod.rs` | repak @ `e215472c51db69328b1ce77be2db24d24c1d646b` + CUE4Parse @ `c7e78422ec4858036c9bba5d9d3c55eb197f93c9` | `65cc3fc` |
| `compression/zstd.md` | complete | complete | `codec/mod.rs` | repak @ `e215472c51db69328b1ce77be2db24d24c1d646b` + CUE4Parse @ `c7e78422ec4858036c9bba5d9d3c55eb197f93c9` | `a046352` |
| `compression/gzip.md` | complete | complete | `codec/mod.rs` | repak @ `e215472c51db69328b1ce77be2db24d24c1d646b` + CUE4Parse @ `c7e78422ec4858036c9bba5d9d3c55eb197f93c9` | `ba0a891` |
| `compression/oodle.md` | complete | partial | `container/pak/index/compression.rs` | CUE4Parse @ `ecc4878950336126f125af0747190edf474b2a21` + repak @ `355b5f62f51959c7cc6dd5a51708646ef483065d` | `00d98ba` |
| `crypto/aes-pak.md` | complete | partial | `container/pak/footer.rs` | repak @ `355b5f62f51959c7cc6dd5a51708646ef483065d` + CUE4Parse @ `1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` | `5a6b1fa` |

Status enums (the `paksmith-doc-lint status-enum` check enforces these):

- **Doc status:** `stub` · `partial` · `complete`
- **Parser status:** `not impl` · `partial` · `complete`
- **Last verified:** commit SHA where the doc's wire claims were last
  cross-checked against the `Reference oracle` SHA. Bumped on
  substantive content edits AND on explicit audit-passes that
  re-verify the wire claims against the oracle. Use `n/a` if the
  doc has never been cross-checked. **Do NOT bump for purely
  formatting / whitespace edits** — the column tracks verification
  activity, not commit-touch. Because PRs squash-merge, these SHAs
  reference pre-squash branch commits and may not resolve on `main`;
  they date/order the verification event rather than serve as a
  browsable ref. Prefer a SHA that is REACHABLE at the time you write
  it — the branch point is a good choice, and a bump made after the PR
  merged names the first parent of its squash commit on `main`. Two
  traps: a commit cannot
  contain its own SHA, so the value can never name the commit that
  writes it; and on a branch whose commit is amended before push, any
  earlier in-branch SHA is orphaned and never reaches the remote at
  all. (A SHA that does not resolve is expected here, not evidence of
  a bad value, and fetching does not recover one: this remote's
  refspec is `+refs/heads/*:refs/remotes/origin/*`, and a squashed
  branch commit survives upstream only under `refs/pull/<n>/head`,
  which that refspec does not cover — as of this writing `8f56038`
  is such a value, an ancestor of PR #468's head and on no branch.
  A commit amended away before push is reachable from nothing.)
