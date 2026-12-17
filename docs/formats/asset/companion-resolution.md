# Companion file resolution

> How paksmith locates the `.uexp` and `.ubulk` siblings of a `.uasset`
> or `.umap` across pak entries, loose files, and IoStore chunks (planned).

## Overview

A UE package on disk is one or more files:

- `.uasset` — header + tables, always present (`.umap` for a map).
- `.uexp` — export bodies, present for split assets (UE 4.16+ default).
- `.ubulk` — bulk-data payloads, present when the asset has bulk records.
- `.uptnl` — optional bulk-data payloads (see [`bulk-data.md`](bulk-data.md)).

The siblings share a path prefix and differ only in extension.
Resolution comes down to: take the package path, swap the extension,
look up the result in the container the package came from and, across
mounted archives, in the archive that serves the path when that
container lacks it (see §*Across mounted archives*).

Paksmith implements four resolution flows:

1. **In-memory** — caller provides bytes for both `.uasset` and (optional) `.uexp`.
   No file I/O, no path resolution; the caller has already decided which
   buffer is which. This is the lowest-level API.
2. **Pak archive** — caller provides a `PakReader` and a virtual path to a
   `.uasset` entry; paksmith derives sibling virtual paths and looks them
   up in the pak index.
3. **Loose filesystem** — caller opens a directory with `open_loose` and
   mounts it in a set; the package then resolves as in the mounted-set
   flow, the directory's listing standing in for an index (see
   §*Variants*).
4. **Mounted set** — caller provides a `MountedSet`, the `Mount` that
   serves the package and the package's virtual path; paksmith takes the
   `.uasset` from that mount and each companion it lacks from the
   archive the set resolves it to (see §*Across mounted archives*).

The split-vs-monolithic dispatch and the per-flow lookup are unified by
the same four-state table at the core of `Package::read_from`.

**Document status: complete.** Wire format documented in full for
the four companion-file resolution flows (in-memory, pak archive,
loose filesystem, mounted set), the split-vs-monolithic discriminator (`needs_uexp`
predicate on per-export `serial_offset + serial_size` extending past
`uasset.len()`), the four-state `(needs_uexp, uexp_provided)` lookup
table, the `derive_companion_path` path-derivation rules (case-insensitive
`.uasset` or `.umap` suffix strip of the last extension only, with
stem-casing preservation), the pak-archive
resolution flow with `.ubulk` probe-only behavior, the mounted-set
flow with loose directories in it, and the IoStore flow declared
planned (see §*Variants*).

**Paksmith parser status: `complete`.** Phase 2e (Tasks 3, 4)
deliverable for the in-memory + pak-archive flows, with the
mounted-set flow added for #1084; ships as part of
`paksmith-core/src/asset/package.rs`. Loose files take the mounted-set
flow through `container::open_loose`; the IoStore flow is Phase 8 (per
[`../container/iostore-utoc.md`](../container/iostore-utoc.md)).

## Versions

| UE version range | Wire-format change | Source |
|------------------|---------------------|--------|
| UE 4.16+ | Split-asset cooking introduced; `.uexp` siblings became expected by default. | `CUE4Parse/UE4/Assets/Package.cs@ecc4878950336126f125af0747190edf474b2a21`[^1] |
| All UE4 + UE5 | `.ubulk` siblings predate the split convention; the path-derivation rules have been stable since UE4 0.0. | Same[^1] |

There is no version-conditional change to the resolution rules
themselves — the path-derivation (swap extension) and the four-state
detection logic are version-agnostic. Per-file wire-format changes
live in [`uasset.md`](uasset.md), [`uexp.md`](uexp.md), and
[`ubulk.md`](ubulk.md).

## Wire layout

There is no on-wire structure to resolution — this doc covers a
procedure that operates on filesystem paths and pak virtual paths.

### Path derivation

```rust
fn derive_companion_path(base: &str, new_ext: &str) -> String
```

A package is a `.uasset` or, for a map, a `.umap`; its companions
share its path without that extension, so a map's `.uexp` sits beside
it as `Game/Maps/Arena.uexp`.[^7] Implementation
(`crates/paksmith-core/src/asset/package.rs::derive_companion_path`):
strip a trailing `.uasset` or `.umap` from `base` (case-insensitive,
per #374) and append `new_ext`; the stem's casing is preserved because
pak entry lookup is exact-match. Only the last extension is stripped.
If `base` ends in neither (any casing), `new_ext` is appended directly
to the full string — this is the fallback for edge inputs, not the
normal case. Examples:

| Input package path | Companion ext | Derived path |
|----------------------|---------------|---------------|
| `Game/Weapons/Sword.uasset` | `.uexp` | `Game/Weapons/Sword.uexp` |
| `Game/Weapons/Sword.UASSET` | `.uexp` | `Game/Weapons/Sword.uexp` |
| `Game/Weapons/Sword.uasset` | `.ubulk` | `Game/Weapons/Sword.ubulk` |
| `Game/Maps/Arena.umap` | `.uexp` | `Game/Maps/Arena.uexp` |

UE writers always emit siblings with this exact prefix relationship.
No casing variance, no directory traversal — the derived path is the
companion's path.

### Four-state companion-detection table

Inside `Package::read_from`, the dispatch on `(needs_uexp, uexp_provided)`
yields four cases:

| `needs_uexp` (any export's payload extends past `uasset.len()`) | `uexp_provided` (caller supplied `Some(&uexp)`) | Outcome |
|---|---|---|
| false | None | Monolithic asset. Borrow `uasset` as the single buffer; no stitch. |
| false | Some | **Warn** ("`.uexp` companion bytes provided but no export payload extends past .uasset.len(); ignoring companion") and proceed as monolithic. The extra buffer is dropped. |
| true | Some | Split asset. Stitch `uasset ++ uexp` into a combined buffer; verify `uasset.len() == total_header_size` (`SplitAssetSizeMismatch` if not). |
| true | None | **Reject** with `AssetParseFault::MissingCompanionFile { kind: CompanionFileKind::Uexp }`. |

`needs_uexp` is determined by walking the export table and asking
whether any export's `(serial_offset + serial_size)` extends past
`uasset.len()`. This is the structural discriminator between
monolithic and split; using `total_header_size` would be tautological
(it always equals `uasset.len()` in a split asset by definition).

### Pak-archive resolution flow

`Package::read_from_pak(pak_path, virtual_path, mappings)`:

1. Open the pak.
2. Read the `.uasset` entry at `virtual_path`.
3. Derive the `.uexp` sibling path; attempt `read_entry`. Three outcomes:
   - `Ok(bytes)` → pass `Some(&bytes)` to `Package::read_from`.
   - `Err(EntryNotFound)` → pass `None` (monolithic).
   - any other error → propagate.
4. Derive the `.ubulk` and `.uptnl` sibling paths and bake them into
   lazy loader closures (capturing cloned `Arc<PakReader>` handles).
   The closures are wired into the package's `BulkDataResolver`
   (Phase 3b); nothing is read at pak-open time. Each closure runs at
   most once per package, on the first resolve that needs its
   companion: a mesh reader's streamed LOD during the package read, or
   `Package::resolve_bulk_for_export`. A companion that fails to load
   reports that failure again instead of loading again. `EntryNotFound`
   from inside a loader maps to the typed
   `MissingCompanionFile { kind: Ubulk | Uptnl }` fault.
5. Hand the `.uasset` + optional `.uexp` buffers (plus `virtual_path`
   as the asset_path tag) to `Package::read_from_inner`, with the
   `.ubulk` / `.uptnl` loader closures threaded through into the
   constructed `BulkDataResolver`.

Phase 3b superseded the prior Phase 2e detect-and-warn shape: the
old `tracing::warn!("'.ubulk' companion found but bulk data
stitching is not yet supported")` is gone, and `paksmith inspect`
reads no companion bytes for an asset without streamed mesh LODs.

### Across mounted archives

A patch archive can ship a package's `.uasset` without the companions
the base archive holds. CUE4Parse's `FindPayloads` takes a pak
package's `.uexp` and `.ubulk` from the archive that holds the
`.uasset`, then looks up each of the `.uexp`, `.ubulk` and `.uptnl`
still missing across every mounted archive, highest read order
first[^3]. retoc's `read_opt` reads a path as absent only when the
archive has no such entry, and passes every other read error on[^4].

`Package::read_from_mounted_with` takes the `.uasset` from the owning
mount alone, and the `.uexp` from that mount when it holds one. Only
`EntryNotFound` from the owner, the miss-only shape of retoc's
`read_opt`, lets the set be asked, and only once the parse needs a
`.uexp`. The set serves it from the mount `MountedSet::read` resolves
its path to, and a warning names that archive. An unreadable `.uexp`,
in the owner or the serving mount, fails the package, and a `.uexp`
missing across the set is `MissingCompanionFile`. The `.ubulk` and
`.uptnl` follow the same rule, owner first and then the set, when a bulk
resolve asks for them; a debug event names the archive that served one
from the set. A `.ubulk` or `.uptnl` read error, or one missing across
the set, is reported by the bulk resolve that needs it and degrades
that export, unless the error is one that ends the package read (a read
budget or a failed allocation). Paksmith differs from CUE4Parse here:

- **The set is asked for a `.uexp` only after the parse needs one.**
  A package whose exports fit its `.uasset` never reads another
  archive's `.uexp`, where CUE4Parse looks it up regardless (see
  *Known divergences*).
- **The `.uptnl` is owner-first.** CUE4Parse looks for a pak
  package's `.uptnl` only across the mounted set[^3]; paksmith asks the
  owning archive first, as for the other companions.
- **An unreadable bulk companion is reported as one.** CUE4Parse logs
  a `.ubulk` or `.uptnl` it cannot open and then reports it with the
  same "not found" error as a payload never attached[^6]; paksmith
  reports the read error itself through the bulk resolve.
- **Ties are deterministic.** CUE4Parse enumerates archives of equal
  read order from a `ConcurrentBag`[^3]; paksmith's later mount wins,
  as in [`../container/pak.md`](../container/pak.md)'s *Read order
  across archives*.

A patch `.uasset` paired with a base `.uexp` is checked only for the
`.uexp` being too short for the export table: a stale `.uexp` of
sufficient length misparses silently, and the warning is the only
signal. `paksmith extract` reads through `read_from_mounted_with`;
`paksmith inspect` and the GUI still read one archive, so extract can
succeed on a patch-only package they fail on. An entry whose `.ubulk` or
`.uptnl` only another archive holds resolves from the set, so extract
converts it (a streamed static mesh to `.glb`).

## Variants

### Loose filesystem flow

A directory opened with `open_loose`
([`../container/loose-files.md`](../container/loose-files.md)) is a
mount like any archive, its listing taken once at open, so the
mounted-set flow applies unchanged: the owner's own `.uexp` comes first,
and a companion the listing lacks comes from the set. A companion the
listing holds but the disk no longer does fails the read with
`LooseEntry` rather than reading as absent, so the set never pairs the
owner with another mount's copy. A companion left out of the listing,
a link or an unportable name, still falls through to the set; the
open's notice names it. The four-state table applies identically.

### IoStore flow (planned)

Each TOC chunk ID carries a chunk type (`EIoChunkType`, or
`EIoChunkType5` on UE5+), such as `ExportBundleData`, `BulkData` or
`OptionalBulkData` (see
[`../container/iostore-utoc.md`](../container/iostore-utoc.md)).
CUE4Parse gives each file entry in an indexed container's directory
index a virtual path and, by default, finds a package's `.ubulk` and
`.uptnl` payloads by swapping the path extension[^2].

## Caps & limits

### Format-defined limits (wire-imposed)

- **No wire-imposed limits on the resolution procedure itself** — this doc describes a path-derivation + lookup procedure, not a wire format. The companion files themselves have their own format-defined limits in [`uasset.md`](uasset.md) / [`uexp.md`](uexp.md) / [`ubulk.md`](ubulk.md).

### Implementation hardening (recommended for any parser)

- **`MAX_UEXP_SIZE = 1 GiB`** — enforced when a `.uexp` is provided.
  See [`uexp.md`](uexp.md).
- **Combined `uasset.len() + uexp.len()` overflow** — paksmith checks
  for `usize` overflow on the combined-buffer reservation before
  allocating; surfaces as `AssetParseFault::U64ArithmeticOverflow` with
  `operation = AssetOverflowSite::SplitAssetConcatExtent`.
- **`.ubulk` / `.uptnl` caps** — enforced by `BulkDataResolver`
  (Phase 3b): `MAX_UBULK_FILE_SIZE = 16 GiB` at the lazy-load
  boundary, plus the per-record / per-export / per-package cap
  chain. See [`ubulk.md`](ubulk.md) and
  [`bulk-data.md`](bulk-data.md) for the full chain.

## Verification

- **Fixtures:**
  - `tests/fixtures/minimal_uasset_v5.uasset` — monolithic case
    (no companion needed).
  - `tests/fixtures/real_v8b_split.pak` — split-asset case
    (`.uasset` + `.uexp` entries only; no `.ubulk` in the current
    synthetic fixture suite — tracked in
    [#347](https://github.com/r6e/paksmith/issues/347)).
- **Cross-validation oracle:** CUE4Parse[^1] follows the identical
  path-derivation convention (swap extension); the four-state
  detection is paksmith's own elaboration, with the rejection cases
  matching what CUE4Parse implicitly handles (CUE4Parse fails harder
  on `MissingCompanionFile`-equivalent situations by erroring during
  buffer access rather than at a structured detection point).
- **Known divergences:**
  - **Monolithic-with-extra-uexp behavior.** CUE4Parse attaches any
    `.uexp` it finds, in the package's own archive or across the
    mounted set[^3], and then reads the exports from that `.uexp`
    whenever one is attached[^5]. Paksmith warns and discards a `.uexp`
    the exports do not need, and across a mounted set never looks for
    one (see §*Across mounted archives*).
  - **Across mounted archives.** See §*Across mounted archives* for
    where paksmith's set lookup differs from CUE4Parse's.

## Paksmith implementation

**Parser module:** `crates/paksmith-core/src/asset/package.rs`.

**Status:** `complete` for the in-scope flows (in-memory, pak-archive,
mounted set, and loose files through a mounted set).
The IoStore flow is explicitly out-of-scope for this doc family; it
lives under Phase 8. The `complete` status reflects
coverage of the surface this doc claims, consistent with the
inventory and the doc-level status block.

**Public surface:**
- `Package::read_from(uasset: &[u8], uexp: Option<&[u8]>, mappings: Option<&Arc<Usmap>>, asset_path: &str) -> Result<Self>` —
  in-memory flow with explicit buffers. The bulk-data resolver
  inside the resulting `Package` carries stub loaders that fire
  `MissingCompanionFile` on first matching-tier resolve — there's
  no companion source for the raw-bytes path.
- `Package::read_from_pak<P: AsRef<Path>>(pak_path: P, virtual_path: &str, mappings: Option<&Arc<Usmap>>) -> Result<Self>` —
  pak-archive flow. Wraps `PakReader` in `Arc` and threads
  `Arc<PakReader>`-backed loader closures into the bulk-data
  resolver via the `companion_loader` helper.
- `Package::read_from_mounted_with(set: &Arc<MountedSet>, owner: &Mount, virtual_path: &str, opts: &ReadOptions) -> Result<Self>` —
  mounted-set flow: the owning mount's `.uasset`, with each companion
  from that mount or, when it lacks one, from the set
  (§*Across mounted archives*).
- `fn derive_companion_path(base: &str, new_ext: &str) -> String` —
  pub(super); helper used by every flow.

**Error variants:**
- `AssetParseFault::MissingCompanionFile { kind: CompanionFileKind }` —
  `Uexp` fires synchronously at parse time when an export needs a
  `.uexp` but none is provided. `Ubulk` / `Uptnl` fire lazily from
  inside the bulk-data resolver's loader closures when a
  streaming / optional-streaming-tier record actually needs the
  companion bytes (Phase 3b — replaces the prior detection-only
  `tracing::warn!`).
- `AssetParseFault::SplitAssetSizeMismatch { uasset_len, total_header_size }`.
- `AssetParseFault::BoundsExceeded { field: AssetWireField::UexpSize, … }`.

**Phase plan:**
- In-memory flow + four-state detection: `docs/plans/phase-2e-companion-files.md`
  (Task 3 — Phase 2e PR #316).
- Pak-archive flow: same plan (Task 4 — Phase 2e PR #317).
- Loose-filesystem flow: #1084 (`container/loose.rs`).
- IoStore flow: `docs/plans/ROADMAP.md` Phase 8.

## References

[^1]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Package.cs@ecc4878950336126f125af0747190edf474b2a21` — primary oracle. CUE4Parse's package loader follows the same `(swap-extension, look-up-in-container)` convention paksmith implements.
[^2]: `FabianFG/CUE4Parse/CUE4Parse/UE4/IO/IoStoreReader.cs@ecc4878950336126f125af0747190edf474b2a21` L474 creates each directory-index file entry under the path that L450-L472 build from the mount point and string-table names. `CUE4Parse/FileProvider/Vfs/FileProviderDictionary.cs` at the same revision: `FindPayloads` (L33) matches `.ubulk` and `.uptnl` payloads by chunk ID only when its `cookedIndexLookup` parameter, `false` by default, is set (L43-L58), and looks them up as `path + ".ubulk"` and `path + ".uptnl"` (L66, L71-L74), where `path` is the package path without its extension (L42).
[^3]: `FabianFG/CUE4Parse/CUE4Parse/FileProvider/Vfs/FileProviderDictionary.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` — `FindPayloads` (L76) looks up `path + ".uexp"` and `path + ".ubulk"` in the archive that holds a pak package (L108-L116), then each of `.uexp`, `.ubulk` and `.uptnl` still missing through `TryGetValue` (L118-L122), which walks the file sets by descending read order (L189-L199) out of a `ConcurrentBag` (L13).
[^4]: `trumank/retoc/retoc/src/lib.rs@885a8dae740cb1ce1e41ff2e74f67f9f0c118237` L145-L152 — `PakFileReader::read_opt` maps `repak::Error::MissingEntry` to `Ok(None)` and returns every other error.
[^5]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Package.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` L180-L188 — the export archive is built from the `.uexp` whenever one is passed, and from the `.uasset` only when none is.
[^6]: `FabianFG/CUE4Parse/CUE4Parse/FileProvider/AbstractFileProvider.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` L600-L606 — `GetPayloadReaders` opens each payload through `SafeCreateReader`; `CUE4Parse/FileProvider/Objects/GameFile.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` L113-L125 — `TryCreateReader`, behind it, logs the exception and returns no reader; `CUE4Parse/UE4/Assets/Readers/FAssetArchive.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` L163-L167 — `GetPayload` throws the same "was not found" `ParserException` for a null reader as for a payload never attached.
[^7]: `FabianFG/CUE4Parse/CUE4Parse/FileProvider/Objects/GameFile.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` L15 lists `uasset` and `umap` first among `UePackageExtensions`; L85 `IsUePackage` tests `Extension`, the name after its last `.` (L83), against a set built with `StringComparer.OrdinalIgnoreCase` (L26); L68 defines `PathWithoutExtension` as the path before its last `.`. `CUE4Parse/FileProvider/Vfs/FileProviderDictionary.cs` at the same revision: `FindPayloads` returns early for a file that is not a package (L80), takes `path` from `PathWithoutExtension` (L85), and looks up `path + ".uexp"`, `path + ".ubulk"` and `path + ".uptnl"` (L113-L115, L118-L122) unless `cookedIndexLookup` already matched IoStore payloads by chunk ID (L86-L106; see [^2]).
