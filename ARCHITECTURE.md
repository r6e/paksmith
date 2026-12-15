# Architecture

Paksmith is a Cargo workspace of eight crates, following a core-library + thin-frontends pattern.

Architecture decision records, which give the reasons behind significant
design decisions, live in [`docs/adr/`](docs/adr/README.md).

## Crate Dependency Graph

```plaintext
paksmith-cli ──┐
               ├──▶ paksmith-core
paksmith-gui ──┘

paksmith-core-tests   ──▶ paksmith-core (heavyweight integration suite, __test_utils)
paksmith-bench        ──▶ paksmith-core (criterion benchmark harness)
paksmith-fixture-gen  ──▶ paksmith-core (+ trumank/repak as a cross-parser oracle)
paksmith-doc-lint     (standalone — validates docs/formats/ structure)
paksmith-oodle        (standalone — the Oodle library loader of ADR 0001)
```

CLI and GUI depend exclusively on core. They never share code directly.
`default-members` is `paksmith-core`, `paksmith-cli`, `paksmith-gui`, and
`paksmith-oodle`; the other four crates are excluded so a routine
`cargo build` stays lean:

- `paksmith-fixture-gen` — emits synthetic pak archives for the test suite and
  cross-validates them against `trumank/repak`; excluded so the main library
  stays free of its git-sourced oracle dependency (see `Cargo.toml`).
- `paksmith-core-tests` — the heavyweight integration suite (gated on the
  `__test_utils` feature); excluded so `cargo build` skips the test compile.
- `paksmith-bench` — criterion-based benchmark harness for core hot paths.
- `paksmith-doc-lint` — internal lint tool that validates `docs/formats/`
  structure.

## paksmith-core

The load-bearing library. All format knowledge, parsing logic, and data models live here.

### Modules — current

- `container/` — archive format readers. Each format implements the
  `ContainerReader` trait. Currently ships `pak` and loose directories;
  `iostore` is planned.
  - `container/pak/` — UE pak format reader, versions v3 through v11. Streaming
    `read_entry_to`, opt-in SHA-1 verification (`verify`, `verify_entry`,
    `verify_index`, including FDI/PHI region hashing on v10+), zlib, Gzip,
    LZ4 and Zstd decompression. Bounded against decompression bombs and adversarial input
    via fallible reservation (`try_reserve_exact`) and structural caps.
  - `container/pak/index/` — index parsing split per format generation:
    `flat.rs` (v3-v9 sequential index), `path_hash.rs` (v10/v11 FDI + PHI),
    `entry_header.rs` (`PakEntryHeader` with structurally-distinct `Inline`
    and `Encoded` variants), `compression.rs` (`CompressionMethod`),
    `fstring.rs` (UE FString reader with bounded-length rejection).
  - `container/mounted.rs` — `MountedSet`: opened archives in caller
    priority order. `winning_paths` picks the archive that serves each
    path, `resolve` looks one path up with its serving archive, and
    `read` reads it from that archive: the later archive wins, and
    matching is exact and case-sensitive. Paths
    compare as each mount's virtual root followed by the raw entry path;
    `Mount::new` gives an empty root, and `Mount::at_mount_point` opts in
    to the root the archive's mount point names.
  - `container/read_order.rs` — `mount_order`: sorts archive paths into
    UE's read order, `_P` patches by patch number above plain archives,
    with path order breaking ties.
  - `container/open_set.rs` — `open_archives`: opens a set of archives,
    asking for each one's key by its GUID and leaving out, with a
    `SkipNotice` saying why, each archive that fails for a reason of its
    own.
  - `container/discover.rs` — `discover_archives`: finds the `.pak`
    archives under a directory, walking it with caps on depth, entry
    count and path bytes, lists IoStore tables of contents apart as not
    yet readable, and leaves out, with a `DiscoverNotice` saying why,
    each subdirectory or entry type it can't read, each link to a
    directory it lists (not descended) and each special file, or link it
    can't follow, named like an archive. Off Windows a link to a regular
    file is listed at its own path; on Windows discovery follows no
    link below the root, leaving a file link named like an archive out,
    and leaves out an entry whose name Win32 would read as another file
    or a device.
    The module also lists loose trees (`list_loose`) through the same
    walk, with its own caps, keeping each regular file but a container
    with its size and, on unix, device and inode, a directory whole or
    not at all, and never listing or reading through a link it finds:
    off Windows it stats the link's target to name its notice, and on
    Windows it classifies a link by its own type without touching its
    target; the files come out sorted by path bytes.
  - `container/loose.rs` — `open_loose`, `LooseOptions` and
    `OpenedLoose`: a directory of loose cooked files as a container,
    listed once and eagerly, at an optional mount point. Off Windows
    the listing's stat of a link's target can reach outside the root, a
    network mount included, trigger an automount, block, or end the
    open as `LooseListing` when it fails in a way that says nothing
    about the link; on Windows the listing classifies a link without
    touching its target. A directory swapped for a link while the
    listing runs, or a link swapped in before a read's open, is
    followed, and on Windows following it can contact its target, a UNC
    share included. A read refuses, as `LooseEntry`, a file gone,
    resized or, on unix by device and inode, replaced since the listing,
    past the 8 GiB cap or, read whole off 64-bit, past `usize`, writes
    no more than the listed size, reading one byte past it at most to
    see that the file grew, and can take a read budget, as a pak reader
    can.
- `asset/` — UAsset deserialization. The structural header parser
  (`PackageSummary`, `NameTable` with dual CityHash16 trailer,
  `ImportTable`, `ExportTable`, and the `AssetContext` bundle threaded
  through downstream parsers) feeds the `asset/property/` submodule,
  which decodes `FPropertyTag` streams into a typed
  `PropertyBag::Tree { properties: Vec<Property> }`. Property support is
  full: primitives (Bool, Int variants, Float, Double, Str, Name, Enum,
  Text), containers (`containers.rs` — Array/Map/Set/Struct), object
  references, typed engine structs (`asset/structs/` — `FVector`,
  `FRotator`, `FQuat`, `FColor`, `FTransform`, …), and unversioned /
  `.usmap` schema-driven properties (`unversioned.rs`, `mappings.rs`).
  `.uexp` companion bodies are stitched in `Package::read_from_pak`;
  `Package::read_from_mounted_with` takes each `.uexp`, `.ubulk` and
  `.uptnl` the owning archive of a `MountedSet` lacks from the rest of
  the set.
  Typed export readers live under `asset/exports/` (texture, mesh,
  audio, data-table), dispatched by class name. Security caps:
  `MAX_TAGS_PER_EXPORT = 65_536`, `MAX_PROPERTY_TAG_SIZE = 16 MiB`,
  `MAX_PROPERTY_DEPTH = 128`; a cursor-mismatch invariant
  (`actual_pos == value_start + tag.size`) fires after every value
  read. Parse errors mid-iteration fall back to `PropertyBag::Opaque`
  so one corrupt export doesn't lose the whole package; a package-wide `DerivedStringBudgetExceeded` (the
  256 MiB cap on names copied out of the name table) fails the read,
  and so does an allocation failure at any layer.
- `export/` — `FormatHandler` implementations that turn typed assets
  into standard files: `PngHandler` (textures, with BCn/ASTC/ETC mip
  decode), `GltfStaticMeshHandler` / `GltfSkeletalMeshHandler` (glTF
  2.0), the WAV/OGG audio handlers (`Wav`/`Ogg`/`Vorbis`/`RawSound`),
  and `DataTableCsvHandler` / `DataTableJsonHandler`, selected via a
  `HandlerRegistry`. `FByteBulkData` resolution (`bulk_data.rs`) supplies
  inline / `.uexp` / `.ubulk` / `.uptnl` payloads to the handlers.
- `error.rs` — `PaksmithError` enum + typed sub-enums. Phase 1
  container faults: `DecompressionFault`, `IndexParseFault`,
  `InvalidFooterFault`, `EncodedFault`, `FStringFault`, `OverflowSite`,
  `BoundsUnit`, `BlockBoundsKind`, `OffsetPastFileSizeKind`,
  `HashTarget`. Phase 2a asset faults: `AssetParseFault`,
  `AssetWireField`, `AssetOverflowSite`, `AssetAllocationContext`,
  `CompressionInSummarySite`. All fault-discriminator strings have
  wire-stable `Display` impls pinned by per-variant unit tests so
  operator log greps and downstream regression tests are stable.
- `digest.rs` — `Sha1Digest` newtype with byte-equality semantics; explicitly
  not constant-time (suitable for local file integrity, not network
  attestation).
- `codec/` — crate-private block-codec seam: `decode_block` appends one
  compressed block's output to a caller's buffer, making every output
  reservation through the caller. LZ4, Zstd and pak Gzip blocks decode
  through it. Pak zlib keeps its own streaming decoder in
  `container/pak`, and bulk-data zlib and Gzip chunks inflate in
  `asset/bulk_data.rs`.
- `fallible_read.rs` — crate-private `read_to_end_within` and its growth
  step `grow_within`: `read_to_end` for buffers sized by untrusted input,
  whose every growth is a fallible exact reservation, doubling up to a
  caller's ceiling.
- `hex.rs` — crate-private `parse_hex_bytes`, `strip_0x_prefix`, `decode_pair`
  and `to_hex_lower`. Each caller picks its prefix rule, length and error type.
- `build_info.rs` — `version_text`, for the CLI and the GUI: a frontend's
  version followed by the nightly build label, when the build has one.
- `staged_replace.rs` — `StagedReplace`: replaces a file through an
  exclusively created sibling temp and a rename, carrying the destination's
  Unix access bits, or giving it `0o600` through `create_owner_only`.
- `untrusted.rs` — crate-private `clamp` and `clamp_path`: bound untrusted
  text (archive-, mappings-, registry- and store-derived strings) to 64
  chars, and a path (an archive entry or filesystem path) to 1,024, plus an
  ellipsis before it reaches a log field or a fault message. Length only;
  control characters pass through.
- `testing/` — `__test_utils`-feature-gated test infrastructure: `v10` (v10+
  fixture builder), `oom` (RAII-guarded thread-local OOM injection seams used
  by integration tests in `tests/oom_pak.rs` and `tests/oom_asset.rs`).

### Modules — planned

- `container/iostore` — IoStore container reader (Phase 8 per ROADMAP).
- `profile/` — game profile management; AES key registry, version routing
  (Phase 5).

### Key Traits

- `ContainerReader` — uniform interface for listing and reading archive entries
  regardless of container format.
- `FormatHandler` — the export plugin boundary (`output_extension`, `supports`,
  `export`). Handlers are registered in a `HandlerRegistry` keyed by asset
  variant; `find_handler` / `find_handler_by_extension` select one for a parsed
  asset.

## paksmith-cli

Thin binary crate. Dispatches subcommands to core library functions and
formats output (table or JSON, auto-selected by stdout terminal-ness). Ships
`paksmith list` and `paksmith inspect` (the parsed structural header plus each
export's decoded property tree and typed export data, as JSON). The library's
export pipeline is not yet CLI-exposed; `extract` and the rest of the command
surface land in Phase 4. No format knowledge — only presentation logic.

## paksmith-gui

Iced-based GUI using the Elm architecture (state + messages + update/view
cycle). Currently a `not yet implemented` stub; full implementation lands in
Phase 6. Custom widgets for file trees, texture viewing, property inspection.
Heavy work dispatched to background tasks; the UI thread never blocks.

## paksmith-oodle

The crate [ADR 0001](docs/adr/0001-oodle-runtime-loading.md) creates to load a
user-supplied Oodle library at runtime.

## paksmith-fixture-gen

Internal developer tool (not published, excluded from `default-members`).
Generates synthetic pak fixtures for the cross-validation test suite by
constructing archives via paksmith's own writers and parsing them back with
`trumank/repak` to catch generator/parser-shared bugs. Run via
`cargo run -p paksmith-fixture-gen`.

## Design Principles

- **Core owns all logic** — frontends are presentation-only.
- **Trait boundaries for extensibility** — new container formats or asset
  handlers plug in without touching existing code.
- **No panics in library code** — errors are values, propagated via `Result`.
  Untrusted-input arithmetic uses `checked_*`; bulk allocations use
  `try_reserve_exact`; structural caps gate every wire-format size before
  allocation.
- **Renderer-agnostic data model** — asset types carry domain data (vertices,
  pixels, properties), not GPU resources.
- **Lazy by default** — archives are indexed on open, but assets are only
  deserialized when accessed.
- **Wire-stable error Display** — operator log greps and downstream
  regression tests pin against the exact strings in fault `Display` impls.
- **Cross-parser fixtures** — synthetic test archives are validated against
  an external parser (`trumank/repak`) to catch generator/parser-shared
  bugs.
