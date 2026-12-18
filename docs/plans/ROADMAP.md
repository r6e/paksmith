# Paksmith Implementation Roadmap

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Full-featured cross-platform Unreal Engine asset explorer and extractor, achieving FModel parity incrementally.

**Architecture:** Cargo workspace — `paksmith-core` (library), `paksmith-cli` (binary), `paksmith-gui` (binary), `paksmith-oodle` (library: the Oodle library loader of [ADR 0001](../adr/0001-oodle-runtime-loading.md)); plus four crates excluded from `default-members`: `paksmith-fixture-gen` (cross-validation fixture generator), `paksmith-core-tests` (integration suite), `paksmith-bench` (criterion benchmarks), `paksmith-doc-lint` (docs/formats linter). Core does all heavy lifting; frontends are thin presentation layers.

**Tech Stack:** Rust 1.92+, Iced (GUI, planned), wgpu (rendering, planned), clap (CLI), thiserror, tracing, serde, byteorder, sha1, flate2. Async runtime (tokio or otherwise) deferred until Phase 5 introduces network fetch — no async deps in Phase 1.

---

## Phase Overview

| Phase | Name                     | Status                       | Depends On | Deliverable                                      |
| ----- | ------------------------ | ---------------------------- | ---------- | ------------------------------------------------ |
| 1     | Foundation & Pak Reading | ✓ complete                   | —          | `paksmith list` reads .pak files                 |
| 2     | UAsset Parsing           | ✓ complete                   | 1          | Property system, asset deserialization           |
| 3     | Export Pipeline          | ✓ complete                   | 2          | Texture/mesh/audio export to standard formats    |
| 4     | Full CLI                 | planned                      | 2, 3       | extract + search commands (inspect already ships)|
| 5     | Game Profiles            | ✓ complete                   | 1          | Registry fetch, AES key management, profile CRUD, auto-detection |
| 6     | GUI Shell                | ✓ complete                   | 1, 5       | Iced app with file tree, archive browsing        |
| 7     | GUI Asset Viewers        | in progress (7a complete)    | 2, 3, 6    | Texture viewer, property inspector, hex view     |
| 8     | IoStore Support          | planned                      | 1          | .utoc/.ucas container reading                    |
| 9     | 3D Viewport              | planned                      | 3, 7       | wgpu mesh/skeleton renderer                      |

---

## Phase 1: Foundation & Pak Reading ✓

**Status:** Complete — see `phase-1-foundation.md` (frozen historical spec; implementation has diverged).

**Scope:** Workspace scaffolding, PaksmithError, PakVersion, footer/index parsing, ContainerReader trait, PakReader, `paksmith list` command, CI.

---

## Phase 2: UAsset Parsing ✓

**Status:** Complete across seven shipped sub-phases. Each plan doc
under `docs/plans/phase-2{a..g}-*.md` is the frozen historical spec
for its sub-phase; the implementation has diverged from a few of
those projections (e.g. companion stitching lives inside `package.rs`
rather than a dedicated `companion.rs`).

- **2a** — UAsset header parsing: summary, name/import/export tables,
  custom versions, engine version. (`phase-2a-uasset-header.md`)
- **2b** — Tagged-property iteration over primitives: Bool, Int
  variants, Float, Double, Str, Name; container types skipped via
  `tag.size` and landed as `PropertyValue::Unknown` until 2c.
  (`phase-2b-tagged-properties.md`)
- **2c** — Container properties: `Array`/`Set` of primitives, `Map`
  with primitive key + value, `Struct` of primitives.
  (`phase-2c-container-properties.md`)
- **2d** — Extended property types: `SoftObjectProperty` /
  `SoftClassProperty`, `ObjectProperty` resolution, `ByteProperty` /
  `EnumProperty` (incl. inside containers), `TextProperty`.
  (`phase-2d-extended-property-types.md`)
- **2e** — Companion files: `.uexp` stitching at parse time,
  `Package::read_from_pak` pak-aware companion detection,
  `MissingCompanionFile` typed fault. `.ubulk` access is detected
  but deferred to Phase 3. (`phase-2e-companion-files.md`)
- **2f** — Unversioned properties: `.usmap` schema parser, schema-
  driven decode, `--mappings` CLI flag. (`phase-2f-unversioned-properties.md`)
- **2g** — Collection-of-struct: `Array<Struct>` per-element catch,
  `Map<Struct, *>` / `Map<*, Struct>` and `Set<Struct>` collection-
  level bail. (`phase-2g-collection-of-struct.md`)

Two known deferrals remain on the Phase 3+ list, both scoped at
Phase 2 time and intentionally not blocking Phase 2 closure:
`.ubulk` byte access (Phase 3, when format handlers need it) and
typed binary struct decoders (Phase 3+, to replace Phase 2g's
empty-struct fallback for `FVector`/`FRotator`/etc.).

**Goal:** Deserialize .uasset/.uexp files into the structured `Asset` data model. This is the largest and most complex phase — UE's serialization format is deeply nested, version-dependent, and poorly documented.

**Key deliverables:**

- UAsset header parser (magic, versions, name table, import/export tables)
- UE property system (FProperty deserialization — bools, ints, floats, strings, arrays, maps, structs, soft/hard object references)
- PropertyBag: the generic fallback representation for any asset
- Asset enum with initial variants: `Generic(PropertyBag)` as the universal fallback
- AssetContext: carries name table, import table, engine version — needed by property deserializers

**Architecture:**

Phase 2a shipped a flat `asset/` module — one file per logical
header sub-record. Phase 2b–2g layer the property system on top
without disturbing this skeleton.

```plaintext
paksmith-core/src/asset/          (Phase 2a — shipped)
├── mod.rs                         # Asset enum, AssetContext, public re-exports
├── package.rs                     # Package + read_from / read_from_pak orchestration
├── summary.rs                     # FPackageFileSummary parser + bounds
├── name_table.rs                  # FName pool (CityHash16 pair, Arc<str> interning)
├── import_table.rs                # FObjectImport records
├── export_table.rs                # FObjectExport records
├── package_index.rs               # Typed i32 import/export reference (Null/Import/Export)
├── custom_version.rs              # FCustomVersion container
├── engine_version.rs              # FEngineVersion record
├── guid.rs                        # FGuid (16-byte UUID)
├── version.rs                     # AssetVersion bundle + VER_UE4_*/VER_UE5_* constants
├── property_bag.rs                # PropertyBag::Opaque (carries raw payload bytes)
├── fstring.rs                     # FString reader (UTF-8 / UTF-16LE)
└── wire.rs                        # Shared wire helpers (read_bool32, write_bool32)
```

```plaintext
paksmith-core/src/asset/          (Phase 2b–2g — shipped; layout
                                   diverged from the original
                                   projection — see each
                                   phase-2{b..g}-*.md plan doc for
                                   the as-shipped contract)
├── property/
│   ├── mod.rs                    # read_properties orchestration (2b)
│   ├── tag.rs                    # FPropertyTag header + read_tag (2b)
│   ├── primitives.rs             # Primitive-type read_primitive_value (2b/2d)
│   ├── containers.rs             # Array/Map/Set/Struct + Phase 2g
│   │                             #   collection-of-struct catches (2c/2d/2g)
│   ├── text.rs                   # FText + history variants (2d)
│   ├── unversioned.rs            # FUnversionedHeader + schema decode (2f)
│   ├── bag.rs                    # PropertyBag::Tree / ::Opaque (2b)
│   └── test_utils.rs             # __test_utils-gated shared test scaffolding
└── mappings.rs                   # .usmap parser (2f)
                                  # `.uexp` stitching lives inline in
                                  #  `package.rs::read_from`. `.ubulk`
                                  #  detection in `read_from_pak`;
                                  #  bytes deferred to Phase 3.
```

**Key design decisions:**

- Properties are the core abstraction. Every UE asset is ultimately a tree of typed properties. Getting this right unlocks everything downstream.
- The property parser is recursive (structs contain properties which contain structs). Use an explicit stack or bounded recursion with a depth limit.
- Engine version affects property layout (field ordering, optional fields). AssetContext carries this so parsers can branch.
- Unknown property types don't panic — they skip by reading the serialized size and storing raw bytes in a `PropertyBag::Unknown` variant.

**Testing approach:**

- Unit tests per property type with hand-crafted binary payloads
- A fixture generator that builds synthetic .uasset files with known property trees
- Round-trip tests: deserialize → inspect → verify against expected structure
- Property-based tests for primitive encoding/decoding

**Risks:**

- UE's serialization has many undocumented edge cases (versioned structs, tagged vs untagged properties, class-specific custom serialization)
- FModel's C# source and UE's C++ source are the only reliable references
- Some asset types use custom serialization that bypasses the property system entirely

**Dependencies:** Phase 1 (PakReader provides raw bytes to feed into the asset parser)

---

## Phase 3: Export Pipeline ✓

**Status:** Complete across eight shipped sub-phases (3a–3h), each
covered by correctness, performance, and security audits. The
`FormatHandler` pipeline turns parsed assets into standard files:
`UDataTable` → CSV/JSON, `UTexture2D` → PNG (BC1–BC7 / ASTC / ETC2 /
uncompressed, plus virtual-texture parsing), `USoundWave` → WAV/OGG
(PCM, ADPCM, Vorbis), and `UStaticMesh` + `USkeletalMesh` → glTF 2.0,
fed by the `BulkDataResolver` across all four storage tiers and the
Phase 3c typed engine-struct decoders. Each plan doc under
`docs/plans/phase-3{a..h}-*.md` is now the frozen historical
reference for its sub-phase. Named follow-ups remain tracked as their
own issues: Nanite-specific export
(#560), proprietary audio codecs (Phase 8), and `UAnimSequence`
animations (#575). The virtual-texture flatten-to-PNG (rendering the
page table to pixels) shipped for both
the UE 5.0+ and legacy (UE 4.23-4.27) layouts — the latter via issue
#649 (see `docs/formats/texture/virtual-textures.md`). LZO/BitWindow bulk compression was investigated
under #559 and resolved fail-closed (LZO is a UE3-era codec, out of
paksmith's UE4.14+ cooked-asset scope, with no in-scope oracle;
BitWindow is a deprecated, inert non-codec).

- **3a** — `FormatHandler` trait + `HandlerRegistry` + class-name
  dispatch table + `Asset` `#[non_exhaustive]` + `Generic`
  passthrough handler. Foundation that 3d-3h all consume.
  (`phase-3a-format-handler-trait.md`)
- **3b** — `BulkDataResolver` across all four storage tiers:
  inline / uexp-resident / `.ubulk` / `.uptnl`. Replaces Phase 2e's
  detection-only warn; texture / mesh / audio sub-phases consume.
  (`phase-3b-bulk-data-resolver.md`)
- **3c** — Typed engine struct decoders (`FVector`, `FVector2D`,
  `FVector4`, `FRotator`, `FQuat`, `FColor`, `FLinearColor`, `FBox`,
  `FBox2D`, `FTransform`). Replaces Phase 2g's empty-`Struct`
  fallback for custom-binary engine structs.
  (`phase-3c-typed-binary-structs.md`)
- **3d** — `UDataTable` → CSV / JSON export. Smallest sub-phase;
  validates the FormatHandler trait shape end-to-end.
  (`phase-3d-datatable-export.md`)
- **3e** — `UTexture2D` → PNG export. BC1-BC7 + ASTC + ETC2 +
  uncompressed pixel formats. Virtual textures parsed in-scope;
  export of VT page tables is a 3e follow-up. The 3e-cube/3e-array/
  3e-volume follow-up sub-phases shipped via issue #648:
  `UTextureCube` / `UTexture2DArray` / `UVolumeTexture` parse through
  the shared kind-tagged reader and export as vertical PNG strips
  (see `docs/formats/texture/texture2d.md` §"Texture cube / 2D array
  / volume").
  (`phase-3e-texture-export.md`)
- **3f** — `USoundWave` → WAV / OGG export. MVP: OGG/OPUS
  passthrough + PCM-to-WAV. Follow-ups: ADPCM-to-WAV (shipped).
  WEM-to-OGG: wontfix per the #647 demand check — WEM never reaches
  the `USoundWave` surface (Wwise ships loose `.wem`/`.bnk` raw
  entries, already extracted byte-exact, or `UAk*` plugin assets;
  see `docs/formats/audio/audio-codecs.md` §WEM). Proprietary
  codecs (BINKA/XMA2/AT9/OPUSNX)
  surface as raw passthrough via `RawSoundHandler` (full decode is
  planned for Phase 8). (`phase-3f-audio-export.md`)
- **3g** — `UStaticMesh` → glTF 2.0 export. Classic LOD path;
  Nanite parsing in scope, Nanite-specific export is a 3g follow-up.
  May split into 3g1 (parse) + 3g2 (glTF lower) at kickoff.
  (`phase-3g-staticmesh-export.md`)
- **3h** — `USkeletalMesh` → glTF 2.0 export with bone hierarchy +
  skin weights + bind pose. `UAnimSequence` (animation tracks) is
  explicitly out of scope and lands later. Shares vertex/index
  buffer modules with 3g. (`phase-3h-skeletalmesh-export.md`)

See [`phase-3-export-pipeline.md`](phase-3-export-pipeline.md) for
the master index — dependency graph, scope-vs-deferred policy with
named target phases for every deferral, and module layout.

**Original key deliverables (preserved for historical context):**

- `.ubulk` companion file stitching: → 3b (extended to all four tiers).
- TextureAsset type / texture export → 3e.
- MeshAsset type / static mesh export → 3g.
- SkeletalMesh export → 3h.
- SoundAsset type / audio export → 3f.
- DataTableAsset → 3d.
- FormatHandler registry → 3a.

**Architecture:**

```plaintext
paksmith-core/src/
├── export/
│   ├── mod.rs              # FormatHandler trait, HandlerRegistry
│   ├── texture.rs          # TextureAsset, DDS/BC decode, PNG export
│   ├── mesh.rs             # MeshAsset, glTF writer
│   ├── audio.rs            # SoundAsset, OGG/WAV export
│   └── data_table.rs       # DataTableAsset, CSV/JSON export
```

**Key design decisions:**

- `.ubulk` stitching: Phase 2e will detect the sibling entry in `read_from_pak` and emit a warning. Phase 3 will extend it to read the bytes and supply them to format handlers via a new `bulk_data: Option<&[u8]>` parameter on `FormatHandler::export`. Chunk-offset arithmetic (serial offset relative to the combined `.uasset`+`.uexp`+`.ubulk` logical stream) will be handled in `Package::read_from_pak` before the handler is invoked.
- Each handler is stateless — receives asset data and optional bulk data, produces output bytes. No shared mutable state.
- Texture decoding uses block compression algorithms (BC1-BC7). Consider wrapping an existing C library (e.g., `texture2ddecoder`) via FFI, or find a pure-Rust implementation. Pure Rust preferred but not at the cost of correctness.
- glTF export via the `gltf` crate's builder API. One mesh per file initially; scene-level export later.
- Audio: WEM (Wwise) conversion is wontfix (#647): the "custom header"
  framing understated it (ww2ogg needs codebook restoration + bitstream
  header rebuild + revorb), and no WEM reaches `USoundWave` anyway —
  Wwise ships loose raw entries or `UAk*` plugin assets. See
  `docs/formats/audio/audio-codecs.md` §WEM.
- The HandlerRegistry dispatches based on asset class name from the export table. Handlers register themselves at startup.

**Testing approach:**

- Golden file tests: export known assets, compare output byte-for-byte against reference files
- For textures: generate a known pixel pattern, encode as BC7, decode, verify pixel accuracy within tolerance
- For glTF: validate output against the glTF validator
- For audio: verify WAV header correctness, sample count matches expected

**Dependencies:** Phase 2 (parsed assets feed into export handlers)

---

## Phase 4: Full CLI

**Status:** Complete. All three sub-phases shipped:

- **4a** — `paksmith extract`: batch export with format negotiation, output
  directory mirroring (`--flat` option), `--dry-run`, `--overwrite`, per-domain
  format flags (`--audio-format`, `--datatable-format`), `rayon` parallelism
  (`--jobs`), `indicatif` progress on stderr, continue-on-error with a stable
  JSON summary, and exit codes 0/1/2. Zip-slip path traversal guard included.
  (`phase-4a-extract.md`)
- **4b** — `paksmith inspect` enhancements: `schema_version`-wrapped JSON
  output (versioned contract, `schema_version` first key), `--export <idx|name>`
  for drilling into a single export's typed body, `--path <dotted>` for
  sub-tree/leaf extraction, and `--format table` human tree view with
  compact typed rendering (vectors, colors, enums). `--format auto` resolves
  to table on a TTY / JSON when piped (matches `list` behavior). Core
  untouched; all changes are CLI-side.
- **4c** — `paksmith search`: entry queries with AND-combined predicates —
  `--type <ext>` (repeatable, OR-within, case-insensitive), `--name <glob>`
  (basename), `--regex <pattern>` (full path, unanchored), `--min-size` /
  `--max-size` (human units: B/KB/KiB/MB/MiB). Output reuses `print_entries`
  (table/JSON, `--format auto`). Exit codes 0 (match or no-match) / 2 (bad
  predicate). Only new dep: `regex`. Phase 4 (Full CLI) is now complete.

Addendum (#848's #755 item): `paksmith verify [<path>...]` hash-checks
archives through `ContainerReader::verify_archive`, taking archives from
`--game`/`--detect` like `list`, and failing the run like `list` when the
selector or profile doesn't resolve. It extends 4a's exit codes: every archive
is reported in one document, one whose footer can't be read or whose key
can't be found included, and the run exits with the highest code any archive produced, 1
only for a hash that didn't match or was zeroed in an archive whose index is
hashed, and 2 for an archive that couldn't be opened or verified, which a
closed stdout masks as 0 like the 1 (`SPEC.md`). Under #1084 a directory
argument stands for the archives below it, and an entry it couldn't read
(reason `unreadable`), such as a subdirectory, raises the code to at least 1.

Addendum (#1084): `paksmith extract` over a profile's archives, or over
several archive paths, leaves out each archive that won't open, lists it
under the summary's `skipped`, and exits 1. With `--fail-fast`, or with one
explicit archive path, such an archive fails the run with exit 2 before
anything is written (`SPEC.md`). `list` and `search` over such a set leave
an archive out the same way, under their document's `skipped`, and exit 1,
so 4c's 0/2 codes gain a 1, and `inspect` over a set does the same. A
directory argument stands for the archives below it, and `--loose DIR`
mounts a tree of loose files below every archive; a subdirectory either
search couldn't read also exits 1.

**Goal:** Complete the CLI command surface — add `extract` and `search` — making paksmith a fully scriptable tool for batch operations. (`list` and `inspect` already ship; `inspect` dumps the full property tree + typed export data as JSON.)

**Key deliverables:**

- `paksmith extract` — bulk export with format selection, output directory structure, progress bars, dry-run
- `paksmith search` — query entries by type, name pattern, size range, regex
- `--game` flag integration (once Phase 5 lands; stub until then)
- Exit code discipline (0/1/2), stable JSON schemas, piping-friendly behavior
- Progress reporting via indicatif on stderr

**Architecture:**

```plaintext
paksmith-cli/src/commands/
├── mod.rs
├── list.rs         # (exists from Phase 1)
├── inspect.rs      # (exists — property tree + typed export dump)
├── extract.rs      # Bulk extraction with format negotiation
└── search.rs       # Entry queries
```

**Key design decisions:**

- `extract` walks entries, finds the appropriate FormatHandler, exports to the chosen format. Falls back to raw bytes if no handler matches.
- Output directory mirrors the archive's internal path structure by default. `--flat` option strips directories.
- `inspect` serializes the PropertyBag/Asset to JSON using serde. Custom serialization for types that don't map naturally to JSON (vectors → `[x, y, z]`, colors → `"#RRGGBB"`).
- `search` supports combining predicates: `--type Texture2D --name "hero*" --min-size 1MB`
- All commands work with both .pak and IoStore (once Phase 8 lands) via the ContainerReader trait — command implementations never reference a specific container type.

**Testing approach:**

- Snapshot tests (insta) for each command's JSON output
- Integration tests via assert_cmd for flag combinations, error cases, exit codes
- Extraction tests: extract to a temp dir, verify file contents match

**Dependencies:** Phase 3 (extract needs the export handlers)

---

## Phase 5: Game Profiles

**Status (sub-phase progress):** Phase 5a (core AES-256-ECB pak decryption + global `--aes-key` CLI flag) has shipped. Phase 5b (local game profiles and AES key management) has also shipped: a TOML-backed profile store (`<config_dir>/paksmith/profiles.toml`), guid→key resolution, `paksmith profile` CRUD/key/test commands, and the global `--game` flag that resolves a named profile's key across all four container commands. Phase 5c (remote registry) has shipped: ed25519-verified signed fetch via reqwest rustls-tls, a `0600` on-disk registry cache with staleness-based refresh, offline-degrading `--game` auto-fetch (loads from cache when the network is unavailable), the `profile fetch` command (with `--registry` and `--force` overrides), `profile list` shows cached registry profiles, and the `--game` flag resolves against the layered local-first / registry-cache fallback. New deps in core: `reqwest` (rustls-tls), `ed25519-dalek`; new CLI dep: `tokio`. Phase 5d (auto-detection) has shipped: declarative detection rules (`DetectRules` — `require_paths` marker paths, `contains` file-content rules, and `byte_signatures` since #658) on both local and registry profiles, a traversal-guarded, size-capped, read-only matcher (`profile/detection.rs`), the `paksmith profile detect <dir>` query (lists every matching profile), and the global `--detect <dir>` flag that resolves a pak's key by auto-detecting the game (exactly-one match required; precedence `--aes-key` > `--game` > `--detect`). The registry ships detection rules, so `profile fetch` makes auto-detect work out-of-the-box for known games. No new dependencies. **With 5d shipped, Phase 5 (Game Profiles) is complete.** Post-completion addendum (issue #655, from the phases 1–7 completeness audit): `GameProfile.pak_paths` — glob patterns locating a game's archives (`profile add --pak-path`, repeatable; local store only, not on the signed registry). With it, every container command runs WITHOUT an explicit pak path: `--game`/`--detect` selects the profile, its patterns expand to the archive list (relative patterns resolve against the `--detect` install dir), `list`/`search` merge entries with per-archive provenance (an archive that won't open is left out under `skipped` and exits 1, unless `--fail-fast`), `inspect` reads the asset from the last archive holding it and names that archive (issue #1084; it was an error when several held it), and `extract` processes them into one merged summary under UE mount-override semantics (issue #1084: each archive's entries sit under its mount point's virtual root, one explicit archive included, and a refused mount point falls back to the raw paths with a `mount_fallbacks` record) — a path present in several archives is listed once per archive by `list`/`search`, but extracted once, from the archive `mount_order` ranks last (`_P` patches above base archives, then path order). Issue #656 then made the profile's `engine_version` load-bearing: parsed into a typed hint at resolution and threaded into the parser, it resolves engine-version gates the package's own object versions cannot express — starting with the UE 5.2-vs-5.3 `bSerializeMipData` residual left open by Phase 3e. Issue #658 extended layered resolution from `profile list` to `profile show` and `profile test`, so a registry-cached profile can be inspected and key-tested rather than reported as non-existent; `show` reports which layer answered (`source: local` / `source: registry`), and the mutating commands (`remove`, `key add`, `key remove`) now say a registry profile is read-only instead of claiming it is absent. These read commands are deliberately OFFLINE: unlike `--game`/`--detect` they never auto-fetch, so an id known only to a never-fetched registry document still does not resolve, and a stale cache is reported as-is. Issue #658 item 3 then added the third heuristic class this section's own design list names below ("binary signatures in executables"): `DetectRules.byte_signatures`, hex-encoded needles searched in the same bounded window `contains` already reads, so non-UTF-8 build markers become expressible. This revisits a recorded non-goal — the Phase 5d design spec deferred exe-signature scanning as "fragile across game updates, heavy, an arbitrary-binary-read surface", though it also allowed that "if ever wanted they are additive follow-ups". Of the three objections one no longer holds and one is narrower than stated. The arbitrary-binary-read surface is unchanged: a `contains` rule can already name `Game/Binaries/Win64/Game.exe`, and a byte rule reads through the same bounded window. "Heavy" is only PARTLY answered — the window and the per-kind cap are unchanged, but a second kind at its own 64-rule cap DOUBLES the worst-case per-profile read, and the achievable per-document cost rises roughly 7–20% because `MAX_BODY_BYTES` (8 MiB) binds the rule count and a byte rule is a cheaper wire encoding rather than a bigger budget (#658 carries the measurements; `MAX_BYTE_SIGNATURES`'s own doc states the per-profile half). Fragility across game updates remains real and is the publisher's problem to manage, the same as for a `contains` marker. The configurable read window that item 3 also offered is DEFERRED: detection evaluates every rule-bearing profile, so a registry-supplied window is a multiplier that needs a cumulative read budget across the pass rather than a per-rule cap. Issue #658 item 2 then made the global `--format` flag mean something on this command family, which had accepted and silently discarded it: all nine subcommands now emit a versioned JSON document, and `--format auto` resolves for `profile` exactly as it does for `list`/`search`/`inspect`/`extract` — table on a TTY, JSON when piped. That last part is a BREAKING change to piped output for ALL NINE subcommands, not just `profile list | …` which previously yielded the tab-separated table: `show`/`detect`/`test`/`fetch` go from human text to their own documents, and the four mutations from a prose confirmation to a receipt. Each surface carries its own `schema_version` because no two return the same shape, except the four store mutations (`add`, `remove`, `key add`, `key remove`), which share one `MutationOutput` receipt `{action, id, guid?}` — the two `key` subcommands name the slot they acted on, which the human line carries and the receipt otherwise lost — and therefore one constant. The mutations emitting a document at all is a deliberate reversal of the first design: routing their confirmation line to stderr and leaving stdout empty meant `--format json` produced zero bytes, which is not parseable JSON, made the stream a message lands on depend on a formatting flag, and made the "emitting JSON" advisory note untrue. Key material stays behind `--show-keys` on both paths, and the redacted `key` field is omitted rather than nulled so its presence is the signal. Item 2 also fixed a latent defect the JSON work exposed rather than caused: `profile`'s output used bare `println!`, which PANICS with exit 101 when a downstream reader closes the pipe, contradicting the exit-code scheme's "0 success, including BrokenPipe on stdout". Both formats are now pipe-safe: the JSON surfaces and the single-line human messages (both `fetch` branches, `test`'s result line, the four mutation confirmations, and the empty-result messages of `list` and `detect`) go through the shared `output::print_json` / `print_line` helpers built on `serde_json_to_io` + an explicit flush, while the multi-row table renderers keep their own `BufWriter` + `writeln!` loop, since routing per row would re-lock and re-flush stdout for every line. One behaviour change reaches the HUMAN arm too: `profile list` now emits a single row for a registry document that repeats an id, where it previously emitted one per occurrence. `profile_rows` feeds both arms, and the same rule fixed a `--detect` failure that reported a profile ambiguous with itself. `profile detect --format table` changes on the same input for the same reason — its `matched N profile(s):` count drops — and so does the GUI's profile selector, which consumes the same core helper; that helper warns once per genuinely repeated id (never when a local profile shadows the id, repeated or not), which is the only surface-level signal of the collapse besides comparing `fetch.profile_count` with the number of `source: "registry"` rows `list` returns (not `list`'s total, which counts local rows too; a gap means shadowing or repetition). Both the `list` and `detect` table arms are pinned (`profile_list_table_also_dedupes_a_repeated_registry_id`, `detect_table_also_dedupes_a_repeated_registry_id`). Every other `--format table` byte is unchanged; the in-tree pins are `list_empty_prints_no_profiles_message`, `list_non_empty_suppresses_no_profiles_message`, `profile_list_table_also_dedupes_a_repeated_registry_id` and the locally-shadowed pair in `profile_cli.rs`. Byte-identity against the pre-change binary was additionally checked once before merge by building both commits and diffing their output across those store states — a one-off measurement, not something reproducible from the tree.

**Goal:** Automatic game detection, AES key management, and community registry integration. This is a UX multiplier — users select a game and everything just works.

**Key deliverables:**

- GameProfile struct and serialization (TOML on disk)
- Profile resolution: user overrides → local cache → remote registry
- Registry client: async fetch from a community endpoint, cache to disk
- AES key management: per-game key storage, key testing (try decrypt, verify)
- Auto-detection: given a directory, identify which game it belongs to via known paths/signatures
- CLI: `paksmith profile list|fetch|add|remove`
- Offline mode: works entirely from cache when network unavailable

**Architecture:**

```plaintext
paksmith-core/src/
├── profile/
│   ├── mod.rs              # GameProfile, ProfileManager
│   ├── registry.rs         # Remote registry client (reqwest)
│   ├── cache.rs            # Local cache read/write (XDG dirs)
│   ├── detection.rs        # Auto-detect game from directory
│   └── encryption.rs       # AES key validation and storage
```

**Key design decisions:**

- Profiles stored as TOML in platform-appropriate config dirs (`dirs` crate for XDG/AppData/Library paths)
- Registry endpoint is configurable (default to a community URL, overridable for private registries)
- The registry response format is a JSON array of profile objects. Fetched atomically, cached as a single file with a timestamp. Staleness check on startup (re-fetch if > 24h old, configurable).
- AES keys stored hex-encoded. Key testing: decrypt a known block from the pak, check for valid structure.
- Auto-detection uses a set of heuristics: known subdirectory patterns, binary signatures in executables, .ini file contents.

**Testing approach:**

- Unit tests for profile serialization round-trips
- Registry client tests with a mock HTTP server (wiremock or similar)
- Detection tests with synthetic directory structures
- Offline fallback tests: remove network, verify cache serves correctly

**Dependencies:** Phase 1 (PakReader needs keys for encrypted paks; profile system provides them)

---

## Phase 6: GUI Shell

**Status:** shipped. The `paksmith-gui` crate is now a working Iced 0.14 desktop
application: a two-pane Explorer + Detail shell that opens `.pak` archives
(including encrypted ones, via the full Phase 5 key resolution), navigates them
in a virtualized, lazy, keyboard-navigable file tree, and shows per-entry
metadata in the detail pane. Chrome: a native menu bar (`muda`), native file
dialogs (`rfd`), a toolbar (Open, decryption-status chip, live tree filter,
game-profile selector), a `pane_grid` resizable sidebar, and a status bar.
Theming follows the OS light/dark preference with the system accent color, and
an encrypted pak that doesn't auto-resolve drops to an inline key-prompt. The
Phase 5 resolution orchestration (`resolve_pak_key`) was extracted from the CLI
into `paksmith-core` (`profile::resolve`, now `async`) so both frontends share
it. **Native-integration caveat:** macOS gets the full set (global menu bar +
system accent); on Windows/Linux the native menu can't attach (iced 0.14 exposes
no raw window handle) so menu actions live on the toolbar, and the system accent
falls back to a built-in default — the native window and file dialogs are native
on all three. New deps: `iced`, `rfd`, `muda`, `mundy`, per-OS accent crates.

**Goal:** A working Iced application with the panel layout, file tree widget, and basic archive browsing. This is the GUI foundation — no asset rendering yet, just navigation.

**Key deliverables:**

- Iced application scaffolding (App struct, Message enum, update/view cycle)
- Panel layout: menu bar, resizable sidebar, main content area, status bar
- FileTree custom widget: virtualized, lazy-expanding, keyboard navigable
- Archive opening: File → Open dialog, loads via PakReader, populates tree
- Game profile selector in toolbar (dropdown, uses ProfileManager)
- Status bar: loaded file name, entry count, memory usage
- Basic theming (dark mode default, consistent with modern tool aesthetics)

**Architecture:**

```plaintext
paksmith-gui/src/
├── main.rs                 # Entry point, App::run()
├── app.rs                  # App struct, Message, update(), view()
├── theme.rs                # Color palette, spacing, typography
├── widgets/
│   ├── mod.rs
│   ├── file_tree.rs        # Virtualized tree widget
│   └── status_bar.rs       # Status bar widget
├── panels/
│   ├── mod.rs
│   ├── sidebar.rs          # File tree panel with resize handle
│   └── toolbar.rs          # Menu bar and game profile selector
└── state/
    ├── mod.rs
    ├── archive.rs           # Loaded archive state
    └── tree.rs              # File tree node model
```

**Key design decisions:**

- The FileTree widget is the hardest piece. Virtualization is non-negotiable — games have 100k+ files. Only visible rows are rendered; scroll position drives which slice of the tree is materialized.
- Tree nodes are lazily expanded: clicking a directory doesn't load children until needed. This keeps memory flat.
- The Iced Elm architecture means all state changes go through Message → update(). No interior mutability, no shared mutable state. Heavy work (opening archives) dispatches via `Command::perform` to a background thread.
- Resizable panels: track split position as a percentage, handle drag events on the divider.

**Testing approach:**

- State logic tests: send messages, assert state changes (no rendering)
- Tree model tests: expand/collapse/filter operations on the node structure
- Visual testing deferred to Phase 7 when there's more to look at

**Dependencies:** Phase 1 (PakReader for loading), Phase 5 (ProfileManager for game selection)

---

## Phase 7: GUI Asset Viewers

**Status (sub-phase progress):** Phase 7a (tabbed content host + Property/Hex/Info viewers) is
complete. The GUI now opens assets into closeable tabs with three viewer modes: a type-aware
PropertyInspector tree, a virtualized HexView with selection and copy, and an Info metadata
panel (path, sizes, compression, encryption). Double-click or Enter opens a tab; middle-click
or × closes it. Parse failures degrade gracefully to Hex-only. The remaining Phase 7
deliverables are deferred: TextureViewer (→ 7b) and AudioPlayer, toast notifications, tree
context menu, and debug console (→ 7c).

**Goal:** Rich asset preview within the GUI — textures, property trees, hex dumps, all within a tabbed interface.

**Key deliverables:**

- TabBar widget: multiple open assets, closeable tabs, tab overflow
- TextureViewer widget: wgpu texture display, zoom/pan, channel isolation (R/G/B/A), mip level selector
- AudioPlayer widget: in-app playback, in-memory sample streaming, Opus decode (deferred from Phase 3 per `phase-3-export-pipeline.md` §Scope)
- PropertyInspector widget: expandable tree for UE property bags, type-aware rendering (colors as swatches, vectors formatted, enums resolved)
- HexView widget: virtualized hex dump with offset gutters, ASCII column, selection, copy
- Context menu on file tree: "Open", "Export As...", "Copy Path"
- Toast notifications for errors (non-blocking)
- Debug console panel (toggleable, shows tracing ring buffer)

**Architecture:**

```plaintext
paksmith-gui/src/
├── widgets/
│   ├── tab_bar.rs          # Tab container widget
│   ├── texture_viewer.rs   # wgpu texture display
│   ├── property_tree.rs    # Property inspector tree
│   ├── hex_view.rs         # Hex dump viewer
│   └── toast.rs            # Toast notification overlay
├── panels/
│   ├── content.rs          # Main content area (tab host)
│   └── debug_console.rs    # Tracing log viewer
```

**Key design decisions:**

- TextureViewer is a custom Iced widget that owns a wgpu texture. On asset load, decode the texture data (via Phase 3's texture decoder) and upload to GPU. Render as a textured quad with zoom/pan transform.
- Channel isolation: render with a shader that masks channels. Mip selection: upload specific mip level.
- PropertyInspector reuses the virtualized tree approach from FileTree but with richer row rendering (icons per type, inline color swatches, formatted numbers).
- HexView is another virtualized list — only renders visible rows. Selection state tracks byte ranges for copy.
- Tab state: each tab holds an `Asset` variant and the viewer state for that asset type. Tab switching is instant (data stays in memory).

**Testing approach:**

- State logic tests for each viewer's interaction model (zoom levels, selection ranges, tree expand/collapse)
- PropertyInspector rendering tests with known PropertyBag inputs → expected display strings
- HexView tests: selection math, scroll offset calculations, copy formatting

**Dependencies:** Phase 2 (property data), Phase 3 (texture decoding), Phase 6 (GUI shell and tab infrastructure)

---

## Phase 8: IoStore Support

**Goal:** Read UE5's IoStore container format (.utoc/.ucas) — the modern replacement for .pak files used by most current-gen games. Its Oodle-compressed .ucas chunks decode through the Oodle loader that [ADR 0001](../adr/0001-oodle-runtime-loading.md) records.

**Key deliverables:**

- IoStoreReader implementing ContainerReader trait
- .utoc parser (table of contents: chunk IDs, offsets, sizes, compression)
- .ucas reader (content addressable storage: reads chunks by ID)
- Compression support: Zlib, LZ4, Oodle (through a user-supplied library loaded at runtime)
- Partition support (IoStore splits across multiple .ucas files)
- Seamless integration: CLI and GUI work with IoStore exactly as they do with .pak (trait polymorphism)
- Proprietary audio codec decode (BINKA/XMA2/AT9/OPUSNX): licensed SDKs loaded at runtime, as ADR 0001 records for Oodle; Phase 3f passes these through raw (`RawSoundHandler`), full decode deferred per `phase-3-export-pipeline.md` §Scope

**Architecture:**

```plaintext
paksmith-core/src/container/
├── mod.rs                  # ContainerReader trait (exists)
├── pak/                    # (exists)
└── iostore/
    ├── mod.rs              # IoStoreReader public API
    ├── toc.rs              # .utoc format parser
    ├── cas.rs              # .ucas chunk reader
    ├── compression.rs      # Decompression dispatch (zlib, lz4, oodle)
    └── partition.rs        # Multi-file partition handling
```

**Key design decisions:**

- IoStore is chunk-based, not file-based. The .utoc maps logical paths → chunk IDs → physical offsets in .ucas files. The ContainerReader trait's `list_entries`/`read_entry` interface maps cleanly: entries are logical paths, reading an entry resolves through the chunk table.
- Oodle decompression is the main challenge. Oodle is proprietary (RAD Game Tools). Options: (a) load the system's oodle DLL/dylib at runtime if present, (b) require users to provide it, (c) pure-Rust reimplementation (legally risky). paksmith takes (b) ([ADR 0001](../adr/0001-oodle-runtime-loading.md)).
- Compression is per-chunk. A single entry may span multiple compressed chunks that must be decompressed and concatenated.
- Partitions: large games split .ucas into multiple numbered files. The .utoc references partition indices.

**Testing approach:**

- Synthetic .utoc/.ucas fixture generator (similar to Phase 1's pak fixture)
- Integration tests: open IoStore → list entries → read entry → verify content
- Compression round-trip tests for zlib and lz4 (oodle tested only when library available)

**Dependencies:** Phase 1 (ContainerReader trait, error types, container module structure)

---

## Phase 9: 3D Viewport (Future)

**Goal:** Render static meshes, skeletal meshes, and animations in a wgpu-based viewport embedded as a custom Iced widget.

**Key deliverables:**

- wgpu render pipeline: vertex/fragment shaders, depth buffer, MSAA
- PBR material system: albedo, normal, metallic/roughness maps
- Static mesh rendering: load MeshAsset → GPU buffers → draw
- Skeletal mesh: bone hierarchy, skinning weights, bind pose display
- Animation playback: bone track interpolation, timeline scrubber
- Orbit camera: mouse drag rotation, scroll zoom, pan
- Grid floor and axis gizmo for orientation

**Architecture:**

```plaintext
paksmith-gui/src/
├── viewport/
│   ├── mod.rs              # Viewport widget (Iced Widget impl)
│   ├── renderer.rs         # wgpu pipeline setup, draw calls
│   ├── camera.rs           # Orbit camera controller
│   ├── mesh.rs             # MeshAsset → GPU buffer upload
│   ├── skeleton.rs         # Bone hierarchy rendering
│   ├── material.rs         # PBR material binding
│   ├── animation.rs        # Playback controller
│   └── shaders/
│       ├── mesh.wgsl       # PBR vertex/fragment shader
│       └── grid.wgsl       # Grid overlay shader
```

**Key design decisions:**

- The viewport is a custom Iced widget that requests a wgpu surface. Iced already uses wgpu internally — the widget hooks into the same device/queue.
- Rendering is decoupled from asset loading. The viewport receives a "scene" (meshes + materials + skeleton) and renders it. Loading/preparing the scene happens in core.
- PBR shading: metallic-roughness workflow, matching UE's material model closely enough for visual accuracy. Not a game engine — doesn't need to be real-time at 60fps for complex scenes, just responsive for inspection.
- Skeletal animation: CPU-side bone transform computation, upload bone matrices as a uniform buffer per frame.

**Dependencies:** Phase 3 (MeshAsset, TextureAsset for materials), Phase 7 (GUI widget infrastructure)

**Note:** This phase is the lowest priority and highest complexity. The tool is fully useful without it — export to glTF and preview in Blender/other tools covers the use case adequately in the interim.

---

## Phase Ordering & Parallelism

```plaintext
Phase 1 ─┬─ Phase 2 ─── Phase 3 ─┬─ Phase 4
          │                        │
          ├─ Phase 5 ──────────────┼─ Phase 6 ─── Phase 7 ─── Phase 9
          │                        │
          └─ Phase 8 ──────────────┘
```

- Phases 2, 5, and 8 can be worked in parallel after Phase 1
- Phase 3 requires Phase 2
- Phase 4 requires Phases 2 and 3
- Phase 6 requires Phases 1 and 5
- Phase 7 requires Phases 2, 3, and 6
- Phase 9 requires Phases 3 and 7

---

## Milestone Targets

| Milestone | Phases Complete | What Users Can Do                                     |
| --------- | --------------- | ----------------------------------------------------- |
| **Alpha** | 1, 2, 3, 4, 5   | Full CLI extraction and inspection with game profiles |
| **Beta**  | + 6, 7, 8       | GUI browsing with asset preview, IoStore support      |
| **1.0**   | + 9             | 3D viewport, full FModel feature parity               |

---

## Cross-Cutting Concerns (All Phases)

**Performance:**

- Memory-map large files where possible (memmap2 crate)
- Lazy parsing: don't deserialize assets until requested
- Parallelize bulk operations (rayon for extraction, tokio for network)

**Error resilience:**

- One bad asset never takes down the whole operation
- Bulk operations log failures and continue (report summary at end)
- GUI shows per-asset errors inline, never crashes

**Logging:**

- tracing spans around every expensive operation from Phase 1 onward
- Performance profiling via tracing-flame when needed

**Documentation:**

- Each public type and trait gets doc comments as written
- ARCHITECTURE.md after Phase 1 establishes module boundaries
- CONTRIBUTING.md after Phase 4 when external contributors might arrive
