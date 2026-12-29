# DataTable (`UDataTable`)

> Row-oriented data container — each row is a property body
> keyed by `FName`, with the per-row schema given by the table's
> `RowStruct` reference. Common for game databases (item lists,
> ability tables, dialogue tables).

## Overview

`UDataTable` is UE's row-indexed data structure. Each table:

1. References a `UScriptStruct` via `RowStruct: ObjectProperty` —
   the type definition that all rows conform to.
2. Stores rows as a `TMap<FName, RowStruct*>` — keys are row names
   (`"Weapon_Sword"`, `"Ability_Fireball"`); values are heap-
   allocated instances of the row struct.

On disk, after the standard property segment, the table serializes
its rows as a custom blob: an `i32` row count followed by
`(FName key, row body)` pairs. The row body is the row's `RowStruct`
instance serialized as an `FStructFallback`, in the package's property
encoding: a tagged-property sequence terminated by `"None"` (per
[`../property/tagged.md`](../property/tagged.md)), or, in an
unversioned-properties package, an unversioned header and the values
it marks, laid out by the row struct's `.usmap` schema with no
terminator (per [`../property/unversioned.md`](../property/unversioned.md)).

This is one of the highest-priority extraction targets in the
corpus because DataTables are how game studios ship configurable
content (every item, ability, NPC stat block, dialogue line).

**Document status: complete.** Wire format documented in full
against CUE4Parse[^1] with a hand-computed segment-2 worked
example below. No binary fixture is committed because synthesizing
a full `.uasset` file (with `PackageFileSummary`, name table,
import / export tables, etc.) is out of scope for a per-format
doc — the standalone synthesis tooling for `.uasset` files is a
Phase 3 deliverable. The per-property byte structure inside row
bodies is the property-system spec
([`../property/tagged.md`](../property/tagged.md)) — DataTable's
wire contribution is the row-iteration wrapper documented here.

**Paksmith parser status: `complete`.** The reader
(`asset/exports/data_table.rs::read_from`) is implemented as of Phase 3d
Task 2 (`DataTable` / `CompositeDataTable` route through the export-class
dispatch to `Asset::DataTable`), and the CSV / JSON export handlers
(`export/data_table.rs`, registered in `HandlerRegistry::all_default_handlers`)
landed in 3d Tasks 3–5.

In an **unversioned** (`PKG_UnversionedProperties` + `.usmap`) package
the class-level properties are read through the `.usmap` schema, and
each row body, an `FStructFallback` of the row struct, through the
schema of the struct `RowStruct` names: an unversioned header, then the
values it marks. A row with values whose struct the `.usmap` doesn't
carry fails the read, which falls back to `Asset::Generic`, as a
failed tagged read does.

## Versions

| UE version range | Wire-format change | Source |
|------------------|---------------------|--------|
| UE 4.0+ | `UDataTable` + custom row serialization introduced. Per-row bodies use the standard property read, tagged or unversioned. | `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Exports/Engine/UDataTable.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d`[^1] |
| UE 4.21+ | `bStripFromClientBuilds` / `bStripFromDedicatedServerBuilds` strip flags added as tagged properties; affect cooked-content variant inclusion. No wire-format break in the row-iteration segment. | Same[^1] |

The wire format has been stable since UE 4.0. The strip-flag
additions are tagged-property additions and don't change the
row-iteration shape.

## Wire layout

### Segment 1: class properties

`UDataTable` calls `base.Deserialize()` first — the standard
property read: a tagged-property iteration terminated at `"None"`,
or an unversioned header and values in an unversioned-properties
package. Common properties:

| Property name | Type | Semantics |
|---------------|------|-----------|
| `RowStruct` | `ObjectProperty` (`UScriptStruct`) | The struct type all rows must conform to. Resolves through the import table. |
| `bStripFromClientBuilds` | `BoolProperty` | UE 4.21+. If `1`, cooked client builds strip the table's rows. |
| `bStripFromDedicatedServerBuilds` | `BoolProperty` | UE 4.21+. If `1`, cooked dedicated-server builds strip. |
| `bIgnoreExtraFields` | `BoolProperty` | UE 4.x+ (community knowledge — see note below). If `1`, rows with fields not in `RowStruct` are accepted silently. |
| `bIgnoreMissingFields` | `BoolProperty` | UE 4.x+ (community knowledge — see note below). If `1`, rows missing `RowStruct` fields are accepted with defaults. |

> **Version-annotation provenance.** The UE-version annotations on individual property rows above reflect community knowledge of when the corresponding C++ class fields were introduced. The CUE4Parse oracle (`UDataTable.cs`) does not version-gate any of these properties explicitly — they all serialize via the standard `base.Deserialize()` property iteration. Phase 3 implementations should treat absent properties as cooker-stripped (or not-yet-added) and apply property defaults rather than rejecting the file.

Per-property byte structure follows
[`../property/tagged.md`](../property/tagged.md).

### Segment 2: serialized rows

After the property terminator, `UDataTable` writes the row data
as a custom non-tagged blob:

| field | size | endian | type | semantics |
|-------|------|--------|------|-----------|
| `NumRows` | 4 | LE | `i32` | Number of rows that follow. |
| `Rows` | variable | — | `(FName key, row body)[]` | Per-row pairs; length is `NumRows`. |

Per-row pair:

| field | size | endian | type | semantics |
|-------|------|--------|------|-----------|
| `RowName` | 8 | LE | `FName` | Row's identifier (e.g. `"Weapon_Sword"`). Resolved via the package's name table — see [`../primitive/fname.md`](../primitive/fname.md) for the `(index: u32, number: u32)` wire layout. |
| `RowBody` | variable | — | `FStructFallback` | The row's struct fields. Tagged: serialized exactly as a `StructProperty` body would be, terminated by the `"None"` tag, per [`../property/tagged.md`](../property/tagged.md). Unversioned: an unversioned header, then the values it marks in the row struct's `.usmap` schema order, no terminator, per [`../property/unversioned.md`](../property/unversioned.md). |

The structural elegance: each row is essentially a recursive
`StructProperty` body without the outer tag, since
`tag.struct_name` is implied by the table's `RowStruct` reference.

### Worked example

A binary DataTable fixture is not committed — synthesizing a full
`.uasset` (with PackageFileSummary, name table, import / export
tables) is out of scope. The segment-2 byte layout below is
hand-computed and exhaustive for the wrapper that DataTable
contributes; per-property body bytes follow
[`../property/tagged.md`](../property/tagged.md) and are not
re-documented here.

**Synthetic example.** Suppose a `UDataTable` with
`RowStruct = FItemRow` (definition: `Value: FloatProperty`), and
two rows:

| Row name | `Value` |
|----------|---------|
| `row_alpha` | `1.5` |
| `row_beta` | `2.5` |

Assume the package's name table has been pre-populated such that
`"row_alpha"` is at name-index `N₁`, `"row_beta"` is at `N₂`,
`"Value"` is at `N_V`, `"FloatProperty"` is at `N_FP`, and
`"None"` is at `N_None`. Each `FName.number` field is `0` in
this example. (Name-table layout and indexing is the containing
`.uasset`'s responsibility — see
[`../asset/uasset.md`](../asset/uasset.md).)

Segment 2 byte sequence:

```
Offset  Bytes (LE)                                          Field
------  --------------------------------------------------  -----------------------------
+0      02 00 00 00                                         NumRows = 2 (i32)

# Row 1: RowName = "row_alpha"
+4      <N₁ as u32 LE> <0x00 0x00 0x00 0x00>                RowName: FName{ index=N₁, number=0 }
+12     <Row 1 body: 37 bytes; ends with "None" tag>        Row body — tagged-property
                                                             stream per ../property/tagged.md.
                                                             For a single FloatProperty
                                                             "Value" = 1.5, body is
                                                             exactly 37 bytes
                                                             (25-byte tag header +
                                                              4-byte float value +
                                                              8-byte "None" terminator).

# Row 2: RowName = "row_beta"
+49     <N₂ as u32 LE> <0x00 0x00 0x00 0x00>                RowName: FName{ index=N₂, number=0 }
+57     <Row 2 body: 37 bytes>                              Same shape as Row 1.
+94                                                          (end of segment 2)
```

The "row body ends with `None` tag" rule is the key parser
contract: after reading `NumRows`, the reader iterates exactly
`NumRows` times, and for each iteration reads an `FName` then runs
the standard property iterator until it hits the `"None"` tag.
The property iterator's stopping position becomes the start of the
next row (or the post-segment-2 boundary if it was the last row).

For a single `FloatProperty` "Value" = 1.5, the per-row body
bytes are (per [`../property/tagged.md`](../property/tagged.md);
note the unconditional `HasPropertyGuid: u8` byte after
`ArrayIndex` — tag minimum is 25 bytes, not 24):

```
+0      <N_V as u32 LE> <0x00 0x00 0x00 0x00>                Property tag.name = FName{ N_V, 0 }
+8      <N_FP as u32 LE> <0x00 0x00 0x00 0x00>               Property tag.type = FName{ N_FP, 0 }
+16     04 00 00 00                                          Property tag.size = 4 (i32; size of value)
+20     00 00 00 00                                          Property tag.array_index = 0 (i32)
+24     00                                                   Property tag.HasPropertyGuid = 0 (u8; no per-property GUID)
+25     00 00 C0 3F                                          Property value = 1.5 (f32 LE; IEEE 754)
+29     <N_None as u32 LE> <0x00 0x00 0x00 0x00>             Property terminator = FName{ N_None, 0 }
+37                                                          (end of row body)
```

Total: 8-byte `RowName` + 37-byte row body = **45 bytes per row**
in this example; full segment 2 = 4 + 2 × 45 = **94 bytes**.

The 25-byte tag header (`8 + 8 + 4 + 4 + 1`) is the minimum for
property types with no type extras and `HasPropertyGuid = 0`.
Property types with additional tag-data bytes (`StructProperty`'s
8-byte `struct_name` FName, `BoolProperty`'s 1-byte `bool_val`,
`ArrayProperty`'s 8-byte `inner_type` FName, etc.) add bytes per
[`../property/tagged.md`](../property/tagged.md)'s per-type
"Type extras dispatch" rules. DataTable's wire layout doesn't
change; the row body just gets longer.

## Variants

### Empty tables

`NumRows == 0` is legal and common in cooked content — some tables
get fully stripped when a build platform doesn't need them, but the
table asset itself remains for type-stability. The reader reads the
`i32` count, sees `0`, and emits an empty row map. No row-pair
bytes follow.

### Strip flags

`bStripFromClientBuilds` / `bStripFromDedicatedServerBuilds` cause
the cooker to write `NumRows = 0` for matching platforms. The
strip-flag property values are still present in segment 1; segment
2 contains just the 4-byte zero count, no row data.

### RowStruct resolution failure

If `RowStruct` resolves to an Import the reader doesn't have a
schema for, tagged row bodies are still parseable — the tagged-property
iteration is self-describing. The consumer just doesn't know the
row struct's intended shape; fields surface with their wire names
and types but without semantic context (no "this is an item-damage
value" mapping). Recover gracefully by emitting the row map with
`RowName → property_bag` entries.

Unversioned row bodies are not self-describing: without the row
struct's `.usmap` schema a row with values can't be decoded or even
measured, so the rest of the row blob is unreadable. Paksmith fails the
typed read and the export falls back to the generic class-property
walk, with no rows. CUE4Parse reads no rows when `RowStruct` is
absent.

### Custom-serialized row structs

Some row structs use native binary serialization rather than tagged
properties — same fallback shape as
[`../property/struct.md`](../property/struct.md). When the row
body decode hits non-tag bytes, the per-row read errors and the
reader falls back to opaque per-row bytes. The reader must record
the byte boundary it stopped at, because the next row's `RowName`
starts there — without that boundary, the rest of segment 2 is
unparsable.

### `UCompositeDataTable`

`UCompositeDataTable` is a subclass that inherits rows from one or
more parent tables via the engine's runtime composite layer. For
standard (non-game-specific) builds at this oracle SHA, its
on-disk wire shape is identical to `UDataTable` (the
`UCompositeDataTable.Deserialize` constructor calls
`base.Deserialize` with no additional pre-reads outside a
`GAME_HonorofKingsWorld`-specific `CustomGameData` array); the
composite merging happens at runtime, not on disk.[^1]

## Caps & limits

### Format-defined limits (wire-imposed)

- `NumRows` is `i32`, so a single DataTable can hold at most
  `i32::MAX = 2_147_483_647` rows.
- Per-row `RowName` is `FName`, bounded by the containing
  `.uasset`'s name-table size (see
  [`../primitive/fname.md`](../primitive/fname.md)).
- Per-row body is a property body, bounded by the standard
  property-system limits (FString length, tag count per body,
  recursion depth — see
  [`../property/tagged.md`](../property/tagged.md)); an unversioned one
  also counts one value against the package's value budget (see
  [`../property/unversioned.md`](../property/unversioned.md)).
- Total segment-2 size: bounded only by the containing `.uasset`'s
  export-table `serial_size` for this export.

### Implementation hardening (recommended for any parser)

- **`NumRows` (`i32`) sign-check + allocation cap (required wire
  invariant, not deferred):** MUST be validated `>= 0` before
  allocating the rows map. A negative cast to `usize` produces
  `usize::MAX`-adjacent values; immediate OOM or panic. Additionally:
  a conservative cap of `2^20 = 1_048_576` rows is sufficient to
  prevent allocation DoS while remaining well above any production
  data-table file. Phase 3 SHOULD tighten via
  `MAX_ROWS_PER_DATATABLE` once usage patterns are established.
- **`RowName` (`FName`) name-table index bounds-check:** Per the
  standard `FName` resolution rules (see
  [`../primitive/fname.md`](../primitive/fname.md)), the
  name-table index in any `FName` MUST be validated against the
  package's name-table size before resolution. OOB indexes are a
  UDataTable-specific hazard distinct from the property-system
  caps: a crafted `RowName` can index past the name table to read
  garbage bytes or panic on `usize` cast.
- **Row-body stopping position MUST advance the cursor:** Each row
  iteration MUST advance the read cursor by exactly the body's
  serialized length (up to and including the `"None"` terminator, or
  the last value an unversioned header marks).
  A parser that fails to advance — e.g., one that decodes
  properties into a structure but doesn't track byte position —
  will mis-parse the next row's `RowName`. This is the same class
  of hazard as the locres seek-and-return contract: position is a
  wire-format invariant, not an implementation choice.
- **Cumulative read position MUST NOT exceed `serial_offset +
  serial_size`:** Segment-2 iteration is bounded by the export's
  recorded byte size. After each row's body finishes, the parser
  MUST verify that the cursor is still within `[serial_offset,
  serial_offset + serial_size)` (or exactly at the end after the
  final row); any overrun signals corruption or attacker-crafted
  inflation. This closes the loop on the cursor-advance invariant
  above — cursor MUST advance AND MUST stay within the export's
  byte budget. The 2^20 `NumRows` cap alone does not prevent
  unbounded total parse work if individual row bodies are
  pathologically large; the `serial_size` boundary is the
  byte-level backstop.
- **Custom-serialized row recovery:** When per-row decoding fails
  (custom-serialized native struct, unknown property type), the
  reader MUST either (a) reject the file or (b) advance to the
  next row using a byte-length-based skip (which requires
  per-row-size pre-knowledge that the wire format does not
  provide). In practice (b) is impossible for an unknown row
  shape, so the safe behavior is (a): reject. The format does not
  encode per-row sizes; an unrecoverable parse error on row N
  means rows N+1..NumRows-1 are unreachable.

## Verification

- **Fixture:** none committed. Synthesizing a minimal `.uasset`
  with a `UDataTable` export requires emitting a full
  `PackageFileSummary` + name table + import / export tables —
  out of scope for a per-format doc. The Worked example above
  documents the segment-2 wrapper exhaustively; per-property
  body bytes follow [`../property/tagged.md`](../property/tagged.md).
  Phase 3d builds the DataTable test fixtures **in memory** rather
  than on disk: `paksmith-core`'s `__test_utils`
  `build_minimal_ue4_27_with_data_table` (0-row empty-table /
  OOM-seam case) and `build_minimal_ue4_27_with_data_table_rows`
  (2-row, full row-iteration case) assemble the bytes and round-trip
  them through `Package::read_from`, so no committed `.uasset` /
  `.pak` example is needed (matching the Phase 3c engine-structs
  precedent).
- **Hex anchor commands:** not applicable — the fixtures are
  in-memory builders, not committed files. The in-source
  round-trip pins (`testing/uasset.rs`) anchor the byte layout
  instead of a `xxd` hex command against a stored fixture.
- **Cross-validation oracle:** CUE4Parse[^1] (primary). Covers
  the row-serialization shape and the strip-flag handling.
- **Known divergences:**
  - Custom-serialized row structs — same fallback shape as
    StructProperty native-struct bodies. Documented in
    [`../property/struct.md`](../property/struct.md).
  - `GAME_HonorofKingsWorld`-specific `CustomGameData` array in
    `UCompositeDataTable.Deserialize` — game-profile concern,
    out of scope for general-purpose `UDataTable` parsing.

## Paksmith implementation

**Parser module:** `crates/paksmith-core/src/asset/exports/data_table.rs`
(`read_from` / `read_typed`), registered for the `DataTable` and
`CompositeDataTable` class names in `asset/exports/dispatch.rs` (Phase 3d
Task 2). CSV / JSON export handlers: `export/data_table.rs`
(`DataTableCsvHandler` / `DataTableJsonHandler`), 3d Tasks 3–5.

**Parser status:** `complete`.

**Phase plan:** see `docs/plans/ROADMAP.md` for the Phase 3 and
Phase 4 work. DataTables are a high-value extraction target —
game studios ship configurable content (items, abilities, NPC
stats) this way, and bulk extraction is a frequently requested
capability.

## References

[^1]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Exports/Engine/UDataTable.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` — primary oracle. Covers the row-serialization shape, strip-flag handling, and the `UCompositeDataTable` subclass. The implementation reads `NumRows` as `Ar.Read<int>()` (i32), then iterates `NumRows` times reading `(FName key, FStructFallback row body)` pairs. `FStructFallback` (`CUE4Parse/UE4/Assets/Objects/FStructFallback.cs`, same commit, L25-32) runs the standard tagged-property iteration until the `"None"` terminator, or, when the archive has unversioned properties, reads the body unversioned against the row struct's schema.
