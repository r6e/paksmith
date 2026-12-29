# Unversioned property serialization

> Schema-driven property serialization — properties encoded as a
> compact bitstream of "which fields are present" + raw bodies.

## Overview

A package may use **unversioned** property
serialization (via the `PKG_UnversionedProperties = 0x2000` package
flag) instead of the tagged scheme (see [`tagged.md`](tagged.md)).
UEViewer reads flagged packages as unversioned from UE 4.26, and
CUE4Parse tests the flag with no engine-version check.[^5]
In unversioned mode, each export body is a sequence of `u16`
fragments forming an `FUnversionedHeader` — each fragment encoding
`(skip_count, value_count, has_zeros, is_last)` — optionally followed
by a zero-mask byte run, then raw per-property bodies in slot order
(see Per-property bodies). The reader needs the class schema to know each
body's wire shape.

The `PKG_UnversionedProperties` flag is package-scoped: either all
exports in a package use unversioned serialization, or none do. There
is no per-export opt-in.

**Document status: complete.** Wire format documented in full against
CUE4Parse[^1] with a worked example below covering a minimal 1-fragment
header + 2-property body. The full `.usmap` file format is also
documented exhaustively.

**Paksmith parser status: `partial`.** The `.usmap` loader
(`crates/paksmith-core/src/asset/mappings.rs`) and the unversioned
bitstream decoder
(`crates/paksmith-core/src/asset/property/unversioned.rs`) are both
implemented and exercised by integration tests. Known gaps: the
less-common property types still mapped to `Unknown` in the type table
below — delegates, interfaces, field paths, optionals, enums whose
underlying type is not an integer, and weak/lazy/asset-object
references — trigger `UnversionedTypeNotSupported` and stop the property
walk, as a slot with a value that the `.usmap` does not list triggers
`UnversionedSlotUnmapped` and an engine struct with its own binary
layout (`Guid`, `SoftObjectPath` and others) triggers
`UnversionedNativeStructUnsupported`; Oodle `.usmap` compression is
unsupported.

When a caller supplies no `.usmap` and the asset has
`PKG_UnversionedProperties` set, the parser returns
`AssetParseFault::UnversionedWithoutMappings` rather than
silently mis-decoding the property stream as tagged bytes.

## Versions

| UE version range | Wire-format change | Source |
|------------------|---------------------|--------|
| `EUsmapVersion::Initial` (byte 0) | Baseline: `u8` name lengths, `u8` enum value counts, positional enum ordinals. | `FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/Usmap/UsmapParser.cs@ecc4878950336126f125af0747190edf474b2a21`[^1] |
| `EUsmapVersion::PackageVersioning` (byte 1) | Adds an optional versioning block (object versions UE4 and UE5, custom version array, netCL) before the compression header. | Same[^1] |
| `EUsmapVersion::LongFName` (byte 2) | Widens name-table entry length field from `u8` to `u16` (needed for names > 255 bytes). | Same[^1] |
| `EUsmapVersion::LargeEnums` (byte 3) | Widens per-enum value count from `u8` to `u16`. | Same[^1] |
| `EUsmapVersion::ExplicitEnumValues` (byte 4) | Enum entries carry explicit `u64` ordinals instead of positional indices. Supports sparse enums (`A = 0, C = 2`). | Same[^1] |
| `EUsmapVersion::EngineVersioning` (byte 5) | When `has_versioning` is 1, an [`FEngineVersion`](../primitive/fengine-version.md) (`u16` major, minor, patch; `u32` changelist; `FString` branch) follows it, ahead of the object versions. Nothing else changes: with `has_versioning` 0 the file is laid out as at version 4. | `FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/Usmap/UsmapParser.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7`[^3] |

## Wire layout

### Fragment header (`FUnversionedHeader`)

Each export's property stream opens with a run of `u16` fragments
(little-endian). All bit fields are extracted from each `u16`:

| bits | mask | field | semantics |
|------|------|-------|-----------|
| 6:0 | `0x007f` | `skip_num` | Number of schema slots to skip before this fragment's values. |
| 7 | `0x0080` | `has_zeros` | If set, some slots in this fragment may be zero/default and are recorded in the zero-mask. |
| 8 | `0x0100` | `is_last` | If set, this is the final fragment; the header ends here. |
| 15:9 | `0xfe00` (shift 9) | `value_num` | Number of schema slots that have serialised (non-skip) values in this fragment. |

The reader accumulates a running `cumulative_first` cursor to
compute each fragment's `first_num` (the absolute schema-slot index
of the fragment's first value):

```
first_num = cumulative_first + skip_num
cumulative_first += skip_num + value_num
```

Reading continues until `is_last = 1`. The wire format does not
bound the fragment count itself; an implementation cap belongs in
§*Implementation hardening* (see `MAX_FRAGMENTS_PER_HEADER` and the
accumulator-width rows in the table).

### Zero-mask byte run

Immediately after the last fragment, if any fragment had `has_zeros`
set, a byte run encodes which slots within those fragments hold
zero/default values (emitting no body). The run length depends on the
total count of value slots across all `has_zeros` fragments
(`total_zero_count`):

| `total_zero_count` | run length |
|--------------------|------------|
| 1–8 | 1 byte |
| 9–16 | 2 bytes |
| 17+ | `div_ceil(total_zero_count, 32) × 4` bytes (rounded to 4-byte words) |

Bit ordering is Lsb0 across the run: bit 0 of byte 0 corresponds to
the first value slot in the first `has_zeros` fragment. A `0` bit
means the value IS serialised (body present); a `1` bit means the
value is zero/default (no body). This inversion is a UE engine
convention.

`total_zero_count` accumulates the per-fragment value counts across
`has_zeros` fragments and bounds the byte run length per the table
above. The wire format does not bound this accumulator; its width
is documented in §*Implementation hardening*.

### Per-property bodies

After the header + zero-mask, raw property values follow in slot
order. The reader walks the object's slots in the index space below,
skips slots not marked serialised by the header, and reads each
present slot as a type-sized payload — no name, no type tag, no
body-size field.

A header whose fragments all have `value_num = 0` has no bodies, so a
reader passes it without a class schema; with values, a native
(`/Script`) class missing from the `.usmap` cannot be read past its
header. CUE4Parse reads the header before it looks the class up[^10].
An export of zero bytes has no header at all, and CUE4Parse skips
it[^10].

Every slot that carries a value needs a `.usmap` entry. A slot with a
value that no entry covers means the mappings describe another build of
the game; the value's width is unknown, so a reader cannot go past it.
CUE4Parse throws there; for a zero-masked slot with no entry, which
carries nothing, it only warns[^10].

A zero-masked slot with an entry carries no body but still holds a
value: its type's zero. CUE4Parse adds a property for it in slot order,
between the read ones[^10][^12]: `false`, `0`, an empty string, the name
`None`, an empty `FText`, a null object, an empty soft object path, an
empty array, set or map, and for an enum the value of ordinal 0, or the
ordinal itself when the enum names none. Paksmith gives a struct it
has a decoder for that decoder's all-zero value, so a `Quat` is all
zeros rather than the identity, and a struct it reads as a property
list an empty one, with no properties.

Some engine structs are a property list in some versions and their own
binary layout in others[^11]. The package's recorded custom version
decides, and the engine version when it records none or a negative one:

| Struct | Binary layout | Engine |
|--------|---------------|--------|
| `Vector_NetQuantize`, `Vector_NetQuantize10`, `Vector_NetQuantize100`, `Vector_NetQuantizeNormal` | before UE5, with no custom version | below 5.0: no UE5 file version |
| `NiagaraVariable`, `NiagaraVariableBase`, `NiagaraDataChannelVariable`, `NiagaraVariableWithOffset` | from `FNiagaraCustomVersion` 64 | 4.26: UE4 file version 522 |
| `WorldConditionQueryDefinition` | from `FWorldConditionCustomVersion` 1, its own property list, then a 4-byte bool and, if that is set, a property list of `WorldConditionQuerySharedDefinition` | 5.1: UE5 file version 1008 |
| `PCGPoint` | from `FFortniteReleaseBranchCustomObjectVersion` 13 | 5.4: 1012 |
| `StateTreeInstanceData` | from `FStateTreeInstanceStorageCustomVersion` 1, a property list of `StateTreeInstanceStorage` | 5.4: 1012 |
| `ManagedArrayCollection` | from `FFortniteMainBranchObjectVersion` 175 | 5.6: 1017 |

A `.usmap` entry's `schema_index` is the index of its first slot
within its own class, not the property's position in the file. The
header's fragments address one index space per object: the class's
own `prop_count` slots first, then its superclass's slots offset by
the class's `prop_count`, and so on up the super-type chain[^8].
Slots that `prop_count` counts but no entry covers are gaps.

#### Type wire widths

| `EPropertyType` byte | Rust variant | Wire size |
|----------------------|--------------|-----------|
| 0 (`ByteProperty`) | `UInt8` | 1 byte |
| 1 (`BoolProperty`) | `Bool` | 1 byte (non-zero = true) |
| 2 (`IntProperty`) | `Int32` | 4 bytes LE |
| 3 (`FloatProperty`) | `Float` | 4 bytes LE |
| 4 (`ObjectProperty`) | `Object` | 4 bytes LE (`i32` package index) |
| 5 (`NameProperty`) | `Name` | 8 bytes ([`FName`](../primitive/fname.md): `i32` index + `i32` number) |
| 7 (`DoubleProperty`) | `Double` | 8 bytes LE |
| 8 (`ArrayProperty`) | `Array` | `i32` element count LE + `count` element bodies |
| 9 (`StructProperty`) | `TypedStruct` / `Struct` | registered engine structs (`Vector`, `Vector2D`, `Vector4`, `Rotator`, `Quat`, `Color`, `LinearColor`, `Box`, `Box2D`) are the same custom-binary blob as the tagged path, read at natural (version-deterministic, LWC-gated) width; every other engine struct with its own binary layout in the package's version, or with more bytes after its property list (`Guid`, `DateTime`, `SoftObjectPath`, `GameplayTagContainer` and the rest of CUE4Parse's `FScriptStruct` list[^11]), is not decoded and triggers `UnversionedNativeStructUnsupported`; all other struct names are a nested `FUnversionedHeader` + bodies for the struct's `.usmap` schema |
| 10 (`StrProperty`) | `Str` | [`FString`](../primitive/fstring.md) (4-byte length prefix + UTF-8/UTF-16 bytes) |
| 11 (`TextProperty`) | `Text` | `FText` (see [`text.md`](text.md)) |
| 17 (`SoftObjectProperty`) | `SoftObjectPath` | [`FName`](../primitive/fname.md) (8 bytes) + [`FString`](../primitive/fstring.md), or `FTopLevelAssetPath` (2 FNames, 16 bytes) + `FString` at UE5 ≥ 1007 (see [`primitives.md`](primitives.md)) |
| 18 (`UInt64Property`) | `UInt64` | 8 bytes LE |
| 19 (`UInt32Property`) | `UInt32` | 4 bytes LE |
| 20 (`UInt16Property`) | `UInt16` | 2 bytes LE |
| 21 (`Int64Property`) | `Int64` | 8 bytes LE |
| 22 (`Int16Property`) | `Int16` | 2 bytes LE |
| 23 (`Int8Property`) | `Int8` | 1 byte |
| 24 (`MapProperty`) | `Map` | schema encodes key type then value type; body = `i32` num_keys_to_remove + that many removed key bodies + `i32` count + `count` × (key body, value body) |
| 25 (`SetProperty`) | `Set` | schema encodes one element type; body = `i32` num_to_remove + that many removed element bodies + `i32` count + `count` element bodies |
| 26 (`EnumProperty`) | `Enum` (`Unknown(26)` when the underlying type is not an integer) | schema encodes the underlying type's tree, then the enum name[^4]; body = a value of the underlying integer type, LE: 1 byte for `Int8Property`/`ByteProperty`, 2 for `Int16Property`/`UInt16Property`, 4 for `IntProperty`/`UInt32Property`, 8 for `Int64Property`/`UInt64Property` (`ByteProperty` in nearly every file). Widened to 64 bits (sign-extended from a signed type, zero-extended from an unsigned one), the value keys the `.usmap` enum table[^4]. An element, key or value of an Array, Set or Map, a removed one included, is instead an [`FName`](../primitive/fname.md) (8 bytes) naming the value, whatever the underlying type[^4][^6]; an enum field of a struct element keeps the integer body[^4] |
| 6, 12–16, 27 and above | `Unknown(byte)` | not decoded — triggers `UnversionedTypeNotSupported` |

### Worked example — minimal export body (1-fragment, no zeros, 2 properties)

Suppose a class schema with 2 properties:
- Slot 0: `Value: IntProperty`
- Slot 1: `Enabled: BoolProperty`

The export body serializes both slots, neither is zero/default,
both have values:
- `Value = 42`
- `Enabled = true`

**Fragment header (1 `u16`, LE):**

```
Bits      Field         Value
--------  ------------  -----
6:0       skip_num      0       (skip no slots before first value)
7         has_zeros     0       (no zero-mask bytes follow)
8         is_last       1       (only fragment)
15:9      value_num     2       (2 slot values follow)
```

Packed: `(2 << 9) | (1 << 8) | (0 << 7) | 0 = 0x0500`. Wire LE bytes:
`00 05`.

**Per-property bodies (no zero-mask since `has_zeros == 0`):**

```
Offset  Bytes (LE)              Field
------  ----------------------  ---------------------
+0      00 05                   Fragment header (u16): skip=0, is_last=1, value_num=2
+2      2A 00 00 00             Slot 0 (Value: IntProperty) = 42 (i32 LE)
+6      01                      Slot 1 (Enabled: BoolProperty) = true (u8 non-zero)
+7                               (end of body — 7 bytes total)
```

The reader logic for this 7-byte stream:

1. Read `u16 = 0x0500`. Extract: `skip_num=0`, `has_zeros=0`,
   `is_last=1`, `value_num=2`.
2. `cumulative_first = 0`; `first_num = 0 + 0 = 0`. Fragment covers
   slots `[0, 2)` (i.e., slots 0 and 1, both serialized).
3. `is_last=1` → header done.
4. No zero-mask bytes (no fragment had `has_zeros=1`).
5. Iterate schema: slot 0 (`Value`, IntProperty) → read 4 bytes (`2A 00 00 00`) → 42.
6. Slot 1 (`Enabled`, BoolProperty) → read 1 byte (`01`) → true.

**Worked example variant — with zero-mask:**

If `Enabled` were `false` (zero-default), the fragment would set
`has_zeros=1` (`u16 = 0x0580`), then a single zero-mask byte would
follow: bit 0 = 0 (Value is serialized), bit 1 = 1 (Enabled is
zero-default → no body). Body becomes 2 bytes for the fragment
header (`00 05` → `80 05`) + 1 zero-mask byte (`02`) + 4 bytes for
`Value` + 0 bytes for the zero-defaulted `Enabled` = 7 bytes total.
The reader fills `Enabled` with the type's default (false for
`BoolProperty`).

### `.usmap` file format

A `.usmap` file is a compressed binary blob. The outer header is
always uncompressed:

| field | size | type | semantics |
|-------|------|------|-----------|
| magic | 2 | `u16` LE | Must equal `0x30C4` (on-disk bytes `C4 30`). |
| version | 1 | `u8` | `EUsmapVersion` discriminant, 0–5: 0–4 at the pinned SHA[^1] and 5 at 77b94fa[^3]. See Versions table. |
| [versioning block] | variable | — | Present iff `version ≥ 1`. Starts with `has_versioning`, an `FArchive` bool: an `i32` LE that must be 0 or 1. If it is 1: for version ≥ 5, an [`FEngineVersion`](../primitive/fengine-version.md) first[^3]: 10 bytes (`u16` major, minor and patch, `u32` changelist), then the branch FString (an `i32` length that counts the terminator, in bytes if positive and UTF-16 code units if negative, then that many units, the last of them zero; a length of 0 is an empty branch with no units after it); then `object_version i32`, `object_version_ue5 i32`, `custom_version_count i32`, `custom_version_count × 20` bytes (GUID + i32), `net_cl u32`. |
| compression | 1 | `u8` | `0` = None, `1` = Oodle (unsupported), `2` = Brotli, `3` = ZStandard. |
| compressed_size | 4 | `u32` LE | Byte count of the compressed payload. Capped at `MAX_USMAP_COMPRESSED_SIZE = 64 MiB`. |
| decompressed_size | 4 | `u32` LE | Expected decompressed byte count. Capped at `MAX_USMAP_DECOMPRESSED_SIZE = 256 MiB`. |
| [payload] | `compressed_size` | bytes | Compressed schema data. |

After decompression, the schema data is parsed as:

1. **Name table** — `u32` name count, then per entry: name length (`u8` for version < 2, `u16` for version ≥ 2) + that many UTF-8 bytes (no null terminator).
2. **Enum table** — `u32` enum count (capped at `MAX_USMAP_ENUM_COUNT = 8192`), then per enum: name-table index (`i32`) + value count (`u8` for version < 3, `u16` for version ≥ 3; capped at `MAX_USMAP_VALUES_PER_ENUM = 1024`) + per value: for version ≥ 4 an explicit `u64` ordinal then a name-table index, otherwise just a name-table index (ordinal = positional index).
3. **Schema table** — `u32` schema count, then per schema: name index, super-type name index (the index `-1` means no superclass[^7]; paksmith also reads the name `"None"` there as no superclass), `prop_count u16` (total slots including gaps), `serial_count u16` (entry count), then `serial_count` property entries. Each entry: `schema_index u16`, `array_size u8`, name index (`i32`), then a type tree[^4]: the type byte, then for ArrayProperty (8), SetProperty (25) and OptionalProperty (28) one inner tree; for MapProperty (24) a key tree, then a value tree; for StructProperty (9) a struct-name index (`i32`); for EnumProperty (26) the underlying type's tree, then an enum-name index (`i32`); for every other type byte, nothing. An entry covers `array_size` consecutive slots from its `schema_index`; an entry whose `array_size` is 0 covers none, so `serial_count` can exceed `prop_count`[^8].

## Variants

Variance has two axes, both documented above. (1) `.usmap`-version
gates — the EUsmapVersion byte controls name-length widths (u8→u16 at
v2), enum-count widths (u8→u16 at v3), enum-ordinal encoding
(positional vs explicit u64 at v4) and, from v5, an engine version
inside the versioning block, per the Versions table and Wire
layout §*.usmap file format*. (2) Per-file compression — None /
Brotli / ZStandard, with Oodle rejected, selected by the compression
byte in the `.usmap` header. The unversioned property bitstream
format itself has no version discriminant.

## Caps & limits

### Format-defined limits (wire-imposed)

- **Fragment field widths**: `skip_num` is 7 bits (max 127),
  `value_num` is 7 bits (max 127). Per-fragment a maximum of
  127 + 127 = 254 schema slots are touched.
- **`.usmap` discriminant** (`EUsmapVersion`): wire-imposed range
  `0..=5` (6 variants documented): `0..=4` at the pinned SHA[^1],
  and 5 (`EngineVersioning`), which adds an `FEngineVersion` after
  `has_versioning`, at 77b94fa[^3]. Future versions extend this;
  a reader gates compatibility on the value.
- **`.usmap` compression byte**: `0..=3` (None / Oodle / Brotli /
  ZStandard). Other values are wire-imposed-invalid.

The wire format does NOT embed an explicit cap on fragment count,
`cumulative_first`, or `total_zero_count` — the only implicit
arithmetic bound comes from the 7-bit per-fragment field widths
(254 slots/fragment maximum) listed above. Reader-side ceilings on
the accumulators are parser-side concerns; see §*Implementation
hardening*.

### Implementation hardening (recommended for any parser)

| Constant | Value | Guards |
|----------|-------|--------|
| `MAX_FRAGMENTS_PER_HEADER` | 65535 (`u16::MAX`) | Prevents unbounded `Vec` growth from an adversarial `is_last=0` fragment stream. Implementations SHOULD enforce a tighter cap if profiling reveals real assets never exceed a few hundred fragments. |
| `MAX_UNVERSIONED_VALUES_PER_PACKAGE` | 16,777,216 (2^24) | Bounds the values one package's unversioned reads decode: properties at any depth plus collection elements, a map entry counting as two, text format arguments, a nested text's included, and struct-fallback bodies such as a `SoundWave`'s cue points or a `DataTable`'s rows, an empty one included. A zero-masked value costs as little as one header bit, and a package holds many exports. Past the budget the walk stops with `AssetParseFault::UnversionedValueBudgetExceeded` and keeps what it read; each later export's walk stops at the first value it would decode. A typed read that fails and falls back to the generic walk counts the costlier of its charge and the walk's, so an attempt that spent the budget, or had a charge refused, leaves later exports none. |
| `MAX_USMAP_COMPRESSED_SIZE` | 64 MiB | Bounds the stored payload a header may claim, and with it any buffer a reader sizes from that claim. |
| `MAX_USMAP_DECOMPRESSED_SIZE` | 256 MiB | Bounds the output buffer reserved for the declared size. A decoder's own working memory is separate; see the Brotli and ZStandard notes below. |
| `MAX_USMAP_ENUM_COUNT` | 8192 | Bounds the enum-table `HashMap` heap cost per `.usmap`. |
| `MAX_USMAP_VALUES_PER_ENUM` | 1024 | Bounds per-enum `HashMap` heap cost. |
| `MAX_USMAP_BRANCH_LEN` | 65536 code units | Bounds the engine-version branch length a v5 header may claim; refused before the bytes are read. |
| `MAX_USMAP_HEAP_BYTES` | 512 MiB | Bounds the sum the per-section caps leave open, since one file can fill several sections at once: an estimate of the decompressed buffer and of each table parsed from it, charged before each is allocated, refuses a load that would pass it. |
| `MAX_INHERITANCE_DEPTH` | 64 | Breaks cyclic `super_type` chains in `.usmap`; a malicious cycle would otherwise loop forever in `get_all_properties`. |
| `MAX_PROPERTY_DEPTH` | 128 | Shared with the tagged path; prevents stack overflow from adversarial `Struct<Struct<...>>` or `Array<Array<...>>` nesting. |
| `cumulative_first` width | 32 bits | A header can address slots past `u16::MAX`: 259 fragments of 254 slots already do. A 16-bit cursor that wraps re-addresses slot 0, and one that saturates drops every value at or past slot 65,535. Under `MAX_FRAGMENTS_PER_HEADER`, 32 bits cannot overflow. CUE4Parse counts slots in an `int`[^10]. |
| `total_zero_count` width | 32 bits | Sizes the zero mask exactly. A 16-bit count saturates at 517 fragments of 127 zero-masked slots and sizes the mask short, so every byte after it reads from the wrong offset. A mask can then reach about 1 MiB: check it against the bytes left in the export before allocating it. |

Additional implementation hardening notes:

- **`.usmap` magic MUST be validated** as `0x30C4` (bytes `C4 30`).
  A reader that proceeds without magic validation can interpret an
  unrelated file's bytes as a usmap header.
- **Decompressed size MUST match the header's stated value.** A
  decompressor that returns more or fewer bytes than declared
  indicates corruption or a decompression-bomb attempt; reject.
- **An uncompressed payload MUST hold all `compressed_size` bytes,**
  even when its tables end sooner. CUE4Parse and `unreal_asset` read
  the payload whole and refuse a short one[^9]; paksmith refuses it as
  `MappingsParseFault::Truncated` at the payload's start.
- **Brotli: reject the large-window extension.** RFC 7932 caps the
  window at 16 MiB (`WBITS` ≤ 24). The large-window extension is
  signalled by a first byte of `0x11`, whose window code RFC 7932 §9.1
  leaves invalid, and allows windows far beyond 16 MiB; the reference
  decoder accepts up to 1 GiB. A decoder's ring
  buffer is sized from the declared window and may be allocated before
  any output is produced. A strict RFC 7932 decoder rejects the marker.
- **Brotli: the stream must end where the payload ends.** Bytes after
  the final meta-block but inside `compressed_size` are not part of the
  stream. A decoder that stops at the stream's end leaves them unread;
  reject them.
- **ZStandard: accept only v1 and skippable frames.** A v1 frame starts
  with magic `0xFD2FB528` and a skippable frame with `0x184D2A50` to
  `0x184D2A5F`. Any other magic is a pre-v1 legacy frame or not zstd at
  all. Check every frame, not only the first.
- **ZStandard: decode one-shot into the declared-size buffer.** A zstd
  frame header declares a window size, and a streaming decoder may
  allocate a buffer up to that window before producing output. The
  format permits windows far larger than any `.usmap` needs; libzstd's
  default decoder limit is 128 MiB. A one-shot decode into a buffer of
  the declared decompressed size uses that buffer as its window and
  needs no other.
- **Cyclic `super_type` chains MUST be detected.** A schema whose
  super-type chain `A → B → C → A` would loop indefinitely in
  `get_all_properties` without depth bounding. Paksmith uses
  `MAX_INHERITANCE_DEPTH = 64` as the safety net.
- **A class's slots MUST lie below its `prop_count`.** A slot at or
  past it falls in the superclass's range. Check the slots once the
  entries are read, not the entry count: an `array_size` 0 entry emits
  no slot, so `serial_count > prop_count` is valid. Paksmith refuses
  such a slot as `MappingsParseFault::PropCountBelowMaxSchemaIndex`.
- **Unknown property type bytes MUST stop the property walk.** A
  reader that silently skips an unknown type byte loses cursor
  position because unversioned bodies have no per-property size
  field. Paksmith surfaces this as
  `AssetParseFault::UnversionedTypeNotSupported { type_byte,
  property_name }` and stops the walk; the partial property tree
  collected up to that point is returned.

The `MAX_FRAGMENTS_PER_HEADER` cap and the `MAX_UNVERSIONED_VALUES_PER_PACKAGE`
budget have test-only accessors, `max_fragments_per_header()` and
`max_unversioned_values_per_package()` (behind `__test_utils`), so
integration tests can read the live values without duplicating the
literals.

## Verification

- **Fixture:** `tests/fixtures/` — integration tests in
  `paksmith-core-tests` exercise the `.usmap` loader and the
  unversioned decoder against synthetic byte fixtures
  (`crates/paksmith-core/src/testing/usmap.rs`). The Worked example
  above is byte-exact and self-contained for the simple 2-property
  case; larger schemas extend the same pattern with additional
  fragments and (optionally) zero-mask bytes.
- **Hex anchor commands:**
  ```
  # Synthesize the 7-byte Worked example body (1 fragment, 2 slots,
  # Value=42, Enabled=true):
  printf '\x00\x05\x2A\x00\x00\x00\x01' | xxd
  # Synthesize the zero-mask variant (1 fragment, has_zeros=1,
  # zero-mask byte, Value=42, Enabled=default-false):
  printf '\x80\x05\x02\x2A\x00\x00\x00' | xxd
  ```
  Any conformant parser fed these byte sequences MUST decode them
  as the property maps described in the Worked example.
- **Cross-validation oracle:** CUE4Parse[^1] (primary) and `unreal_asset`[^2]; UAssetAPI[^6] for enum container elements.
- **Known divergences:**
  - Delegate (`6`), Interface (`12`), MulticastDelegate (`13`), WeakObject (`14`), LazyObject (`15`), AssetObject (`16`), FieldPath (`27`), Optional (`28`) and every type byte above 28 are decoded as `Unknown(byte)`, triggering `UnversionedTypeNotSupported`. The decoder stops the property walk at the first unsupported slot and returns the partial tree collected up to that point. (Map `24` and Set `25` are decoded as of #639.)
  - Enum (`26`) with an underlying type that is not an integer: CUE4Parse[^4] reads the underlying type's body anyway, converts a `FloatProperty` or `DoubleProperty` value with `Convert.ToInt64` (which rounds it and throws for a value outside the `i64` range), takes 0 for any other type it reads, and reads nothing for a type it does not know. Paksmith maps the slot to `Unknown(26)`, triggering `UnversionedTypeNotSupported`.
  - Enum (`26`) backed by `UInt64Property`, with a value above `i64::MAX`: CUE4Parse[^4]'s `Convert.ToInt64` throws; paksmith keeps its 64 bits as a negative ordinal, the key CUE4Parse's own enum table stores that value under.
  - `unreal_asset`[^2] reads an unversioned enum value as one byte only when its underlying type is `ByteProperty`, and as an `FName` otherwise.
  - An Array, Set or Map element of an enum whose underlying type is not an integer: CUE4Parse[^4] reads its `FName`, as for any enum element; paksmith maps the element type to `Unknown(26)`, triggering `UnversionedTypeNotSupported`.
  - A value read as the underlying type that the `.usmap` names decodes to the bare value name (`Value`); CUE4Parse[^4] decodes it to `EnumName::Value`. An Array, Set or Map element decodes to its `FName`'s text: `EnumName::Value` in the three packages cited for UAssetAPI[^6].
  - `unreal_asset`[^2] has no type byte above FieldPath (`27`) other than `0xFF` and refuses a file with an Optional (`28`) row. Paksmith follows CUE4Parse[^4] and reads the Optional's inner tree.
  - Brotli bytes after the stream's final meta-block but inside `compressed_size` are refused as `MappingsParseFault::BrotliTrailingBytes`. `unreal_asset`'s brotli decode stops at the stream's end and accepts them.
  - The engine-version branch is refused past 65,536 code units, as `MappingsParseFault::EngineBranchMalformed`; CUE4Parse[^3] has no fixed cap and checks the length only against the bytes left in the file. Paksmith reads past the engine version and keeps none of it; CUE4Parse keeps it as `UsmapParser.EngineVersion`.
  - A name index of `-1` at a property name, an EnumProperty's enum name, a StructProperty's struct name or an enum value's name is refused as `MappingsParseFault::NameIndexOutOfRange`; CUE4Parse[^7] reads it as no name at those sites (`UsmapProperties.cs` L31, L50, L53 and `UsmapParser.cs` L111, L119 at the same revision). A super-type index below `-1` is refused too; UAssetAPI reads any negative index as no name (`atenfyr/UAssetAPI/UAssetAPI/Unversioned/UsmapBinaryReader.cs@b4e8a012939295a6fd890ddc64e57ea78b709b95` L84-L89; `Unversioned/Usmap.cs` L1231 at the same revision reads the super type with it). `unreal_asset` refuses every negative index, a `-1` super included (`AstroTechies/unrealmodding/unreal_asset/unreal_asset_base/src/unversioned/usmap_reader.rs@f4df5d8e75b1e184832384d1865f0b696b90a614` L51-L58; `unversioned/mod.rs` L99 at the same revision reads the super type with it).
  - A super-type name of `"None"` or `""` is no superclass to paksmith, even when the schema table holds a schema of that name. CUE4Parse looks the super type up by name in the schema table (`FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/MappingsSchema.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L25-L33; `MappingsProvider/Usmap/UsmapParser.cs` L133-L137 at the same revision fills the table by schema name), so it inherits from such a schema.
  - An uncompressed payload shorter than `compressed_size` is refused. UAssetAPI reads an uncompressed payload from the file itself (`atenfyr/UAssetAPI/UAssetAPI/Unversioned/Usmap.cs@b4e8a012939295a6fd890ddc64e57ea78b709b95` L1120-L1122) and reads its extensions only if bytes remain (L1350), and its own tests load `TestManyAssets/F1Manager2023/F1Manager2023.usmap` (`UAssetAPI.Tests/AssetUnitTests.cs` L401 at the same revision), which is 2,480 bytes short.
  - Two `.usmap` entries at one absolute slot, which only a malformed `.usmap` has: paksmith reads the first, the child class's before an ancestor's and, within one class, the first declared. CUE4Parse also looks in the child first (`FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/MappingsSchema.cs@18d2b8bce789143dbd30fe67c35e28c394ff05f4` L37-L46) but within one class keeps the last declared (`MappingsProvider/Usmap/UsmapProperties.cs` L20 at the same revision).
  - A slot at absolute index 65,535 or above is one no entry covers, since the `.usmap` loader clamps an absolute index past `u16::MAX` to 65,535. CUE4Parse indexes slots as an `int`[^10].
  - A zero-masked slot with no `.usmap` entry is skipped without a warning; CUE4Parse logs one[^10].
  - A zero-masked slot of any type paksmith cannot decode is left out, among them a delegate or multicast inline delegate, interface, class, soft class, weak, lazy or asset object, field path, optional, UTF-8, ANSI or Verse string, and an enum whose underlying type is not an integer. CUE4Parse gives each its type's zero: an empty delegate, interface or field path, a null object or class, an empty lazy-object GUID, an empty soft object path, string or optional, the enum's ordinal 0[^12].
  - A zero-masked slot of an engine struct paksmith stops at, one with its own binary layout and no decoder or a property list with more bytes after it, is left out. CUE4Parse gives most such structs their `new X()` zero value and a few an empty `FStructFallback` (`FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/FScriptStruct.cs@18d2b8bce789143dbd30fe67c35e28c394ff05f4` L78-L222). For others, among them `PannerDetails` (L113), the Niagara structs (L130-L133) and `GroomDataflowSettings` (L222), it reads a body from the stream even at a zero-masked slot, which is the next slot's bytes; paksmith does not copy that.
  - From UE5, `Vector_NetQuantize`, `Vector_NetQuantize10`, `Vector_NetQuantize100` and `Vector_NetQuantizeNormal` are a property list to paksmith, so a zero-masked one is an empty struct, while CUE4Parse gives it a zero `FVector` in every version (`FScriptStruct.cs` L192-L195 at the same revision). So is a `PCGPoint`, a Niagara variable struct or, below UE 5.1, a `WorldConditionQueryDefinition` in a version paksmith reads as a property list, where CUE4Parse reads a body from the stream (L130-L132, L205, L211).
  - A last fragment with `value_num = 0` after the header's values marks no slot and is accepted. CUE4Parse throws on it (`FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/Unversioned/FIterator.cs@18d2b8bce789143dbd30fe67c35e28c394ff05f4` L46-L49).
  - An engine struct with its own binary layout that paksmith has no decoder for stops the walk, even when the `.usmap` describes its fields; CUE4Parse decodes it[^11]. So do `CacheEventTrack`, `ChaosClothSimulationLodModel`, `ClothLODData`, `ClothLODDataCommon`, `ClothTetherData`, `GroomDataflowSettings` and, from UE 5.1, `WorldConditionQueryDefinition`, which are a property list of their own name with more bytes after it; a `CacheEventTrack` with no event struct has none, and stops too.
  - Engine struct names, the decoded ones' among them, match ignoring ASCII case, since real `.usmap` files spell `Uint64Vector` what CUE4Parse matches exactly as `UInt64Vector`.
  - CUE4Parse reads `MovieSceneFloatChannel` and `MovieSceneDoubleChannel` before their binary layout as a property list of `MovieSceneChannel`[^11]; paksmith stops at each, rather than return another struct's properties under its name.
  - CUE4Parse also reads game-specific structs natively (`FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/FScriptStruct.cs@18d2b8bce789143dbd30fe67c35e28c394ff05f4` from L230); paksmith has no list of them and walks their `.usmap` schema, which misreads them.
  - CUE4Parse reads `StateTreeInstanceData` from its UE 5.4 layout on as a property list of another struct, `StateTreeInstanceStorage`[^11]; paksmith stops at it, for the same reason as at the channels.
  - A UE5 Early Access package has no UE5 file version, so paksmith takes it for UE 4.27 and stops at `Vector_NetQuantize*`, which CUE4Parse, told the engine version, walks.
  - CUE4Parse reads `MovieSceneTrackIdentifiers` as binary for one game (`FScriptStruct.cs` L154[^11]), which paksmith does not tell apart, so it walks the `.usmap` schema.
  - A nested struct whose `.usmap` schema is missing or lists no properties stops the walk before its header is read, even when the header has no values. CUE4Parse reads a nested struct's header first and needs no schema for an empty one[^10]. paksmith stops because the struct may be one with its own binary layout, a game's own for example, whose first bytes are no header.
  - A class that is not a native (`/Script`) one, such as a Blueprint's, is looked up in the `.usmap` like any other, and one missing there stops the walk. CUE4Parse builds such a class's schema from its serialized `ChildProperties`, and its super chain from its serialized super classes down to the first native one, which it looks up in the `.usmap` (`FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Exports/UObject.cs@18d2b8bce789143dbd30fe67c35e28c394ff05f4` L355-L358; `MappingsProvider/MappingsSchema.cs` L63-L100 at the same revision).
  - A slot at or past its class's `prop_count` is refused as `MappingsParseFault::PropCountBelowMaxSchemaIndex`. CUE4Parse looks a header index up in the class's own slots before offsetting to the superclass (`FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/MappingsSchema.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L37-L46), so it finds such a slot. UAssetAPI subtracts `prop_count` first and then looks the slot up by its index (`atenfyr/UAssetAPI/UAssetAPI/MainSerializer.cs@b4e8a012939295a6fd890ddc64e57ea78b709b95` L435-L454; `Unversioned/Usmap.cs` L1243-L1249 at the same revision), so it never reaches such a slot. `unreal_asset` also subtracts first, then takes the class's entry at that position in its expanded entries, whatever its `schema_index` (`AstroTechies/unrealmodding/unreal_asset/unreal_asset_properties/src/lib.rs@f4df5d8e75b1e184832384d1865f0b696b90a614` L562-L582; `unreal_asset_base/src/containers/indexed_map/mod.rs` L565-L584, L628-L634 at the same revision).

## Paksmith implementation

**Parser modules:**
- `crates/paksmith-core/src/asset/property/unversioned.rs` — `UnversionedHeader::read`, `read_unversioned_root`, `read_unversioned_value`. Bit masks cross-referenced against `unreal_asset_base::unversioned::header::UnversionedHeaderFragment`.
- `crates/paksmith-core/src/asset/mappings.rs` — `Usmap::from_bytes`, `Usmap::parse_schema_data`, `Usmap::get_all_properties`. Wire format cross-referenced against CUE4Parse's `UsmapParser.cs`.

**Dispatch point:** `Package::read_from` (in `crates/paksmith-core/src/asset/package.rs`) checks `summary.package_flags & PKG_UNVERSIONED_PROPERTIES`. If set and a `Usmap` was supplied, it first tries a typed reader the dispatch table opens to unversioned bodies (the `StaticMesh`, `SkeletalMesh`, `SoundWave`, `DataTable` and texture-family readers are), then falls back to routing the export through `read_unversioned_root`; if set and no `Usmap` was supplied, it returns `AssetParseFault::UnversionedWithoutMappings`.

**Status:** `partial`. Properties whose types are not yet supported return `AssetParseFault::UnversionedTypeNotSupported { type_byte, property_name }`, a slot with a value but no `.usmap` entry returns `AssetParseFault::UnversionedSlotUnmapped { class_name, slot }`, and an engine struct whose binary layout is not decoded returns `AssetParseFault::UnversionedNativeStructUnsupported { struct_name }`; a property past the package's value budget returns `AssetParseFault::UnversionedValueBudgetExceeded { limit }`. Each stops the walk at any depth: a generic export keeps the partial `Vec<Property>` with one warning and the package read succeeds, while a typed reader gets the fault.

**Phase plan:** `docs/plans/phase-2f-unversioned-properties.md`.

## References

[^1]: `FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/Usmap/UsmapParser.cs@ecc4878950336126f125af0747190edf474b2a21` — primary oracle for the `.usmap` wire format and `EUsmapVersion` discriminants. `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/Unversioned/FUnversionedHeader.cs@ecc4878950336126f125af0747190edf474b2a21` — primary oracle for the fragment-header bitstream.
[^2]: `AstroTechies/unrealmodding/unreal_asset/unreal_asset_base/src/unversioned/header.rs@f4df5d8e75b1e184832384d1865f0b696b90a614` — Rust oracle; bit-mask constants cross-referenced against `UnversionedHeaderFragment`. Its `EPropertyType` discriminant table (0-27 and `Unknown = 0xFF`) is `unreal_asset_base/src/unversioned/properties/mod.rs` at the same SHA (L31-L91; `UsmapPropertyData::new` refuses other bytes at L165), and `unreal_asset_properties/src/enum_property.rs` at the same SHA reads an enum value as a `u8` only for a `ByteProperty` underlying type and as an `FName` otherwise (L47-L84).
[^3]: `FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/Usmap/EUsmapVersion.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L20-L24 — `EngineVersioning` (5) follows `ExplicitEnumValues` and is `Latest`; `UsmapParser.cs` at the same revision rejects only versions above `Latest` (L37-L39) and, from v5, reads an `FEngineVersion` after `has_versioning` (L46-L49, the parser's only version-5 gate; the versioning block is L43-L54). At the same revision, `CUE4Parse/UE4/Objects/Core/Misc/FEngineVersionBase.cs` (L35-L38) and `FEngineVersion.cs` (L13) read its fields, and `CUE4Parse/UE4/Readers/FArchive.cs` (`ReadFString`, L521-L579) frames the branch: 0 is empty, a positive length counts bytes and a negative one UTF-16 units, the terminator included, the last unit must be zero, and the length is checked only against the bytes left in the file (L529).
[^4]: `FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/Usmap/UsmapProperties.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` (`ParsePropertyType`, L36-L67) and `FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/Usmap/EPropertyType.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` (`OptionalProperty` = 28, L33) — the schema type-tree layout. `CUE4Parse/UE4/Assets/Objects/Properties/EnumProperty.cs` (L19, L27-L32) and `CUE4Parse/UE4/Assets/Objects/FPropertyTagData.cs` (L115-L124) at the same revision read an unversioned enum value that is neither a container element nor an Optional's value as the underlying type from the mappings. `CUE4Parse/Utils/MathUtils.cs` (`IsNumericType`, L9-L28) at the same revision decides which underlying values convert, by .NET `Convert.ToInt64` (Microsoft Learn, `System.Convert.ToInt64`, UInt64, Single and Double overloads: it rounds `Single`/`Double` to the nearest integer, halfway values to the even one, and throws `OverflowException` for a `Single`/`Double` value outside the `Int64` range and for a `UInt64` above `Int64.MaxValue`), and which leave the value at 0 (`EnumProperty.cs` L26); `CUE4Parse/UE4/Assets/Objects/Properties/FPropertyTagType.cs` (`ReadPropertyTagType`, L206) reads nothing for a type name it does not know. `CUE4Parse/MappingsProvider/Usmap/UsmapParser.cs` (L110-L112) and `CUE4Parse/MappingsProvider/TypeMappings.cs` (L6) at the same revision key enum values as `long`; `CUE4Parse/UE4/Assets/Objects/UScriptArray.cs` (L70), `UScriptSet.cs` (L65, L70) and `UScriptMap.cs` (L59, L65) read container elements with `ReadType.ARRAY`/`MAP`, which `EnumProperty.cs` (L39-L42) reads as an `FName`; `CUE4Parse/UE4/Assets/Objects/Properties/StructProperty.cs` (L12) and `CUE4Parse/UE4/Assets/Objects/FScriptStruct.cs` (L468, the default arm) at the same revision pass a struct element to `FStructFallback` without its `ReadType`, and `CUE4Parse/UE4/Assets/Objects/FStructFallback.cs` (L22-L25) and `CUE4Parse/UE4/Assets/Exports/UObject.cs` (`DeserializePropertiesUnversioned`, L348-L375) read an unversioned struct's fields with `ReadType.NORMAL`. `EnumProperty.cs` (`IndexToEnum`, L62-L66) names a value read as the underlying type `EnumName::Value` when the mappings name it.
[^5]: `gildor2/UEViewer/Unreal/UnObject.cpp@a0bfb468d42be831b126632fd8a0ae6b3614f981` L901-L912 (property bodies are read unversioned when `Ar.Game >= GAME_UE4(26)` and the flag is set, and tagged otherwise) and L920 (the same gate on the object-GUID check); `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Readers/FAssetArchive.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L39 (`HasUnversionedProperties` tests the flag alone).
[^6]: `atenfyr/UAssetAPI/UAssetAPI/PropertyTypes/Objects/EnumPropertyData.cs@b4e8a012939295a6fd890ddc64e57ea78b709b95` reads an unversioned enum value as the underlying type only in a `Normal` or `CanBeZero` context (L42; `UAssetAPI/UAPUtils.cs` L270-L273 at the same revision) and as an `FName` otherwise (L127). At the same revision, `ArrayPropertyData.cs` (L168) reads Array elements in the `Array` context, `SetPropertyData.cs` (L57-L65) reads a Set's removed and kept elements through it, and `MapPropertyData.cs` (`MapTypeToClass`, L102; called at L115-L116 and L155) reads a Map's keys, values and removed keys in the `Map` context. Commit `27d4e7a235834a64e4881403d4ab13c873f4f1f5` ("enums in maps/arrays are always FNames") replaced a 7-byte skip after each Array element read as its underlying type, added by `bcb685ae7b3fe4b0efd0be63d1b33f50cfc8698c` with the Lies of P test assets. In the test assets under `UAssetAPI.Tests/TestAssets/` at b4e8a01, the `Array` of a `ByteProperty`-backed enum `ItemHandleInfo._allow_blade_shape_type` (typed in `LiesOfP.usmap`) sits at 0x45E4C of `TestManyAssets/LiesOfP/ItemInfo.uexp` as a count of 5 and five FNames, name-table entries 0x800-0x804 of `ItemInfo.uasset`, each `ELBladeShapeType::E_*`; the first `Map` key of a `ByteProperty`-backed enum is an FName at 0x2A of `TestManyAssets/F1Manager2023/FixedStaff.uexp` (`CharacterLoadout.loadout`, naming `ECharacterPartType::Head`) and at 0xED5 of `TestJson/Atlas_6x4_Semi.uexp` (`MTDashboard.GaugeConfigs`, naming `EMTDashboardGaugeType::RPM`). `UAssetAPI.Tests/AssetUnitTests.cs` (L399, L401, L508) asserts that each of those packages re-serializes to identical bytes (L344, L477). Those bytes show `ByteProperty`-backed Array elements and Map keys only; Set elements, Map values, removed entries and wider underlying types rest on the UAssetAPI reads above and on CUE4Parse's `EnumProperty.cs` at `77b94fa26cde08d34e80be2ced29c8f8885ff0a7` (L19, L39-L42).
[^7]: `FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/Usmap/UsmapArchiveExtensions.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L8, L11-L15 — `ReadName` returns no name for the index `-1` (`InvalidNameIndex`); `UsmapProperties.cs` L8 at the same revision reads the super type with it.
[^8]: `FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/Usmap/UsmapProperties.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L13-L21 — each entry fills `ArraySize` slots from its index, and an `ArraySize` of 0 fills none; L10-L11 and L24 keep `prop_count` without comparing it to the entry count. `CUE4Parse/MappingsProvider/MappingsSchema.cs` L37-L46 at the same revision looks a header index up in the class's own slots, then, at or past `prop_count`, in its superclass's at the index less `prop_count`. In `atenfyr/UAssetAPI` at `b4e8a012939295a6fd890ddc64e57ea78b709b95`, `UAssetAPI.Tests/TestAssets/TestJson/Outriders.usmap`'s schema `Weapon` lists 81 entries under `prop_count` 80, and `UAssetAPI.Tests/TestAssets/TestUE5_3/RON/ReadyOrNot.usmap`'s `ReadyOrNotBackend` lists 10 under 9; each has one `array_size` 0 entry.
[^9]: `FabianFG/CUE4Parse/CUE4Parse/MappingsProvider/Usmap/UsmapParser.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` L69-L73 — with no compression the two sizes must be equal, and `ReadExactly` reads `compressed_size` bytes. Its archive is an OffiUtils `RandomAccessStream` (`CUE4Parse/UE4/Readers/FArchive.cs` L19 at the same revision; `Directory.Packages.props` at the same revision pins OffiUtils 3.2.0, whose `NotOfficer/Utils/src/OffiUtils/RandomAccessStream.cs@3c6391fac38e2de58eb6bcfa399bba78645bce4f` L6 derives it from `System.IO.Stream`), so .NET's `Stream.ReadExactly` throws on a short read (Microsoft Learn, `System.IO.Stream.ReadExactly`). `AstroTechies/unrealmodding/unreal_asset/unreal_asset_base/src/unversioned/mod.rs@f4df5d8e75b1e184832384d1865f0b696b90a614` L270-L271 reads `compressed_size` bytes with `read_exact`.
[^10]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Exports/UObject.cs@18d2b8bce789143dbd30fe67c35e28c394ff05f4` L347-L363 — `DeserializePropertiesUnversioned` reads the `FUnversionedHeader`, returns at once when it has no values (L350-L351), and only then looks the class's mappings up, throwing when it has none (L362); a slot with a value and no entry throws (L382-L385), and a zero-masked one only logs a warning (L394-L398). `FUnversionedHeader.cs` (L14, L38, L43) at the same revision has values when any fragment's `ValueNum` is non-zero; `CUE4Parse/UE4/Assets/Objects/FStructFallback.cs` (L22-L25) reads a nested unversioned struct through the same function; `CUE4Parse/UE4/Assets/AbstractUePackage.cs` (L89) skips an export whose `SerialSize` is 0. `CUE4Parse/UE4/Assets/Objects/Unversioned/FIterator.cs` (L9) at the same revision keeps the slot cursor in an `int`, and `FUnversionedHeader.cs` (L21-L22) the zero-masked and unmasked counts.
[^11]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/FScriptStruct.cs@18d2b8bce789143dbd30fe67c35e28c394ff05f4` L78-L222 — `FScriptStruct` reads each named struct with its own reader. The version checks are on L192-L195 (`Vector_NetQuantize*`), L211 (`PCGPoint`) and L221 (`ManagedArrayCollection`), and in the readers of the same revision's `CUE4Parse/UE4/Objects/Niagara/FNiagaraVariableBase.cs` (L16-L22), `StateTree/FStateTreeInstanceData.cs` (L13-L20) and `WorldCondition/FWorldConditionQueryDefinition.cs` (L15-L22). `CUE4Parse/UE4/Objects/MovieScene/FMovieSceneChannel.cs` (L27-L40) reads a property list of `MovieSceneChannel` below its binary layout's versions. `CUE4Parse/UE4/Versions/VersionContainer.cs` (L75) sets the `Vector_NetQuantize*` switch, and each custom version's `Get` falls back to the engine version.
[^12]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/Properties/BoolProperty.cs@18d2b8bce789143dbd30fe67c35e28c394ff05f4` L18 and, at the same revision, `IntProperty.cs` L15, `StrProperty.cs` L16, `NameProperty.cs` L16, `TextProperty.cs` L16, `ObjectProperty.cs` L14, `SoftObjectProperty.cs` L14, `ArrayProperty.cs` L15, `SetProperty.cs` L15, `MapProperty.cs` L14, `EnumProperty.cs` L15-L17 and L47-L70, `DelegateProperty.cs` L16, `InterfaceProperty.cs` L16, `MulticastDelegateProperty.cs` L16, `LazyObjectProperty.cs` L16, `AssetObjectProperty.cs` L22, `FieldPathProperty.cs` L16, `OptionalProperty.cs` L19, `Utf8StrProperty.cs` L13, `AnsiStrProperty.cs` L13 and `VerseStringProperty.cs` L13 build each type's `ReadType.ZERO` value (`WeakObjectProperty.cs` L6 and `ClassProperty.cs` L6 inherit `ObjectProperty`'s, and `FPropertyTagType.cs` L156-L201 reads the other types through these classes, a soft class as a soft object at L186), which `CUE4Parse/UE4/Assets/Exports/UObject.cs` L390-L392 adds as a property; `CUE4Parse/UE4/Assets/Objects/FScriptStruct.cs` L469 gives a struct with no native layout an empty `FStructFallback`.
