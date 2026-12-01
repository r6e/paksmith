# Bulk-data records (`FByteBulkData` / `FByteBulkDataHeader`)

> Shared header structure that locates and sizes a large binary payload —
> a texture mip, a sound buffer, an animation chunk — within one of three
> tiers: inline in the parent `.uasset`/`.uexp`, separate in `.ubulk`, or
> optional in `.uptnl`. Used pervasively across `Texture2D`, `SoundWave`,
> `SkeletalMesh`, `AnimSequence`, and any other UObject carrying bulk
> payloads.

## Overview

`FByteBulkData` is UE's shared bulk-data container. Wherever a UObject
needs to point at a large binary payload that can be streamed (texture
mips, audio buffers, animation chunks, etc.), the wire layout for that
pointer is the same `FByteBulkDataHeader` record described below — a
fixed-ish header (with two version-conditional field widths) followed
optionally by inline payload bytes, or just a sized reference into one
of the companion sidecar files.

Concretely, an `FByteBulkData` record on the wire publishes:

1. **`BulkDataFlags: u32`** — bitfield describing the storage tier
   (inline / uexp / `.ubulk` / `.uptnl`), compression, and size-format
   choices.
2. **`ElementCount`** — number of elements (bytes for byte bulk data;
   the "uncompressed" element count).
3. **`SizeOnDisk`** — bytes occupied by the on-wire payload (post-
   compression if applicable).
4. **`OffsetInFile`** — byte offset into the containing file.
5. **Conditional skip regions** when `BULKDATA_BadDataVersion` or
   `BULKDATA_DuplicateNonOptionalPayload` are set.

Where the payload bytes live is governed by the `BulkDataFlags`:

- **In-stream**: `BULKDATA_ForceInlinePayload` set, or the flags exactly `0`
  or `BULKDATA_LazyLoadable`, with a payload; it follows the header.
- **Inline** (in `.uasset`): `BULKDATA_PayloadAtEndOfFile` set without
  `BULKDATA_PayloadInSeperateFile`, `OffsetInFile` in `[0, total_header_size)`.
- **`.uexp`-resident**: the same bits, with `OffsetInFile` in
  `[total_header_size, …)`.
- **`.ubulk` streaming**: `BULKDATA_PayloadInSeperateFile` set (note the
  engine's spelling preserves "Seperate"); `OffsetInFile` is from the
  start of the `.ubulk` file.
- **`.uptnl` optional**: `BULKDATA_OptionalPayload` + `BULKDATA_PayloadInSeperateFile`
  both set; `OffsetInFile` is from the start of the `.uptnl` file.

This doc is the canonical wire-layout reference for `FByteBulkData`.
Downstream docs ([`ubulk.md`](ubulk.md),
[`../texture/mips-and-streaming.md`](../texture/mips-and-streaming.md),
[`../audio/sound-wave.md`](../audio/sound-wave.md)) cross-reference
here for the per-record mechanics; they retain only the format-
specific framing (where a particular record appears within their
parent format, how the record's metadata interacts with the format's
own structure).

**Document status: complete.** Wire format documented in full for
the `FByteBulkDataHeader` constructor's main serial path
(`BulkDataFlags` + version-conditional `ElementCount`/`SizeOnDisk`/`OffsetInFile` widths +
`BulkDataStartOffset` fixup + two flag-gated skip regions) and the
full 22-entry `EBulkDataFlags` catalog. The two alternate read paths
(via `IoPackage.BulkDataMap` and `Package.DataResourceMap` short-
circuits at the head of the constructor) are identified by name and
deferred: they're reader-side optimizations using pre-baked
per-record metadata tables, not new wire formats.

**Paksmith parser status: `complete`.** The `FByteBulkData` record
reader (`FByteBulkData::read_from` in
`crates/paksmith-core/src/asset/bulk_data.rs`) parses the full wire
shape including flag validation, `Size64Bit` field widening,
`BadDataVersion` 2-byte tail discard, and
`DuplicateNonOptionalPayload` block skip, with caps enforced inline.
The `Package.DataResourceMap` short-circuit is implemented as of
[#642](https://github.com/r6e/paksmith/issues/642)
(`FByteBulkData::read_from_ctx`): when the package's
`FObjectDataResource` table is non-empty, each record is a single
`i32` index and the entry supplies flags/count/size/offset (offsets
absolute — no `BulkDataStartOffset` fix-up; out-of-range indices
fail closed rather than CUE4Parse's rewind-and-reparse heuristic;
non-zero `cooked_index` numbered sidecars fail closed). The
`IoPackage.BulkDataMap` analog remains deferred to Phase 8 (IoStore).
The `BulkDataResolver` (same module) materializes payload bytes across
all four tiers (inline / uexp-resident / `.ubulk` / `.uptnl`) —
applying the offset fix-up, the per-package byte budget, and the
chunked `FCompressedChunkInfo` decompression described under
*Payload decompression* below
([#644](https://github.com/r6e/paksmith/issues/644)) — and the
Phase 3 format handlers consume the resolved bytes.

## Versions

| UE version range | Wire-format change | Source |
|------------------|---------------------|--------|
| Object version 198+ (`BULKDATA_AT_LARGE_OFFSETS`, before UE 4.0) | `OffsetInFile` widens from `i32` (4 bytes) to `i64` (8 bytes) per the version constant. Paksmith's UE 4.14+ asset floor is past this gate, so paksmith always sees the 8-byte form. | `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/FByteBulkDataHeader.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d`[^1] |
| UE 4.0+ | UE4 `FByteBulkData` header baseline: `ElementCount: i32`, `SizeOnDisk: u32`, `OffsetInFile: i64`. | Same[^1] |
| UE 4.26+ (`BULKDATA_NoOffsetFixUp`) | Flag added at bit 16. When set, the reader does NOT apply the `BulkDataStartOffset` fixup. Used for already-final-absolute offsets. | `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/EBulkDataFlags.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d`[^1] |
| UE 4.27+ | `BULKDATA_Size64Bit` flag (bit 13) starts seeing widespread use. When set, `ElementCount` widens to `i64` (8 bytes) and `SizeOnDisk` widens to `u64` (8 bytes). | Same[^1] |
| UE 5.0+ | Three high-bit flags added: `BULKDATA_AlwaysAllowDiscard` (bit 28), `BULKDATA_HasAsyncReadPending` (bit 29), `BULKDATA_DataIsMemoryMapped` (bit 30). Bit 18 `BULKDATA_LazyLoadable` added in the same era. | Same[^1] |
| UE 5.2+ (`DATA_RESOURCES`, 1009) | `IoPackage.BulkDataMap` short-circuit added (when the owning `IoPackage`'s `BulkDataMap` is non-empty, the `FByteBulkDataHeader` constructor first reads a `dataIndex: i32`; an in-range index takes the metadata from that table and the inline-serial fields below are NOT read, while on an out-of-range one CUE4Parse rewinds the 4 bytes and reparses them as the inline header (its rewind-and-reparse heuristic)). | `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/FByteBulkDataHeader.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d`[^1][^5] |

The `BulkDataFlags` discriminant + version-constant pair determines
every field width and skip-region presence — there is no
top-level header version field on the record itself.

## Wire layout

### Main serial path (`FByteBulkDataHeader.Serialize`)

When neither the `IoPackage.BulkDataMap` nor the `Package.DataResourceMap`
short-circuit fires (both check for pre-baked metadata tables; the
common cooked-content path skips these and reads the wire fields
below directly), the constructor reads:

| order | field | size | endian | type | semantics |
|-------|-------|------|--------|------|-----------|
| 1 | `BulkDataFlags` | 4 | LE | `u32` (`EBulkDataFlags` bitmask) | Storage tier + compression + size-format selector. Bit allocations per the catalog below. |
| 2 | `ElementCount` | 4 or 8 | LE | `i32` / `i64` | Number of elements. 8 bytes (`i64`) when `BULKDATA_Size64Bit` (bit 13) is set, otherwise 4 bytes (`i32`). Signed on both widths. For byte bulk data, equals the uncompressed byte count. |
| 3 | `SizeOnDisk` | 4 or 8 | LE | `u32` / `u64` | Bytes occupied by the on-wire payload (post-compression if applicable). With `BULKDATA_Size64Bit` unset: 4 bytes `u32`. With set: 8 bytes read as `u64`. **Reference deviation:** CUE4Parse's reference implementation reads 8 bytes signed and truncates to the low 32 bits (`(uint) Ar.Read<long>()`), effectively capping `SizeOnDisk` at ~4 GiB. Paksmith reads the full `u64` and relies on `MAX_BULK_DATA_SIZE` (8 GiB) — and `MAX_BULK_DATA_COMPRESSED_SIZE` (512 MiB) for compressed records — to cap pathological values. The paksmith policy is strictly safer than the reference truncation: a wire value like `0x0000_0001_0000_0000` (4 GiB + 0) is interpreted as `4_294_967_296` by paksmith instead of silently truncated to `0` bytes. Legitimate cooked content has `SizeOnDisk` well under 4 GiB so behavior matches the reference on valid input. |
| 4 | `OffsetInFile` | 8 or 4 | LE | `i64` / `i32` | Byte offset into the containing file. Width is gated on the `BULKDATA_AT_LARGE_OFFSETS` UE version constant (object version 198, before UE 4.0): 8 bytes (`i64`) for that range and later; 4 bytes (`i32`) on older packages. Paksmith's UE 4.14+ asset floor is past this gate, so paksmith readers always see 8 bytes. **Pre-fixup wire value**: a reader MUST add `Ar.Owner.Summary.BulkDataStartOffset` to the read value UNLESS `BULKDATA_NoOffsetFixUp` (bit 16) is set; an in-stream payload does not use it. |
| 5 | *(conditional)* | 2 | — | skip | When `BULKDATA_BadDataVersion` (bit 15) is set, `Ar.Position += sizeof(ushort)` (2 bytes). The reader then CLEARS the `BULKDATA_BadDataVersion` bit from `BulkDataFlags` (does not propagate to downstream consumers). |
| 6 | *(conditional)* | 12–20 | — | skip | When `BULKDATA_DuplicateNonOptionalPayload` (bit 14) is set, three additional fields follow: `DuplicateFlags: EBulkDataFlags` (4 bytes), `DuplicateSizeOnDisk` (4 or 8 bytes gated on `BULKDATA_Size64Bit`), `DuplicateOffset` (4 or 8 bytes gated on `BULKDATA_AT_LARGE_OFFSETS`). Total additional bytes: 12 (neither gate), 16 (one gate), or 20 (both gates). |

Total fixed-header size on paksmith's accepted UE range (no
`Size64Bit`, no `BadDataVersion`, no `DuplicateNonOptionalPayload`):
4 + 4 + 4 + 8 = **20 bytes**.

### `EBulkDataFlags` catalog (full)

| Bit | Name | Hex | Meaning |
|-----|------|-----|---------|
| 0 | `BULKDATA_PayloadAtEndOfFile` | `0x0001` | Payload bytes are stored apart from the header, at `OffsetInFile`: in the companion when `BULKDATA_PayloadInSeperateFile` is also set, otherwise in the *parent file* (`.uasset` for inline, `.uexp` for uexp-resident; disambiguated by the offset's range relative to `total_header_size`). |
| 1 | `BULKDATA_SerializeCompressedZLIB` | `0x0002` | Payload in the chunked `FCompressedChunkInfo` framing, its chunks zlib-compressed unless a v2 header names another format; decompress before use. `BULKDATA_SerializeCompressed` is an alias for this flag. |
| 2 | `BULKDATA_ForceSingleElementSerialization` | `0x0004` | Element-by-element serialization (rare for byte bulk data). |
| 3 | `BULKDATA_SingleUse` | `0x0008` | Discard after first read. |
| 4 | `BULKDATA_CompressedLZO` | `0x0010` | Payload LZO1X-compressed in an `FCompressedChunkInfo`-style framing. UE3-era only; paksmith fail-closes (see [LZO and BitWindow](#lzo-and-bitwindow-fail-closed) below). |
| 5 | `BULKDATA_Unused` | `0x0020` | Legacy; readers skip records with this flag set. |
| 6 | `BULKDATA_ForceInlinePayload` | `0x0040` | Inline regardless of streaming settings. |
| 7 | `BULKDATA_ForceStreamPayload` | `0x0080` | Force streaming (use `.ubulk`). |
| 8 | `BULKDATA_PayloadInSeperateFile` | `0x0100` | Payload is in `.ubulk`. ("Seperate" preserves the UE engine enum spelling exactly.) |
| 9 | `BULKDATA_SerializeCompressedBitWindow` | `0x0200` | Deprecated/inert flag — not a distinct codec; UE4/UE5 read a flagged payload as raw. paksmith fail-closes (see [LZO and BitWindow](#lzo-and-bitwindow-fail-closed) below). |
| 10 | `BULKDATA_Force_NOT_InlinePayload` | `0x0400` | Prevent inlining even when other flags would allow it. |
| 11 | `BULKDATA_OptionalPayload` | `0x0800` | Payload may not be present at all. When combined with `BULKDATA_PayloadInSeperateFile`, routes to `.uptnl`. |
| 12 | `BULKDATA_MemoryMappedPayload` | `0x1000` | Memory-mapped on supported platforms. |
| 13 | `BULKDATA_Size64Bit` | `0x2000` | `ElementCount` and `SizeOnDisk` are 64-bit. |
| 14 | `BULKDATA_DuplicateNonOptionalPayload` | `0x4000` | Duplicated for redundancy. **Wire side-effect:** when set, an additional `DuplicateFlags: u32` (4 bytes) + `DuplicateSizeOnDisk` (4 bytes `u32` or 8 bytes `u64`, gated on `BULKDATA_Size64Bit`) + `DuplicateOffset` (4 bytes `i32` or 8 bytes `i64`, gated on `BULKDATA_AT_LARGE_OFFSETS`) follow the main `OffsetInFile`. Total additional bytes: 12, 16, 16, or 20 depending on the two gates. |
| 15 | `BULKDATA_BadDataVersion` | `0x8000` | Sentinel for older bad data. **Wire side-effect:** when set, an additional 2-byte `ushort` follows the main `OffsetInFile`; the flag is cleared after reading (does not propagate to consumers of `BulkDataFlags`). |
| 16 | `BULKDATA_NoOffsetFixUp` | `0x0001_0000` | When set, skip the `OffsetInFile += Ar.Owner.Summary.BulkDataStartOffset` adjustment. The on-wire `OffsetInFile` is already an absolute file offset. UE 4.26+. |
| 17 | `BULKDATA_WorkspaceDomainPayload` | `0x0002_0000` | Editor-domain payload. |
| 18 | `BULKDATA_LazyLoadable` | `0x0004_0000` | Payload is lazy-loadable (deferred I/O). |
| 28 | `BULKDATA_AlwaysAllowDiscard` | `0x1000_0000` | Always allow discard. |
| 29 | `BULKDATA_HasAsyncReadPending` | `0x2000_0000` | Async read in flight. |
| 30 | `BULKDATA_DataIsMemoryMapped` | `0x4000_0000` | Memory-mapped at runtime. |

Allocated bits: 0-18 + 28-30 (22 entries). Bits 19-27 are
unallocated in CUE4Parse's reference implementation; reference
parsers SHOULD warn on records with these bits set. Bit 31 was
historically `BULKDATA_UsesIoDispatcher` (now commented-out in
`EBulkDataFlags.cs`); the reference treats it as reserved and warns
rather than hard-rejecting, to avoid breaking content from UE
builds that re-activate the slot.

**Paksmith deviation:** paksmith's `BulkDataFlags::validate()`
hard-rejects bits 19-27 and bit 31 via
`AssetParseFault::UnknownBulkDataFlags`. The deliberate stricter
policy mirrors the `SizeOnDisk` deviation above: paksmith's
security-conscious parser fails loud on unknown bits rather than
warning-and-continuing, since cooked content from real engines
never sets reserved bits and any record with them set is a
crafted-input / wire-corruption signal. If a future UE build
re-activates bit 31 (or any other reserved bit), paksmith's
`VALID_FLAG_MASK` constant + bit catalog get updated in one PR.

### LZO and BitWindow (fail-closed)

paksmith decodes only `BULKDATA_SerializeCompressedZLIB` bulk
compression. The other two compression flags are intentionally
**fail-closed** — the resolver returns
`UnsupportedBulkCompression { method: "LZO" | "BitWindow" }` rather
than decoding or silently raw-reading.
[#559](https://github.com/r6e/paksmith/issues/559) investigated both
and confirmed this is the honest state:

- **`BULKDATA_CompressedLZO`** is a genuine codec — LZO1X raw blocks
  in an `FCompressedChunkInfo`-style chunked framing (per-chunk
  compressed/uncompressed sizes come from the chunk table). Note the
  framing *width* differs from paksmith's zlib path: UE3 used a
  narrower `u32`-field chunk record, not the UE4 `i64` form (see
  *Payload decompression* below), and paksmith has no in-scope UE3
  fixture to pin the exact shape. And **only UE3-era cooked content
  emits it**, out of paksmith's UE4.14+ cooked-asset scope. No
  in-scope tool produces a
  cross-validation oracle: `trumank/repak` cannot write LZO bulk data,
  CUE4Parse reads UE4 non-ZLIB bulk payloads as raw (it never decodes
  LZO), and only UEViewer decodes the UE3 LZO path (via
  `lzo1x_decompress_safe`).[^3] A pure-Rust MIT decoder (`lzokay`)
  exists should an in-scope fixture ever surface, but until one does,
  decoding blind would ship an unvalidated codec — so LZO stays
  fail-closed.
- **`BULKDATA_SerializeCompressedBitWindow`** is **not a distinct
  codec**. It is a deprecated, inert UE flag ("platform-specific bit
  window", documented deprecated in UE5.x); no community reference
  decodes it, and UE4/UE5 read a BitWindow-flagged payload as raw.[^3]
  There is nothing to implement, so it stays fail-closed.

### Tier dispatch (file lookup)

Once `BulkDataFlags` and `OffsetInFile` (post-fixup, unless in-stream) are resolved,
the reader maps the record to its physical file:

| Flag combination | Tier | File | Offset interpretation |
|------------------|------|------|------------------------|
| `BULKDATA_ForceInlinePayload`, or flags exactly `0` or `BULKDATA_LazyLoadable`, with a payload | In-stream | The header's own archive | Where the header ends; `OffsetInFile` is not used. |
| `BULKDATA_OptionalPayload + BULKDATA_PayloadInSeperateFile` (`OptionalPayload` alone: see *Known divergences*) | Optional streaming | `.uptnl` | Offset from `.uptnl` start. |
| `BULKDATA_PayloadInSeperateFile` without `BULKDATA_OptionalPayload` | Streaming | `.ubulk` | Offset from `.ubulk` start. |
| `BULKDATA_PayloadAtEndOfFile` without `BULKDATA_PayloadInSeperateFile`, `OffsetInFile < total_header_size` | Inline | `.uasset` itself | Offset from `.uasset` start. |
| `BULKDATA_PayloadAtEndOfFile` without `BULKDATA_PayloadInSeperateFile`, `OffsetInFile >= total_header_size` | uexp-resident | `.uexp` | Offset from `.uasset` start (after stitching, that's `total_header_size + uexp_offset`). |

The rows are tested in order. Cooked companion records set
`BULKDATA_PayloadAtEndOfFile` as well as `BULKDATA_PayloadInSeperateFile`:
`.ubulk` mips are `0x00000501` in a UE 4.18 cook and `0x00010501` in a
4.27 one, both with `BULKDATA_Force_NOT_InlinePayload`, and a writer adds
`BULKDATA_OptionalPayload` for `.uptnl`. CUE4Parse and UEViewer read
them from the companion.[^4] Before 4.26 the stored offset needs the
usual fix-up; from 4.26 `BULKDATA_NoOffsetFixUp` is set.

In-stream is tested first, as in CUE4Parse (UEViewer tests the tier bits first).[^4] The sample
cooks' in-stream mips are `0x00000048`, `OffsetInFile` stitched with `BULKDATA_NoOffsetFixUp` clear.

See [`ubulk.md`](ubulk.md) and `../texture/mips-and-streaming.md`
for the per-format consumer side; this section is the wire-side
dispatch table.

### Payload decompression

When `BULKDATA_SerializeCompressedZLIB` is set, the on-disk payload is
in the **chunked `FCompressedChunkInfo` framing**, its chunks
zlib-compressed unless a v2 header names another format.
Each `FCompressedChunkInfo` is two little-endian `i64`s
(`CompressedSize`, `UncompressedSize`; the pre-UE4 `u32` layout is
below paksmith's version floor). The layout:

1. **Tag record** — `CompressedSize` carries the magic:
   `PACKAGE_FILE_TAG` (`0x9E2A83C1`, v1) or `ARCHIVE_V2_HEADER_TAG`
   (`0x22222222_9E2A83C1` — `PACKAGE_FILE_TAG` in the low 32 bits,
   v2). `UncompressedSize` carries the compression chunk size, with a
   legacy quirk: the value `PACKAGE_FILE_TAG` here is a sentinel
   meaning `LOADING_COMPRESSION_CHUNK_SIZE` (131072 = 128 KiB).
   Byte-swapped tag forms mark big-endian producers.
2. **v2 only: compression-format byte** — `0` = inline FString-named
   format, `1` = None, `2` = Oodle, `3` = Zlib, `4` = Gzip, `5` = LZ4.
   The v1 header has no format field; readers decode v1 payloads with
   the caller's legacy format (Zlib for `FByteBulkData`).
3. **Summary record** — total compressed / total uncompressed sizes.
4. **Chunk table** — `ceil(total_uncompressed / chunk_size)` records;
   the per-field sums MUST equal the summary totals.
5. **Chunk streams** — one per table entry, back to back, in the
   record's format: an independent zlib stream, under format 1 (None)
   the bytes themselves, under format 4 (Gzip) one gzip member (see
   [`gzip.md`](../compression/gzip.md)), and under format 5 (LZ4) one
   raw LZ4 block (see [`lz4.md`](../compression/lz4.md)). Each decodes
   to exactly its entry's `UncompressedSize`, and they concatenate in
   order.[^8]

This is a **distinct framing** from both the pak per-block
`FPakCompressedBlock` path (see
[`../compression/zlib.md`](../compression/zlib.md)) and a single raw
zlib stream. The total decompressed size is `ElementCount` bytes (for
byte bulk data); a reader MUST bound its work by the real input
length before trusting any wire-claimed size (decompression-bomb /
allocation-amplification guard). Layout verified against the
CUE4Parse reference (`FByteBulkData.cs` →
`FArchive.SerializeCompressedNew`, `Compression.cs`) and
cross-anchored against independent community decoders
(Remnant-2-Save-Parser, revision-go).[^2]

**Paksmith implementation** (`decompress_zlib` in
`asset/bulk_data.rs`, [#644](https://github.com/r6e/paksmith/issues/644));
deviations:

- **Pre-parse claim cap**: `ElementCount` (the decompressed-size
  claim) is capped at `MAX_BULK_DATA_SIZE` (8 GiB) before any
  framing parse — the per-record transient-output ceiling,
  independent of the resolver's 16 GiB per-package budget
  (`MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE`), which charges a zlib
  record its `ElementCount` and any other record its `SizeOnDisk`.
- **Little-endian only**: the byte-swapped tag forms
  (`PACKAGE_FILE_TAG_SWAPPED`, 64-bit-swapped v1/v2 tags) are
  recognized and rejected, not swap-decoded — consistent with the
  parser-wide LE policy.
- **Zlib, None, LZ4 and Gzip only**: v2 Oodle surfaces
  `UnsupportedBulkCompression`; a v2 inline-FString format name is
  rejected without parsing the string.
- **None chunks**: a None chunk's `CompressedSize` must equal its
  `UncompressedSize`. CUE4Parse copies a None chunk without the
  decoded-length check its other methods get, so it accepts a chunk
  shorter than its `UncompressedSize`.[^8]
- **Zero-claim chunks**: a zlib, LZ4 or Gzip chunk whose
  `UncompressedSize` is 0 decodes when its stream decodes to nothing.
  CUE4Parse fails a zlib, LZ4 or Gzip decode that writes no bytes.[^8]
- **Gzip chunks**: a chunk must hold exactly one complete gzip
  member: bytes after it, a further member included, fail the chunk,
  where a pak Gzip block ignores them. CUE4Parse reads a chunk only
  until its output is full, so it checks neither that the member ends
  there nor that no bytes follow it, and it decodes a further member
  when the first falls short (see
  [`gzip.md`](../compression/gzip.md#members-per-block)).
- **LZ4 chunks**: a chunk decodes even when its block breaks LZ4's
  end-of-block condition 2 or 3. CUE4Parse rejects every condition-3
  break and most condition-2 breaks (see
  [`lz4.md`](../compression/lz4.md#end-of-block-handling)).
- **Exact totals**: the summary's uncompressed total must equal
  `ElementCount` exactly (the reference decoder tolerates `<=`),
  chunk-table sums must equal the summary, each chunk must inflate
  to exactly its claimed size, each chunk's zlib stream must end
  exactly at its `CompressedSize` (CUE4Parse and UEViewer decode a
  chunk through one call that reports only its output length[^6]),
  and the chunk table's compressed sizes must sum to exactly the rest
  of the record's `SizeOnDisk` region.
- **Bounded allocation**: the chunk table's byte size is validated
  against the real remaining input before it is walked, the table
  is validated and consumed in place (never copied into an owned
  buffer), and the output buffer is reserved for the smaller of the
  compressed input length and `ElementCount` plus one (never more
  than the bytes present, and at most one byte past the claim the
  budget charged), and grows to at most that claim plus one: a zlib
  or Gzip chunk grows it only as real bytes are produced, its read
  capped at its claimed size plus one so an over-long stream is
  detected rather than inflated, and before an LZ4 chunk decodes, the
  buffer grows to hold the smaller of the chunk's claimed size and 255
  times its `CompressedSize`, doubling its capacity so that a record's
  chunks do not each reallocate it.
- **Chunk-size floor**: a record of more than one chunk needs a chunk
  size of at least 32 KiB (`MIN_BULK_DATA_CHUNK_SIZE`), taken after
  the sentinel maps to 128 KiB, or it fails with
  `BulkDataChunkSizeTooSmall` before its chunk table is read. The floor
  does not apply to a record of at most one chunk. Under the 8 GiB
  claim cap, a record that passes holds at most 262,144 chunks; a
  record of zlib or Gzip chunks resets its decoder for each chunk
  after the first. That bounds one record, not the rate of chunks per input
  byte, and not a package decode: the resolver gives back the budget
  claim of a record that fails to decode, so the per-source bulk-read
  ledger bounds a package decode.
  No chunk-size bound touches the empty deflate blocks inside one
  chunk's stream. 32 KiB is a quarter of
  `LOADING_COMPRESSION_CHUNK_SIZE` and was the chunk size before
  `EUnrealEngineObjectUE3Version::CHANGED_COMPRESSION_CHUNK_SIZE_TO_128`
  (369, a UE3 object version). CUE4Parse only asserts that the chunk
  size is positive.[^7]
- A zlib record with `SizeOnDisk = 0` decodes to an empty payload,
  without reading any framing, only when `ElementCount` is also 0;
  with a nonzero `ElementCount` it fails as truncated framing.
  CUE4Parse gives any record with `SizeOnDisk = 0` an empty payload
  (`TBulkData.cs` L45-L49).

### Alternate read paths (UE 5.2+ pre-baked metadata)

When the parent archive is an `IoPackage` with a non-empty
`BulkDataMap`, or a `Package` with a non-empty `DataResourceMap`,
the `FByteBulkDataHeader` constructor short-circuits the inline
serial reads above: instead of reading the 20-byte header, it reads
a single `dataIndex: i32` (4 bytes) and looks the metadata up in
the pre-baked table. The wire format of those tables (`BulkDataMap`,
`DataResourceMap`) is documented at the parent format level and is
out of scope for this doc. A parser implementing only the inline
serial path MUST validate that neither table is present before
proceeding (CUE4Parse short-circuits at the head of the constructor).

### Worked example — minimal 20-byte FByteBulkDataHeader (UE4, no special flags)

A minimal header (not a cooker's word): a `.ubulk`-routed streaming payload
of 256 bytes located at offset 0 of the `.ubulk` companion. No
`Size64Bit`, no `BadDataVersion`, no `DuplicateNonOptionalPayload`,
no `NoOffsetFixUp` (so a non-zero `BulkDataStartOffset` fixup would
apply — example assumes the parent's `BulkDataStartOffset = 0`):

```
Offset (within record)  Bytes (LE)                Field
----------------------  ------------------------  --------------------
+0                      00 01 00 00               BulkDataFlags = 0x00000100 (BULKDATA_PayloadInSeperateFile; routes to .ubulk)
+4                      00 01 00 00               ElementCount = 256 (i32 LE; uncompressed byte count)
+8                      00 01 00 00               SizeOnDisk = 256 (u32 LE; same as ElementCount when uncompressed)
+12                     00 00 00 00 00 00 00 00   OffsetInFile = 0 (i64 LE; offset within .ubulk; pre-fixup wire value)
+20                                                (end of header — payload bytes follow at OffsetInFile in .ubulk)
```

For inline / uexp-resident records, replace `BulkDataFlags` with
`0x00000001` (`BULKDATA_PayloadAtEndOfFile`) and set `OffsetInFile`
to an offset within the `.uasset` byte range; the tier-dispatch logic
above selects `.uasset` (when `OffsetInFile < total_header_size`) or
`.uexp` otherwise.

With `BULKDATA_Size64Bit` set (`BulkDataFlags |= 0x00002000`), the
header widens to 28 bytes: 4 (flags) + 8 (ElementCount i64) + 8
(SizeOnDisk u64) + 8 (OffsetInFile i64).

## Variants

### Size-format dispatch (`BULKDATA_Size64Bit`)

The single largest variant axis. When bit 13 is set, `ElementCount`
and `SizeOnDisk` both widen from 4 bytes to 8 bytes — total header
grows from 20 to 28 bytes (or larger with the conditional skip
regions). UE writers set this flag when the payload exceeds 4 GiB
or when the asset is built for a platform with 64-bit native sizes.

### Offset-format dispatch (`BULKDATA_AT_LARGE_OFFSETS`, pre-UE 4.0)

Below `BULKDATA_AT_LARGE_OFFSETS` (object version 198, before UE 4.0),
`OffsetInFile` was 4 bytes (`i32`); from it on, it's 8 bytes (`i64`).
Paksmith's UE 4.14+ asset floor is past this gate, so paksmith always
sees the 8-byte form — but the 4-byte form is documented for spec
completeness.

### Tier routing (`.uasset` vs `.uexp` vs `.ubulk` vs `.uptnl`)

Per §*Tier dispatch* above: an in-stream payload first, then
`BULKDATA_PayloadInSeperateFile` (`BULKDATA_OptionalPayload` picks `.uptnl`),
then `BULKDATA_PayloadAtEndOfFile` with the offset-vs-total_header_size comparison.

### Skip-region presence

`BULKDATA_BadDataVersion` adds a 2-byte ushort skip. `BULKDATA_DuplicateNonOptionalPayload`
adds 12-20 bytes. Both are post-`OffsetInFile`. A reader unaware of
these flags loses cursor alignment on every record carrying them.

### Pre-baked metadata short-circuit (UE 5.2+)

When the parent archive carries a `BulkDataMap` (IoPackage) or
`DataResourceMap` (Package), the inline serial read is replaced by
a 4-byte `dataIndex` lookup. This is a separate variant of the
record's on-wire shape: 4 bytes total instead of 20.

## Caps & limits

### Format-defined limits (wire-imposed)

- **`BulkDataFlags`**: `u32` bitmask; bits 0-18 + 28-30 currently
  allocated. Bits 19-27 and 31 are wire-format-undefined.
- **`ElementCount`**: `i32` (max `i32::MAX` ≈ 2.1 billion) or `i64`
  (max `i64::MAX` ≈ 9.2 quintillion) gated on `BULKDATA_Size64Bit`.
- **`SizeOnDisk`**: `u32` (max `u32::MAX` ≈ 4 GiB) when
  `BULKDATA_Size64Bit` is unset; 8 bytes read as `u64` when set
  (paksmith deviates from the CUE4Parse reference truncation —
  see the wire-layout table's `SizeOnDisk` row). Effective bound
  for paksmith is `MAX_BULK_DATA_SIZE` (8 GiB) per record, or
  `MAX_BULK_DATA_COMPRESSED_SIZE` (512 MiB) when any compression flag
  is set.
- **`OffsetInFile`**: `i32` (max `i32::MAX` ≈ 2.1 GiB) or `i64` (max
  `i64::MAX` ≈ 9.2 EiB) gated on `BULKDATA_AT_LARGE_OFFSETS`.
- **`DuplicateFlags`** (when present): `u32`.
- **`DuplicateSizeOnDisk`** and **`DuplicateOffset`** (when present):
  same widths as their non-duplicate counterparts.
- **`BadDataVersion` skip region** (when bit 15 set): fixed 2 bytes.
- **Chunked zlib framing** (`BULKDATA_SerializeCompressedZLIB`): only
  each chunk's `CompressedSize`, and so the record's `SizeOnDisk`,
  bounds how many deflate blocks a chunk's stream holds, at most one
  per 10 bits (see [`zlib.md`](../compression/zlib.md#deflate-blocks)).

### Implementation hardening (recommended for any parser)

A `FByteBulkDataHeader` reader MUST:

- **Verify `i32` / `i64` count and size fields are non-negative**
  before any cast to `usize` or use as loop counter. `ElementCount`,
  `SizeOnDisk` (as signed only when widened), and `OffsetInFile`
  (always signed). A negative `i32 → usize` cast produces
  `usize::MAX`-adjacent values that bypass per-collection sanity
  checks.
- **Use `checked_add` on `OffsetInFile + BulkDataStartOffset`** when
  applying the fix-up (i.e., when `BULKDATA_NoOffsetFixUp` is unset).
  Both fields are attacker-influenced; an `OffsetInFile` near
  `i64::MAX` plus a positive `BulkDataStartOffset` overflows under
  naive addition.
- **Use `checked_add` on `resolved_offset + SizeOnDisk`** before any
  seek-window comparison against the parent file's byte count. A
  resolved offset near `i64::MAX` plus any nonzero `SizeOnDisk` wraps.
- **Cap `ElementCount` and `SizeOnDisk`** against
  `MAX_BULK_DATA_SIZE` (8 GiB; declared in
  `crates/paksmith-core/src/asset/bulk_data.rs`) before allocation.
  For compressed records the tighter `MAX_BULK_DATA_COMPRESSED_SIZE`
  (512 MiB) cap fires first. The fields are attacker-influenced; a
  maximum-value `u64` would blow the allocator before the
  file-residual-bytes backstop catches it. `MAX_BULK_DATA_SIZE`
  shares the 8 GiB value with `container::pak::MAX_UNCOMPRESSED_ENTRY_BYTES`
  by convention — bulk-data records share the per-entry decompressed
  ceiling — but the two constants are independent (visibility +
  module ownership).
- **Reject (paksmith) or warn (reference) on unallocated
  `BulkDataFlags` bits** (bits 19-27, 31). Unknown bits propagate
  uninterpreted state into downstream consumers; bit 18
  (`BULKDATA_LazyLoadable`) is allocated and MUST be accepted. Bit
  31 was historically `BULKDATA_UsesIoDispatcher` (commented out in
  the reference implementation). The reference treats it as
  reserved and warns rather than hard-rejecting. **Paksmith's
  `BulkDataFlags::validate()` hard-rejects** via
  `AssetParseFault::UnknownBulkDataFlags` — see "Paksmith deviation"
  on bit 31 in §`BulkDataFlags` bit catalog above.
- **Clear `BULKDATA_BadDataVersion` from the returned
  `BulkDataFlags` value** before handing the record to downstream
  consumers (matches the reference implementation: the constructor
  clears the bit after reading the 2-byte skip). Any downstream
  consumer that re-checks `HasFlag(BadDataVersion)` post-
  construction must observe `false`. A reader that preserves the
  raw wire value would let attacker-influenced state propagate
  through the rest of the parse.
- **Bounds-check the `BULKDATA_DuplicateNonOptionalPayload` skip
  region** against the remaining archive bytes before each of the
  three field reads. The total skip is one of three distinct
  values — 12 bytes (neither gate), 16 bytes (exactly one of
  `BULKDATA_Size64Bit` or `BULKDATA_AT_LARGE_OFFSETS` set; both
  combinations sum to 16), or 20 bytes (both gates set). An
  attacker-crafted record near EOF could otherwise drive a read
  past the archive end.
- **Validate tier-dispatch consistency**: test the §*Tier dispatch* rows in
  order (*Known divergences* covers a record that sets
  `BULKDATA_OptionalPayload` without `BULKDATA_PayloadInSeperateFile`), and read
  an in-stream payload where its header ends, never at `OffsetInFile`. A
  record with a payload (a nonzero size, no `BULKDATA_Unused`) is
  in-stream when `BULKDATA_ForceInlinePayload` is set or its flags are
  exactly `0` or `BULKDATA_LazyLoadable`.[^4] One that is neither
  in-stream nor sets a tier bit MUST be rejected with a typed error
  rather than read from a guessed file. A mis-dispatched record reads
  the wrong bytes; the bounds checks above keep the read inside its
  source.
- **For `BULKDATA_SerializeCompressedZLIB` payloads**: bound the
  decompressed output at `MAX_BULK_DATA_SIZE` (paksmith enforces
  this on the `ElementCount` claim before parsing the chunk
  framing); the `ElementCount` field publishes the expected
  decompressed size (verify the framing totals match). Reject a
  chunk size of zero or less, and any negative summary or chunk-entry
  size, before using it. After matching the summary's uncompressed
  total to `ElementCount`, compute the chunk count, the chunk table's
  byte size (16 bytes per chunk) and the sums of the chunk sizes with
  overflow-checked arithmetic, and check that the table fits in the
  bytes left in the record before reading it. Bound the chunk count as
  well; paksmith rejects a record of more than one chunk whose chunk
  size is under 32 KiB. A chunk can cost as little as its 16-byte
  table entry and a few bytes of stream, so a small chunk size lets a
  512 MiB record hold tens of millions of chunks. A valid zlib stream
  may carry any number of empty stored, fixed-Huffman or
  dynamic-Huffman blocks (RFC 1951 §3.2.4, §3.2.6, §3.2.7; see
  [`zlib.md`](../compression/zlib.md#deflate-blocks)), so a record's
  compressed size can far exceed its decoded size: size the output
  buffer from the smaller of the two, not from the input alone. Empty
  blocks add decode work without output, so the compressed-record
  `SizeOnDisk` cap above, not `ElementCount`, bounds a record's decode
  work.
- **For `BULKDATA_OptionalPayload + BULKDATA_PayloadInSeperateFile`**:
  surface `MissingCompanionFile { kind: Uptnl }` when `.uptnl` is
  absent. Paksmith's `CompanionFileKind` enum defines all three
  variants (`Uexp`, `Ubulk`, `Uptnl`), and the resolver routes the
  optional-payload tier accordingly. Silent zero-length substitution
  masks data-integrity loss.
- **For the alternate read paths** (UE 5.2+ pre-baked metadata
  tables): when the constructor short-circuits to a 4-byte
  `dataIndex: i32` lookup, MUST validate `0 <= dataIndex <
  BulkDataMap.Length` (or `DataResourceMap.Length`) before using
  as an array index. A negative `dataIndex` or one past the table
  length is an OOB read on the lookup.
- **Bound what a parse reads from each source**, and what one
  on-demand resolve of an export reads from it. Nothing in
  the format stops several records, or several UE 5.2+ data-resource
  indices, from naming one region or overlapping regions, so N records
  can make one source cost N reads. Capping the bytes read from each
  source at that source's length stops that; records over disjoint
  regions never exceed it.

See `docs/security/allocation-caps.md` for the broader policy.

## Verification

- **Fixture:** The 20-byte minimal-header Worked example above is
  byte-exact and self-contained.
- **Hex anchor commands:**
  ```
  # Synthesize the 20-byte minimal FByteBulkDataHeader from the
  # Worked example (.ubulk-routed, 256-byte payload, OffsetInFile=0):
  printf '\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' | xxd
  ```
  A conformant `FByteBulkData` parser fed these 20 bytes MUST
  decode them as a single-payload record routed to `.ubulk` with
  `ElementCount = SizeOnDisk = 256` bytes and `OffsetInFile = 0`.
- **Cross-validation oracle:** CUE4Parse[^1] — the
  `FByteBulkDataHeader` constructor row-for-row in §*Wire layout*
  above. `EBulkDataFlags` enum verified against
  `CUE4Parse/UE4/Assets/Objects/EBulkDataFlags.cs` at the same SHA.
- **Known divergences:**
  1. **`SizeOnDisk` widening under `Size64Bit`:** paksmith reads
     the full `u64` (no upper-bit truncation). CUE4Parse uses
     `(uint) Ar.Read<long>()` to truncate to the low 32 bits.
     Paksmith's policy is strictly safer — attacker-controlled
     upper bits surface instead of silently masking. See the
     wire-layout `SizeOnDisk` row.
  2. **Reserved-bit hard-reject:** paksmith's `validate()` rejects
     bits 19-27 and 31; the reference warns. See "Paksmith
     deviation" in the `BulkDataFlags` bit catalog and the
     hardening checklist above.
  3. **`OptionalPayload` without `PayloadInSeperateFile`:** UEViewer
     (`UnCoreSerialize.cpp` L1351, L1595-L1602) reads such a record from the
     `.uptnl`, and so does CUE4Parse (`TBulkData.cs` L149) unless
     `ForceInlinePayload` is also set, which its L141 reads in-stream as
     paksmith does.[^4] Paksmith tests `OptionalPayload` only inside the
     separate-file row, so it routes the record by its other bits:
     `0x00000801` reads the package at its fixed-up `OffsetInFile`, and
     `0x00000800` alone fails with `BulkDataNoTierFlag`.
  4. **Companion read position:** CUE4Parse at `cf74fc32` starts a
     `.ubulk` or `.uptnl` read at position 0 when the companion
     archive is exactly `SizeOnDisk` bytes long, and at `OffsetInFile`
     otherwise (`TBulkData.cs` L131, L144). Its file provider hands
     that archive over already cut to the record's range
     (`CUE4Parse/FileProvider/AbstractFileProvider.cs` L584-L585 pass
     the record's header to the companion reader, and
     `CUE4Parse/UE4/Pak/PakFileReader.cs` L91-L95 read `SizeOnDisk`
     bytes from `OffsetInFile`). Paksmith loads the whole companion
     and always starts at the fixed-up `OffsetInFile`. Both read the
     same bytes for a record inside its companion. Given a whole
     companion exactly `SizeOnDisk` bytes long, which
     `CUE4Parse/UE4/Assets/Package.cs`'s archive and byte-array
     constructors accept (L39-L47, L49-L57), CUE4Parse reads from 0
     whatever the offset, while paksmith refuses any positive offset
     with `BulkDataOffsetOob`.

## Paksmith implementation

**Parser module:** `crates/paksmith-core/src/asset/bulk_data.rs`
ships in Phase 3b Tasks 2, 3:

- `FByteBulkData::read_from(reader, asset_path) -> Result<Self>`
  parses one wire record, enforcing the full cap chain inline
  (`UnknownBulkDataFlags`, `BulkDataElementCountNegative`,
  `BulkDataCompressedSizeExceeded`, `BulkDataSizeExceeded`).
- `BulkDataFlags::validate()` rejects reserved bits.
- `BulkDataFlags::is_any_compressed()` returns true if any
  compression flag (`zlib | lzo | bitwindow`) is set.
- `FByteBulkData` is `#[non_exhaustive]` — fields-bearing
  construction routes through `read_from` only.

**Status:** `complete`. The record reader, the `BulkDataResolver`
(tier dispatch + offset fix-up + chunked-`FCompressedChunkInfo`
decompression + per-package byte budget), and the
`Package::read_from_pak` integration all ship, and the Phase 3 typed
export readers (texture mips: 3e; static mesh: 3g; skeletal mesh: 3h;
audio: 3f) consume the resolved bytes. The chunked zlib framing under
*Payload decompression* shipped with
[#644](https://github.com/r6e/paksmith/issues/644). LZO and BitWindow
bulk compression are intentionally **fail-closed** rather than decoded
— [#559](https://github.com/r6e/paksmith/issues/559) investigated both
and resolved them so (LZO is a UE3-era codec out of paksmith's UE4.14+
cooked-asset scope; BitWindow is a deprecated, inert flag with no
codec to decode). See [LZO and BitWindow](#lzo-and-bitwindow-fail-closed)
above.

The resolver loads each `.ubulk` / `.uptnl` companion at most once per
package; a companion that fails to load reports that failure again on
later resolves instead of loading again. The static- and skeletal-mesh
readers, which resolve streamed LODs while the package is parsed, charge
each record against a per-source bulk-read ledger; a record that would
take the decode's charges against its source past the source's length
fails with `BulkDataParseReadsExceedSource`, and the mesh degrades to its
generic property bag. A companion load that runs out of memory, or that
the archive's read budget refuses, fails the package read instead. A later `resolve_bulk_for_export` call charges its
export's records against a ledger of its own the same way, and fails
with `BulkDataExportReadsExceedSource` instead.

An in-stream payload the parser read whole resolves from the stitched
package at that position, under the same ledger and budget; a short one
records no position, so its tier bits route it or it fails with
`BulkDataNoTierFlag`, a departure from the rule above for a truncated
archive whose reads stay bounds-checked. The
skeletal-mesh reader is the exception: it decodes an in-stream LOD
payload it captured while parsing, without resolving or charging it.

**Phase plan:** `docs/plans/ROADMAP.md` Phase 3 + the per-task
plans in `docs/plans/phase-3b-bulk-data-resolver.md`.

## References

[^1]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/FByteBulkDataHeader.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` (primary oracle for the header constructor) and `EBulkDataFlags.cs` in the same directory (full flag catalog). `FByteBulkData.cs` in the same directory covers the wrapping payload-read logic (zlib decompression, bulk-archive resolution); the per-record header layout above is sourced from `FByteBulkDataHeader.cs`.

[^2]: Chunked-framing layout (primary oracle): `FabianFG/CUE4Parse/CUE4Parse/UE4/Readers/FArchive.cs` (`SerializeCompressedNew`) and `CUE4Parse/Compression/Compression.cs` (`LOADING_COMPRESSION_CHUNK_SIZE`). Independent cross-anchors: `Brabb3l/Remnant-2-Save-Parser` `src/sav.rs` (`ARCHIVE_V2_HEADER_TAG`, Rust) and `t1nky/revision-go` `remnant/save_file.go` (tag constants + chunk size, Go).

[^3]: LZO/BitWindow bulk handling across community references: `gildor2/UEViewer` `Unreal/UnCoreCompression.cpp` decodes UE3 LZO bulk via `lzo1x_decompress_safe` (`DetectCompressionMethod` notes "LZO was used only with UE3 games") and has no BitWindow branch; `FabianFG/CUE4Parse` `CUE4Parse/UE4/Assets/Objects/TBulkData.cs` decodes only `BULKDATA_SerializeCompressedZLIB` and reads every other flag as a raw payload; `trumank/repak` is a pak-container library and does not parse bulk records (its `Compression` enum has no LZO). BitWindow is documented deprecated ("platform-specific bit window") in `adrianstephens/orbiscrude` `shared/filetypes/container/unreal_types.cpp`. Pure-Rust LZO1X decoder for a future in-scope fixture: the MIT-licensed `lzokay` crate.

[^4]: Separate-file dispatch: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/TBulkData.cs@2b8901c3ee9818558ad33e2496a58d50b82e99db` (`GetBulkArchive` tests `BULKDATA_PayloadInSeperateFile` at L176 before `BULKDATA_PayloadAtEndOfFile` at L215) and `gildor2/UEViewer/Unreal/UnCoreSerialize.cpp@a0bfb468d42be831b126632fd8a0ae6b3614f981` (L1351 before L1360). CUE4Parse skips a record with no payload at `TBulkData.cs` L53 (UEViewer at L1338), tests for an in-stream one at L62, and reads it at the stream position after the header (L59, L137, L141). In `4.27/T_Worm_A.uexp` the `0x00000048` mip header at 0x14c ends at byte 352, and its `OffsetInFile` is 1173: the 821-byte `.uasset` plus 352. Cooked words: `matyalatte/Matya-Uasset-Samples@a7921caec72aca1d1a9cf28e488d702dceaf6f93`, where `4.18/T_Worm_A.uexp` mip 0 (at 0x100) is `0x00000501` with `OffsetInFile` equal to minus `BulkDataStartOffset`, and `4.27/T_Worm_A.uexp` mip 0 (at 0x104) is `0x00010501` with `OffsetInFile` 0. The writer side is `matyalatte/UE4-DDS-Tools/src/unreal/data_resource.py@10bf27eef8b6d3a8048bf4e226268abe07313879` L71-L82.

[^5]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Assets/Objects/FByteBulkDataHeader.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` L40-L54 (the `dataIndex` short-circuit: read only when the owner's `BulkDataMap` is non-empty, returning on an in-range index and otherwise rewinding 4 bytes); `CUE4Parse/UE4/Assets/IoPackage.cs` L114 (`BulkDataMap` is read only from `DATA_RESOURCES`, apart from one per-game override) and `CUE4Parse/UE4/Objects/UObject/FPackageFileSummary.cs` L474 (`DataResourceOffset`, behind the same gate, which `CUE4Parse/UE4/Assets/Package.cs` L150-L156 needs before it reads `DataResourceMap`); `CUE4Parse/UE4/Versions/ObjectVersion.cs` L40 (`DATA_RESOURCES`, 1009 counted from `INITIAL_VERSION = 1000` at L13) and `CUE4Parse/UE4/Versions/EGame.cs` L257-L259 (UE 5.1 → 1008; 5.2 and 5.3 → 1009).

[^6]: Per-chunk zlib calls: `FabianFG/CUE4Parse/CUE4Parse/Compression/ZlibHelper.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` L70-L71 (Zlib-ng.NET `Uncompress(..., out int decodedSize)`) and `gildor2/UEViewer/Unreal/UnCoreCompression.cpp@a0bfb468d42be831b126632fd8a0ae6b3614f981` L452 (zlib `uncompress(..., &newLen, ...)`).

[^7]: Chunk size: `FabianFG/CUE4Parse/CUE4Parse/UE4/Readers/FArchive.cs@cf74fc32fe1b40e9fd3440032508c5e1d50cf58d` L614-L620 (`SerializeCompressedNew` takes the chunk size from the tag record, maps the `PACKAGE_FILE_TAG` sentinel to `LOADING_COMPRESSION_CHUNK_SIZE` and asserts only that it is positive) and L630 (chunk count); `CUE4Parse/Compression/Compression.cs` L17 (`LOADING_COMPRESSION_CHUNK_SIZE = 131072`); `CUE4Parse/UE4/Versions/ObjectVersion.cs` L1307-L1308 (`CHANGED_COMPRESSION_CHUNK_SIZE_TO_128 = 369`, "Changed LOADING_COMPRESSION_CHUNK_SIZE from 32K to 128K", in `EUnrealEngineObjectUE3Version`, which opens at L932).

[^8]: Chunk formats: `FabianFG/CUE4Parse/CUE4Parse/UE4/Readers/FArchive.cs@c7e78422ec4858036c9bba5d9d3c55eb197f93c9` L581-L589 (format byte to method name) and L681 (each chunk decoded into its own `UncompressedSize` bytes of the output); `CUE4Parse/Compression/Compression.cs` at the same commit, L24-L45 (the decompressor: OffiUtils' `DecompressorBuilder.Default` with handlers added, then `Build`), L94 (`CompressionMethod.Gzip` maps to `CompressionAlgorithm.Gzip`), L26-L27 (LZ4 through K4os `LZ4Codec.Decode`, a success only when it writes more than 0 bytes), L103-L107 (None copies the chunk with `CopyTo` and returns) and L109-L112 (the decoded-length check every other method gets); `Directory.Packages.props` pins OffiUtils 3.2.0 (L16). `NotOfficer/Utils/src/OffiUtils/IDecompressor.cs@3c6391fac38e2de58eb6bcfa399bba78645bce4f` (the commit OffiUtils 3.2.0's nuspec names): `Default` registers the Gzip and zlib handlers (L92-L93), `Build` returns a `FastDecompressor` (L140-L142), whose `TryDecompress` fails a decode that writes 0 bytes (L240-L242).
