# Pak entry compression-block framing

> How a single `.pak` entry's compressed payload is partitioned into
> per-block compressed byte ranges, and how those ranges decompress
> into the entry's uncompressed bytes.

## Overview

When a `.pak` entry is compressed (`compression != 0` in its header,
referencing a non-`None` method in the footer's compression-methods
table — see [`../container/pak.md`](../container/pak.md)), its
payload is not one continuous compressed stream. Instead, the payload
is sliced into fixed-size **blocks** of uncompressed bytes (typically
64 KiB each, the last possibly smaller), each block compressed
independently into a variable-size compressed range, and the resulting
ranges concatenated to form the payload.

The entry header carries a `compression_blocks` array — one record
per block describing the compressed byte range. The reader iterates:
for each block, seek to the block's absolute start position, read the
compressed bytes, decompress to a buffer of `compression_block_size`
uncompressed bytes (or smaller for the final block), write to the
output stream, advance.

The independence per block is what makes pak archives streamable: a
consumer asking for a specific byte range of an entry only needs to
decompress the blocks that overlap that range. Paksmith's
`read_entry_to(path, writer)` streams the full entry block by block
to keep peak memory bounded.

**Document status: complete.** Wire format documented in full for
the per-block `compression_blocks` array in both wire forms (inline
explicit `(start: u64, end: u64)` 16-byte pairs + v10+ encoded
per-block `u32` compressed sizes with cursor-based reconstruction
and the AES-block-aligned advance for encrypted entries), the
single-block-non-encrypted shortcut on the v10+ encoded path, the
per-block streaming-decompression contract with bomb-budget
enforcement, and the V5+ entry-record-relative vs V3-V4 file-relative
offset relativity dispatch (V3/V4 compressed entries explicitly
rejected — see §*Variants*).

**Paksmith parser status: `complete`.** Phase 1 deliverable for
v5–v11; ships as `paksmith-core/src/container/pak/index/compression.rs`
+ the `stream_zlib_to` block loop in
`paksmith-core/src/container/pak/mod.rs`. V3/V4 compressed entries
intentionally rejected with `PaksmithError::UnsupportedVersion`.

## Versions

| UE version range | Wire-format change | Source |
|------------------|---------------------|--------|
| Wire version 3 (`CompressionEncryption`, UE 4.3) | Block framing introduced; offsets are **file-relative**. Paksmith rejects these with `UnsupportedVersion` — see Implementation note. | `trumank/repak/repak/src/entry.rs@355b5f62f51959c7cc6dd5a51708646ef483065d`[^1] |
| Wire version 5+ (`RelativeChunkOffsets`, UE 4.20+) | Block offsets became **entry-record-relative** (start is from the entry's record start, not the file start). Paksmith's `stream_zlib_to` normalizes to absolute by adding the entry record's offset. | Same[^1] |
| Wire version 8+ | Per-entry `compression` field became a 1-based index into the footer's compression-method table (instead of a raw method ID): `u8` in V8A, `u32` from V8B, 6 bits in a v10+ encoded entry. Block framing itself unchanged. | Same[^1] |
| Wire version 10+ (`PathHashIndex`) | Encoded entry format: block boundaries move from explicit `(start: u64, end: u64)` pairs to per-block `u32` compressed sizes; synthesized into block ranges during parsing. See Variants. | `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/PakFileReader.cs@ecc4878950336126f125af0747190edf474b2a21`[^2] |

## Wire layout

The compression-blocks array appears in two distinct wire shapes, one
for inline records and one for v10+ encoded entries. Both shapes produce in-memory
`CompressionBlock { start: u64, end: u64 }` values after parsing.

### Inline entries (v3-v9, v10+ non-encoded): per-block `(start: u64, end: u64)` pairs

The `FPakEntry` records of a v3-v9 flat index, and the non-encoded
records of a v10+ main index, store blocks as explicit 16-byte pairs:

| field | size | type | semantics |
|-------|------|------|-----------|
| `compression_blocks_count` | 4 | `u32` LE | Number of blocks. Present only when `compression_method != None`. |
| `compression_blocks` | `count × 16` | `CompressionBlock[]` | Per-block `(start: u64 LE, end: u64 LE)` pairs. |
| `flags` | 1 | `u8` | Per-entry bitfield. When bit 0 is set, the compressed bytes within each block must be decrypted (AES-256 ECB) before decompression. |
| `compression_block_size` | 4 | `u32` LE | Uncompressed bytes per block (typically `64 * 1024 = 65,536`). Last block may be smaller. Always present in v3+, value `0` for uncompressed entries. |

Each `CompressionBlock` record on disk is two LE `u64`s: 16 bytes total.

### Encoded entries (v10+): per-block `u32` compressed sizes

V10+ archives store entries in a bit-packed encoded form in the
main index's encoded-entries blob. Block boundaries are not
stored as `(start, end)` pairs; instead, the reader reconstructs them:

| field | size | type | semantics |
|-------|------|------|-----------|
| per-block compressed size | 4 | `u32` LE | One per block (when `block_count > 1` or `is_encrypted`). |

The parser walks these sizes, accumulating a cursor from
`in_data_record_size` (the size of the in-data `FPakEntry` record that
precedes each entry's payload). For unencrypted entries, `cursor`
advances by `block_compressed_size`. For encrypted entries, it
advances by `(block_compressed_size + 15) & !15` — i.e., rounded up
to the next AES-block boundary (16 bytes), because each encrypted
block is padded to an AES-aligned length on disk. The unaligned
`block_compressed_size` still forms the logical `end - start` for the
`CompressionBlock` struct; only the cursor advance is aligned.

**Single-block non-encrypted shortcut**: when `block_count == 1 && !is_encrypted`,
no per-block size is written in the encoded stream. The parser derives
the single block as `[in_data_record_size, in_data_record_size + compressed_size)`.

### Per-block `(start, end)` semantics

After parsing, every `CompressionBlock` carries two `u64` offsets:

- `start` is the byte offset of the first compressed byte of the block.
- `end` is the byte offset one past the last compressed byte of the block.
- `len = end - start` bytes of compressed data to read.
- Paksmith rejects `start > end` as `IndexParseFault::CompressionBlockInvalid { start, end }`.
- An empty block (`start == end`) satisfies `start <= end` but holds
  no codec stream (see [Empty blocks](#empty-blocks)).

The **relativity** of `start` and `end` depends on the pak version:

- **V3 / V4** (`CompressionEncryption` / `IndexEncryption`): offsets are
  **file-relative**. A Paksmith read refuses a zlib or gzip entry from
  these versions rather than attempting normalization (see
  [Paksmith implementation](#paksmith-implementation)).
- **V5+** (`RelativeChunkOffsets` onward): offsets are
  **entry-record-relative**. `start = 0x40` means "byte 0x40 after the
  entry's in-data record start" — i.e., the block sits inside the entry
  payload at file position `entry.offset + 0x40`. The reader normalizes
  by adding the entry record's offset, NOT the payload base offset (the
  wire encoding stores positions relative to the record start, and
  `validate_block_bounds` in `mod.rs` enforces
  `abs_start >= payload_start` to catch any block that points inside
  the header region).
- **V10+** (encoded entries): offsets are synthesized entry-relative
  (starting from `in_data_record_size`), equivalent to the v5+ shape.

### Decompression loop

Pseudocode (paksmith's `stream_zlib_to` family in `mod.rs`):

> **Note (encrypted entries, #634):** for an encrypted+compressed
> entry the payload is AES-256-ECB-decrypted up front (one contiguous
> 16-aligned region → `Zeroizing` buffer → truncate to
> `compressed_size`), and this loop then runs UNCHANGED over the
> decrypted-compressed bytes via a rebasing reader that maps the block
> table's absolute file offsets into the buffer. So the loop sees
> plaintext-compressed bytes whether or not the entry was encrypted.
> `verify_entry` hashes the on-disk ciphertext directly (keyless) and
> never enters this loop.

```
bytes_written = 0
for each block (start, end) in compression_blocks:
    abs_start = entry.offset + start  # start is entry-record-relative
    seek_to(abs_start)
    block_len = end - start
    try_reserve_exact(block_len) → compressed  # fallible; OOM → typed error
    read block_len compressed bytes into compressed
    remaining = uncompressed_size.saturating_sub(bytes_written)  # recomputed per-iter
    budget = remaining + 1  # +1 to detect over-expansion at the bomb check
    decompress with method's decoder, take(budget):
        per-chunk read + try_reserve into block_out
    new_total = bytes_written.saturating_add(block_out.len())
    if new_total > uncompressed_size:
        return DecompressionFault::DecompressionBomb { block_index, actual: new_total, claimed_uncompressed: uncompressed_size }
    if not is_final_block and block_out.len() != compression_block_size:
        return DecompressionFault::NonFinalBlockSizeMismatch { block_index, expected: compression_block_size, actual: block_out.len() }
    writer.write_all(&block_out)
    bytes_written = new_total
if bytes_written != uncompressed_size:
    return DecompressionFault::SizeUnderrun { actual: bytes_written, expected: uncompressed_size }
```

The `take(budget)` and per-block `try_reserve` are paksmith's
decompression-bomb defense: a malicious entry that claims a 1 KiB
uncompressed size but contains a 1 GiB-expanding block is rejected
when the budget is exhausted, with no allocation past the budget
itself.

### Worked example: compression-blocks array

*(none yet — pending fixture-stability follow-up; per-block offsets are
layout-dependent and vary by fixture. Tracked in
[#347](https://github.com/r6e/paksmith/issues/347).)*

## Variants

### V3-V4 file-relative offsets (unsupported)

V3 and V4 archives published block offsets relative to the file start.
A Paksmith read refuses a zlib or gzip entry from these versions rather
than attempting normalization (see
[Paksmith implementation](#paksmith-implementation)). Pre-v5
compressed archives are rare in practice (UE 4.3 through UE 4.19 era),
and supporting the normalization adds surface area for off-by-one
bugs. The rejection is
intentional and documented in the module-level `//! It does NOT yet
handle:` list.

### V10+ encoded entries

V10+ encoded entries use per-block `u32` sizes instead of `(start, end)` pairs — see
Wire layout §*Encoded entries (v10+)* and
[`../container/pak.md`](../container/pak.md) for full detail.

### Empty blocks

`start == end` is a zero-byte compressed block, which holds no codec
stream: a zlib stream is at least 8 bytes (a 2-byte header, a 2-byte
empty final block and a 4-byte Adler-32), an LZ4 block opens with a
token byte, a [zstd](zstd.md) block is whole frames, the smallest an 8-byte
skippable frame or a 9-byte frame (a 4-byte magic, a 2-byte frame header
and one 3-byte block header, RFC 8878), and a [gzip](gzip.md) member is at least 20
bytes (a 10-byte header, a 2-byte empty final block and an 8-byte CRC-32
and length trailer, RFC 1952).

## Caps & limits

### Format-defined limits (wire-imposed)

- **`compression_blocks_count`** (inline form): `u32` LE; present only when `compression_method != None`.
- **`CompressionBlock`** (inline form): 16 bytes — `start: u64 LE + end: u64 LE`. Both offsets must satisfy `start <= end`.
- **`compression_block_size`**: `u32` LE; typically `0x10000` (64 KiB). Always present in v3+; `0` for uncompressed entries.
- **`flags`** (inline form): `u8` bitfield; bit 0 = AES-encrypted. See [`container/pak.md`](../container/pak.md) for the full bit layout.
- **V10+ encoded form**: per-block compressed size is `u32` LE (when `block_count > 1` or `is_encrypted`); single-block-non-encrypted shortcut omits the size entirely and derives it from the entry's `compressed_size`.
- **AES-block alignment** (encrypted entries on the v10+ encoded path): cursor advances `(block_compressed_size + 15) & !15`.

### Implementation hardening (recommended for any parser)

On an encrypted index, a cap below that trips while paksmith parses the
index surfaces as `PaksmithError::Decryption`, not as the fault its
bullet names; see [`../container/pak.md`](../container/pak.md)
§*Implementation hardening*.

- **`MAX_UNCOMPRESSED_ENTRY_BYTES = 8 GiB`**
  (`crates/paksmith-core/src/container/pak/mod.rs`). Cap on the
  total `uncompressed_size` of any single entry, also applied to
  `compressed_size` on compressed v10+ encoded entries and before an
  encrypted compressed payload is decrypted. The block-loop's
  `remaining` counter is bounded by this from the start. Surfaces as
  `IndexParseFault::BoundsExceeded { field: WireField::UncompressedSize | WireField::CompressedSize, … }`;
  [`../container/pak.md`](../container/pak.md) §*Implementation
  hardening* says which check reports which.
- **`MAX_BLOCKS_PER_ENTRY = 16_777_216`**
  (`crates/paksmith-core/src/container/pak/index/entry_header.rs`),
  read by tests through the `__test_utils` accessor
  `max_blocks_per_entry()`. Cap on the number of compression blocks per
  inline entry (~16M blocks of 64 KiB = 1 TiB entry). Surfaces as
  `IndexParseFault::BoundsExceeded { field: WireField::BlockCount, value, limit, unit: BoundsUnit::Items, path }`.
  V10+ encoded entries mask block count to 16 bits (max 65 535) so
  this cap is unreachable on the encoded path; there, the total the
  index walk decodes is bounded instead
  ([`../container/pak.md`](../container/pak.md) §*Implementation
  hardening*).
- **Per-block decompression budget** = `remaining + 1`. A block that
  decompresses to more than `remaining` bytes is the canonical
  "decompression bomb" signal. Surfaces as
  `DecompressionFault::DecompressionBomb { block_index, actual, claimed_uncompressed }`.
- **Per-block compressed reservation** via `try_reserve_exact`. A
  too-large `block_len` (claimed > available memory) surfaces as
  `DecompressionFault::CompressedBlockReserveFailed { block_index, requested, source }`
  rather than aborting the process.
- **`start > end` rejected.**
  `IndexParseFault::CompressionBlockInvalid { start, end }`.

See `docs/security/allocation-caps.md` for the broader policy.

## Verification

- **Fixtures:**
  - `tests/fixtures/real_v11_compressed.pak` — V11 archive with a
    zlib-compressed entry; cleanest single-entry block-framing
    anchor.
  - `tests/fixtures/real_v10_compressed.pak` — V10 counterpart.
  - `tests/fixtures/real_v8a_compressed.pak` / `real_v8b_compressed.pak`
    — V8 family with the u8 vs u32 compression-field width split.
  - `tests/fixtures/real_v8b_encrypted_compressed.pak` /
    `real_v11_encrypted_compressed.pak` — UnrealPak-written encrypted
    zlib entries, key in `tests/fixtures/PROVENANCE-encrypted.md`. Each
    entry holds one block, and its AES padding repeats the block's
    first bytes, not zeros.
- **Hex anchor commands:** (none yet — see [#347](https://github.com/r6e/paksmith/issues/347)).
- **Cross-validation oracle:** repak[^1] (paksmith's primary pak
  oracle) and CUE4Parse[^2]. Every compressed fixture round-trips
  through repak at fixture-gen time.
- **Known divergences:** none on the block-framing wire shape itself.
  The v3-v4 file-relative path is intentionally unsupported in
  paksmith; repak handles it. Both agree on v5+ entry-relative
  semantics and v10+ encoded-entry block reconstruction.

## Paksmith implementation

**Parser modules:**
- `crates/paksmith-core/src/container/pak/index/compression.rs` —
  `CompressionMethod`, `CompressionBlock`.
- `crates/paksmith-core/src/container/pak/index/entry_header.rs` —
  `PakEntryHeader::{Inline, Encoded}` with the per-block array;
  `encoded_entry_in_data_record_size` for the cursor base offset.
- `crates/paksmith-core/src/container/pak/mod.rs` — `stream_zlib_to`
  block loop (the canonical reference implementation); `stream_block_codec_to`
  shares the same outer loop shape for raw LZ4 blocks, zstd frames and
  gzip members but NOT the `DecompressionBomb` fault — it decodes LZ4
  and zstd into a buffer reserved at the block's capped expected output
  and gzip into one that grows as it decodes, and output past the
  block's budget surfaces as `Lz4DecodeError` or `BlockDecodeFailed`
  (see [`lz4.md`](lz4.md), [`zstd.md`](zstd.md) and [`gzip.md`](gzip.md)).

**Status:** `complete` for v5-v11. `require_relative_chunk_offsets`
refuses a V3-V4 zlib or gzip entry with `UnsupportedVersion`; a read
runs it in `PakReader::check_read`, and `stream_zlib_to` and
`stream_block_codec_to` keep it as a safety net.

**Public surface:**
- `pub struct CompressionBlock` — `start()`, `end()`, `len()`, `is_empty()`.
- `pub enum CompressionMethod` — `None`, `Zlib`, `Gzip`, `Oodle`,
  `Zstd`, `Lz4`, `Unknown(NonZeroU32)`, `UnknownByName(String)`
  (`#[non_exhaustive]`).
- `pub fn CompressionBlock::new(start, end) -> Result<Self>` —
  validates `start <= end`.

**Error variants** (selected):
- `IndexParseFault::CompressionBlockInvalid { start, end }`.
- `IndexParseFault::BoundsExceeded { field: WireField::BlockCount, value, limit, unit: BoundsUnit::Items, path }`.
- `IndexParseFault::BoundsExceeded { field: WireField::UncompressedSize, value, limit, unit: BoundsUnit::Bytes, path }`.
- `DecompressionFault::CompressedBlockReserveFailed { block_index, requested, source }`.
- `DecompressionFault::DecompressionBomb { block_index, actual, claimed_uncompressed }`.
- `DecompressionFault::ZlibStreamError { block_index, kind, message }`
  (zlib path), `DecompressionFault::Lz4DecodeError { block_index,
  message }` (LZ4 path) and `DecompressionFault::BlockDecodeFailed {
  codec, block_index, message }` (Zstd and Gzip paths); other methods get
  analogous variants when implemented. An empty block fails with one of
  these when it is decoded.

**Cap constants:** see *Caps & limits* above.

**Phase plan:** `docs/plans/phase-1-foundation.md`.

## References

[^1]: `trumank/repak/repak/src/entry.rs@355b5f62f51959c7cc6dd5a51708646ef483065d` — paksmith's primary pak oracle. Documents the v5+ entry-relative-offsets convention and the per-block `(start, end)` u64 pair.
[^2]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/PakFileReader.cs@ecc4878950336126f125af0747190edf474b2a21` — secondary oracle. Block-decompression loop shape and v10+ encoded-entry reconstruction are consistent.
