# LZ4 decompression

> Per-block codec for LZ4-compressed pak entries: each compression
> block is one raw **LZ4 Block Format** stream (no frame magic, no
> stored size). The *name* "LZ4" is resolvable only in v8+ archives,
> via the footer's FName compression-slot table. Pre-v8, LZ4 can
> ride the game-defined `COMPRESS_Custom` numeric ID (0x04) in some
> titles (CUE4Parse maps it per-game, e.g. Sea of Thieves); paksmith
> resolves numeric 4 as Oodle and rejects it fail-closed as
> unsupported.

## Overview

The block *framing* (how an entry's payload is split into
`FPakCompressedBlock` regions) is method-agnostic and documented in
[`pak-block-framing.md`](pak-block-framing.md); this doc covers what
lives inside each block when the entry's compression method resolves
to `LZ4`.

Each compression block of an LZ4 pak entry is one independent **raw
LZ4 block** (the `LZ4 Block Format`): no LZ4-frame magic, no frame
descriptor, no content/block checksum, and no stored decompressed
size. The reader must know each block's decompressed size out of
band — for pak entries it is derived from the entry header: every
block inflates to exactly `compression_block_size` bytes except the
last, which takes the remainder of `uncompressed_size`.

Writers observed in the ecosystem produce exactly this form: repak
compresses each block with `lz4_flex::block::compress` (raw block,
no size prefix), and the CUE4Parse reference decodes with the K4os
`LZ4Codec.Decode(source, destination)` raw-block API into a
caller-sized buffer.[^1]

## Versions

| UE version range | Wire-format change | Source |
|------------------|--------------------|--------|
| Wire version 8+ | LZ4 resolvable. The compression method became a 1-based index into the footer's FName compression-slot table in v8; `"LZ4"` is matched by name (`CompressionMethod::from_name`). The v3-v7 numeric method IDs paksmith recognizes are `Zlib=1`, `Gzip=2`, `Oodle=4` (`CompressionMethod::from_u32`) — none is LZ4 — so paksmith resolves LZ4 only through the v8+ FName slot table. | `trumank/repak/repak/src/entry.rs@e215472c51db69328b1ce77be2db24d24c1d646b`[^1] |

The raw block codec itself is version-independent: only the *method
resolution* is version-gated, not the block format.

## Wire layout

A raw LZ4 block is a sequence of variable-length records:

```
sequence := token(1) [lit-len-ext...] literals [match-offset(2 LE) [match-len-ext...]]
```

- **token** — high nibble: literal count (15 = extended by
  additional bytes, each 255 continuing); low nibble: match length
  minus 4 (15 = extended likewise).
- **literals** — copied verbatim to the output.
- **match offset** — u16 little-endian back-reference into the
  already-produced output window (offset 0 is invalid).
- The final sequence ends after its literals (no match part); see
  [End-of-block conditions](#end-of-block-conditions).

There is **no length header and no checksum** in the block; a
corrupted literal byte decodes "successfully" into wrong output.
Integrity for pak entries therefore rests entirely on the entry's
SHA1 (computed over the on-disk *compressed* block bytes — see
`verify_entry`).

### End-of-block conditions

The block format fixes how a block ends:[^3]

1. The last sequence holds only literals, and the block ends right
   after them, with no match offset. The low nibble of its token is
   unused; decoders ignore it.
2. The last 5 bytes of output are literals, so the last sequence holds
   at least 5 literals. A block that decodes to fewer than 5 bytes is
   one literals-only sequence, and an empty block can be written as
   the single byte `0x00`.
3. The last match starts at least 12 bytes before the end of the
   block. That match belongs to the penultimate sequence, so its
   length plus the last sequence's literal count is at least 12.

A decoder may reject a block that breaks these conditions. lz4_flex
0.12.2, the version paksmith's `Cargo.lock` resolves for repak, meets
them: it searches for no match past 12 bytes before the end of its
input and ends every match at least 6 bytes before it.[^4]

### Per-block decompressed size derivation

```
remaining(i) = uncompressed_size - sum(produced(0..i))
budget(i)    = min(remaining(i), compression_block_size)   # non-final
budget(last) = remaining(last)                             # final block
```

Non-final blocks MUST produce exactly `compression_block_size`
(checked after decode), so their budget — and output allocation —
is bounded by it. The FINAL block takes whatever remains, mirroring
the zlib path's `take(remaining + 1)` bound, and the cumulative
total must equal `uncompressed_size` exactly. A block inflating
past its budget is malformed (and, defensively, a
decompression-bomb attempt).

The cited references normalize **single-block** entries with
different scope: repak substitutes the entry's `uncompressed` size
whenever there is exactly one block (`entry.rs`, `ranges.len() == 1`
branch, all versions), while CUE4Parse does so ONLY in its
encoded-entry (v10+) constructor (`compressionBlocksCount == 1 →
UncompressedSize`) — its legacy reader, which reads the records of
an unfrozen v3-v9 index and the non-encoded records of a v10+ one,
takes the stored `compression_block_size` raw (as does its reader for
a frozen v9 index) and rejects the inconsistent shape.[^2]
Paksmith's final-block budget is observably equivalent to the
normalization where it applies: a single block is also the final
block, so its budget is the full `uncompressed_size` regardless of
the stored `compression_block_size` — a single-block entry declaring
a `compression_block_size` *smaller* than its `uncompressed_size`
(a shape no writer in paksmith's fixture corpus produces) decodes
here exactly as repak decodes it, on the paths where it reaches the
decoder at all (an inline record, in an unfrozen v3-v9 index or
among a v10+ index's non-encoded records — an encoded record is
rejected upstream at parse; see the next paragraph).

The inconsistent claim `uncompressed_size > block_count ×
compression_block_size` splits by record form: an **encoded** record
(v10+) is rejected at parse time
(`IndexParseFault::BoundsExceeded`, fail-closed, both codecs),
while an **inline** record (every record of an unfrozen v3-v9 index,
and every v10+ non-encoded one; paksmith refuses a frozen v9 index,
#637) gets no parse-time bound — the shape reaches the decoder, where
BOTH sub-shapes decode.
Single-block entries decode via the final-block budget (see above,
matching repak; CUE4Parse's legacy reader rejects this shape — the
references disagree with each other here, and paksmith sides with
repak and its own zlib path). Multi-block entries whose FINAL block
carries the excess also decode — a divergence in the LENIENT
direction against BOTH references: repak bounds the final chunk by
`compression_block_size` and CUE4Parse's legacy reader fails the
shape too, while paksmith's final-block budget is `remaining`,
consistent with its own zlib path (`take(remaining + 1)`), which
accepts the identical framing. Adversarial-only (no real writer
emits it); pinned by
`read_lz4_entry_multi_block_final_overflow_decodes`. A multi-block
entry that misdeclares a NON-final block still dies fail-closed in
both directions — under-production at the post-decode exact-size
check (`NonFinalBlockSizeMismatch`), over-production earlier,
inside the decoder (`OutputTooSmall` against the
`min(remaining, block_size)` buffer → `Lz4DecodeError`; pinned by
`read_lz4_entry_over_producing_non_final_block_rejected`). Bytes
after a block's final literals, inside its recorded compressed
extent, are a further strict-direction difference from zlib, whose
decoder stops at its stream's end and leaves them unread. A raw LZ4
block has no end marker: lz4_flex reads such bytes as the final
sequence's match offset and length, and then as further sequences.
paksmith's output buffer is never larger than the block's expected
output, and against it that decode fails: the input runs out, the
offset is zero, or a match runs past the buffer. With a larger buffer
lz4_flex can instead decode the bytes into extra output. Pinned by
`read_lz4_entry_trailing_bytes_after_block_rejected`. Whether real
UE 4.26+ encoded-entry archives emit a truncated single-block
`compression_block_size` (and would thus need the references'
normalization on the encoded-parse path) is unconfirmed and tracked
in issue #685.

## Variants

- **Raw block vs LZ4 frame**: pak entries use raw blocks only. The
  frame format (magic `0x184D2204`, descriptors, checksums) does not
  appear inside pak compression blocks.
- **Size-prepended blocks**: some Rust APIs
  (`compress_prepend_size`) prefix the decompressed size; pak blocks
  carry no such prefix — the size is derived as above.
- **High-compression encoders** (LZ4-HC) emit the same block format;
  decoding is identical.

## Caps & limits

### Format-defined limits (wire-imposed)

- Match offsets are 16-bit: back-references reach at most 65535
  bytes — an inherent bound on window state, not on output size.
- A raw block has no self-declared output size; the *pak layer*
  bounds it via `compression_block_size` and `uncompressed_size`.
- A raw LZ4 block of N compressed bytes decodes to at most `N × 255`
  bytes (literals copy 1:1; each match-length extension byte
  contributes ≤ 255 output bytes). This is the maximum expansion
  ratio a parser can rely on to bound a per-block allocation without
  trusting the (attacker-controlled) `compression_block_size`.

### Implementation hardening (recommended for any parser)

- Bound every block's output buffer to the derived expected size
  BEFORE decoding; treat over-expansion as a hard error (paksmith:
  the pre-sized buffer makes `decompress_into` fail on
  over-expansion — the buffer IS the bomb cap).
- Additionally cap that pre-sized buffer by `compressed_len × 255`
  (the max block expansion above), so a crafted
  `compression_block_size` cannot force a huge *eager* allocation
  before the decode even runs (paksmith: `block_output_cap`,
  #636). A valid block's real output never exceeds this bound, so the
  cap never rejects well-formed data.
- Enforce the non-final-block == `compression_block_size` invariant
  and the cumulative == `uncompressed_size` invariant (truncation /
  padding detection).
- Validate block byte-ranges against the file and entry bounds
  before reading (shared, method-agnostic:
  `validate_block_bounds`, see
  [`pak-block-framing.md`](pak-block-framing.md)).
- `uncompressed_size` is capped at open time
  (`MAX_UNCOMPRESSED_ENTRY_BYTES`, 8 GiB) like every entry,
  compressed or not.

## Verification

Cross-validated end-to-end against repak-written fixtures
(`tests/fixtures/real_v8b_lz4.pak`, `real_v11_lz4.pak` — generated
by `paksmith-fixture-gen`, which drives repak's writer): paksmith
decompresses repak's raw LZ4 blocks back to the byte-exact source
payload at both v8b — the earliest 5-slot/u32-index FName-table
layout; v8a's 4-slot/u8-index variant is exercised by the zlib
corpus, and slot resolution is method-agnostic — and the current
version (v11). Decode semantics additionally verified against
the CUE4Parse reference (`Compression.cs` routes `LZ4` to the K4os
raw-block `LZ4Codec.Decode`) — both anchors agree the block is raw
and the output size is caller-derived.[^1]

Integrity-path coverage: repak writes a **real** entry SHA1, but
`verify_entry` reads it from the entry's *index* record, and only an
inline index record (a record of an unfrozen v3-v9 index, as in v8b,
or a v10+ non-encoded one) has the field, so `verify_entry` on
`real_v8b_lz4.pak` reaches the hash arm and returns `Verified` — an
end-to-end check that paksmith's entry hashing matches repak's over
real blocks. An **encoded** index record (v10+) has no per-entry hash
field, though the entry's in-data copy carries one, and
`real_v11_lz4.pak`'s one entry is encoded, so `verify_entry` on it
returns `SkippedNoHash` (structural, not a zeroed slot). Negative
behavior (short non-final block, short final block, over-expanding
block, structural corruption, OOM at the output reservation) is
pinned by synthetic v8b paks built with
`testing::wire::build_v8b_lz4_pak`, which writes a legacy index with
a real hash so the hash arm and the decode-failure faults are
observable — and lets tests craft the inconsistent claims a real
writer never produces.

## Paksmith implementation

**Status:** `complete`. Three documented derivation divergences vs
at least one cited reference remain, all on adversarial-only shapes
(see "Per-block decompressed size derivation"; note the references
also disagree with EACH OTHER on the inline-record single-block case):
(1) a single-block **encoded** record (v10+) whose stored
`compression_block_size` is smaller than its
`uncompressed_size` is rejected fail-closed at index parse
(`IndexParseFault::BoundsExceeded`) rather than decoded via the
single-block normalization both references apply there — issue
#685. (2) The same single-block shape in an inline record (unfrozen
v3-v9, or v10+ non-encoded) decodes (matching repak) where
CUE4Parse's legacy reader rejects it. (3) An inline multi-block
record whose FINAL block carries the excess decodes
(lenient, consistent with paksmith's own zlib path) where both
references reject it. Separately, paksmith does not enforce
end-of-block conditions 2 and 3 (see
[End-of-block handling](#end-of-block-handling)).

`stream_block_codec_to` in `crates/paksmith-core/src/container/pak/mod.rs`,
through `decode_block` in `crates/paksmith-core/src/codec/mod.rs`
(issue #636), mirroring `stream_zlib_to`'s discipline:

- Same shared `validate_block_bounds` walk and the same hoisted
  two-buffer scheme (one compressed-input + one decompressed-output
  buffer reused across blocks). Like `stream_zlib_to`, it takes the
  version and keeps `require_relative_chunk_offsets` as a safety net
  behind `PakReader::check_read`; `LZ4` is reachable only through the
  v8+ FName slot table, but Gzip shares the function and is reachable
  through the v3-v7 ID 2.
- Decodes with `lz4_flex::block::decompress_into` into a buffer
  pre-sized to the block's decode budget (`block_codec_budget`:
  `min(remaining, compression_block_size)` for non-final blocks, the
  remaining output for the final block), capped by
  `block_output_cap` (`compressed_len × 255`) so a crafted
  `compression_block_size` or `uncompressed_size` cannot force a huge
  eager allocation (#636). Over-expansion errors inside the decoder
  (`DecompressionFault::Lz4DecodeError`) instead of allocating, so no
  `take(+1)`-style trick is needed.
- Faults: corrupt blocks → `Lz4DecodeError`; short non-final blocks
  → `NonFinalBlockSizeMismatch`; cumulative shortfall →
  `SizeUnderrun`; fallible reservations →
  `CompressedBlockReserveFailed` (input, shared seam with zlib) and
  `Lz4OutputReserveFailed` (output, seam `PakSeam::Lz4OutputReserve`).
  Operator note: the bomb-class attack (a block inflating past its
  budget) surfaces as `Lz4DecodeError` on this path — the pre-sized
  buffer IS the cap — where the zlib path names the same attack
  `DecompressionBomb`; grep for both when hunting that pattern.
- `verify_entry` routes LZ4 through the same block-walk hash arm as
  zlib (the entry SHA1 covers on-disk compressed bytes; no
  decompression happens on the verify path). Because raw LZ4 blocks
  carry no checksum, this SHA1 is the ONLY content-integrity layer
  for LZ4 entries — a tampered literal byte that decodes cleanly is
  caught by `verify_entry`, not by `read_entry`.
- Encrypted LZ4 entries are decrypted, then decoded through the same
  streamer; see `crypto/aes-pak.md`.

### End-of-block handling

lz4_flex's decoder enforces end-of-block condition 1 only. It
finishes after a sequence's literals once its input is used up, so a
block that ends on a match fails, and it never decodes a match length
from the final token, whose low nibble therefore never changes the
result. Conditions 2 and 3 appear only in its encoder.[^4] paksmith
adds no check of its own, so it accepts a block that breaks
condition 2 or 3 when the block decodes to its expected size. Pinned
by `lz4_blocks_breaking_end_conditions_2_and_3_decode`.

CUE4Parse's pak and bulk-data readers decode through
K4os.Compression.LZ4 1.3.8 into a buffer of exactly the declared
output size. Against such a buffer, K4os and liblz4's
`LZ4_decompress_safe` behave as follows:[^5]

- **Condition 1, and bytes after the final literals**: both reject,
  as paksmith does.
- **Condition 3**: both reject.
- **Condition 2**: both reject a violation on their generic match
  path, and accept one when the sequence before the last takes their
  two-stage shortcut, which copies the match without an end check.
  The shortcut applies when the literal and match nibbles are under
  15, the offset is at least 8, and enough input and output remain.
- **One-byte blocks `0x00`-`0x0F`** decode to nothing. paksmith
  accepts them where no output is expected. Given a zero-byte buffer,
  liblz4 accepts only `0x00`, and CUE4Parse fails every decode that
  produces nothing, `0x00` included.
- **Offset 0**: paksmith rejects it (`0 is not a valid match offset`).
  liblz4 fills the match with zero bytes, and K4os has no offset-0
  check.

## References

[^1]: Decode-side oracle: `FabianFG/CUE4Parse/CUE4Parse/Compression/Compression.cs@c7e78422ec4858036c9bba5d9d3c55eb197f93c9` (routes `CompressionMethod.LZ4` to the K4os raw-block `LZ4Codec.Decode`). Write-side oracle: `trumank/repak/repak/src/data.rs@e215472c51db69328b1ce77be2db24d24c1d646b` (`lz4_flex::block::compress`) and `trumank/repak/repak/src/entry.rs@e215472c51db69328b1ce77be2db24d24c1d646b` (`lz4_flex::block::decompress_into` with `chunks_mut(chunk_size)`, where `chunk_size` is the entry's `uncompressed` size for single-block entries and `compression_block_size` otherwise — see "Per-block decompressed size derivation" for how that maps onto the formula this doc specifies). Block-format specification: see [^3].
[^2]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/PakFileReader.cs@c7e78422ec4858036c9bba5d9d3c55eb197f93c9` — `Mount` (L251-L269) sends a v10+ index to `ReadIndexUpdated` (game-specific readers aside), a frozen one to `ReadFrozenIndex` and any other to `ReadIndexLegacy`. L326 (`ReadIndexLegacy`) and L398 (a v10+ index's non-encoded records) build entries with the `FPakEntry(PakFileReader, string, FArchive)` constructor, and L570 (`ReadFrozenIndex`) with `FPakEntry(PakFileReader, FMemoryImageArchive)`. At the same revision, `CUE4Parse/UE4/Pak/Objects/FPakEntry.cs` L39 and L272 declare those two constructors, which read `CompressionBlockSize` as stored (L119 and L280), and L228-L230 set an encoded single-block entry's `CompressionBlockSize` to its `UncompressedSize`.
[^3]: LZ4 Block Format, `lz4/lz4/doc/lz4_Block_format.md@ebb370ca83af193212df4dcbadcc5d87bc0de2f0` (v1.10.0): L110-L129 (end-of-block conditions), L131-L132 ("a conformant decoder is allowed to reject the block as incorrect") and L216-L223 (offset 0 is invalid). The unused low nibble of the final token is stated in the same file at `aa4647fad575d01a874aaaadcdbe8e6a40e072f5` (v1.11.1), L119-L120.
[^4]: `pseitz/lz4_flex@1bffdcbbf906a234b913937cb2f57c0245915038` (lz4_flex 0.14.0), `src/block/decompress_safe.rs`: L124-L126 (token read), L206-L210 (the one successful exit, reached before the offset is read or a match length is decoded) and L63-L64 (offset 0). `src/block/mod.rs` L47-L56 defines `MFLIMIT`, `LAST_LITERALS` and `END_OFFSET`, which `src/block/decompress_safe.rs` never reads. `pseitz/lz4_flex@ac05d183abd7524e98bffdea2e43825640e069e0` (lz4_flex 0.12.2, which paksmith's `Cargo.lock` resolves for repak `e215472c51db69328b1ce77be2db24d24c1d646b`): `src/block/compress.rs` L349 and L380-L384 (no match search past `len - MFLIMIT`), and L107-L109 and L156-L157 (matches stop `END_OFFSET` = 6 bytes before the end).
[^5]: K4os: `MiloszKrajewski/K4os.Compression.LZ4@f5a25b7d72e2e41550fe20662597169ff11c3b60` (tag 1.3.8), `src/K4os.Compression.LZ4/Engine/x64/LL64.dec.cs` L191-L219 (two-stage shortcut), L246-L249 and L291 (final-run gate and exact-input check), L427-L433 (last-5-bytes check, generic match path only) and L338-L339 (its only offset check: a match that starts before the buffer). CUE4Parse: `FabianFG/CUE4Parse/CUE4Parse/Compression/Compression.cs@c7e78422ec4858036c9bba5d9d3c55eb197f93c9` L26-L27, L70, L80-L81 and L109-L111; `CUE4Parse/UE4/Pak/PakFileReader.cs` at the same commit, L153-L154 (each block's buffer is `Math.Min(compressionBlockSize, UncompressedSize - blockIndex * compressionBlockSize)` bytes); `CUE4Parse/UE4/Readers/FArchive.cs` L681 (each bulk chunk is decoded into its own `UncompressedSize` bytes); `Directory.Packages.props` pins `K4os.Compression.LZ4.Streams` 1.3.8 (L13), whose 1.3.8 package depends on `K4os.Compression.LZ4` 1.3.8. liblz4: `lz4/lz4/lib/lz4.c@ebb370ca83af193212df4dcbadcc5d87bc0de2f0` L2051-L2052 and L2230-L2256 (shortcut), L2064-L2068 (zero-byte buffer), L2279 and L2312 (final-run gate and exact-input check), L2406-L2414 (offset 0 filled with zero bytes) and L2421-L2423 (last-5-bytes check). K4os was read and modeled, not run. liblz4 1.10.0 was read; liblz4 1.11.1 (`aa4647fad575d01a874aaaadcdbe8e6a40e072f5`) was probed through its C API and agrees on these shapes.
