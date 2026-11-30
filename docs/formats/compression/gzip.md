# Gzip decompression

> Per-block codec for Gzip-compressed pak entries: each compression
> block holds one **gzip member** (RFC 1952): a 10-byte header, the
> optional fields its flags name, a DEFLATE body (RFC 1951), and a
> CRC-32 and size trailer. The method is the numeric ID `2` in v3-v7
> archives and the footer's FName compression-slot name `Gzip` from v8.

## Overview

The block *framing* (how an entry's payload is split into
`FPakCompressedBlock` regions) is method-agnostic and documented in
[`pak-block-framing.md`](pak-block-framing.md); this doc covers what
lives inside each block when the entry's compression method resolves
to `Gzip`.

A gzip file is a series of members, one after another with nothing
before, between or after them (RFC 1952 §2.2).[^1] A pak Gzip block is
written as one member; readers differ on bytes after it (see
[Members per block](#members-per-block)). A member gives its decoded
size only in its trailer, after the body, so the reader takes each
block's expected output from the entry header, as for
[LZ4](lz4.md) and [Zstd](zstd.md): every block but the last decodes to
exactly `compression_block_size` bytes, and the last to the rest of
`uncompressed_size`.

repak, the writer behind paksmith's Gzip fixtures, cuts an entry into
blocks of `0x3e << 11` (126976) bytes and compresses each with
flate2's `GzEncoder` at `Compression::fast()`, so each block is one
member.[^3] flate2 writes `FLG` 0, `MTIME` 0, `XFL` 4 at that level,
and `OS` 255.[^4] No UE-written Gzip pak is in paksmith's corpus, and
this doc does not describe UE's writer.

On the read side, CUE4Parse decodes each block into a destination of
`min(compression_block_size, rest of uncompressed_size)` bytes and
fails the block unless the output fills it.[^5]

## Versions

| UE version range | Wire-format change | Source |
|------------------|--------------------|--------|
| Wire version 3-7 | Gzip is method ID `2` in the entry record's compression field. repak maps a nonzero ID `N` to `[Zlib, Gzip, Oodle][N - 1]`, CUE4Parse's `CompressionMethod` has `Gzip = 2`, and paksmith's `CompressionMethod::from_u32` maps `2` to `Gzip`. | `trumank/repak/repak/src/footer.rs@e215472c51db69328b1ce77be2db24d24c1d646b`[^3], `FabianFG/CUE4Parse/CUE4Parse/Compression/CompressionMethod.cs@c7e78422ec4858036c9bba5d9d3c55eb197f93c9`[^5] |
| Wire version 8+ | The method is a 1-based index into the footer's FName compression-slot table (32-byte name slots); repak writes the name `Gzip`, which paksmith matches case-insensitively (`CompressionMethod::from_name`). | `trumank/repak/repak/src/footer.rs@e215472c51db69328b1ce77be2db24d24c1d646b`[^3] |

The member format is version-independent: only the *method
resolution* is version-gated.

## Wire layout

Per RFC 1952 §2.3.[^1] Multi-byte fields are little-endian (§2.1).

### Member

| offset | size | name | semantics |
|--------|------|------|-----------|
| 0 | 1 | `ID1` | `0x1f`. |
| 1 | 1 | `ID2` | `0x8b`. |
| 2 | 1 | `CM` | Compression method: `8` is deflate; `0`-`7` are reserved. |
| 3 | 1 | `FLG` | Flags; see below. |
| 4 | 4 | `MTIME` | Modification time in Unix seconds; `0` means none. |
| 8 | 1 | `XFL` | Extra flags. For deflate, `2` means maximum compression and `4` the fastest algorithm. |
| 9 | 1 | `OS` | File system the member was written on; `255` is unknown. |
| 10 | 0+ | optional fields | Present as `FLG` says, in this order: `XLEN` and the extra field, the file name, the comment, `CRC16`. |
| after them | 2+ | compressed blocks | DEFLATE data;[^2] see [`zlib.md`](zlib.md#deflate-blocks). |
| end − 8 | 4 | `CRC32` | CRC-32 of the uncompressed data. |
| end − 4 | 4 | `ISIZE` | Size of the uncompressed data, modulo 2^32. |

The smallest member is 20 bytes: the 10-byte header, a 2-byte empty
final block (a fixed-Huffman block's 3-bit header and 7-bit
end-of-block code, RFC 1951 §3.2.3 and §3.2.6) and the 8-byte trailer.

### Flags

| bit | name | when set |
|-----|------|----------|
| 0 | `FTEXT` | The data is probably text. Advisory. |
| 1 | `FHCRC` | A 2-byte `CRC16` precedes the compressed blocks: the low two bytes of the CRC-32 of every header byte before it. |
| 2 | `FEXTRA` | A u16 `XLEN` follows the fixed header, then `XLEN` bytes of extra field: subfields of `SI1`, `SI2`, a u16 `LEN` and `LEN` bytes of data (§2.3.1.1). |
| 3 | `FNAME` | A zero-terminated original file name, in ISO 8859-1. |
| 4 | `FCOMMENT` | A zero-terminated comment, in ISO 8859-1. |
| 5-7 | reserved | Must be zero. |

A compliant decompressor checks `ID1`, `ID2` and `CM`, parses the
optional fields at least to skip them, and fails a member that sets a
reserved bit; it need not examine the rest of the header or the
trailer (§2.3.1.2).

### Worked example: repak's first block

```bash
xxd -s 0x30 -l 67 tests/fixtures/real_v8b_gzip.pak
```

```
00000030: 0300 0000 6900 0000 0000 0000 7026 0000  ....i.......p&..
00000040: 0000 0000 7026 0000 0000 0000 a64c 0000  ....p&.......L..
00000050: 0000 0000 a64c 0000 0000 0000 d751 0000  .....L.......Q..
00000060: 0000 0000 0000 f001 001f 8b08 0000 0000  ................
00000070: 0004 ff                                  ...
```

`real_v8b_gzip.pak`'s one entry record starts at offset 0, so its
relative block offsets read as file offsets here. At `0x30` the record
lists 3 blocks: `[0x69, 0x2670)`, `[0x2670, 0x4ca6)` and
`[0x4ca6, 0x51d7)`, 9735, 9782 and 1329 bytes. After the flags byte
(`00`), `compression_block_size` is `0x0001f000` (126976). The first
member's header follows at `0x69`:

- `1f 8b` — `ID1`, `ID2`.
- `08` — `CM`: deflate.
- `00` — `FLG`: no optional fields.
- `00 00 00 00` — `MTIME`: none.
- `04` — `XFL`: the fastest algorithm.
- `ff` — `OS`: unknown.

```bash
xxd -s 0x2668 -l 8 tests/fixtures/real_v8b_gzip.pak
```

```
00002668: 876a 6e1c 00f0 0100                      .jn.....
```

The first block's last 8 bytes are its trailer: `CRC32` `0x1c6e6a87`
and `ISIZE` `0x0001f000` (126976), a full block. Blocks 1 and 2
(`xxd -s 0x2670 -l 10` and `xxd -s 0x4ca6 -l 10` on the same file)
open with the same 10 header bytes; block 2's trailer
(`xxd -s 0x51cf -l 8`) ends with `ISIZE` `0x00001eef` (7919). Each
member fills its pak block exactly.

## Variants

### Members per block

repak writes one member per block,[^3] and readers differ on bytes
after it:

- repak decodes each block's range with flate2's `read::GzDecoder`,
  which decodes one member and then reports the end of the stream,
  whatever follows.[^3][^4]
- CUE4Parse decodes through OffiUtils, which reads a .NET `GZipStream`
  over the block until the destination is full or the stream
  ends.[^6] When the bytes after a member's trailer open with `1f 8b`,
  .NET's inflater resets and decodes them as a further member; other
  bytes end the stream.[^7]

## Caps & limits

### Format-defined limits (wire-imposed)

- A member is at least 20 bytes (see [Member](#member)). An empty pak
  block holds none; see [`pak-block-framing.md`](pak-block-framing.md).
- `XLEN` is a u16, so the extra field is at most 65535 bytes. The file
  name and comment are zero-terminated, with no length limit.
- A member gives its decoded size only in `ISIZE`, after the body and
  modulo 2^32, so it does not bound a block's output before decoding;
  the pak layer bounds it via `compression_block_size` and
  `uncompressed_size`.
- RFC 1952 sets no limit on members per file, and DEFLATE none on
  blocks per stream (see [`zlib.md`](zlib.md#caps--limits)).

### Implementation hardening (recommended for any parser)

- Bound each block's output by its expected output, and fail a block
  that decodes past it rather than truncate it. Don't size anything
  from `ISIZE`.
- Bound the file name and comment by the block's length or a smaller
  cap; the format bounds neither.
- Check `CRC32` and `ISIZE`: the trailer is the member's own check of
  its decoded bytes. The entry SHA1, where the record has one, covers
  only the compressed blocks, and a v10+ encoded record has none.
- Decide what bytes after the member mean. A reader that decodes
  further members must bound their combined output too.
- Enforce the non-final-block == `compression_block_size` and
  cumulative == `uncompressed_size` invariants, as for every block
  codec (see [`pak-block-framing.md`](pak-block-framing.md)).
- `uncompressed_size` is capped at open time
  (`MAX_UNCOMPRESSED_ENTRY_BYTES`, 8 GiB) like every entry.

## Verification

- **Fixtures:** `tests/fixtures/real_v8b_gzip.pak` and
  `real_v11_gzip.pak`, generated by `paksmith-fixture-gen`, which
  drives repak's writer. Each holds one entry,
  `Content/Compressed.uasset`: 261871 bytes of numbered text pages
  (`multi_block_payload` in `crates/paksmith-fixture-gen/src/main.rs`)
  in blocks of 126976, 126976 and 7919 bytes, stored as 20846
  compressed bytes, one member per block. `real_v11_gzip.pak`'s index
  record is encoded, so its block boundaries are rebuilt from per-block
  sizes (see [`pak-block-framing.md`](pak-block-framing.md)).
- **Hex anchor commands:** see *Worked example: repak's first block*
  under Wire layout.
- **Cross-validation oracle:** repak.[^3]
  `cross_parser_agreement_v8b_gzip` and
  `cross_parser_agreement_v11_gzip` in
  `crates/paksmith-fixture-gen/tests/cross_validation.rs` check that
  paksmith and repak read the same bytes and sizes from each fixture,
  and, for v8b, that the suite's wire oracle reads the same index
  metadata; `gzip_fixtures_resolve_to_gzip` pins the entry's method
  and its three blocks.
  Both readers decode through one flate2,[^4] so the agreement checks
  paksmith's block walk and budgets around the decoder, not one
  inflater against another.
- **Integrity path:** `paksmith verify` reports the v8b entry
  verified, its SHA1 matching repak's over the compressed blocks. The
  v11 entry's index record is encoded and has no hash field, so it is
  skipped (`SkippedNoHash`), as for `real_v11_zstd.pak`.
- **Known divergences:**
  - repak appends each block's output, comparing neither a non-final
    block's output with `compression_block_size` nor the total with
    `uncompressed_size`, and it decodes an encoded (v10+) record whose
    `uncompressed_size` exceeds its block count times
    `compression_block_size`.[^3] paksmith fails both mismatches and
    refuses that record at parse.
  - Against CUE4Parse (see [Members per block](#members-per-block)): a
    block whose first member falls short of the block's expected
    output and is followed by a further member fails in paksmith and
    can pass in CUE4Parse; a member that decodes past the expected
    output fails in paksmith and can pass, cut short, in CUE4Parse.
  - Against CUE4Parse, paksmith departs on the same three shapes
    [`lz4.md`](lz4.md#per-block-decompressed-size-derivation) lists.

## Paksmith implementation

**Status:** `complete`.

`stream_block_codec_to` in `crates/paksmith-core/src/container/pak/mod.rs`
walks the blocks, sharing `validate_block_bounds`, the hoisted buffers
and the per-block budget (`block_codec_budget`) with LZ4 and Zstd.
Each block goes through `decode_block` in
`crates/paksmith-core/src/codec/mod.rs` (`decode_gzip`):

- flate2's `bufread::GzDecoder` decodes the member that opens the
  block and leaves the bytes after it unread. It fails a bad
  `ID1`/`ID2`, a `CM` other than 8, a reserved `FLG` bit, a `CRC16`
  mismatch, a file name or comment longer than 65535 bytes, and a
  `CRC32` or `ISIZE` mismatch.[^4]
- The output grows as the block decodes, through `read_to_end_within`
  (fallible reservations, OOM seam `PakSeam::BlockGrowReserve`), to at
  most a byte past the block's budget; a byte past the budget fails
  the block.
- A v3-v4 Gzip entry, whose block offsets are file-relative, fails
  with `PaksmithError::UnsupportedVersion`.

**Error variants:**
- `DecompressionFault::BlockDecodeFailed { codec, block_index, message }`
  — a member flate2 fails, or output past the block's budget; `codec`
  is `"gzip"`.
- `DecompressionFault::BlockOutputReserveFailed { codec, block_index, requested, source }`.
- `DecompressionFault::NonFinalBlockSizeMismatch`,
  `DecompressionFault::SizeUnderrun` and
  `DecompressionFault::CompressedBlockReserveFailed`, shared with the
  other block codecs.

`verify_entry` hashes a Gzip entry's blocks like the other methods',
decompressing nothing. Encrypted Gzip entries are decrypted, then
decoded through the same path; see `crypto/aes-pak.md`.

**Tests:** `codec::tests::gzip_arm`, `container::pak::tests::gzip_entries`
(synthetic v8b paks built with `testing::wire::build_v8b_gzip_pak`, a
v6 pak, and the encrypted round trip
`reads_encrypted_gzip_entry_round_trips`), and the fixture-gen
agreement tests above.

Bulk data's chunked framing holds Gzip chunks too; `decompress_zlib`
decodes each through flate2's `bufread::GzDecoder` but fails any bytes
after its member (see
[`../asset/bulk-data.md`](../asset/bulk-data.md#payload-decompression)).

## References

[^1]: RFC 1952, *GZIP file format specification version 4.3* (May 1996): §2.1 (byte order), §2.2 (a file is a series of members), §2.3 (member layout), §2.3.1 (header and trailer fields), §2.3.1.1 (extra field), §2.3.1.2 (compliance).
[^2]: RFC 1951, *DEFLATE Compressed Data Format Specification version 1.3* (May 1996): §3.2.3 (block header), §3.2.6 (fixed Huffman codes).
[^3]: `trumank/repak/repak/src/data.rs@e215472c51db69328b1ce77be2db24d24c1d646b` — `build_partial_entry` (L140) sets `compression_block_size = 0x3e << 11` (L165) and compresses each chunk with `compress` (L198), whose Gzip arm (L208-L213) is `flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast())`. `repak/src/entry.rs` at the same revision — `Entry::read` decodes a nonzero method `N` as slot `N - 1` (L129); `Entry::read_encoded` (L194-L269) does not check `uncompressed` against the block count and block size; `Entry::read_file` (L336) decodes each block range with `flate2::read::GzDecoder` and `io::copy` (L389-L393, L411), with no size check on the output. `repak/src/footer.rs` — the v8+ slot names read with `Compression::from_str` (L43-L55) and the pre-v8 `[Zlib, Gzip, Oodle]` list (L56-L60); `Footer::write` writes each slot's name in 32 bytes (L104-L115). `repak/Cargo.toml` — `flate2 = { version = "1.1", optional = true }` (L19), with the crate's default features.
[^4]: `rust-lang/flate2-rs@cd06529164c5447958f309e649ffe6c9d6329865` (flate2 1.1.11, which paksmith's `Cargo.lock` resolves for repak and paksmith-core alike, on its default `miniz_oxide` backend; line numbers at that revision). `src/gz/write.rs`: `GzEncoder::new` builds its header with `GzBuilder::new()` (L70-L72). `src/gz/mod.rs`: `GzBuilder` derives `Default` (L325), so `MTIME` is 0 and no optional field is set; `into_header` (L414) sets `XFL` 4 at or below `Compression::fast()` (L450-L456) and `OS` 255 unless set (L462); the header parser fails a bad `ID1`/`ID2` (L138), a `CM` other than 8 (L142) and a reserved `FLG` bit (L147), and a `CRC16` mismatch (L214-L224); `read_to_nul` (L263) caps the file name and comment at `MAX_HEADER_BUF`, 65535 (L23). `src/gz/bufread.rs`: `GzDecoder::read` (L304) fails a `CRC32` or `ISIZE` mismatch (L331) and, as a single-member decoder, ends the stream after the trailer (L349-L350, L359). `src/gz/read.rs` (L95-L106): `read::GzDecoder` returns `Ok(0)` after one member "even if there are more bytes available".
[^5]: `FabianFG/CUE4Parse/CUE4Parse/Compression/Compression.cs@c7e78422ec4858036c9bba5d9d3c55eb197f93c9` — the decompressor is OffiUtils' `DecompressorBuilder.Default` with Oodle, LZ4 and Zstd handlers added (L24-L45), so Gzip keeps OffiUtils' handler; `CompressionMethod.Gzip` maps to `CompressionAlgorithm.Gzip` (L94), and `Decompress` throws when `bytesWritten != uncompressed.Length` (L109-L112). `CUE4Parse/Compression/CompressionMethod.cs` at the same revision — `Gzip = 2` (L11). `CUE4Parse/UE4/Pak/PakFileReader.cs` — `Extract` sizes each block's destination at `Math.Min(compressionBlockSize, pakEntry.UncompressedSize - blockIndex * compressionBlockSize)` (L153-L154). `Directory.Packages.props` pins OffiUtils 3.2.0 (L16), and `Directory.Build.props` targets `net10.0` (L3).
[^6]: `NotOfficer/Utils/src/OffiUtils/IDecompressor.cs@3c6391fac38e2de58eb6bcfa399bba78645bce4f` (the commit OffiUtils 3.2.0's nuspec names) — `DecompressorBuilder.Default` registers `TryDecompressGzip` (L90-L94), which reads a `GZipStream` over the source (L154-L161) through `TryDecompressStream` (L172): it reads until the destination is full or `Read` returns 0 (L191-L197) and returns false on any exception (L202-L205).
[^7]: `dotnet/runtime/src/libraries/System.IO.Compression/src/System/IO/Compression/DeflateZLib/Inflater.cs@60629d14374c56f1cb51819049ad1fa529307f8d` (tag `v10.0.0`) — at the end of a gzip member with input left over, `ReadOutput` (L123-L136) calls `ResetStreamForLeftoverInput` (L144-L168), which resets the inflater for a further member when the leftover bytes open with the gzip ID bytes, and otherwise finishes. `DeflateStream.cs` at the same revision — `InflatorIsFinished` (L354-L360) does not count a finished gzip stream as done while it needs input, so `ReadCore` reads more (L312-L336).
