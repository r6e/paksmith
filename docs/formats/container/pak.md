# Pak (`.pak`)

> Unreal Engine's primary archive format — wire versions V1–V11, covering
> UE 4.0 through UE 5.6 (UE 5.7 moved to V12). Single-file container with a
> tail-anchored footer, two index layouts, optional AES-256 encryption, and
> per-entry compression-block framing.

## Overview

A `.pak` file is a single-file archive: a concatenation of entry payloads
followed by an index region and a fixed-size footer. The footer sits at
known byte offsets from the end of the file and is the only structure
locatable without parsing anything else; everything else is reached via
offsets the footer publishes.

There are three structural concerns a complete pak parser must handle:

1. **Footer parsing.** Read the trailing 44–222 bytes (size depends on
   version). Extract version, encryption flag, index offset and size,
   index SHA1, optional encryption-key GUID, optional compression-method
   FName table, optional frozen-index flag.
2. **Index parsing.** Seek to `index_offset`, read `index_size` bytes
   (decrypt first if `encrypted == true`), verify SHA1 if non-zero. Then
   dispatch on the version: flat index for v3–v9, path-hash + encoded
   directory index for v10+.
3. **Entry payload reading.** Each index entry carries a `PakEntryHeader`
   pointing at a per-entry payload region. The header layout has evolved
   across versions; compression-block framing and per-entry encryption
   live here.

Paksmith's parser dispatch is centered on `PakVersion::has_path_hash_index()`,
which is `true` for v10 and v11 only. Within each side of that split,
per-version field widths and presence-of-field flags account for the
remaining variance.

**Document status: complete.** Wire format documented in full for
the pak v1–v11 footer family (v1–v3 / v4–v6 / V7+ / V8A / V8B / V9 /
V10+ shape variants), the flat index (v3–v9), the path-hash + encoded
directory index (v10+), per-entry `PakEntryHeader` records in both
the `Inline` form (v3–v9 and v10+ non-encoded records) and the v10+
`Encoded` form with compression-block
framing, and the optional encryption + SHA-1 integrity surfaces.
Per-format decompression and per-block crypto live in
[`../compression/pak-block-framing.md`](../compression/pak-block-framing.md)
and [`../crypto/aes-pak.md`](../crypto/aes-pak.md).

**Paksmith parser status: `complete`.** Phase 1 deliverable; ships
as `paksmith-core/src/container/pak/`.

## Versions

| Wire version | Paksmith variant | UE version[^9] | Wire-format change | Source |
|--------------|------------------|------------|---------------------|--------|
| 1 | `Initial` | — (no stock release) | Initial pak format. | `trumank/repak/repak/src/pak.rs@355b5f62f51959c7cc6dd5a51708646ef483065d`[^1] |
| 2 | `NoTimestamps` | UE 4.0 – 4.2 | Removed per-entry timestamps. | Same[^1] |
| 3 | `CompressionEncryption` | UE 4.3 – 4.15 | Added compression-block framing and AES-256 ECB entry encryption. | Same[^1] |
| 4 | `IndexEncryption` | UE 4.16 – 4.19 | Added index-region encryption (toggle in footer). | Same[^1] |
| 5 | `RelativeChunkOffsets` | UE 4.20 | Compression-block offsets became entry-relative instead of file-relative. | Same[^1] |
| 6 | `DeleteRecords` | — (no stock release) | Added entry delete markers (used during patching). | Same[^1] |
| 7 | `EncryptionKeyGuid` | UE 4.21 | Added 16-byte encryption-key GUID to the footer. | Same[^1] |
| 8 | `V8A` | UE 4.22 (brief) | Added 4-slot compression-method FName table; per-entry `compression` field is `u8`. | Same[^1] |
| 8 | `V8B` | UE 4.23 – 4.24 | Compression-method table grew to 5 slots; `compression` field returned to `u32`. | Same[^1] |
| 9 | `FrozenIndex` | UE 4.25 | Added 1-byte frozen-index writer flag. | Same[^1] |
| 10 | `PathHashIndex` | — (no stock release) | Replaced flat index with FNV-1a-64 path-hash index + encoded directory index. | Same[^1] |
| 11 | `Fnv64BugFix` | UE 4.26 – 5.6 | Fixed Unicode-aware lowercasing bug in path-hash hashing (ASCII paths byte-equivalent to v10). | Same[^1] |

**Wire-version 8 ambiguity.** V8A and V8B both serialize as `version = 8`;
disambiguation is footer-parse-time, by the compression-method FName
table's slot count. See Variants → *V8A vs V8B*.

## Wire layout

Every WIRE claim in this section's tables and prose is cross-validated
against repak[^1] (paksmith's primary pak oracle) and CUE4Parse[^2]
(secondary). See References for the pinned commits.

Three kinds of sentence here are NOT covered by that, and each says so
where it appears: corpus OBSERVATIONS (true of every fixture on hand,
but the oracle wrote those bytes rather than independently reading the
field back), statements of paksmith's own READER POLICY, and explicit
records of what the corpus and oracle could NOT settle. Read an
unqualified sentence as oracle-corroborated and a qualified one as
exactly what it says.

### Footer (tail-anchored)

The footer's size depends on the version, and so does the offset to seek to
from the file end. The parser reads the magic and version at each candidate
offset, largest footer first, and takes the first candidate whose magic matches
and whose version list holds the version field.

| Variant | Total size | When |
|---------|------------|------|
| V1–V3 | 44 bytes | Wire version 1–3. |
| V4–V6 | 45 bytes | Wire version 4–6: the V1–V3 layout led by the 1-byte `encrypted` flag[^6][^7]. |
| V7+ | 61 bytes | Wire version 7. |
| V8A | 189 bytes | V7+ base + 4 × 32-byte compression-slot table. |
| V8B / V10 / V11 | 221 bytes | V7+ base + 5 × 32-byte compression-slot table. |
| V9 | 222 bytes | V7+ base + 1-byte frozen-index flag + 5 × 32-byte compression-slot table. |

#### Legacy footer (44 bytes for v1–v3, 45 for v4–v6)

V4–V6 prepend the 1-byte `encrypted` flag (as in the V7+ table) and every
offset below shifts by one[^6]. The magic sits at `EOF - 44` for v1–v7, so
the `version` field, not the magic's position, picks the layout.

| offset (from footer start) | size | endian | name | type | semantics |
|---------------------------|------|--------|------|------|-----------|
| 0 | 4 | LE | `magic` | `u32` | Must equal `0x5A6F12E1`. |
| 4 | 4 | LE | `version` | `u32` | Wire version (1–6). |
| 8 | 8 | LE | `index_offset` | `u64` | Byte offset where index begins. |
| 16 | 8 | LE | `index_size` | `u64` | Byte length of the index region. |
| 24 | 20 | — | `index_hash` | `Sha1Digest` | SHA1 of the index bytes. For an encrypted (v4–v6) index this covers the PLAINTEXT, so a verifier must decrypt first, as for V7+. Fixed-width and always present; the format assigns no distinguished meaning to an all-zero value. What paksmith reads INTO a zero here is policy, not format — see [Paksmith implementation](#paksmith-implementation). |

#### V7+ footer (61 bytes, wire version 7)

| offset (from footer start) | size | endian | name | type | semantics |
|---------------------------|------|--------|------|------|-----------|
| 0 | 16 | — | `encryption_key_guid` | `[u8; 16]` | All-zero if no encryption key was assigned. |
| 16 | 1 | — | `encrypted` | `u8` | `1` = index is AES-encrypted; `0` = clear. |
| 17 | 4 | LE | `magic` | `u32` | Must equal `0x5A6F12E1`. |
| 21 | 4 | LE | `version` | `u32` | Wire version (7). |
| 25 | 8 | LE | `index_offset` | `u64` | Byte offset where index begins. |
| 33 | 8 | LE | `index_size` | `u64` | Byte length of the index region. |
| 41 | 20 | — | `index_hash` | `Sha1Digest` | SHA1 of the index bytes. For an encrypted index this covers the PLAINTEXT — UE hashes before encrypting, so a verifier must decrypt first (see Overview step 2 and `verify_main_index_region`); hashing the on-disk ciphertext false-mismatches a pristine archive. Fixed-width and always present; the format assigns no distinguished meaning to an all-zero value. What paksmith reads INTO a zero here is policy, not format — see [Paksmith implementation](#paksmith-implementation). |

#### V9 footer addition (between hash and compression-method table)

For V9 only, a one-byte `frozen_index` flag sits immediately after the V7+
base's `index_hash` and before the V8+ compression-method table[^1]:

| offset (from V7+ base end) | size | endian | name | type | semantics |
|---------------------------|------|--------|------|------|-----------|
| 0 | 1 | — | `frozen_index` | `u8` | Writer flag indicating the index was frozen at archive-creation time. Parser reads this byte only when `footer_size == FOOTER_SIZE_V9`; for other versions the field is initialized to `false` without consulting wire bytes. |

#### V8+ footer additions (compression-method table)

After the V7+ 61-byte base — or, for V9, after the `frozen_index` byte —
sits the compression-method table[^1]:

| offset | size | endian | name | type | semantics |
|--------|------|--------|------|------|-----------|
| 0 | `N × 32` | — | `compression_methods` | `FName[N]` | Fixed 32-byte slots; NUL-padded UTF-8. `N = 4` for V8A, `N = 5` for V8B / V9 / V10 / V11. |

The compression-method table is the per-archive registry of compression
backend names. Per-entry compression indices are 1-based: index `0`
means "no compression", and in repak[^5] and paksmith index `N` selects
slot `N - 1`. CUE4Parse resolves some indices differently (see Known
divergences). repak and paksmith store an unused slot as an empty
position, and a slot whose name paksmith does not recognize keeps that
name.

**The next two paragraphs are PAKSMITH READER POLICY, not corroborated
wire fact.**

Paksmith takes the "name" as the slot text up to the first NUL, not its
32 bytes, and a space is part of it. So a slot reading `LZ4 turbo` is an
unrecognized name, never the LZ4 codec. How this differs from repak is in
Known divergences.

That rule is not total, and the remaining cases are fail-closed:
a slot with no NUL in its 32 bytes, a slot with a byte other than NUL
after its first NUL, and a slot whose name (the bytes before the first
NUL) is not valid UTF-8 all make paksmith reject the ARCHIVE with
`InvalidFooter` rather than yield a name. repak takes none of these
exits — it strips NULs, decodes the rest byte-for-byte as Latin-1, and
lets an unmatched name resolve to no method — so it opens files
paksmith refuses. All three are in Known divergences.

An entry pointing at an empty slot, an out-of-range index, or an
unrecognized name resolves to an *unknown method*, never to
"uncompressed", so a payload paksmith cannot decode surfaces as a typed
error rather than being handed back as raw bytes. That is also
paksmith's choice; repak hands back the payload of an empty or
unrecognized slot as raw bytes, and panics on an out-of-range
index[^5]. Other parsers should fail closed as paksmith does rather
than return a payload they cannot decode as its content.

#### V10+ footer

V10 and V11 use the V8B footer shape verbatim. They differ from V8B only in
the index region (path-hash layout) and the per-entry encoding (encoded
form), not in the footer.

### Index regions

Two layouts, gated by version:

- **Flat index** (v3–v9)[^1]. One contiguous block:
  - `FString mount_point`
  - `u32 entry_count`
  - `entry_count` × `(FString filename + PakEntryHeader)` records

- **Path-hash + encoded directory index** (v10+)[^1]. The main index holds, in order:
  - `FString mount_point`
  - `u32 file_count` (bounds the FDI entries allocation; paksmith requires it to lie between the number of FDI file records whose `encoded_offset` is not `i32::MIN` and the number of all FDI file records)
  - `u64 path_hash_seed` (consumed by PHI/FDI cross-validation — see issue #131)
  - `u32` path-hash index (PHI) flag, a bool (`0` or `1`); if set, the PHI descriptor: `u64 offset`, `u64 size`, 20-byte SHA-1
  - `u32` full directory index (FDI) flag, a bool; if set, the FDI descriptor, in the same shape
  - `u32 encoded_entries_size` + EntryData blob: concatenation of `EncodedPakEntry` records (variable-length, no per-entry length prefix — the encoding's bit-pattern is self-describing)
  - `u32 non_encoded_count` + that many entry records with no filename, each in the §*Entry header (inline form)* shape

  The PHI and FDI bodies are separate regions of the file, read at their
  descriptors' offsets:
  - PHI: `FNV1a64(lowercased UTF-16 path) → encoded_offset` table
  - FDI: nested `FString directory → (FString filename → encoded_offset)`

  An `encoded_offset` of `0` or more is a position in the EntryData blob.
  A negative one, `-N`, selects non-encoded record `N - 1`; `i32::MIN`
  selects none, and repak, CUE4Parse and paksmith skip that file.[^13]
  A parser must bound the position by the blob's size and `N - 1` by
  `non_encoded_count`; readers differ on another offset that selects no
  record (see Known divergences). Several FDI paths may name the same
  `encoded_offset` or non-encoded record; both oracles accept it.[^10]

The FDI is the source of truth for paksmith's `(path → entry)` lookups. The
PHI is consulted at `PakReader::open` time as a cross-check: each FDI file
record claims the PHI entry for its path's hash, which must hold the
record's `encoded_offset`. A record whose offset is `i32::MIN` may have no
entry; a record whose entry another record claimed, and an entry no record
claims, are refused. Any mismatch surfaces as
`IndexParseFault::PhiFdiInconsistency`.

Entry paths, whether flat records or built from the FDI, are relative to
the index's `mount_point`. Both oracles expect a mount point that starts
with `../../../` and take the rest as the root those paths sit under, so
entry `A.uasset` under `../../../Game/` is `Game/A.uasset`. CUE4Parse
concatenates what follows the `../../..` prefix, less its leading `/`,
with each path; it mounts at the root instead when the prefix is missing
(below UE 6.0) or what follows is empty, does not start with `/`, or
starts with `/.`.[^14] repak's CLI joins the mount point and each path as
filesystem paths and strips `../../../` by default, refusing a path that
prefix does not cover (unpack with `--include` skips it instead).[^15]
Other mount points occur: repak's encrypted test packs, which paksmith
vendors as fixtures, mount `../mount/point/root/`.

See `docs/formats/primitive/fstring.md` for FString and
`docs/formats/primitive/fname.md` for FName wire shapes; the pak-side
FString reader is strict (`len == 0` rejected) per the FDI record-size
invariant.

### Entry header (inline form)

Every v3–v9 index record, and every v10+ non-encoded record, uses this
form.

| offset | size | endian | name | type | semantics |
|--------|------|--------|------|------|-----------|
| 0 | 8 | LE | `offset` | `u64` | Byte offset of the entry's on-disk record — NOT the first payload byte. For an entry with a payload, a second copy of this entry header sits immediately before that payload in the data area, and this offset points at the copy. (What a v6+ delete record looks like here is NOT established — see issue #742, which records that neither its offset nor whether an in-data copy exists at all could be determined from the corpus or the vendored oracle. paksmith does not model such records.) paksmith's read path derives the payload start as `offset + wire_size` and cross-validates the copy (`open_entry_into`/`matches_payload`). Observed in every third-party-written fixture: the in-data copy stores its own `offset` field as `0` (see Verification → Fixtures for which fixtures count as third-party evidence and why `minimal_v6.pak` does not). |
| 8 | 8 | LE | `size` | `u64` | Compressed size of the payload. |
| 16 | 8 | LE | `uncompressed_size` | `u64` | Decompressed size of the payload. |
| 24 | 4 or 1 | LE | `compression` | `u32` (V8B+: u32; V8A: u8) | Compression-method index (0 = no compression, 1+ = slot in footer's compression-method table). For v3–v7 archives that predate the FName table, this is a fixed enum identifier. |
| 28 (V8B+) / 25 (V8A) | 20 | — | `sha1` | `Sha1Digest` | Payload SHA1. The field is fixed-width and always present; the format assigns no distinguished meaning to an all-zero value. Paksmith's interpretation of a zero here — "no claim" when the footer's `index_hash` is also zero, otherwise a strip signal — is paksmith policy, not a format rule; see [Paksmith implementation](#paksmith-implementation). |
| `+ 20` | 4 | LE | `compression_blocks_count` | `u32` | Number of blocks. Present iff `compression != 0`. |
| `+ 4` | `count × 16` | — | `compression_blocks` | `CompressionBlock[]` | Present iff `compression != 0`. See below. |
| `+ blocks` | 1 | — | `flags` | `u8` | Bitfield: bit 0 = AES-encrypted, bit 1 = delete record. Paksmith decides encryption from bit 0 alone and gives bits 1–7 no meaning, no sampled writer's use of them being established. It does compare the byte whole between an entry's index and in-data copies, so those two must still agree in every bit. |
| `+ 1` | 4 | LE | `compression_block_size` | `u32` | Block size (often `64 KiB`). |

Per-block `CompressionBlock` (when present): two `u64` offsets `(start, end)`.
For v5+ archives the offsets are entry-relative; for v3–v4 they are
file-relative.

### Entry header (encoded form, v10+)

V10+ uses a tightly-packed bitfield representation per entry. The
encoding's high u32 word carries the following fields (bit positions
MSB-first):

- Offset-fits-in-u32 hint (1 bit, bit 31)
- Uncompressed-size-fits-in-u32 hint (1 bit, bit 30)
- Compressed-size-fits-in-u32 hint (1 bit, bit 29 — consumed only when `compression_method != 0`)
- Compression method index (6 bits, mask `(bits >> 23) & 0x3f`)
- Encryption flag (1 bit, mask `(bits & (1 << 22)) != 0`)
- Compression-block count (16 bits, mask `(bits >> 6) & 0xffff`)
- Compression-block size (6 bits, mask `bits & 0x3f`, encoded as `block_size >> 11` — i.e. units of 2 KiB; the sentinel value `0x3f` means "doesn't fit, read the actual size as the next u32")

Followed by, in order:
- `offset`: u32 or u64 (per bit 31)
- `uncompressed_size`: u32 or u64 (per bit 30)
- `compressed_size` (only when compressed): u32 or u64 (per bit 29)
- Compression blocks:
  - **Single-block + non-encrypted** (`block_count == 1 && !is_encrypted`):
    no bytes on the wire — `start = in_data_record_size`, `end = start + compressed_size`.
  - **Otherwise** (multi-block, or single-block encrypted): `block_count`
    × per-block `u32` compressed size. The full `(start, end)` pair for
    each block is derived by cursor accumulation; encrypted entries
    advance the cursor with AES-block alignment.

`in_data_record_size` is the length of the entry's in-data copy. For a
v10+ entry with a payload, that copy is an inline-form record
(§*Entry header (inline form)*) with the V8B+ `u32` compression field:
53 bytes, plus `4 + 16 × block_count` when `compression != 0`.[^5]
CUE4Parse tests the method an encoded entry's index resolves to rather
than the index, so it sizes the copy at 53 bytes when that is `None`
(Known divergences → *Compression-slot name*).[^4]

A typical single-block compressed entry with u32 fields fits the index
record in ~16–20 bytes; an uncompressed entry with u32 offset and size
is 12 bytes. The high u32 word plus fields encodes the structure
compactly without per-entry length prefixes.

A V10+ encoded index record **omits the per-entry SHA1**, though the
entry's in-data copy carries the field. Paksmith's
`PakReader::verify_entry` reads the index record, so it returns
`Ok(VerifyOutcome::SkippedNoHash)` for v10+ encoded entries — the
`Encoded` variant returns `None` from `sha1()`, an absent field,
distinct from a present-but-zero digest on an `Inline` entry. A zero
digest is itself ambiguous and paksmith resolves it by the
archive-level bit: `PaksmithError::IntegrityStripped` fires
only for `Inline` entries with an all-zero SHA1 **when the archive's
index hash is non-zero** (a zero index hash makes the same entry
`SkippedNoHash`), or for FDI/PHI region-hash verification via
`verify_region` — see `Paksmith implementation` → Error variants for the
full target list.

### Worked example: v11 footer

```bash
# Negative seek: -221 is the v11 footer size measured from end-of-file.
xxd -s -221 -l 32 tests/fixtures/real_v11_minimal.pak
```

Expected output:

```
00000112: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00000122: 00e1 126f 5a0b 0000 004a 0000 0000 0000  ...oZ....J......
```

The first 16 bytes are the all-zero encryption-key-GUID (no key assigned to
this fixture). Byte 16 is the `encrypted` flag (`00`). Bytes 17–20 are the
magic `e1 12 6f 5a` (LE of `0x5A6F12E1`). Bytes 21–24 are the wire version
`0b 00 00 00` (= 11). Bytes 25–32 are the start of `index_offset` (u64 LE).

## Variants

### V8A vs V8B

Both write `version = 8` on the wire[^1]. Disambiguated by:

| | V8A | V8B |
|--|-----|-----|
| Footer total size | 189 bytes | 221 bytes |
| Compression-method table slots | 4 | 5 |
| Per-entry `compression` field width | `u8` (1 byte) | `u32` (4 bytes) |
| UE versions | 4.22 (brief) | 4.23 – 4.24 |

These are repak's names; CUE4Parse calls the 4-slot footer `Size8` and
the 5-slot one `Size8a`[^3].

Paksmith's `PakVersion::try_from(8)` returns `V8B` by default; the footer
parser post-corrects to `V8A` after counting slots, and consumers reading
the variant from the resolved `PakFooter` get authoritative classification.
Callers invoking `try_from(8)` without the footer parser get the wrong
variant — see Verification → Known divergences.

## Caps & limits

### Format-defined limits (wire-imposed)

- **`magic`**: fixed `u32` = `0x5A6F12E1`.
- **`version`**: `u32` LE; the wire field is unbounded by the format itself (any `u32` could appear on disk). Paksmith reads `3–11`: its footer parser accepts `1–11`, and `PakReader` refuses V1 and V2 at open (#637). That is a parser-policy decision, not a wire-imposed limit.
- **`index_offset` / `index_size`**: `u64` LE in the footer; range is the addressable file space (subject to `<= file_size` constraint enforced by the footer parser).
- **`encrypted`** (V4+): `u8`. repak's writer emits only `0` / `1`[^6], and every fixture on hand holds one of them (a corpus observation); readers disagree on other values — see Verification → Known divergences.
- **`compression_methods`** (V8+ table): `N × 32`-byte fixed slots, NUL-padded UTF-8. `N = 4` for V8A, `N = 5` for V8B / V9 / V10 / V11.
- **`frozen_index`** (V9 only): `u8`; writer flag. Paksmith refuses an archive with it set (#637).
- **`PakEntryHeader.compression`**: `u8` (V8A) or `u32` LE (V8B / V9+); 1-based index into the compression-method table (0 = `None`).
- **`CompressionBlock`** (`Inline` form): 16 bytes (`u64 start + u64 end`).
- **Encoded-entry bit-fields** (V10+): per [`../compression/pak-block-framing.md`](../compression/pak-block-framing.md) §*Encoded entries (v10+)* — 32-bit bit-packed header with offset / size width hints + compression-method index (6 bits) + encryption flag (1 bit) + block count (16 bits) + block-size encoding (6 bits).

### Implementation hardening (recommended for any parser)

paksmith enforces structural caps to prevent attacker-controlled allocation
amplification. It also budgets the payload bytes `verify()` parses and
hashes, and the payload extents a reader that opts in charges on each
entry's first read. Every cap constant exposes a
`#[cfg(feature = "__test_utils")]` accessor so boundary tests can read the
live value rather than re-declaring the literal.

On an encrypted index, `read_encrypted_index`
(`crates/paksmith-core/src/container/pak/mod.rs`) reports a fault from
parsing the index as `PaksmithError::Decryption`, unless it is an
allocation failure, a size the platform cannot address, or an I/O error
other than an early end of file, so a cap below that trips in that parse
does not surface as the fault its bullet names.

- **`MAX_UNCOMPRESSED_ENTRY_BYTES = 8 GiB`**
  (`crates/paksmith-core/src/container/pak/mod.rs`).
  Largest single uncompressed entry paksmith will read. Checked on every
  entry's `uncompressed_size` once the index is parsed. The same ceiling
  bounds each v10+ encoded entry's `compressed_size` (its
  `uncompressed_size`, if it has no compression) while the index is
  parsed, and an encrypted compressed entry's `compressed_size` before
  paksmith decrypts its payload. Surfaces as
  `IndexParseFault::BoundsExceeded { field, value, limit, unit: BoundsUnit::Bytes, path }`,
  with `field` set to `WireField::CompressedSize` or
  `WireField::UncompressedSize`, whichever size exceeded the cap.
- **`max_flat_index_entries()`**
  (`crates/paksmith-core/src/container/pak/index/flat.rs`).
  Hard cap of 10,000,000 entries for the flat index (`MAX_FLAT_INDEX_ENTRIES`);
  the parser also derives a per-archive ceiling from `index_size /
  entry_min_record_bytes(version)` (55 for V8A, 58 otherwise). Surfaces as
  `IndexParseFault::BoundsExceeded { field: WireField::FlatEntryCount, … }`.
- **`max_index_bytes()`**
  (`crates/paksmith-core/src/container/pak/index/path_hash.rs`).
  Cap on the footer's `index_size` for a v10+ index or one paksmith
  decrypts. Surfaces
  as `IndexParseFault::BoundsExceeded { field: WireField::IndexSize, … }`;
  on an encrypted flat index the check runs in `decrypt_index_region`,
  before the parse, so it keeps this fault.
- **`max_fdi_bytes()`**
  (`crates/paksmith-core/src/container/pak/index/path_hash.rs`).
  Cap on the FDI and PHI region sizes in v10+ archives, checked after
  each region's `offset` and `offset + size` are checked against the file
  size (`IndexParseFault::RegionPastFileSize`). Surfaces as
  `IndexParseFault::BoundsExceeded { field: WireField::FdiSize | WireField::PhiSize, … }`.
- **`max_mount_point_bytes()`**
  (`crates/paksmith-core/src/container/mounted.rs`).
  Cap of 256 bytes on a mount point `Mount::at_mount_point` applies,
  checked before any other rule (`MAX_MOUNT_POINT_BYTES`). Surfaces as
  `PaksmithError::MountPoint { fault: MountPointFault::TooLong { len, max }, … }`.
- **`max_discovery_entries()`**
  (`crates/paksmith-core/src/container/discover.rs`).
  Cap of 262,144 directory entries `discover_archives` reads, each
  counted before anything is kept (`MAX_DISCOVERY_ENTRIES`). Surfaces as
  `PaksmithError::Discovery { fault: DiscoveryFault::TooManyEntries { cap }, … }`;
  the walk fails rather than truncate its result.
- **`max_discovery_depth()`**
  (`crates/paksmith-core/src/container/discover.rs`).
  Cap of 32 directory levels below the root `discover_archives`
  descends (`MAX_DISCOVERY_DEPTH`). Surfaces as
  `PaksmithError::Discovery { fault: DiscoveryFault::TooDeep { cap }, … }`;
  the walk fails rather than truncate its result.
- **`max_discovery_path_bytes()`**
  (`crates/paksmith-core/src/container/discover.rs`).
  Cap of 64 MiB on the paths `discover_archives` queues or keeps over
  the whole walk, in total: every subdirectory it queues, even once
  read, every path it keeps and every notice's path
  (`MAX_DISCOVERY_PATH_BYTES`). Surfaces as
  `PaksmithError::Discovery { fault: DiscoveryFault::TooManyPathBytes { cap }, … }`;
  the walk fails rather than truncate its result.
- **Entry-record minimums** (`crates/paksmith-core/src/container/pak/index/`).
  `PakEntryHeader::min_wire_size(version)` is the smallest entry header:
  `8 (offset) + 8 (compressed_size) + 8 (uncompressed_size) + 1 or 4 (compr method: 1 byte for V8A) + 20 (sha1) + 1 (flags) + 4 (compression_block_size, present unconditionally for v3+)`,
  so 50 for V8A and 53 otherwise; it bounds the v10+ non-encoded entry
  count, whose records carry no filename, against the main index bytes
  left after the count. `entry_min_record_bytes(version)`
  adds the shortest filename FString (5), so 55 for V8A and 58 otherwise;
  it bounds the flat index's `entry_count`.
- **Encoded blocks claimed**
  (`crates/paksmith-core/src/container/pak/index/path_hash.rs`).
  An encoded entry claiming N compression blocks takes at least 4N + 8
  bytes of the EntryData blob, so entries that don't overlap claim at
  most `blob_len / 4` blocks between them. The FDI walk adds each path's
  claim to a running total before decoding it, and refuses the path that
  takes the total past `blob_len / 4`, so paths naming one entry, or
  pointing inside one, decode at most `blob_len / 4` blocks in all.
  Surfaces as
  `IndexParseFault::BoundsExceeded { field: WireField::V10EncodedBlockTotal, unit: BoundsUnit::Items, path: Some(..), … }`.
- **`max_full_path_bytes_per_fdi_byte()`**
  (`crates/paksmith-core/src/container/pak/index/path_hash.rs`).
  Every FDI file's full path repeats its directory's name, so the paths
  can total far more than the FDI that names them: one 65,535-unit UTF-16
  directory name decodes to up to 196,605 bytes, copied into every
  file's path. Before building each path, the FDI walk adds its decoded
  length to a running total, counting repeats the index later drops and
  the files it skips at `i32::MIN`, and refuses the path that takes the
  total past 16 times `fdi_size`
  (`MAX_FULL_PATH_BYTES_PER_FDI_BYTE`). That bounds a ratio, not memory:
  4 GiB of paths at `MAX_FDI_BYTES`. An ASCII archive stays within it if
  every path's directory name is at most 15 times its file name's length
  plus 144 bytes. Surfaces as
  `IndexParseFault::BoundsExceeded { field: WireField::FdiFullPathTotal, unit: BoundsUnit::Bytes, path, … }`,
  whose `path` names the refused path unless its bytes can't be
  reserved.
- **Payload extents per `verify()`**
  (`crates/paksmith-core/src/container/mod.rs`).
  Index entries may name the same payload bytes, and an inline record's
  blocks may point into another entry's, so a pass over every entry can
  read one region once per name. Before hashing each entry,
  `PakReader::verify` charges its payload extent (§*Paksmith
  implementation*) to a `PayloadLedger` for the file, which counts the
  part inside the file and refuses the entry that takes the total past
  the file's size. Extents that lie in the file without overlapping sum
  to at most its size. Entries it skips aren't charged. Surfaces as
  `IndexParseFault::BoundsExceeded { field: WireField::PayloadExtentTotal, unit: BoundsUnit::Bytes, path: Some(..), … }`,
  or as `IndexParseFault::U64ArithmeticOverflow { operation: OverflowSite::PayloadExtentTotal, … }`
  should the total pass `u64::MAX`.
- **Payload extents per budgeted reader**
  (`crates/paksmith-core/src/container/pak/mod.rs`).
  A caller reading many entries can opt in with
  `PakReader::with_read_budget`, or `container::open_with` given
  `OpenOptions::with_read_budget`. `read_entry` and `read_entry_to` then
  charge an entry's payload extent to a `PayloadLedger` for the file on
  its first read, before reading anything of it, so each name of one
  region pays its own charge. A second read of the entry is free, and a
  read past `MAX_READS_PER_ENTRY` (2) is refused. Surfaces as the
  ledger's faults above, or for that read as
  `IndexParseFault::BoundsExceeded { field: WireField::EntryReads, value: 3, limit: 2, unit: BoundsUnit::Items, path: Some(..) }`.
  A package read over the reader ends when the budget refuses one of its
  reads, a `.ubulk` or `.uptnl` read during the parse included, where
  the asset layer's bulk-read budgets degrade one export. A read of any
  reader first checks the index record and refuses a missing key, an
  unsupported method, a record past the end of the file, an encrypted
  compressed entry whose compressed size passes the 8 GiB per-entry cap,
  a payload past the end of the file, a pre-v5 zlib or gzip entry, a
  block out of bounds, and a compressed entry with no blocks and a
  nonzero uncompressed size. An entry it refuses fails with its own fault and
  isn't charged or counted, instead of being charged its extent, which
  could refuse the reads after it. Opting in sums the in-file parts of
  the extents of the entries those checks pass, checking once each v10+
  non-encoded record whose header several FDI paths share, and logs one
  warning, with that sum, the file's size and the number of entries
  summed but no path, when the sum passes the file's size: reading each
  of them once would then have at least one read refused. `verify()`
  keeps its own ledger.
- **In-data header copies**
  (`crates/paksmith-core/src/container/pak/mod.rs`).
  A read or verify parses an entry's in-data header copy only to its
  index record's size, so a copy claiming more is refused within that
  size rather than parsed past the entry's extent: as an
  `IndexParseFault::FieldMismatch` on `WireField::RecordSize` when its
  parse needs bytes past it, or sooner by the block-count cap, a failed
  block-table reservation or an invalid block.

See `docs/security/allocation-caps.md` for the broader allocation-cap
policy.

## Verification

- **Fixtures**, by writer — the distinction matters wherever a claim
  cites the corpus as evidence, since only the first two groups are
  independent of paksmith:
  - `tests/fixtures/real_*.pak` EXCEPT the encrypted ones below —
    generated by `paksmith-fixture-gen`, which drives `trumank/repak`'s
    writer. repak WROTE all of them; how much repak has READ them back
    varies, and that is what decides how far one can be cited:
    - Most are re-read by repak in
      `crates/paksmith-fixture-gen/tests/cross_validation.rs`. For v3–v9
      that suite ALSO runs a hand-rolled wire oracle (`read_with_oracle`)
      which parses the inline index independently of both readers — the
      strongest corroboration in the corpus. For v10+ that oracle
      returns `None` (the encoded bit-packed format is deferred rather
      than mirrored, which would risk copying paksmith's own bugs), so
      the `real_v10_*` / `real_v11_*` fixtures there are corroborated by
      repak's read-back only, with no independent parse of their index
      metadata. The LZ4 pair splits the same way: `real_v8b_lz4.pak` gets
      the read-back and the wire oracle, `real_v11_lz4.pak` the read-back
      only.
    - The uasset family (`real_v8b_{uasset,split,ubulk,uptnl,unversioned}.pak`)
      is absent from that file but IS re-opened by repak at generation
      time in `crates/paksmith-fixture-gen/src/uasset.rs`, checking
      entry count and paths (the bulk-companion writer also round-trips
      contents). Weaker than cross-validation, but not self-attestation.
  - `real_v5_encrypted_index.pak`, `real_v8b_encrypted_*.pak` and
    `real_v11_encrypted_*.pak` — UnrealPak-produced binaries vendored
    from repak's test suite; repak's writer at the rev this workspace locks
    (`e215472c51db69328b1ce77be2db24d24c1d646b`, per `Cargo.lock`, which
    is where this was verified — [^1] cites a different SHA) does not
    support writing
    encrypted paks (`Pak::write` hardcodes `encrypted: false`), which is
    why these are vendored rather than generated. See
    `tests/fixtures/PROVENANCE-encrypted.md`.
  - `minimal_v6.pak` — hand-rolled by paksmith's own
    `tests/fixtures/generate.rs`. NOT evidence for any wire claim: it
    only attests that paksmith agrees with itself.

  Within the generated set, the `minimal_*` variants exercise the
  smallest valid pak; `mixed_paths_*` exercises FDI-path-shape edge
  cases; `multi_*` exercises multi-entry indices; `compressed_*`
  exercises the compression-block framing.
- **Hex anchor commands.** See *Worked example: v11 footer* under Wire
  layout — `xxd -s -221 -l 32 tests/fixtures/real_v11_minimal.pak`
  reproduces the embedded expected output byte-for-byte. Per-version
  anchors for the v8a/v8b/v10/legacy footer shapes belong in a follow-up.
- **Cross-validation oracle.** repak[^1] is the primary oracle, but how far
  each fixture is corroborated by it varies — see the Fixtures bullet
  above for the three tiers, and do not treat the corpus as uniformly
  round-tripped. CUE4Parse[^2] is the secondary oracle for the wire
  shape of FDI records and compression-block tables. The PHI/FDI
  consistency check itself is paksmith-specific hardening (issue #131) —
  CUE4Parse does not enforce that invariant.
- **Known divergences:**
  - **V10 / V11 hashing on non-ASCII paths.** Paksmith uses
    `to_ascii_lowercase` rather than Unicode-aware lowercasing, matching
    UE's V10 bug exactly and V11's Unicode-aware lowercasing on ASCII
    paths only. Non-ASCII paths produce a hash that disagrees with UE,
    triggering `IndexParseFault::PhiFdiInconsistency` at open time,
    unless the path is a skipped file the PHI leaves out. Real
    cooked archives use ASCII-only paths, so the practical impact is nil
    — but a non-ASCII fixture would fail to open. See
    `crates/paksmith-core/src/container/pak/index/mod.rs` `fn fnv64_path`.
  - **Footer `encrypted` values other than `0` / `1`.** repak rejects
    the footer[^6], and paksmith returns `InvalidFooter`. CUE4Parse[^7] and
    UEViewer[^8] take any nonzero byte as set. For v1–v7 both read the
    GUID and flag from a 61-byte window before they know the version, so
    the flag comes from `EOF - 45`, which in a v1–v3 pak is the byte
    before the footer; they clear it afterwards for versions below 4.
    CUE4Parse marks that read "Do not replace by ReadFlag". Paksmith
    reads the byte only once the version says it exists.
  - **PHI and FDI flags.** CUE4Parse[^2] reads each flag with
    `FArchive.ReadBoolean` (`CUE4Parse/UE4/Readers/FArchive.cs` at the
    same revision), which throws on a value other than `0` or `1`, and it
    refuses an index whose PHI or FDI flag is `0`. repak[^1] and paksmith
    take any nonzero value as set and read an index without a PHI.
    Paksmith refuses one without an FDI; repak reads it as holding no
    files.
  - **FDI offsets that select no record.** When one directory names a
    file twice, first at an entry and last at `i32::MIN`, repak lists
    neither record, since it keeps only the last record of a name
    repeated in one directory and skips afterwards; CUE4Parse lists the
    earlier record, and so does paksmith in an index without a
    PHI.[^12] On another negative offset past the last non-encoded
    record, CUE4Parse logs a warning and skips the file, repak's
    unchecked lookup panics, and paksmith refuses the whole
    archive.[^13]
  - **Encoded entries named by many FDI paths.** repak and CUE4Parse
    decode an encoded entry again for every FDI path naming it, and
    allocate its block list each time.[^10][^11] Paksmith refuses the
    archive once the blocks those decodes claim pass a quarter of the
    EntryData blob's length, which an FDI naming each entry's start once
    never reaches (Implementation hardening).
  - **Full paths far longer than the FDI.** repak and CUE4Parse build a
    path string for the FDI's files from their directory and file names,
    though repak first collapses repeated names and skips `i32::MIN`
    offsets, and CUE4Parse throws on a name longer than 256 UTF-16 code
    units.[^12] Paksmith reads names of up to 65,535 bytes or UTF-16
    code units, and
    refuses the archive once its paths' bytes pass 16 times the FDI's
    size (Implementation hardening).
  - **Compression-slot name.** Paksmith ends the name at the first NUL,
    refuses a slot with a byte other than NUL after it
    (*Compression-slot rejection*), and matches codec names
    case-insensitively. repak removes every NUL in the slot and joins
    the remaining bytes (`(ch != 0).then_some(ch as char)`), and its
    `Compression` parse is case-sensitive. CUE4Parse strips only the
    slot's trailing NULs and matches the rest with `Enum.TryParse`,
    ignoring case; a name that does not parse is `Unknown` to it[^3].
    So `lz4` is LZ4 to paksmith and CUE4Parse but no method to repak.
    The UnrealPak-written fixtures that name a codec spell it `Zlib`.
    `Enum.TryParse` also accepts a number, as the `CompressionMethod`
    value it spells, and the name `None`[^3], so a slot reading `1` is
    Zlib to CUE4Parse and one reading `None` is no compression;
    paksmith reads `1` and `None` as unrecognized names. For an entry
    selecting a `None` slot, CUE4Parse reads no block table from an
    inline record and no `compressed_size` from an encoded one[^4]. It
    also sizes such an encoded record's in-data copy at 53 bytes, where
    repak and paksmith add `4 + 16 × blocks`[^4][^5].
  - **Mount points.** Where paksmith applies a mount point, it takes
    the segments after three leading `..` as the root, each followed by
    `/`, and refuses a mount point over 256 bytes, one without the three
    `..`, or one with a later `..`, a `.` segment, a segment holding
    `\`, `:` or a control character, or one ending in `.` or a space,
    which Windows trims. CUE4Parse mounts those at the root or keeps
    them.[^14] So under `../../../Game` a flat-index entry
    `A.uasset` is `Game/A.uasset` to paksmith and `GameA.uasset` to
    CUE4Parse, and `../../../.hidden/` is a root to paksmith but not to
    CUE4Parse. Paksmith skips empty segments, so a leading `/` or a
    doubled `/` changes nothing; CUE4Parse below UE 6.0 mounts
    `/../../../G/` at the root (from UE 6.0 it keeps it whole), and keeps
    `../../..//G//` as `/G//`.[^14]
  - **Compression-slot rejection (no NUL / bytes after the NUL /
    non-UTF-8).** Three exits from `read_compression_method_table`, all
    fail-closed where repak is total. A slot with no NUL in its 32 bytes
    is `InvalidFooter` ("compression slot N not NUL-terminated
    within 32 bytes", hardening from issue #132, which closed a hole
    where such a slot resolved to a 32-character name). A slot with a
    byte other than NUL after its first NUL, a space included, is
    `InvalidFooter` ("compression slot N has non-NUL byte 0xHH at slot
    offset K after its name"). Every slot of the UnrealPak-written
    fixtures (`real_v8b_encrypted_*.pak` and `real_v11_encrypted_*.pak`,
    Verification → Fixtures) is NUL after its name, a corpus
    observation, and repak's writer starts each slot as 32 NULs and
    copies the name into its start[^6]. A slot whose name before the
    first NUL is not valid UTF-8 is `InvalidFooter` too, refusing the
    whole archive rather than reading the slot as empty (which would
    fail only the entries that reference it). repak does none of these:
    it removes every NUL, joins the remaining bytes into the name and
    decodes them as Latin-1 (`ch as char`, which cannot fail), and an
    unmatched name simply resolves to no method[^6]. So `LZ4\0turbo` is
    `LZ4turbo` (no method, raw output) to repak, `\0Zlib` is Zlib to
    repak, and a pak with a 32-character codec FName, 0xFF padding with
    no NUL, or a CP-1252 name opens in repak; paksmith REJECTS all of
    them — a whole-archive refusal, not a per-entry difference.
    CUE4Parse refuses neither a slot with bytes after an earlier NUL nor
    one with no NUL: it strips only a slot's trailing NULs, so the bytes
    after an earlier NUL stay in its name and a slot with no NUL keeps
    all 32 bytes, and it logs a name `Enum.TryParse` does not match and
    reads it as `Unknown` rather than refusing the footer[^3].
    `LZ4\0turbo` and `\0Zlib` are both `Unknown` to it.
  - **Compression index resolution.** repak[^5] and paksmith resolve
    index `N` by position, to slot `N - 1`, empty slots included.
    CUE4Parse lists no-method followed by the named slots, skipping
    empty ones[^3], and indexes that list with `N`[^4], so `N` selects
    the `N`th named slot and an index past the named slots throws. With
    an empty first slot, `Zlib` in the second and the rest empty, index
    `1` is an unknown method (a typed error) to paksmith, no method (raw
    bytes) to repak, and Zlib to CUE4Parse; index `2` is Zlib to
    paksmith and repak and out of range to CUE4Parse. Had the third
    slot held `Oodle`, CUE4Parse would read index `2` as Oodle. At the
    cited revision CUE4Parse also reads only 4 of a V9 footer's 5
    slots[^3]; CUE4Parse commit `9047e54` and later read all 5. Which
    writers, if any, leave an empty slot before a named one is not
    settled here.
  - **V8A default decoding.** `PakVersion::try_from(8)` returns `V8B`;
    callers bypassing the footer parser get the wrong variant. repak and
    CUE4Parse handle this similarly. Full disambiguation table in
    Variants → *V8A vs V8B*.

## Paksmith implementation

**Parser modules:**
- `crates/paksmith-core/src/container/pak/version.rs` — `PakVersion`,
  footer-size constants, `PAK_MAGIC`.
- `crates/paksmith-core/src/container/pak/footer.rs` — `PakFooter`, the
  footer parser, V8A/V8B disambiguation logic.
- `crates/paksmith-core/src/container/pak/mod.rs` — `PakReader`,
  `MAX_UNCOMPRESSED_ENTRY_BYTES`, the `ContainerReader` trait impl.
- `crates/paksmith-core/src/container/pak/index/mod.rs` — `PakIndex`
  dispatcher, FNV-1a constants.
- `crates/paksmith-core/src/container/pak/index/flat.rs` — flat-index
  parser, `max_flat_index_entries`, `entry_min_record_bytes`.
- `crates/paksmith-core/src/container/pak/index/path_hash.rs` — path-hash +
  encoded directory index parser, `max_index_bytes`, `max_fdi_bytes`,
  `max_full_path_bytes_per_fdi_byte`. The FDI paths naming one
  non-encoded record share its header instead of each copying it, the
  blocks the walk decodes from encoded entries are charged against the
  EntryData blob's length, and the paths it builds against the FDI's.
- `crates/paksmith-core/src/container/pak/index/entry_header.rs` —
  `PakEntryHeader`, `EntryCommon`, `CompressionFieldWidth`,
  `max_blocks_per_entry`.
- `crates/paksmith-core/src/container/pak/index/compression.rs` —
  `CompressionMethod`, `CompressionBlock`.

**Status:** `complete`.

**Public surface:**
- `pub struct PakReader` — `open()`, `with_read_budget()`, `entries()`,
  `read_entry(path)`, `read_entry_to(path, writer)`, `verify_index()`,
  `verify_entry(path)`, `verify()`. The archive-level integrity bit is
  reachable through the
  `ContainerReader::claims_integrity()` trait method (the inherent
  `archive_claims_integrity()` is private), and
  `ContainerReader::entry_integrity(&meta)` classifies one entry's
  stored claim against it, yielding
  `EntryIntegrity::{NotInIndex, NoClaim, Stripped, Claim}`.
  `IntegritySurvey` counts those states over an archive's entries, per
  path, so paths that share one record count once each. Its
  `mixes_hash_presence()` holds when some entry carries a claim and some
  other is `NotInIndex` or `NoClaim`. It is information only: no read or
  verify fails on it. `verify()` returns one as
  `VerifyStats::integrity()`. Each
  `EntryMetadata` from `entries()` carries a `payload_extent()`, the span
  a read or verify of the entry may touch: from the record's offset
  through its header copy and payload (`compressed_size`, or
  `uncompressed_size` if larger for a stored entry, aligned to 16 when
  encrypted), widened from v5 to `offset +` each compression block's
  end. v3-v4 block offsets are file-relative, and no read or verify
  follows them, so their blocks are left out. `verify()` and a budgeted
  reader (§*Implementation hardening*) charge these to a
  `PayloadLedger`, which a caller reading every entry can use too.
- `pub fn container::open_with(path, key, &OpenOptions)` — `open()` with
  options; `OpenOptions::with_read_budget()` asks for a budgeted reader.
  A reader that reports it didn't apply an option is refused with
  `PaksmithError::InvalidArgument`; pak's reader applies every option.
- `ContainerReader::verify_archive()` — `verify()`'s report through the
  trait object, and `None` from a reader that doesn't override it.
  `container` re-exports `VerifyStats` and `RegionVerifyState`.
- `ContainerReader::entry_metadata(path)` — one entry's `EntryMetadata`
  by its exact raw path, or `None`. Pak answers from its index in O(1),
  charges no read budget, and finds an encrypted entry with no key.
- `pub struct PakFooter` — `version()`, `index_offset()`, `index_size()`,
  `index_hash()`, `is_encrypted()`, `encryption_key_guid()`, `frozen_index()`.
- `pub enum PakVersion` — `Initial`, `NoTimestamps`, …, `Fnv64BugFix`
  (`#[non_exhaustive]`). `wire_version()` returns the on-disk u32.
- `pub enum PakEntryHeader` — `Inline { common, … }`, `Encoded { common }`.
- `pub enum CompressionMethod` — `None`, `Zlib`, `Oodle`, etc.
- `pub const PAK_MAGIC: u32 = 0x5A6F_12E1`.

**Error variants** (selected — see `crates/paksmith-core/src/error.rs` for
the full enum):
- `PaksmithError::UnsupportedVersion { version }` — a version or
  version-specific feature paksmith does not read: for example a version
  outside 3–11, a frozen V9 index, or a compressed entry in a V3/V4
  archive (a zlib or gzip one read, or a zlib, gzip or Oodle one verified
  unless it is encrypted).
- `PaksmithError::InvalidFooter { fault: InvalidFooterFault::* }` —
  `OtherUnpromoted { reason }` (catch-all for magic mismatch and the other
  footer faults not yet promoted to typed variants),
  `IndexRegionOffsetOverflow { offset, size }`,
  `IndexRegionPastFileSize { offset, size, file_size }`.
- `PaksmithError::InvalidIndex { fault: IndexParseFault::* }` —
  `BoundsExceeded { field: WireField, value, limit, unit, path }` (every
  cap-exceeded case surfaces this with a specific `WireField` discriminant
  — `UncompressedSize` / `FlatEntryCount` / `IndexSize` / `FdiSize` / … —
  except where an encrypted index reports `Decryption`, per
  §*Implementation hardening*),
  `FStringMalformed`, `PhiFdiInconsistency`, `AllocationFailed`, …
- `PaksmithError::HashMismatch { target, expected, actual }` — index or
  entry SHA1 verification failure.
- `PaksmithError::IntegrityStripped { target: HashTarget }` — verification
  asked for a target whose hash field is zero on an archive that claims
  integrity (non-zero index hash). Fires for `Inline` entries with zero
  SHA1 (strip detection), and also for the FDI/PHI region hashes when
  `verify_region` finds them zero. Not fired for v10+ `Encoded` entries,
  which naturally omit SHA1 and surface as `Ok(SkippedNoHash)`.
- `PaksmithError::EntryNotFound { path }`.
- `PaksmithError::MountPoint { archive, mount_point, fault }` —
  `Mount::at_mount_point` refuses the archive's mount point:
  `MountPointFault::TooLong`, `NotEngineRelative`, `EscapesRoot`,
  `InvalidSegment` or `UnportableSegment` (Known divergences → *Mount
  points*).

**Cap constants:** see Caps & limits.

**Test files:** in-source `mod tests` blocks in each module above, plus
integration tests under `crates/paksmith-core/tests/` (notably
`pak_integration.rs`, `footer_proptest.rs`) and the comprehensive synthetic
fixtures generated by `paksmith-fixture-gen` and cross-validated against
`trumank/repak`.

**Phase plan:** `docs/plans/phase-1-foundation.md`.

### Read order across archives

A game ships several archives, and a path two of them hold is read from
the one that ranks higher. CUE4Parse ranks an archive by its file name
alone[^16]: a name ending `_P.pak`, `_P.utoc` or `_P.o.utoc`, ignoring
ASCII case, is a patch and adds 100 × k to a base order of 3, where k is
N + 1 when the text between the name's last two `_` is an `int` N of at
least 1, and 1 otherwise. The product is unchecked `uint` arithmetic, so
it wraps modulo 2^32 from N = 42,949,672: `_2147483647_P` adds 0 and
ties a plain archive. The base order does not depend on the
archive's directory. retoc ranks IoStore containers by
`(name == "global", chunk version, base name)`[^17]: `_P` is chunk
version 1 and `_N_P` is N + 2, so retoc ranks `_0_P` above `_P` where
CUE4Parse ranks them equal, and its `_P` match is case-sensitive, so a
`_p` name is no patch to it. Neither ranks by pakchunk number:
CUE4Parse ignores it, and retoc compares base names as text, its own
test expecting `pakchunk2` to rank above `pakchunk17`, which ranks above
`pakchunk10`.

`paksmith_core::container::mount_order` takes CUE4Parse's levels: 0 for
a plain archive, 1 for `_P` and `_0_P`, and N + 1 for `_N_P` with N from
1 to `i32::MAX`, written as ASCII digits after an optional `+`. A `-`
sign or a number above `i32::MAX` leaves a `_P` name at 1, as in
CUE4Parse. A name outside the `_P.<ext>` shape, such as `Mod_P_1.pak`,
is a plain archive. `mount_order` differs from CUE4Parse in two places:

- Whitespace around N leaves a `_P` name at 1, where CUE4Parse's
  `int.TryParse` accepts it, so `x_ 1_P.pak` is one level higher to
  CUE4Parse.
- Paksmith keeps N + 1 for every N up to `i32::MAX` on purpose, where
  CUE4Parse's rank wraps from N = 42,949,672, so a very large patch
  number still ranks above a smaller one.

The order among equal levels is paksmith policy. CUE4Parse looks a path
up from the highest read order down and takes the first file set
holding it, but keeps its file sets, each added with its read order, in
a `ConcurrentBag`, whose enumeration order is unspecified[^18]. FModel's
patched-files view keeps the later-enumerated of two equal archives[^19].
Paksmith orders equal levels by path, component by component, and the
later path wins. So `Paks/~mods/Mod_P.pak` overrides
`Paks/pakchunk0-WindowsNoEditor_0_P.pak`, and `X_P.pak` overrides
`X_0_P.pak`, the reverse of retoc. retoc breaks its own ties by the
container's base name, the name with `_P` stripped, so `a-x_P` beats
`a_P` there (`a-x` sorts after `a`), where path order picks `a_P`. That
base name also carries no directory, so a `~mods` directory plays no
part in retoc's order.

The order decides companions too, for a package read through
`Package::read_from_mounted_with`, as `paksmith extract` reads one. A
package's `.ubulk` and `.uptnl`, and its `.uexp` when the parse needs
one, come from the archive serving its `.uasset` when that archive
holds them, and otherwise from the highest-ranked archive that does, so
a patch can ship a `.uasset` alone and keep the base archive's `.uexp`.
A `.uexp` that only a patch ships is used only when the base archive's
`.uasset` needs a `.uexp` and its own archive has none; otherwise it
changes nothing. See
[`../asset/companion-resolution.md`](../asset/companion-resolution.md)'s
*Across mounted archives*. To rank a directory of loose files below the
archives, mount it first in the set ([`loose-files.md`](loose-files.md)).

### Finding archives in a directory

Pointed at a directory, CUE4Parse fails when it does not exist and
otherwise enumerates `*.*` under it with the caller's search
option[^20]. It upper-cases a file's extension, the text after its last
`.`, so `x.pak.bak` is no archive, and registers a `PAK` or `UTOC` file
as a container, and a `UPAK` one for one game. It skips one whose full
path holds `Binaries\ThirdParty\CEF` (case ignored),
`Binaries\Win32\host`, `Binaries\Win64\host`, `\qtwebengine_`,
`NexonPlatformWebView\ThirdParty` or `SnapversePCGameSDK`; all but the
last are written with `\`, so they match only paths that use it. A
`.uproject` file at the top makes the search recursive and stops any
container from being registered, the directory then being read as loose
files ([`loose-files.md`](loose-files.md)). FModel
builds every local provider with `SearchOption.AllDirectories`, so it
finds archives in subdirectories such as `Paks/~mods`[^21]. retoc reads
only the directory's own entries, keeps a name whose extension is
exactly `utoc`, case-sensitive, and ends the open at the first entry it
can't read[^22]. repak's CLI unpacks the archives named as its
arguments and searches no directory for them[^23].

`paksmith_core::container::discover_archives` descends subdirectories to
32 levels below the root, reads at most 262,144 directory entries and
queues or keeps at most 64 MiB of paths over the whole walk, in total,
failing past any cap rather than stopping short. It keeps a regular file
whose last extension is `pak`, ASCII case ignored, and lists a `utoc`
one, `.o.utoc` included, apart as found but not yet readable; `.ucas`
and `.sig` files are ignored. A name with nothing before its only `.`,
such as `.pak`, has no extension to paksmith, though CUE4Parse registers
it[^20]. It prunes no directory, so it is best pointed at the game's
`Content/Paks` rather than its install root. Below the root it
descends no link to a directory or Windows junction it finds while
listing, leaving it out with a notice. Off Windows it follows a link to
a regular file, listed at the link's path; on Windows it follows and
keeps no link, classifying each by its own type without touching its
target, and leaves a file link named like an archive out with a notice.
On Windows it also leaves out, with a notice and before reading its
type, an entry whose name Win32 would read as another file or a device:
one with a `:`, ending in `.` or a space, or a device name such as
`con.pak` (listing `d.` would list a sibling `d`). These checks are
made when an entry is listed: a file swapped for a link after that is
opened through the link, and a subdirectory swapped for a link to a
directory is still read through it, since Rust's standard library can't
open a directory without following one, while one swapped for a looping
link is left out. On Windows, following a link swapped in like this can
contact its target, a UNC share included. paksmith recognizes a loop by
its OS error code on Linux, Android, Apple platforms, the BSDs, illumos,
Solaris and Windows; elsewhere a looping link ends the walk. An entry
named like an archive that is neither a regular file nor a directory, a
FIFO say, or off Windows a link to one, is left out with a notice and
never opened. A subdirectory paksmith can't read, an entry whose type it
can't read or a link named like an archive that it can't follow, or on
Windows can't type, is left out with a notice, even when the path is
longer than the platform allows; a link with another name that it can't
follow or type is passed over. A failure that says nothing about the
entry, such as running out of file handles, ends the walk, as does any
failure reading the root. The archives come back in no order;
`mount_order`, above, gives them one.

## References

[^1]: `trumank/repak/repak/src/pak.rs@355b5f62f51959c7cc6dd5a51708646ef483065d` — paksmith's primary pak
    oracle for wire-format decisions; the wire-version decisions in this doc
    reflect repak's tested coverage. repak is ALSO a `paksmith-fixture-gen`
    dependency (at a different rev — see `Cargo.lock`), but how far each
    fixture is corroborated by it varies: see Verification → Fixtures, and do
    not read this footnote as a uniform round-trip claim.
[^2]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/PakFileReader.cs@ecc4878950336126f125af0747190edf474b2a21` —
    secondary oracle; cited for the FDI record-shape and compression-block
    table layout. CUE4Parse silently skips PHI cross-validation at this
    commit (it advances past the 36-byte PHI header via
    `primaryIndex.Position += 36` without invoking any hash check), so the
    PHI/FDI consistency check in paksmith (issue #131) is paksmith-specific
    hardening rather than something this oracle attests.
[^3]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/Objects/FPakInfo.cs@ecc4878950336126f125af0747190edf474b2a21` —
    footer probe sizes, the slots read for each, and the
    compression-method list build. L326 decodes each 32-byte slot whole
    and strips only its trailing NULs; L329-L333 match the name with
    `Enum.TryParse`, ignoring case, and log one that does not parse and
    read it as `Unknown`. At the same revision,
    `CUE4Parse/Compression/CompressionMethod.cs` L9-L19 lists the names
    it matches, from `None = 0` and `Zlib = 1`. `Enum.TryParse` also
    parses an integer string as the enum value it spells, per the .NET
    API reference for `System.Enum.TryParse`.
[^4]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/Objects/FPakEntry.cs@ecc4878950336126f125af0747190edf474b2a21` —
    the per-entry lookup that indexes the compression-method list with
    the entry's compression index. When the method it finds is `None`,
    L109-L110 read no block table from an inline record, and L200-L210
    read no `compressed_size` from an encoded one, taking
    `uncompressed_size`.
    L226-L229 size an encoded entry's in-data record: 53 bytes, plus
    `4 + 16 × blocks` unless its method is `None`.
[^5]: `trumank/repak/repak/src/entry.rs@355b5f62f51959c7cc6dd5a51708646ef483065d` —
    the per-entry index decode (`0` is none, `n` is slot `n - 1`) and
    the unchecked slot lookup in `read_file`. L71-L99
    (`get_serialized_size`) size the in-data record, 53 bytes at V8B+
    widths plus `4 + 16 × blocks` for a non-zero index; L229-L237 take
    that size as the start of an encoded entry's first block; and L345,
    in `read_file`, reads the in-data copy with `Entry::read` at the
    archive's version.
[^6]: `trumank/repak/repak/src/footer.rs@355b5f62f51959c7cc6dd5a51708646ef483065d` —
    L26-L29 (`Footer::read`: the GUID from V7, then the flag from V4 via
    `read_bool`, both ahead of the magic), L43-L55 (each compression
    slot's 32 bytes with every NUL dropped and the rest taken as
    `ch as char`, a name `Compression::from_str` rejects becoming no
    method), L90-L92 (the writer emits the flag from V4) and L107-L115
    (the writer starts each slot as `[0; 32]` and copies the name's
    bytes into its start); at the same revision, `repak/src/lib.rs` L68-L92
    (`Version::size`: one byte more from V4, 16 more from V7) and
    `repak/src/ext.rs` L35-L41 (`read_bool`: `1` or `0`, anything else
    an error) and L91-L97 (`write_bool` emits only `1` or `0`).
[^7]: `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/Objects/FPakInfo.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7` —
    L368-L369 (the GUID, then the flag as `!= 0`), L563-L566 (the flag
    cleared below `PakFile_Version_IndexEncryption`) and L576 (the
    61-byte `Size` probe).
[^8]: `gildor2/UEViewer/Unreal/FileSystem/UnArchivePak.cpp@a0bfb468d42be831b126632fd8a0ae6b3614f981` —
    L20-L21 (the GUID, then the flag, ahead of the magic), L58-L61 (the
    flag cleared below `PakFile_Version_IndexEncryption`) and L488 (any
    nonzero flag counts as set); at the same revision,
    `Unreal/FileSystem/UnArchivePak.h` L42 (`byte bEncryptedIndex`) and
    L48 (the 61-byte `Size`).
[^9]: `trumank/repak/README.md@355b5f62f51959c7cc6dd5a51708646ef483065d` —
    L61-L74, the compatibility table the UE-version column follows. It
    names no release for V1, V6 or V10 and gives V11 as 4.26-5.3 "as of
    writing" (L85). CUE4Parse ends V11 at UE 5.6:
    `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/PakFileReader.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7`
    L59-L63 log a version above 11 as unsupported before `GAME_UE5_7`, and
    `CUE4Parse/UE4/Pak/Objects/FPakInfo.cs` L28 at the same revision makes
    V12 `Utf8PakDirectory`.
[^10]: `trumank/repak/repak/src/pak.rs@355b5f62f51959c7cc6dd5a51708646ef483065d` —
    L489-L495: each FDI path decodes its encoded record, or clones its
    non-encoded one. At
    `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/PakFileReader.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7`
    L455-L470, an encoded offset gets a new entry per path, and every path
    naming a non-encoded record gets the same entry object, whose `Path`
    each one overwrites.
[^11]: `trumank/repak/repak/src/entry.rs@355b5f62f51959c7cc6dd5a51708646ef483065d` —
    L231-L252: `read_encoded` builds a new block `Vec` on every call
    whose entry claims a block. At
    `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/Objects/FPakEntry.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7`
    L249 and L257, decoding an encoded entry takes its block count from
    `(bitfield >> 6) & 0xffff` and allocates a block array that long.
[^12]: `trumank/repak/repak/src/pak.rs@355b5f62f51959c7cc6dd5a51708646ef483065d` —
    L455-L464 collect directories, and each directory's file names, in
    maps, so a repeated directory name keeps only its last file list and
    a name repeated in one directory collapses; after L486-L488 skip an
    `i32::MIN` offset, L496-L501 format a path for each remaining file
    and keep the last entry per path. At
    `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/PakFileReader.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7`
    L427-L449 decode each directory and file name into a pool of 256
    `char`s (UTF-16 code units), throwing on a longer one, and build a
    path string per file, and L472 keeps the last entry per path.
[^13]: `trumank/repak/repak/src/pak.rs@355b5f62f51959c7cc6dd5a51708646ef483065d` —
    L484-L488: the comment calling `i32::MIN` "a deleted/pruned entry
    sentinel in the UE5 PAK format", then the skip; L492-L494 index the
    non-encoded records unchecked. At
    `trumank/repak/repak/src/pak.rs@d594642d6a4f5a480d688e8001e43fac10a3e4d2`
    (2023-05-29), L304-L307 print a file whose offset is `0x80000000` as
    having an invalid offset and skip it. At
    `FabianFG/CUE4Parse/CUE4Parse/UE4/Pak/PakFileReader.cs@77b94fa26cde08d34e80be2ced29c8f8885ff0a7`,
    L451-L452 skip an `int.MinValue` offset, and L461-L466 log a warning
    for a negative offset past the non-encoded records and skip its file.
[^14]: `FabianFG/CUE4Parse/CUE4Parse/UE4/VirtualFileSystem/AbstractVfsReader.cs@431b529168d05c04a6738ce3afc3de303dde5179` —
    L49-L73 (`ValidateMountPoint`): L51 requires the `../../..` prefix,
    L54-L55 keep a mount point without it unchanged from `GAME_UE6_0`,
    L57-L59 take what follows the prefix and mark it bad when it is
    empty, does not start with `/`, or starts with `/.`, L61-L69 mount a
    bad one at `/`, and L71 drops the leading `/`. At the same revision,
    `CUE4Parse/UE4/Pak/PakFileReader.cs` L315 and L373 validate the
    flat and path-hash indexes' mount points, L337 concatenates the
    result with each flat-index name, and L454-L464 with each FDI
    directory and file name, dropping the directory's leading `/` when
    the mount point ends in `/`.
[^15]: `trumank/repak/repak_cli/src/main.rs@355b5f62f51959c7cc6dd5a51708646ef483065d` —
    L27-L29: `list`'s `--strip-prefix`, default `../../../` (also L39,
    L54 and L127 for the other subcommands). L222-L239: `list` joins the
    mount point and each path with `Path::join` and strips the prefix
    with `Path::strip_prefix`, failing with `PrefixMismatch` on a path
    it does not cover; L355-L390 do the same for `unpack`'s output
    paths, except that under `--include` L379-L381 skip an uncovered
    path.
[^16]: `FabianFG/CUE4Parse/CUE4Parse/UE4/VirtualFileSystem/AbstractVfsReader.cs@db6929e215a07a42bbf9027ab1c92e7d4366d0e6` —
    L41 replaces `\` with `/` in the path and takes `Name` as the text
    after the last `/`. L75-L98
    (`VerifyReadOrder`): L78 tests the three suffixes with
    `OrdinalIgnoreCase`, L82-L90 parse the text between the last two `_`
    with `int.TryParse` and require it to be at least 1, L93 adds 1 to
    it, and L97 adds 100 times the result. L81 and L93 make the
    result a `uint`, so L97's product is an unchecked `uint` multiply;
    neither `CUE4Parse/CUE4Parse.csproj` nor `Directory.Build.props`
    enables overflow checking. L100-L123
    (`GetPakOrderFromPakFilePath`) keep the per-directory orders in
    comments and return 3.
[^17]: `trumank/retoc/retoc/src/iostore.rs@885a8dae740cb1ce1e41ff2e74f67f9f0c118237` —
    L64-L81 (`sort_container_name`): L68 strips a case-sensitive `_P`,
    L71-L76 parse the text after the last remaining `_` as a `u32` and
    add 2. L241 sorts containers by that key, highest first. L434-L491
    (`test_sort_container`) pin the order, `_1_P` above `_0_P` above
    `_P`.
[^18]: `FabianFG/CUE4Parse/CUE4Parse/FileProvider/Vfs/FileProviderDictionary.cs@db6929e215a07a42bbf9027ab1c92e7d4366d0e6` —
    L13 declares a `ConcurrentBag` of file sets keyed by read order,
    L129-L153 (`AddFiles`) add each set given with the read order passed
    alongside it, and L189-L199 (`TryGetValue`) walk
    the bag by descending read order and return the first hit.
[^19]: `4sval/FModel/FModel/ViewModels/Commands/LoadCommand.cs@83e39a4268daca51502b01490644e2bcf78fe0b7` —
    L301-L321 filter the patched files to display: L310-L314 skip an entry
    only when its archive's read order is lower than that of the entry
    already kept, so of two equal archives the later one replaces the
    earlier.
[^20]: `FabianFG/CUE4Parse/CUE4Parse/FileProvider/DefaultFileProvider.cs@1f1b7ae6dc1f6e9675bccaaad05f3df12293c3a6` —
    L54-L55 throw when the directory doesn't exist. L91 makes the search
    recursive when L78 finds a `.uproject` at the top, and L104 then
    registers no container. L93 enumerates `*.*` with the search option,
    L95 takes the extension's text after its `.` with `ToUpper`, L104
    keeps `PAK` and `UTOC`, and `UPAK` for `GAME_LordOfMysteries`, and
    L106 skips a path holding one of the listed fragments.
[^21]: `4sval/FModel/FModel/ViewModels/CUE4ParseViewModel.cs@83e39a4268daca51502b01490644e2bcf78fe0b7` —
    L154-L177: each game's local provider, the default included, is
    built with `SearchOption.AllDirectories`.
[^22]: `trumank/retoc/retoc/src/iostore.rs@885a8dae740cb1ce1e41ff2e74f67f9f0c118237` —
    L189-L196 (`IoStoreBackend::open`): one `fs::read_dir` of the
    directory, `?` on each entry, and
    `path.extension() == Some(OsStr::new("utoc"))` (L194).
[^23]: `trumank/repak/repak_cli/src/main.rs@355b5f62f51959c7cc6dd5a51708646ef483065d` —
    L43-L47 take `unpack`'s inputs as a list of paths, and L320-L326
    open each one.
