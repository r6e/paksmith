//! Bulk-data wire-format types: `FByteBulkData` (per-record wire
//! reader, Phase 3b Task 3), `BulkData` (resolved-payload record,
//! Phase 3b Task 4), `BulkDataFlags` (bitfield wrapper, Phase 3b
//! Task 2), `BulkDataTier` (storage-tier enum, Phase 3b Task 1),
//! plus the cap constants below. The `BulkDataResolver` (Phase 3b
//! Task 5) is the remaining piece; it consumes `FByteBulkData` and
//! produces `BulkData`.
//!
//! # Historical: unit-struct stubs in Phase 3a
//!
//! Phase 3a Task 2 shipped `BulkData` and `FByteBulkData` as unit
//! structs so the `FormatHandler::export` signature in
//! `crate::export` and the `TypedReaderFn` signature in
//! `crate::asset::exports::dispatch` could compile against the type
//! identity before 3b's wire-format implementation landed. The
//! unit-struct shape was chosen over `_private: ()` placeholder
//! because unit structs expose no destructurable FIELD surface,
//! so 3b's widening to fields-bearing doesn't break any
//! field-destructure pattern (none could exist on a unit struct).
//!
//! # Cap constants
//!
//! Caps follow the project-wide convention of living in the module
//! that uses them, mirroring `container/pak/mod.rs::MAX_UNCOMPRESSED_ENTRY_BYTES`,
//! `asset/name_table.rs::MAX_NAME_TABLE_ENTRIES`, and
//! `asset/property/bag.rs::MAX_PROPERTY_DEPTH`. Each cap has a
//! `#[cfg(feature = "__test_utils")]` accessor so the boundary
//! integration tests read the live value rather than duplicating
//! the constant. The plan's `seams.rs` location is rejected —
//! `seams.rs` is OOM-injection-only.

use crate::error::CompanionFileKind;

/// Maximum decompressed bulk-data payload size (8 GiB). Shares the
/// 8 GiB ceiling with `MAX_UNCOMPRESSED_ENTRY_BYTES` in
/// `container::pak` by convention — a single `FByteBulkData` record
/// can't exceed an entry's worst-case decompressed size. The two
/// caps are not const-linked because `MAX_UNCOMPRESSED_ENTRY_BYTES`
/// is `pub(in crate::container::pak)` (visibility intentional;
/// container-internal). Reviewers changing either constant must
/// re-pair the value here.
pub(crate) const MAX_BULK_DATA_SIZE: u64 = 8 * 1024 * 1024 * 1024;

/// Maximum compressed bulk-data payload size on disk (512 MiB).
/// Tighter than `MAX_BULK_DATA_SIZE` (8 GiB) — defense-in-depth
/// against a crafted record whose `SizeOnDisk` (compressed bytes
/// for `BULKDATA_SerializeCompressedZLIB`) approaches the
/// decompressed cap. Limits the bytes we read off disk before any
/// decompression attempt; the 8 GiB decompressed cap then bounds
/// the post-decompression buffer separately. Mirrors the
/// `MAX_USMAP_COMPRESSED_SIZE` (64 MiB) / `MAX_USMAP_DECOMPRESSED_SIZE`
/// (256 MiB) pair in `asset/mappings.rs` — the 1:16 compressed-to-
/// decompressed ratio matches the per-package budget headroom
/// (`MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE` = 16 GiB / per-record
/// decompressed = 8 GiB). Real-world `.ubulk` records compressed
/// top out around 50–100 MB; 512 MiB gives ~5x typical headroom.
pub(crate) const MAX_BULK_DATA_COMPRESSED_SIZE: u64 = 512 * 1024 * 1024;

/// Maximum `.ubulk` / `.uptnl` file size (16 GiB). Bounds the seek
/// window for streaming-tier records before any allocation. The
/// same constant applies to both companion files; the resolver
/// reuses it for both `BulkDataTier::Streaming` and
/// `BulkDataTier::OptionalStreaming` lazy loads.
pub(crate) const MAX_UBULK_FILE_SIZE: u64 = 16 * 1024 * 1024 * 1024;

/// Maximum `FByteBulkData` records per export. Real cooked content
/// rarely exceeds ~8 records (one per mip + duplicates). Cap at 256
/// to prevent a malformed export claiming N records and driving
/// allocation amplification. Enforced at `Package::insert_bulk_records`
/// (closing the typed-reader bypass loophole) and at typed-reader
/// sites in Phase 3e/3g/3h via a per-export counter pattern.
pub(crate) const MAX_BULK_DATA_RECORDS_PER_EXPORT: usize = 256;

/// Global budget on cumulative resolved bulk-data bytes per Package
/// (16 GiB). Without this, N exports × `MAX_BULK_DATA_RECORDS_PER_EXPORT`
/// × `MAX_BULK_DATA_SIZE` would be unbounded heap commitment.
/// Enforced by the resolver's running accumulator BEFORE allocation
/// (see plan Design Decision #14).
pub(crate) const MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE: u64 = 16 * 1024 * 1024 * 1024;

/// Smallest chunk size a zlib bulk record of more than one chunk may
/// name, which bounds how many chunks, and so decoder resets, one
/// record holds (#846): 32 KiB, a quarter of
/// `LOADING_COMPRESSION_CHUNK_SIZE` and the chunk size before UE3
/// object version 369.
const MIN_BULK_DATA_CHUNK_SIZE: i64 = 32_768;

/// v2 chunked-framing header tag: `PACKAGE_FILE_TAG` in the low 32
/// bits, `0x22222222` in the high 32. Written as a literal because
/// any derivation from [`crate::asset::version::PACKAGE_FILE_TAG`]
/// (`|`, `^`, `+` over disjoint bit halves) is operator-mutation-
/// equivalent and unkillable; the pair-anchor relation to
/// `PACKAGE_FILE_TAG` is pinned by
/// `framing_constants_pin_expected_values` instead. A tag record
/// carrying this value means the framing header inserts an inline
/// compression-format byte before the summary record. Verified
/// against the CUE4Parse reference
/// (`FArchive.SerializeCompressedNew`) and independent community
/// decoders (Remnant-2-Save-Parser, revision-go).
const ARCHIVE_V2_HEADER_TAG: u64 = 0x2222_2222_9E2A_83C1;

/// Fallback compression-chunk size (128 KiB) when the tag record's
/// chunk-size field carries the legacy `PACKAGE_FILE_TAG` sentinel
/// instead of a real size. Mirrors the reference decoder's
/// `LOADING_COMPRESSION_CHUNK_SIZE`.
const LOADING_COMPRESSION_CHUNK_SIZE: i64 = 131_072;

/// Wire size of one `FCompressedChunkInfo`: two little-endian i64s
/// (UE4+; the pre-UE4 u32 layout is below paksmith's version floor).
const CHUNK_INFO_WIRE_SIZE: usize = 16;

/// Test-only accessor for `MAX_BULK_DATA_SIZE` (8 GiB). Integration
/// tests in `paksmith-core-tests` read the live value via this
/// accessor so boundary fixtures stay synchronized with cap changes.
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_bulk_data_size() -> u64 {
    MAX_BULK_DATA_SIZE
}

/// Test-only accessor for `MAX_BULK_DATA_COMPRESSED_SIZE` (512 MiB).
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_bulk_data_compressed_size() -> u64 {
    MAX_BULK_DATA_COMPRESSED_SIZE
}

/// Test-only accessor for `MAX_UBULK_FILE_SIZE` (16 GiB).
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_ubulk_file_size() -> u64 {
    MAX_UBULK_FILE_SIZE
}

/// Test-only accessor for `MAX_BULK_DATA_RECORDS_PER_EXPORT` (256).
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_bulk_data_records_per_export() -> usize {
    MAX_BULK_DATA_RECORDS_PER_EXPORT
}

/// Test-only accessor for `MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE`
/// (16 GiB).
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn max_total_bulk_data_bytes_per_package() -> u64 {
    MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE
}

/// Test-only accessor for `MIN_BULK_DATA_CHUNK_SIZE` (32 KiB).
#[cfg(feature = "__test_utils")]
#[must_use]
pub fn min_bulk_data_chunk_size() -> i64 {
    MIN_BULK_DATA_CHUNK_SIZE
}

/// Identifies where a resolved `FByteBulkData` record's bytes live.
///
/// The resolver dispatches on each record, top row first:
///
/// | Record | Tier |
/// |--------|------|
/// | In-stream (`FByteBulkData::in_stream_offset`) | [`Self::Inline`] / [`Self::UexpResident`] by that position |
/// | `BULKDATA_OptionalPayload` + `PayloadInSeperateFile` | [`Self::OptionalStreaming`] |
/// | `BULKDATA_PayloadInSeperateFile` (no `OptionalPayload`) | [`Self::Streaming`] |
/// | `BULKDATA_PayloadAtEndOfFile` + offset < `total_header_size` | [`Self::Inline`] |
/// | `BULKDATA_PayloadAtEndOfFile` + offset ≥ `total_header_size` | [`Self::UexpResident`] |
///
/// `#[non_exhaustive]` reserves the right for Phase 8 (IoStore) to
/// extend with additional tiers (e.g. partition-spanning streaming)
/// without an SemVer-major bump.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[non_exhaustive]
pub enum BulkDataTier {
    /// Payload bytes live in the parent `.uasset` body (resolved
    /// offset < `total_header_size`).
    Inline,
    /// Payload bytes live in the `.uexp` companion body (resolved
    /// offset ≥ `total_header_size`).
    UexpResident,
    /// Payload bytes live in the `.ubulk` companion file, at the
    /// fixed-up offset from its start.
    Streaming,
    /// Payload bytes live in the `.uptnl` companion file (the
    /// `BULKDATA_OptionalPayload` tier). Lazy-loaded; absence of
    /// `.uptnl` produces
    /// `MissingCompanionFile { kind: CompanionFileKind::Uptnl }`.
    OptionalStreaming,
}

impl std::fmt::Display for BulkDataTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Inline => "inline",
            Self::UexpResident => "uexp-resident",
            Self::Streaming => "streaming",
            Self::OptionalStreaming => "optional-streaming",
        };
        f.write_str(s)
    }
}

/// `u32` bitfield wrapper for `FByteBulkData.BulkDataFlags`. Catalog
/// at `docs/formats/texture/mips-and-streaming.md` §BulkDataFlags;
/// canonical wire-format reference at `docs/formats/asset/bulk-data.md`.
///
/// The newtype wraps the raw `u32` from the wire. Construction is via
/// [`From<u32>`] (`BulkDataFlags::from(raw_u32)`) — the inner field is
/// private to prevent callers bypassing [`Self::validate`] by
/// constructing arbitrary bit patterns with a tuple-constructor. This
/// mirrors the [`crate::Sha1Digest`] private-field convention.
///
/// Bits 19-27 and bit 31 are reserved; [`Self::validate`] rejects them.
///
/// `serde::Serialize` is derived so `Asset::*` variants carrying
/// flags (3e/3g/3h typed readers) get clean JSON output via the
/// existing externally-tagged serialization.
///
/// **Naming note:** the engine bit `BULKDATA_PayloadInSeperateFile`
/// preserves a wire-source typo (`Seperate`). The Rust API uses
/// the corrected English spelling on accessors for readability;
/// the constant `FLAG_PAYLOAD_IN_SEPARATE_FILE` follows the same
/// convention. The wire-source spelling is documented on the
/// accessor to keep grepping engine sources tractable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub struct BulkDataFlags(u32);

impl From<u32> for BulkDataFlags {
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

// Named-bit constants. The flags are documented in
// `docs/formats/texture/mips-and-streaming.md` §BulkDataFlags. The
// engine source preserves the `Seperate` typo on bit 8; the Rust
// constant follows English conventions for consistency with the
// accessor method name.
//
// `#[allow(dead_code)]`: each constant is pinned by
// `flag_constants_pin_expected_values`, so `#[expect]` would falsely
// fire under test cfg.
pub(crate) const FLAG_PAYLOAD_AT_END_OF_FILE: u32 = 0x0000_0001;
const FLAG_SERIALIZE_COMPRESSED_ZLIB: u32 = 0x0000_0002;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_FORCE_SINGLE_ELEMENT: u32 = 0x0000_0004;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_SINGLE_USE: u32 = 0x0000_0008;
pub(crate) const FLAG_COMPRESSED_LZO: u32 = 0x0000_0010;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_UNUSED: u32 = 0x0000_0020;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_FORCE_INLINE_PAYLOAD: u32 = 0x0000_0040;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_FORCE_STREAM_PAYLOAD: u32 = 0x0000_0080;
pub(crate) const FLAG_PAYLOAD_IN_SEPARATE_FILE: u32 = 0x0000_0100;
const FLAG_SERIALIZE_COMPRESSED_BITWINDOW: u32 = 0x0000_0200;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_FORCE_NOT_INLINE: u32 = 0x0000_0400;
pub(crate) const FLAG_OPTIONAL_PAYLOAD: u32 = 0x0000_0800;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_MEMORY_MAPPED: u32 = 0x0000_1000;
const FLAG_SIZE_64_BIT: u32 = 0x0000_2000;
const FLAG_DUPLICATE_NON_OPTIONAL: u32 = 0x0000_4000;
const FLAG_BAD_DATA_VERSION: u32 = 0x0000_8000;
pub(crate) const FLAG_NO_OFFSET_FIXUP: u32 = 0x0001_0000;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_WORKSPACE_DOMAIN: u32 = 0x0002_0000;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_LAZY_LOADABLE: u32 = 0x0004_0000;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_ALWAYS_ALLOW_DISCARD: u32 = 0x1000_0000;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_HAS_ASYNC_READ_PENDING: u32 = 0x2000_0000;
#[allow(
    dead_code,
    reason = "documented bit catalog; not all accessors live yet"
)]
const FLAG_DATA_IS_MEMORY_MAPPED: u32 = 0x4000_0000;

/// Mask of every documented allocated bit (bits 0-18 + 28-30).
/// Bits 19-27 and bit 31 are reserved and trigger
/// `UnknownBulkDataFlags` in [`BulkDataFlags::validate`].
const VALID_FLAG_MASK: u32 = 0x7007_FFFF;

impl BulkDataFlags {
    /// `BULKDATA_PayloadAtEndOfFile` (bit 0). Without `PayloadInSeperateFile`,
    /// the payload lives in the parent file (`.uasset` for inline,
    /// `.uexp` for uexp-resident; tier disambiguated by offset).
    #[must_use]
    pub fn payload_at_end_of_file(self) -> bool {
        (self.0 & FLAG_PAYLOAD_AT_END_OF_FILE) != 0
    }

    /// `BULKDATA_PayloadInSeperateFile` (bit 8, preserves the
    /// wire-source typo). When set, the payload lives in `.ubulk`
    /// (or `.uptnl` if `BULKDATA_OptionalPayload` is also set).
    #[must_use]
    pub fn payload_in_separate_file(self) -> bool {
        (self.0 & FLAG_PAYLOAD_IN_SEPARATE_FILE) != 0
    }

    /// `BULKDATA_OptionalPayload` (bit 11). The resolver consults it
    /// only on `payload_in_separate_file` records, routing them to
    /// `.uptnl` instead of `.ubulk`; the format doc lists how other
    /// readers treat it alone.
    #[must_use]
    pub fn optional_payload(self) -> bool {
        (self.0 & FLAG_OPTIONAL_PAYLOAD) != 0
    }

    /// `BULKDATA_NoOffsetFixUp` (bit 16). When set, `OffsetInFile`
    /// is used directly; when unset, the reader MUST add
    /// `PackageSummary::bulk_data_start_offset` to get the actual
    /// in-file position. Neither applies once an in-stream position is recorded.
    #[must_use]
    pub fn no_offset_fixup(self) -> bool {
        (self.0 & FLAG_NO_OFFSET_FIXUP) != 0
    }

    /// `BULKDATA_Unused` (bit 5). The record carries no live payload; CUE4Parse
    /// `TBulkData` early-exits (and does not skip an inline payload) when set.
    #[must_use]
    pub fn has_unused(self) -> bool {
        (self.0 & FLAG_UNUSED) != 0
    }

    /// Whether the payload bytes are serialized **in-stream**, immediately after
    /// this header in the same archive (vs. located elsewhere by `OffsetInFile`).
    ///
    /// Mirrors CUE4Parse `TBulkData`'s cursor-advance condition verbatim:
    /// `BulkDataFlags.HasFlag(BULKDATA_ForceInlinePayload)` (bit set among
    /// others), OR the flags are **exactly** `BULKDATA_LazyLoadable`, OR
    /// **exactly** `BULKDATA_None` (no flags). `PayloadAtEndOfFile` /
    /// separate-file records — the cooked-content norm — are NOT inline: their
    /// payload lives at `OffsetInFile`, so the reader leaves the cursor at the
    /// header's end. Consulted by [`FByteBulkData::read_from`] to advance past an
    /// in-stream payload so the next field reads at the right offset.
    #[must_use]
    pub fn payload_is_inline(self) -> bool {
        (self.0 & FLAG_FORCE_INLINE_PAYLOAD) != 0 || self.0 == FLAG_LAZY_LOADABLE || self.0 == 0
    }

    /// `BULKDATA_Size64Bit` (bit 13). Widens `ElementCount` and
    /// `SizeOnDisk` from 4-byte fields to 8-byte fields on the
    /// wire.
    #[must_use]
    pub fn size_64_bit(self) -> bool {
        (self.0 & FLAG_SIZE_64_BIT) != 0
    }

    /// `BULKDATA_SerializeCompressedZLIB` (bit 1). Payload is in the
    /// chunked `FCompressedChunkInfo` framing, its chunks
    /// zlib-compressed unless a v2 header names another format; the
    /// resolver must decompress after fetching `SizeOnDisk` bytes.
    #[must_use]
    pub fn is_zlib_compressed(self) -> bool {
        (self.0 & FLAG_SERIALIZE_COMPRESSED_ZLIB) != 0
    }

    /// `BULKDATA_CompressedLZO` (bit 4). An LZO1X-compressed payload
    /// in an `FCompressedChunkInfo`-style chunked framing (UE3 used a
    /// narrower u32-width chunk record than paksmith's UE4 i64 form;
    /// no in-scope fixture pins the exact UE3 shape) — and only
    /// UE3-era cooked content emits it, out of paksmith's UE4.14+
    /// cooked-asset scope. No in-scope cooker or cross-validation
    /// oracle produces it (repak cannot write it; CUE4Parse reads UE4
    /// non-ZLIB bulk as raw; only UEViewer decodes the UE3 LZO path),
    /// so the resolver fail-closes with `UnsupportedBulkCompression`.
    /// Investigated and resolved as fail-closed in #559.
    #[must_use]
    pub fn is_lzo_compressed(self) -> bool {
        (self.0 & FLAG_COMPRESSED_LZO) != 0
    }

    /// `BULKDATA_SerializeCompressedBitWindow` (bit 9). A deprecated,
    /// inert UE flag — not a distinct codec. No community reference
    /// (CUE4Parse, UEViewer) decodes it; UE4/UE5 read a BitWindow-
    /// flagged payload as raw. There is nothing to decode, so the
    /// resolver fail-closes with `UnsupportedBulkCompression`.
    /// Investigated and resolved as fail-closed in #559.
    #[must_use]
    pub fn is_bitwindow_compressed(self) -> bool {
        (self.0 & FLAG_SERIALIZE_COMPRESSED_BITWINDOW) != 0
    }

    /// `BULKDATA_DuplicateNonOptionalPayload` (bit 14). When set,
    /// additional duplicate-flags + duplicate-size + duplicate-offset
    /// fields follow `OffsetInFile` on the wire. The duplicate is a
    /// redundancy mechanism — the reader consumes its bytes but the
    /// resolver uses the primary record's offset.
    #[must_use]
    pub fn has_duplicate_non_optional(self) -> bool {
        (self.0 & FLAG_DUPLICATE_NON_OPTIONAL) != 0
    }

    /// `BULKDATA_BadDataVersion` (bit 15). When set, an extra 2-byte
    /// ushort follows `OffsetInFile`; the reader discards it and
    /// clears the flag. Sentinel for older bad-data records.
    #[must_use]
    pub fn has_bad_data_version(self) -> bool {
        (self.0 & FLAG_BAD_DATA_VERSION) != 0
    }

    /// Reject any bits outside the documented catalog (bits 19-27
    /// or bit 31). Returns the raw fault — callers wrap with their
    /// asset path via `PaksmithError::AssetParse { asset_path, fault }`.
    ///
    /// Returning the fault (not the full `PaksmithError`) avoids the
    /// "construct an empty asset_path and ask the caller to replace"
    /// pattern from earlier phases. The caller has the path on hand
    /// and wraps once at the call site.
    ///
    /// # Errors
    /// [`crate::error::AssetParseFault::UnknownBulkDataFlags`] when any
    /// reserved bit is set.
    pub fn validate(self) -> Result<(), crate::error::AssetParseFault> {
        let unknown_bits = self.0 & !VALID_FLAG_MASK;
        if unknown_bits != 0 {
            return Err(crate::error::AssetParseFault::UnknownBulkDataFlags { bits: self.0 });
        }
        Ok(())
    }

    /// `true` if any supported compression flag is set
    /// (`BULKDATA_SerializeCompressedZLIB`, `BULKDATA_CompressedLZO`,
    /// or `BULKDATA_SerializeCompressedBitWindow`).
    ///
    /// Co-locates the 3-way OR with the per-flag accessors so the
    /// resolver (Task 5) and the format handlers (3e/3g/3h) can
    /// branch on "is this record compressed?" without duplicating
    /// the bit-list logic at each call site.
    #[must_use]
    pub fn is_any_compressed(self) -> bool {
        self.is_zlib_compressed() || self.is_lzo_compressed() || self.is_bitwindow_compressed()
    }
}

/// Resolved bulk-data payload — bytes plus metadata about which
/// tier they came from and the wire-format record that described
/// them.
///
/// Produced by `BulkDataResolver::resolve` (Phase 3b Task 5).
/// Consumed by Phase 3 format handlers
/// ([`crate::export::FormatHandler::export`]) when the handler
/// needs the actual payload bytes (e.g. texture mip pixels, audio
/// PCM samples).
///
/// Owned `bytes: Vec<u8>` per Phase 3 master plan Design Decision
/// #6 — borrowing would force lifetime-parameter contamination
/// across the entire export pipeline. One allocation per resolved
/// record is acceptable; the per-package budget cap
/// (`MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE` = 16 GiB) bounds
/// cumulative allocation.
///
/// `#[non_exhaustive]` reserves the right for Phase 8 (IoStore) or
/// later phases to extend with additional metadata (e.g.
/// decompression-method record, source-file path) without an
/// SemVer-major bump. Construction routes through
/// `BulkDataResolver::resolve` — external struct-literal
/// construction is blocked at the crate boundary.
///
/// # Breaking change from 3a
///
/// Phase 3a Task 2 shipped this as `pub struct BulkData;` (unit
/// struct). 3b Task 4 widens to the fields-bearing shape below.
/// The widening breaks direct unit-literal construction
/// (`let bulk = BulkData;`) but no Phase 3a-3b code does that —
/// `GenericHandler` ignores its `&[BulkData]` argument and
/// the resolver is the only constructor.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BulkData {
    /// Resolved, post-decompression payload bytes. For uncompressed
    /// records this is a copy of the on-disk bytes; for
    /// `BULKDATA_SerializeCompressedZLIB` records this is the
    /// decompressed output.
    pub bytes: Vec<u8>,
    /// The wire-format record this payload was resolved from. Carries
    /// `flags`, `element_count`, `size_on_disk`, `offset_in_file`, `in_stream_offset`.
    /// Read-only; the resolver consumes the record metadata to
    /// route the read and never mutates it.
    pub record: FByteBulkData,
    /// Which storage tier the bytes came from — `Inline` /
    /// `UexpResident` / `Streaming` / `OptionalStreaming`. Format
    /// handlers branch on this for diagnostic output (e.g.
    /// "texture mip 0 came from `.ubulk`").
    pub tier: BulkDataTier,
}

/// One `FByteBulkData` record on the wire. Lives inside a `.uasset`
/// export's serialized data; published per-mip (textures) /
/// per-codec (audio) by the engine. Phase 3b Task 3 widens this from
/// the 3a unit-struct stub to the full fields-bearing shape.
///
/// Constructed via [`Self::read_from`] which parses the wire format
/// and enforces: the parse-time cap chain (`MAX_BULK_DATA_SIZE` for
/// uncompressed, `MAX_BULK_DATA_COMPRESSED_SIZE` for compressed);
/// negative `ElementCount` rejection (sign-extension defense);
/// reserved-bit flag rejection; and consumption of the `BadDataVersion`
/// and `DuplicateNonOptionalPayload` side-effect blocks.
///
/// Fields are `pub` so the resolver (Task 5) and the format
/// handlers (3e/3g/3h) can read them directly. Construction is via
/// [`Self::read_from`] from the wire stream; no other constructor
/// path is provided (3a's unit-struct stub is gone).
///
/// **Cap chain summary:**
///
/// - `SizeOnDisk` (compressed): ≤ `MAX_BULK_DATA_COMPRESSED_SIZE`
///   (512 MiB; fires [`crate::error::AssetParseFault::BulkDataCompressedSizeExceeded`]).
/// - `SizeOnDisk` (uncompressed): ≤ `MAX_BULK_DATA_SIZE` (8 GiB;
///   fires [`crate::error::AssetParseFault::BulkDataSizeExceeded`]).
/// - `ElementCount`: ≥ 0 (negative fires
///   [`crate::error::AssetParseFault::BulkDataElementCountNegative`]).
/// - Reserved `BulkDataFlags` bits: rejected via [`BulkDataFlags::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FByteBulkData {
    /// The wire bitfield. `BadDataVersion` is cleared after the
    /// 2-byte tail is consumed (per the format spec).
    pub flags: BulkDataFlags,
    /// Element count on the wire, widened to i64 from either i32
    /// (no `Size64Bit`) or i64 (with `Size64Bit`). Pre-validated
    /// non-negative by [`Self::read_from`].
    pub element_count: i64,
    /// Size of the payload on disk, widened to u64 from either u32
    /// (no `Size64Bit`) or u64 (with `Size64Bit`). For compressed
    /// records this is the compressed-bytes size; for uncompressed
    /// it equals the decompressed size.
    pub size_on_disk: u64,
    /// Pre-fixup offset within the containing file. The resolver
    /// adds `PackageSummary::bulk_data_start_offset` unless
    /// `BULKDATA_NoOffsetFixUp` is set (or an in-stream position
    /// was recorded). UE 4.14+ floor: always 8 bytes on the wire.
    pub offset_in_file: i64,
    /// Where an in-stream payload starts in the stitched `.uasset` +
    /// `.uexp` buffer, set by the crate's reader only when it knows where
    /// its slice starts (a package read does) and the stream held the
    /// whole payload. In-stream means [`BulkDataFlags::payload_is_inline`]
    /// without `BULKDATA_Unused`, on a classic header's flags after the
    /// `BadDataVersion` clear or a data-resource entry's legacy flags. `None` otherwise.
    /// The resolver reads such a payload here and ignores `offset_in_file`.
    pub in_stream_offset: Option<u64>,
}

impl FByteBulkData {
    /// `__test_utils`-gated constructor for integration tests outside
    /// the crate. The production parse path is [`Self::read_from`];
    /// out-of-crate tests (e.g. `paksmith-core-tests`) need to
    /// hand-construct records pointing at known offsets in synthetic
    /// fixtures, which the `#[non_exhaustive]` attribute would
    /// otherwise block via struct-literal syntax.
    #[cfg(feature = "__test_utils")]
    #[must_use]
    pub fn for_test(
        flags: BulkDataFlags,
        element_count: i64,
        size_on_disk: u64,
        offset_in_file: i64,
    ) -> Self {
        Self {
            flags,
            element_count,
            size_on_disk,
            offset_in_file,
            in_stream_offset: None,
        }
    }

    /// Parse one record from `reader`. Consumes the wire-format
    /// fields, the `BulkDataBadDataVersion` 2-byte tail (when set),
    /// and the `DuplicateNonOptionalPayload` block (when set). The
    /// `BadDataVersion` flag is cleared in the returned record per
    /// the wire-format spec.
    ///
    /// Wire shape (paksmith's UE 4.14+ floor — `BULKDATA_AT_LARGE_OFFSETS`
    /// always implied, so `OffsetInFile` is always 8 bytes):
    ///
    /// ```text
    /// u32       BulkDataFlags
    /// [i32|i64] ElementCount        (i64 iff BULKDATA_Size64Bit)
    /// [u32|u64] SizeOnDisk          (u64 iff BULKDATA_Size64Bit)
    /// i64       OffsetInFile        (always 8 bytes paksmith-floor)
    /// u16       <discarded>         (iff BULKDATA_BadDataVersion)
    /// {  u32     DuplicateFlags     (iff BULKDATA_DuplicateNonOptionalPayload)
    ///   [u32|u64] DuplicateSizeOnDisk (matched to Size64Bit)
    ///    i64     DuplicateOffsetInFile (paksmith-floor)
    /// }
    /// ```
    ///
    /// # Errors
    /// - [`AssetParseFault::UnexpectedEof`](crate::error::AssetParseFault::UnexpectedEof)
    ///   if any wire-format field can't be read.
    /// - [`AssetParseFault::UnknownBulkDataFlags`](crate::error::AssetParseFault::UnknownBulkDataFlags)
    ///   if reserved bits (19-27, 31) are set.
    /// - [`AssetParseFault::BulkDataElementCountNegative`](crate::error::AssetParseFault::BulkDataElementCountNegative)
    ///   if `ElementCount` is negative.
    /// - [`AssetParseFault::BulkDataCompressedSizeExceeded`](crate::error::AssetParseFault::BulkDataCompressedSizeExceeded)
    ///   if a compression flag is set AND `SizeOnDisk` exceeds the
    ///   512 MiB compressed cap.
    /// - [`AssetParseFault::BulkDataSizeExceeded`](crate::error::AssetParseFault::BulkDataSizeExceeded)
    ///   if `SizeOnDisk` exceeds the 8 GiB uncompressed cap.
    pub fn read_from<R: std::io::Read>(reader: &mut R, asset_path: &str) -> crate::Result<Self> {
        Self::read_from_inner(reader, asset_path, false).map(|(record, _payload)| record)
    }

    /// Context-aware record read (#642): when the owning package's
    /// `FObjectDataResource` table is non-empty, the wire form is a
    /// single `i32` index into that table (no classic header at all) —
    /// the entry supplies flags/count/size/offset. With an empty table
    /// it parses the classic wire as [`Self::read_from`] does. Every
    /// typed-reader call site routes through this (or the capturing
    /// sibling) so UE 5.2+ data-resource packages decode instead of
    /// misparsing. Unlike `read_from`, it records
    /// [`Self::in_stream_offset`] from `ctx.payload_base`, the stitched
    /// position `cur`'s slice starts at.
    pub(crate) fn read_from_ctx(
        cur: &mut std::io::Cursor<&[u8]>,
        ctx: &crate::asset::AssetContext,
        asset_path: &str,
    ) -> crate::Result<Self> {
        Self::read_from_ctx_inner(cur, ctx, asset_path, false).map(|(record, _payload)| record)
    }

    /// [`Self::read_from_ctx`], also returning an in-stream payload's bytes
    /// (`None` when there are none); a short one is an `UnexpectedEof`, and
    /// a buffer that cannot grow to hold one is `AllocationFailed`.
    /// Used by the skeletal-mesh non-inlined LOD path (#563).
    pub(crate) fn read_from_ctx_capturing_inline(
        cur: &mut std::io::Cursor<&[u8]>,
        ctx: &crate::asset::AssetContext,
        asset_path: &str,
    ) -> crate::Result<(Self, Option<Vec<u8>>)> {
        Self::read_from_ctx_inner(cur, ctx, asset_path, true)
    }

    fn read_from_ctx_inner(
        cur: &mut std::io::Cursor<&[u8]>,
        ctx: &crate::asset::AssetContext,
        asset_path: &str,
        capture_inline: bool,
    ) -> crate::Result<(Self, Option<Vec<u8>>)> {
        let (mut record, (bytes, whole)) = if ctx.data_resources.is_empty() {
            Self::read_from_inner(cur, asset_path, capture_inline)?
        } else {
            Self::read_indexed_inner(cur, ctx, asset_path, capture_inline)?
        };
        // A whole payload ends at the cursor: it is each reader's last read.
        if whole {
            record.in_stream_offset = cur
                .position()
                .checked_sub(record.size_on_disk)
                .zip(ctx.payload_base)
                .and_then(|(start, base)| base.checked_add(start));
        }
        Ok((record, bytes))
    }

    /// Read the indexed (data-resource) record form: one `i32` index
    /// into the package's `FObjectDataResource` table, translated to
    /// the classic record shape per CUE4Parse `FByteBulkDataHeader`:
    /// `flags = entry.legacy_bulk_data_flags` (verbatim classic bits),
    /// `element_count = raw_size`, `size_on_disk = serial_size`,
    /// `offset_in_file = serial_offset`. Entry offsets are ABSOLUTE
    /// (CUE4Parse applies no `BulkDataStartOffset` fix-up on this
    /// path), so `BULKDATA_NoOffsetFixUp` is set on the translated
    /// flags — the resolver's existing fix-up logic then does the
    /// right thing unchanged. Inline payload bytes still follow the
    /// `i32` in-stream and are consumed exactly like the classic path.
    ///
    /// Divergence from CUE4Parse (documented): an out-of-range index is
    /// a structured error (`DataResourceIndexOob`) — CUE4Parse rewinds
    /// 4 bytes and re-parses as a classic header, a heuristic paksmith
    /// deliberately does not copy (fail-loud over guess). A non-zero
    /// `cooked_index` (numbered `.NNN.ubulk` sidecars, post-UE5.3) is
    /// fail-closed via `UnsupportedFeature` — no numbered companion
    /// loaders exist yet.
    fn read_indexed_inner<R: std::io::Read>(
        reader: &mut R,
        ctx: &crate::asset::AssetContext,
        asset_path: &str,
        capture_inline: bool,
    ) -> crate::Result<(Self, InlinePayload)> {
        use byteorder::{LittleEndian, ReadBytesExt};

        let index = reader
            .read_i32::<LittleEndian>()
            .map_err(|_| eof_at(asset_path, crate::error::AssetWireField::DataResourceIndex))?;
        let entry = usize::try_from(index)
            .ok()
            .and_then(|i| ctx.data_resources.get(i))
            .ok_or_else(|| crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::DataResourceIndexOob {
                    index,
                    entry_count: ctx.data_resources.len(),
                },
            })?;

        if entry.cooked_index != 0 {
            return Err(crate::PaksmithError::UnsupportedFeature {
                context: format!(
                    "FObjectDataResource cooked_index={} ({asset_path}); numbered \
                     .NNN.ubulk sidecar payloads are not yet supported",
                    entry.cooked_index,
                    asset_path = crate::untrusted::clamp_path(asset_path)
                ),
            });
        }

        let flags = BulkDataFlags::from(entry.legacy_bulk_data_flags);
        flags
            .validate()
            .map_err(|fault| crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault,
            })?;
        // Entry offsets are absolute — synthesize NoOffsetFixUp so the
        // resolver skips the `bulk_data_start_offset` adjustment. Done
        // AFTER validate() (bit 16 is a valid bit; this is a semantic
        // annotation, not wire data).
        let mut flags_out = flags;
        flags_out.0 |= FLAG_NO_OFFSET_FIXUP;

        let element_count = entry.raw_size;
        if element_count < 0 {
            return Err(crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::BulkDataElementCountNegative {
                    count: element_count,
                },
            });
        }
        if entry.serial_size < 0 {
            return Err(crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::NegativeValue {
                    field: crate::error::AssetWireField::BulkDataSizeOnDisk,
                    value: entry.serial_size,
                },
            });
        }
        #[allow(clippy::cast_sign_loss, reason = "sign-checked above")]
        let size_on_disk = entry.serial_size as u64;
        Self::check_size_caps(flags, size_on_disk, asset_path)?;

        // Inline detection MUST see the raw wire flags, not `flags_out`:
        // `payload_is_inline` has exact-equality arms (`== 0`,
        // `== LAZY_LOADABLE`) that the synthesized NoOffsetFixUp bit
        // would defeat. CUE4Parse gates its `Ar.Position += SizeOnDisk`
        // advance on the raw LegacyBulkDataFlags. No BadDataVersion
        // normalization happens here either — deliberately: CUE4Parse's
        // DataResourceMap branch returns the legacy flags VERBATIM (the
        // BadDataVersion clear + 2-byte tail skip are classic-path-only
        // code), so a BadDataVersion-only (0x8000) entry is NOT
        // BULKDATA_None on this path and its payload is NOT consumed.
        // Pinned by `read_from_ctx_indexed_bad_data_version_not_inline`.
        let inline_payload =
            Self::consume_inline(reader, flags, size_on_disk, capture_inline, asset_path)?;

        Ok((
            Self {
                flags: flags_out,
                element_count,
                size_on_disk,
                offset_in_file: entry.serial_offset,
                in_stream_offset: None,
            },
            inline_payload,
        ))
    }

    /// The compressed/uncompressed size-cap chain, shared by the
    /// classic and indexed read paths so the caps cannot drift. #642.
    fn check_size_caps(
        flags: BulkDataFlags,
        size_on_disk: u64,
        asset_path: &str,
    ) -> crate::Result<()> {
        let is_compressed = flags.is_any_compressed();
        if is_compressed && size_on_disk > MAX_BULK_DATA_COMPRESSED_SIZE {
            return Err(crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::BulkDataCompressedSizeExceeded {
                    size: size_on_disk,
                    cap: MAX_BULK_DATA_COMPRESSED_SIZE,
                },
            });
        }
        if size_on_disk > MAX_BULK_DATA_SIZE {
            return Err(crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::BulkDataSizeExceeded {
                    size: size_on_disk,
                    cap: MAX_BULK_DATA_SIZE,
                },
            });
        }
        Ok(())
    }

    /// In-stream inline-payload consumption, shared by the classic and
    /// indexed read paths (#642): for a non-zero, non-`Unused`,
    /// inline-flagged payload, consume `size_on_disk` bytes — captured
    /// for the caller when `capture_inline`, drained to a sink
    /// otherwise. Mirrors CUE4Parse `TBulkData`'s
    /// `Ar.Position += Header.SizeOnDisk` advance.
    fn consume_inline<R: std::io::Read>(
        reader: &mut R,
        flags: BulkDataFlags,
        size_on_disk: u64,
        capture_inline: bool,
        asset_path: &str,
    ) -> crate::Result<InlinePayload> {
        let in_stream = !flags.has_unused() && flags.payload_is_inline();
        if size_on_disk != 0 && in_stream {
            if capture_inline {
                let mut buf = Vec::new();
                let read = crate::fallible_read::read_to_end_within(
                    &mut std::io::Read::take(reader.by_ref(), size_on_disk),
                    &mut buf,
                    usize::try_from(size_on_disk).unwrap_or(usize::MAX),
                    crate::error::asset_reserved(
                        asset_path,
                        crate::seams::AssetSeam::BulkDataBytes,
                    ),
                    crate::PaksmithError::Io,
                )?;
                if read as u64 != size_on_disk {
                    return Err(eof_at(
                        asset_path,
                        crate::error::AssetWireField::BulkDataInlinePayload,
                    ));
                }
                Ok((Some(buf), true))
            } else {
                let drained = std::io::copy(
                    &mut std::io::Read::take(reader.by_ref(), size_on_disk),
                    &mut std::io::sink(),
                )
                .map_err(crate::PaksmithError::Io)?;
                Ok((None, drained == size_on_disk))
            }
        } else {
            Ok((None, in_stream))
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "wire-format reader with sequential field parses + cap checks + side-effect-block consumption; splitting would replace one cohesive reader with three indirect helpers + an orchestrator. Same pattern as `AssetParseFault`'s Display impl in `error.rs`."
    )]
    fn read_from_inner<R: std::io::Read>(
        reader: &mut R,
        asset_path: &str,
        capture_inline: bool,
    ) -> crate::Result<(Self, InlinePayload)> {
        use byteorder::{LittleEndian, ReadBytesExt};

        let raw_flags = reader
            .read_u32::<LittleEndian>()
            .map_err(|_| eof_at(asset_path, crate::error::AssetWireField::BulkDataFlags))?;
        let flags = BulkDataFlags::from(raw_flags);
        flags
            .validate()
            .map_err(|fault| crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault,
            })?;

        // ElementCount + SizeOnDisk widen to 64-bit when Size64Bit set.
        let element_count: i64 = if flags.size_64_bit() {
            reader.read_i64::<LittleEndian>()
        } else {
            reader.read_i32::<LittleEndian>().map(i64::from)
        }
        .map_err(|_| {
            eof_at(
                asset_path,
                crate::error::AssetWireField::BulkDataElementCount,
            )
        })?;

        // Sign-check ElementCount BEFORE casting to unsigned anywhere
        // downstream. Negative values are wire corruption or
        // sign-extension attacks.
        if element_count < 0 {
            return Err(crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::BulkDataElementCountNegative {
                    count: element_count,
                },
            });
        }

        // HARDENING DEVIATION FROM REFERENCE: CUE4Parse reads
        // `SizeOnDisk` under Size64Bit as `(uint) Ar.Read<long>()`
        // (truncates upper 32 bits to low 32 bits → effective max
        // ~4 GiB). paksmith reads the full u64 — strictly safer:
        // upper-bit-set values are caught by `MAX_BULK_DATA_SIZE`
        // (8 GiB) instead of silently masked to small numbers.
        // Legitimate cooked content has SizeOnDisk well under 4 GiB,
        // so behavior matches the reference for valid wire input.
        // The 8 GiB cap meaningfully bounds attacker-crafted records
        // that would otherwise truncate to small values. See
        // `docs/formats/asset/bulk-data.md` §SizeOnDisk for the
        // documented paksmith policy.
        let size_on_disk: u64 = if flags.size_64_bit() {
            reader.read_u64::<LittleEndian>()
        } else {
            reader.read_u32::<LittleEndian>().map(u64::from)
        }
        .map_err(|_| eof_at(asset_path, crate::error::AssetWireField::BulkDataSizeOnDisk))?;

        // Cap chain: compressed cap fires first (tighter) when any
        // compression flag is set; uncompressed cap otherwise. The
        // compression-aware split prevents a zlib bomb from reading
        // 8 GiB of compressed bytes off disk before the resolver
        // even sees the record. Shared with the indexed path (#642).
        Self::check_size_caps(flags, size_on_disk, asset_path)?;

        let offset_in_file = reader.read_i64::<LittleEndian>().map_err(|_| {
            eof_at(
                asset_path,
                crate::error::AssetWireField::BulkDataOffsetInFile,
            )
        })?;

        // Side-effect blocks per the wire-format spec.
        let mut flags_out = flags;
        if flags.has_bad_data_version() {
            // 2-byte ushort discarded; the flag is cleared so
            // downstream consumers don't see it set. `let _ =` here
            // silences `unused_results` on the returned `u16`.
            let _ = reader.read_u16::<LittleEndian>().map_err(|_| {
                eof_at(
                    asset_path,
                    crate::error::AssetWireField::BulkDataBadDataVersionTail,
                )
            })?;
            // Same-module access to the private inner u32 — the
            // private-field invariant is about preventing EXTERNAL
            // bypass of `validate()`, not blocking the parser from
            // mutating fields it just constructed.
            flags_out.0 &= !FLAG_BAD_DATA_VERSION;
        }
        if flags.has_duplicate_non_optional() {
            // Skip duplicate block: 4 (DupFlags u32) + [4|8] (DupSize)
            // + 8 (DupOffset). Total: 16 or 20 bytes.
            let size_field_width = if flags.size_64_bit() { 8 } else { 4 };
            let total_skip = 4 + size_field_width + 8;
            let mut sink = [0u8; 20];
            reader.read_exact(&mut sink[..total_skip]).map_err(|_| {
                eof_at(
                    asset_path,
                    crate::error::AssetWireField::BulkDataDuplicateBlock,
                )
            })?;
        }

        // In-stream inline payload: CUE4Parse `TBulkData` advances the archive
        // past the payload bytes (`Ar.Position += Header.SizeOnDisk`) when they
        // are serialized inline (after the header in the same archive), so a
        // subsequent field reads at the right offset. paksmith reads `R: Read`
        // (no `Seek`), so it consumes the bytes — into a sink by default, or
        // captured for the caller when `capture_inline`. Consumption logic
        // shared with the indexed path (#642) via `consume_inline`.
        //
        // `flags_out` (post-BadDataVersion-clear) is deliberate here, unlike
        // the indexed path's raw `flags`: CUE4Parse's classic header clears
        // BadDataVersion BEFORE `TBulkData` runs its inline gate, so the
        // post-clear value IS the oracle's gate input (raw `0x8000` must gate
        // as `None` → inline). The indexed path differs only because its
        // mutation ADDS a synthetic non-wire bit the oracle never sees.
        // Pinned by `read_inline_skip_uses_post_bad_data_version_clear_flags`.
        let inline_payload =
            Self::consume_inline(reader, flags_out, size_on_disk, capture_inline, asset_path)?;

        Ok((
            Self {
                flags: flags_out,
                element_count,
                size_on_disk,
                offset_in_file,
                in_stream_offset: None,
            },
            inline_payload,
        ))
    }
}

/// `consume_inline`'s captured payload, and whether it was in-stream and whole (empty is).
type InlinePayload = (Option<Vec<u8>>, bool);

/// Constructs an `UnexpectedEof` fault wrapped in `PaksmithError::AssetParse`.
/// Inlined twice per error site in `read_from`; the helper saves the
/// repeated envelope construction.
fn eof_at(asset_path: &str, field: crate::error::AssetWireField) -> crate::PaksmithError {
    crate::PaksmithError::AssetParse {
        asset_path: asset_path.to_string(),
        fault: crate::error::AssetParseFault::UnexpectedEof { field },
    }
}

/// Build a minimal valid `FByteBulkData` record for tests that
/// need a record value but don't care about its contents (e.g.
/// `BulkData` construction tests). Mirrors the wire shape
/// `FByteBulkData::read_from` expects: u32 flags + i32
/// element_count + u32 size_on_disk + i64 offset_in_file = 20
/// bytes, all zero except the tier flag.
///
/// Module-level under `#[cfg(test)]` so other crate-internal test
/// modules (e.g. `crate::export::generic::tests`) can call it
/// without going through a private `mod tests`.
#[cfg(test)]
pub(crate) fn make_zero_record() -> FByteBulkData {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&FLAG_PAYLOAD_AT_END_OF_FILE.to_le_bytes());
    bytes.extend_from_slice(&0_i32.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(&0_i64.to_le_bytes());
    let mut cur = std::io::Cursor::new(bytes);
    FByteBulkData::read_from(&mut cur, "test.uasset").expect("zero record parses")
}

/// Wrap `load` so each call bumps the returned counter, for tests that pin
/// how many times a companion loader runs.
#[cfg(all(test, feature = "__test_utils"))]
pub(crate) fn counting_loader(
    load: impl Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static,
) -> (
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    impl Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static,
) {
    let loads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tally = std::sync::Arc::clone(&loads);
    (loads, move || {
        let _ = tally.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        load()
    })
}

/// Resolves `FByteBulkData` records into materialized payload bytes
/// across all four storage tiers (Inline / UexpResident / Streaming /
/// OptionalStreaming).
///
/// Constructed by `Package::read_from_inner` via `BulkDataResolver::new`
/// (`pub(crate)`); test helpers use `new_for_test` / `new_for_test_with_ubulk` /
/// `new_for_test_with_uptnl` (all `#[cfg(feature = "__test_utils")]`-gated).
///
/// # Defense chain
///
/// `resolve()` and `resolve_charged()` enforce, in order:
///
/// 1. Unsupported compression rejection (`LZO` / `BitWindow` fire
///    `UnsupportedBulkCompression` — fail-closed, #559).
/// 2. Offset fix-up: `OffsetInFile + bulk_data_start_offset` checked
///    via `checked_add`; fires `BulkDataOffsetFixupOverflow` on
///    overflow OR negative result. An in-stream payload skips it and
///    uses its recorded position.
/// 3. Tier dispatch: an in-stream payload → `Inline`/`UexpResident` by
///    its position; `payload_in_separate_file` →
///    `Streaming`/`OptionalStreaming` via lazy companion loaders,
///    each run at most once;
///    `payload_at_end_of_file` → `Inline`/`UexpResident` based on
///    `resolved_offset` vs `total_header_size`. Neither, with no
///    in-stream position recorded, fires `BulkDataNoTierFlag`.
/// 4. Bounds: `resolved_offset + size_on_disk` checked against the
///    source slice length (`BulkDataEndOffsetOverflow` on `u64`
///    overflow, `BulkDataOffsetOob` on OOB).
///
///    4b. Bulk-read ledger (`resolve_charged`, and `resolve_all` with one
///    per call): `size_on_disk` is charged against the record's source;
///    a charge that takes the source's total past its length fires
///    `BulkDataParseReadsExceedSource` (`BulkDataExportReadsExceedSource`
///    from `resolve_all`), and nothing is refunded.
/// 5. Per-package budget: the record's claim (`budget_claim`) is added
///    to the cumulative bytes-resolved counter BEFORE allocation, only
///    if the total stays within the cap, else
///    `BulkDataPackageBudgetExceeded`. It is given back when step 6
///    fails, and by `resolve_all` for the records before one that fails.
/// 6. Compression decode: chunked `FCompressedChunkInfo` framing whose
///    chunks are zlib or Gzip, via flate2, None or LZ4 (see
///    `decompress_zlib`); the framing summary's uncompressed total is
///    verified against `ElementCount` (mismatch fires
///    `BulkDataDecompressLengthMismatch`); a record of
///    more than one chunk whose chunk size is under
///    `MIN_BULK_DATA_CHUNK_SIZE` fires `BulkDataChunkSizeTooSmall`;
///    framing violations and codec stream errors fire
///    `BulkDataCompressionDecodeFailed`; unsupported v2 formats fire
///    `UnsupportedBulkCompression`; a decompressed claim over
///    `MAX_BULK_DATA_SIZE` fires `BulkDataSizeExceeded`. A failure to
///    reserve or grow the output buffer, or to reserve an uncompressed
///    record's copy, fires `AllocationFailed`.
///
/// # Threading
///
/// `Send + Sync` — `Arc<Vec<u8>>`, `AtomicU64`,
/// `OnceLock<crate::Result<Vec<u8>>>`, and
/// `Box<dyn Fn() + Send + Sync + 'static>` all satisfy. Concurrent
/// first resolves of one companion wait for its one load.
/// Required for Phase 5 (async runtime) and Phase 7 (GUI Iced
/// commands moving `Package` across thread boundaries).
pub struct BulkDataResolver {
    /// Stitched `.uasset` + `.uexp` bytes; resolved offsets index
    /// this buffer for the inline and uexp-resident tiers. `Vec`, not
    /// `[u8]`: `Arc::new` moves the fallibly reserved buffer, while
    /// turning it into an `Arc<[u8]>` allocates a second stitched-size
    /// buffer and copies into it, infallibly (#846).
    stitched: std::sync::Arc<Vec<u8>>,
    /// `summary.total_header_size` — boundary between inline
    /// (`.uasset` body) and uexp-resident (`.uexp` body) tiers for
    /// in-stream payloads and end-of-file records without `PayloadInSeperateFile`.
    total_header_size: u64,
    /// `summary.bulk_data_start_offset` — added to `OffsetInFile`
    /// unless `BULKDATA_NoOffsetFixUp` (bit 16) is set or a payload is in-stream.
    bulk_data_start_offset: i64,
    /// Lazy `.ubulk` loader; called at most once, on the first
    /// `Streaming`-tier resolution.
    ubulk_loader: Box<dyn Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static>,
    /// The `.ubulk` load outcome; see `load_companion`.
    ubulk_cache: std::sync::OnceLock<crate::Result<Vec<u8>>>,
    /// Lazy `.uptnl` loader; mirrors `ubulk_loader` for the
    /// `BULKDATA_OptionalPayload` tier.
    uptnl_loader: Box<dyn Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static>,
    /// The `.uptnl` load outcome; see `load_companion`.
    uptnl_cache: std::sync::OnceLock<crate::Result<Vec<u8>>>,
    /// Bytes charged against `MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE` (16
    /// GiB). An admitted claim stays charged, even after its result is
    /// dropped, unless step 6 fails or `resolve_all` gives back the records
    /// before a failing one; see step 5 of the struct's defense chain.
    /// `AtomicU64::Relaxed` — pure counter with no happens-before
    /// relationship to other memory, so SeqCst's barriers are
    /// wasted (zero cost on x86, ~5-10 ns on ARM64).
    bytes_resolved: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for BulkDataResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Loader fields are `Box<dyn Fn>` (not `Debug`); render the
        // stable scalar state and elide the closures.
        f.debug_struct("BulkDataResolver")
            .field("stitched_len", &self.stitched.len())
            .field("total_header_size", &self.total_header_size)
            .field("bulk_data_start_offset", &self.bulk_data_start_offset)
            .field(
                "bytes_resolved",
                &self
                    .bytes_resolved
                    .load(std::sync::atomic::Ordering::Relaxed),
            )
            .field("ubulk_loaded", &self.ubulk_cache.get().map(Result::is_ok))
            .field("uptnl_loaded", &self.uptnl_cache.get().map(Result::is_ok))
            .finish_non_exhaustive()
    }
}

impl BulkDataResolver {
    /// Production constructor. `ubulk_loader` / `uptnl_loader` are
    /// closures that open the respective companion file (typically
    /// via `PakReader::read_entry`) on first matching-tier
    /// resolution. Both closures should return
    /// `MissingCompanionFile { kind: ... }` when the companion
    /// isn't present in the pak.
    ///
    /// The `'static` bound on the closures (plus `Send + Sync`) is
    /// load-bearing — `BulkDataResolver: Send + Sync` is required
    /// for Phase 5 async / Phase 7 GUI.
    ///
    /// Each loader runs at most once, inside `OnceLock::get_or_init`,
    /// so it must not resolve through this resolver: `OnceLock`
    /// deadlocks or panics on re-entrant initialization.
    pub(crate) fn new<U, T>(
        stitched: std::sync::Arc<Vec<u8>>,
        total_header_size: u64,
        bulk_data_start_offset: i64,
        ubulk_loader: U,
        uptnl_loader: T,
    ) -> Self
    where
        U: Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static,
        T: Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static,
    {
        Self {
            stitched,
            total_header_size,
            bulk_data_start_offset,
            ubulk_loader: Box::new(ubulk_loader),
            ubulk_cache: std::sync::OnceLock::new(),
            uptnl_loader: Box::new(uptnl_loader),
            uptnl_cache: std::sync::OnceLock::new(),
            bytes_resolved: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Test-only constructor. Both companion loaders fire
    /// `MissingCompanionFile` so tests not exercising streaming /
    /// optional-streaming tiers don't accidentally hit a hidden
    /// load path. Use `new_for_test_with_ubulk` or
    /// `new_for_test_with_uptnl` for the streaming-tier cases.
    #[cfg(feature = "__test_utils")]
    #[must_use]
    pub fn new_for_test(
        stitched: impl Into<std::sync::Arc<Vec<u8>>>,
        total_header_size: u64,
        bulk_data_start_offset: i64,
    ) -> Self {
        Self::new(
            stitched.into(),
            total_header_size,
            bulk_data_start_offset,
            missing_companion_loader(crate::error::CompanionFileKind::Ubulk, "test".to_string()),
            missing_companion_loader(crate::error::CompanionFileKind::Uptnl, "test".to_string()),
        )
    }

    /// Test-only constructor supplying `.ubulk` bytes inline. Used
    /// by streaming-tier resolution tests.
    #[cfg(feature = "__test_utils")]
    #[must_use]
    pub fn new_for_test_with_ubulk(
        stitched: impl Into<std::sync::Arc<Vec<u8>>>,
        total_header_size: u64,
        bulk_data_start_offset: i64,
        ubulk: Vec<u8>,
    ) -> Self {
        Self::new(
            stitched.into(),
            total_header_size,
            bulk_data_start_offset,
            move || Ok(ubulk.clone()),
            missing_companion_loader(crate::error::CompanionFileKind::Uptnl, "test".to_string()),
        )
    }

    /// Test-only constructor supplying `.uptnl` bytes inline. Used
    /// by optional-streaming-tier resolution tests.
    #[cfg(feature = "__test_utils")]
    #[must_use]
    pub fn new_for_test_with_uptnl(
        stitched: impl Into<std::sync::Arc<Vec<u8>>>,
        total_header_size: u64,
        bulk_data_start_offset: i64,
        uptnl: Vec<u8>,
    ) -> Self {
        Self::new(
            stitched.into(),
            total_header_size,
            bulk_data_start_offset,
            missing_companion_loader(crate::error::CompanionFileKind::Ubulk, "test".to_string()),
            move || Ok(uptnl.clone()),
        )
    }

    /// Resolve a single `FByteBulkData` record into a materialized
    /// [`BulkData`] payload. Charges no bulk-read ledger.
    ///
    /// # Errors
    ///
    /// Per the defense chain documented on the struct: the
    /// `AssetParseFault` bulk-data variant for the invariant the
    /// record violated, `AllocationFailed` when the payload's buffer cannot
    /// be reserved or grown, or the companion loader's error. A companion
    /// that failed to load reports that failure again instead of loading
    /// again.
    pub fn resolve(&self, record: &FByteBulkData, asset_path: &str) -> crate::Result<BulkData> {
        self.resolve_inner(record, asset_path, None)
    }

    /// Resolve one export's `records` in order, charging one fresh
    /// [`BulkReadLedger`] for the call (step 4b). When one fails, drop
    /// those before it and give back their claims (#846); a failed one
    /// keeps none.
    pub(crate) fn resolve_all(
        &self,
        records: &[FByteBulkData],
        asset_path: &str,
    ) -> crate::Result<Vec<BulkData>> {
        let reads = BulkReadLedger::for_export();
        let mut resolved = Vec::with_capacity(records.len());
        let mut charged: u64 = 0;
        for record in records {
            match self.resolve_charged(record, asset_path, &reads) {
                Ok(bulk) => {
                    charged += budget_claim(record);
                    resolved.push(bulk);
                }
                Err(err) => {
                    drop(resolved);
                    self.release(charged);
                    return Err(err);
                }
            }
        }
        Ok(resolved)
    }

    /// The stitched-buffer tier `offset` falls in: the `.uasset` header
    /// region, or past it.
    fn stitched_tier(&self, offset: u64) -> BulkDataTier {
        if offset < self.total_header_size {
            BulkDataTier::Inline
        } else {
            BulkDataTier::UexpResident
        }
    }

    /// Add `claim` to the per-package budget, or refuse it when the total
    /// would pass the cap. The counter is only ever compare-and-swapped to
    /// an admitted total, never to a refused one: a zlib claim is only
    /// sign-checked by now (its per-record cap runs in step 6), and
    /// concurrent huge claims added first and rolled back after could wrap
    /// the shared counter and admit another resolve's claim.
    fn reserve(&self, claim: u64, asset_path: &str) -> crate::Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let mut prev = self.bytes_resolved.load(Relaxed);
        loop {
            // A sum past u64 saturates to u64::MAX, which the cap refuses.
            let total = prev.saturating_add(claim);
            if total > MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE {
                return Err(crate::PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault: crate::error::AssetParseFault::BulkDataPackageBudgetExceeded {
                        resolved: total,
                        cap: MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE,
                    },
                });
            }
            match self
                .bytes_resolved
                .compare_exchange_weak(prev, total, Relaxed, Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(actual) => prev = actual,
            }
        }
    }

    /// Give back `bytes` of the per-package budget.
    fn release(&self, bytes: u64) {
        let _ = self
            .bytes_resolved
            .fetch_sub(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    /// [`Self::resolve`], also charging `reads`: a package decode's
    /// [`BulkReadLedger`] for a typed reader (#841), or one export
    /// resolve's (#846).
    pub(crate) fn resolve_charged(
        &self,
        record: &FByteBulkData,
        asset_path: &str,
        reads: &BulkReadLedger,
    ) -> crate::Result<BulkData> {
        self.resolve_inner(record, asset_path, Some(reads))
    }

    #[allow(
        clippy::too_many_lines,
        reason = "sequential dispatch + cap chain + side-effect-free budget reservation; splitting hurts the line-by-line auditability of the cap chain that the security panel reviewed"
    )]
    #[tracing::instrument(
        level = "debug",
        name = "bulk_resolve",
        skip_all,
        fields(asset_path = &*crate::untrusted::clamp_path(asset_path))
    )]
    fn resolve_inner(
        &self,
        record: &FByteBulkData,
        asset_path: &str,
        reads: Option<&BulkReadLedger>,
    ) -> crate::Result<BulkData> {
        // 1. Unsupported compression rejection (fail-closed, #559).
        // LZO is a real LZO1X codec, but only UE3-era content emits it
        // (out of paksmith's UE4.14+ cooked-asset scope) and no
        // in-scope oracle produces it; BitWindow is a deprecated,
        // inert flag with no codec to decode. Both fail-closed with an
        // explicit fault rather than silently raw-reading a
        // possibly-garbage payload. See the flag-accessor docs and #559.
        if record.flags.is_lzo_compressed() {
            return Err(crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::UnsupportedBulkCompression { method: "LZO" },
            });
        }
        if record.flags.is_bitwindow_compressed() {
            return Err(crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::UnsupportedBulkCompression {
                    method: "BitWindow",
                },
            });
        }

        // 2. Offset fix-up, skipped for an in-stream payload: the parser
        // recorded where it sits, and its `OffsetInFile` is not used.
        let resolved_offset: u64 = if let Some(at) = record.in_stream_offset {
            at
        } else if record.flags.no_offset_fixup() {
            if record.offset_in_file < 0 {
                return Err(crate::PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault: crate::error::AssetParseFault::BulkDataOffsetFixupOverflow {
                        offset: record.offset_in_file,
                        fixup: 0,
                    },
                });
            }
            #[allow(clippy::cast_sign_loss, reason = "validated >= 0 above")]
            {
                record.offset_in_file as u64
            }
        } else {
            let fixed = record
                .offset_in_file
                .checked_add(self.bulk_data_start_offset)
                .ok_or_else(|| crate::PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault: crate::error::AssetParseFault::BulkDataOffsetFixupOverflow {
                        offset: record.offset_in_file,
                        fixup: self.bulk_data_start_offset,
                    },
                })?;
            if fixed < 0 {
                return Err(crate::PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault: crate::error::AssetParseFault::BulkDataOffsetFixupOverflow {
                        offset: record.offset_in_file,
                        fixup: self.bulk_data_start_offset,
                    },
                });
            }
            #[allow(clippy::cast_sign_loss, reason = "validated >= 0 above")]
            {
                fixed as u64
            }
        };

        // 3. Tier dispatch + source-slice selection. In-stream first, as the
        // parser drains it whatever the tier bits say; then separate-file,
        // since cooked companion records set `PayloadAtEndOfFile` too.
        let (tier, source_bytes): (BulkDataTier, &[u8]) = if record.in_stream_offset.is_some() {
            (self.stitched_tier(resolved_offset), &self.stitched[..])
        } else if record.flags.payload_in_separate_file() {
            let (tier, cache, loader, kind) = if record.flags.optional_payload() {
                (
                    BulkDataTier::OptionalStreaming,
                    &self.uptnl_cache,
                    &*self.uptnl_loader,
                    CompanionFileKind::Uptnl,
                )
            } else {
                (
                    BulkDataTier::Streaming,
                    &self.ubulk_cache,
                    &*self.ubulk_loader,
                    CompanionFileKind::Ubulk,
                )
            };
            let bytes = load_companion(cache, loader, kind, MAX_UBULK_FILE_SIZE, asset_path)?;
            (tier, bytes)
        } else if record.flags.payload_at_end_of_file() {
            (self.stitched_tier(resolved_offset), &self.stitched[..])
        } else {
            return Err(crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::BulkDataNoTierFlag {
                    flags: record.flags.0,
                },
            });
        };

        // 4. Bounds check.
        let end = resolved_offset
            .checked_add(record.size_on_disk)
            .ok_or_else(|| crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::BulkDataEndOffsetOverflow {
                    offset: resolved_offset,
                    size: record.size_on_disk,
                },
            })?;
        let file_size = source_bytes.len() as u64;
        if end > file_size {
            return Err(crate::PaksmithError::AssetParse {
                asset_path: asset_path.to_string(),
                fault: crate::error::AssetParseFault::BulkDataOffsetOob {
                    tier,
                    offset: resolved_offset,
                    size: record.size_on_disk,
                    file_size,
                },
            });
        }

        // 4b. Bulk-read ledger, before the budget reservation so a trip
        // has nothing to roll back.
        if let Some(reads) = reads {
            reads
                .charge(tier, record.size_on_disk, file_size)
                .map_err(|total| crate::PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault: reads.exceeded(tier, total, file_size),
                })?;
        }

        // Indices are now in-bounds (verified by the `end > file_size`
        // check above). The `as usize` casts are lossy on 32-bit
        // targets at offsets > 4 GiB, but every cap is u64-bounded and
        // the bounds-check ran in u64; if a 32-bit caller ever hits
        // this path with offsets > usize::MAX, the slice index will
        // panic — which is fine for that pathological case.
        #[allow(
            clippy::cast_possible_truncation,
            reason = "bounds-checked in u64 above; 32-bit hosts at > 4 GiB offsets are unsupported"
        )]
        let raw = &source_bytes[resolved_offset as usize..end as usize];

        // 5. Budget check BEFORE allocation.
        let claimed_size = budget_claim(record);
        self.reserve(claimed_size, asset_path)?;
        // NO TRACING EVENTS OR SIDE EFFECTS between the reservation and
        // the materialization — side effects between them would not be
        // undone by the rollback. `resolve_all`'s refund also relies on
        // a failed resolve leaving the counter as it found it.

        // 6. Compression decode + materialize.
        let bytes = if record.flags.is_zlib_compressed() {
            decompress_zlib(raw, record.element_count, asset_path)
        } else {
            crate::error::try_copy_asset(raw, asset_path, crate::seams::AssetSeam::BulkDataBytes)
        }
        .inspect_err(|_| self.release(claimed_size))?;

        Ok(BulkData {
            bytes,
            record: record.clone(),
            tier,
        })
    }

    /// Pre-seed the per-package byte-budget counter. Test-only —
    /// the production path drives the counter via `resolve_charged`.
    /// Used to test `BulkDataPackageBudgetExceeded` without
    /// allocating 16 GiB of test bytes; the test pre-seeds the
    /// counter near the cap and resolves a small record that
    /// pushes over.
    #[cfg(feature = "__test_utils")]
    pub fn set_bytes_resolved_for_test(&self, n: u64) {
        self.bytes_resolved
            .store(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// Read the per-package byte-budget counter. Test-only.
    #[cfg(feature = "__test_utils")]
    #[must_use]
    pub fn bytes_resolved_for_test(&self) -> u64 {
        self.bytes_resolved
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// What `record` charges the per-package budget: its ElementCount (the
/// decompressed byte claim, per the format doc) when zlib-compressed, and
/// otherwise its size on disk.
fn budget_claim(record: &FByteBulkData) -> u64 {
    if record.flags.is_zlib_compressed() {
        #[allow(
            clippy::cast_sign_loss,
            reason = "element_count sign-checked at FByteBulkData::read_from"
        )]
        {
            record.element_count as u64
        }
    } else {
        record.size_on_disk
    }
}

/// Bytes that one package decode's typed readers, or one
/// [`BulkDataResolver::resolve_all`] call, have charged against each
/// bulk-data source (#841, #846). Nothing in the format stops several
/// records from naming one region or overlapping regions, so the ledger
/// refuses any charge that takes a source's total past its length;
/// records over disjoint regions never do. The stitched
/// `.uasset` + `.uexp` buffer is one source for the inline and
/// uexp-resident tiers.
///
/// Sticky like [`crate::asset::AssetContext::charge_derived`]: refused
/// bytes stay counted, so every later charge against a spent source
/// fails too.
#[derive(Debug, Default)]
pub(crate) struct BulkReadLedger {
    stitched: std::sync::atomic::AtomicU64,
    ubulk: std::sync::atomic::AtomicU64,
    uptnl: std::sync::atomic::AtomicU64,
    /// One export resolve's ledger rather than a package decode's, which
    /// picks the fault a refused charge reports.
    export: bool,
}

impl BulkReadLedger {
    /// One [`BulkDataResolver::resolve_all`] call's ledger.
    fn for_export() -> Self {
        Self {
            export: true,
            ..Self::default()
        }
    }

    /// The fault for a refused charge that took `tier`'s source to
    /// `charged` bytes of its `source_len`.
    fn exceeded(
        &self,
        tier: BulkDataTier,
        charged: u64,
        source_len: u64,
    ) -> crate::error::AssetParseFault {
        use crate::error::AssetParseFault as F;
        if self.export {
            F::BulkDataExportReadsExceedSource {
                tier,
                charged,
                source_len,
            }
        } else {
            F::BulkDataParseReadsExceedSource {
                tier,
                charged,
                source_len,
            }
        }
    }

    /// Charge `size` bytes read from `tier`'s source, which holds
    /// `source_len` bytes. Returns the source's new total as the error
    /// once it passes `source_len`.
    fn charge(&self, tier: BulkDataTier, size: u64, source_len: u64) -> Result<(), u64> {
        let counter = match tier {
            BulkDataTier::Inline | BulkDataTier::UexpResident => &self.stitched,
            BulkDataTier::Streaming => &self.ubulk,
            BulkDataTier::OptionalStreaming => &self.uptnl,
        };
        // Cannot wrap: each charge follows the bounds check, so it is at
        // most one source's length, and a decode makes at most 2^19
        // exports x 64 LODs = 2^25 charges (one `resolve_all` call, at
        // most 256); wrapping would take sources of about 2^39 bytes.
        let total = counter
            .fetch_add(size, std::sync::atomic::Ordering::Relaxed)
            .saturating_add(size);
        if total > source_len {
            return Err(total);
        }
        Ok(())
    }
}

/// Enforce the companion-file size cap. Returns the bare
/// `AssetParseFault` so callers wrap with their `asset_path` on
/// hand — matches the [`BulkDataFlags::validate`] pattern and
/// avoids the empty-`asset_path` sentinel anti-pattern.
fn check_companion_size(
    actual: u64,
    cap: u64,
    kind: CompanionFileKind,
) -> Result<(), crate::error::AssetParseFault> {
    if actual > cap {
        return Err(crate::error::AssetParseFault::BulkDataCompanionTooLarge {
            kind,
            size: actual,
            cap,
        });
    }
    Ok(())
}

/// Load a companion through `cache`, running `loader` and the size
/// check at most once. The outcome, failure included, stays in
/// `cache`, and every call gets the bytes or a
/// [`crate::PaksmithError::replay`] of the failure (#839). A
/// size-check failure names the first caller's `asset_path`; one
/// resolver serves one package, so every caller passes the same path.
fn load_companion<'a>(
    cache: &'a std::sync::OnceLock<crate::Result<Vec<u8>>>,
    loader: &dyn Fn() -> crate::Result<Vec<u8>>,
    kind: CompanionFileKind,
    cap: u64,
    asset_path: &str,
) -> crate::Result<&'a [u8]> {
    cache
        .get_or_init(|| {
            let bytes = loader()?;
            check_companion_size(bytes.len() as u64, cap, kind).map_err(|fault| {
                crate::PaksmithError::AssetParse {
                    asset_path: asset_path.to_string(),
                    fault,
                }
            })?;
            Ok(bytes)
        })
        .as_deref()
        .map_err(crate::PaksmithError::replay)
}

/// Build a closure that always fires `MissingCompanionFile { kind }`
/// for `asset_path`. Used by the non-pak `Package::read_from` path
/// (no companion bytes available) and the `__test_utils` constructors
/// (tests not exercising streaming / optional-streaming tiers fail
/// loud if they accidentally route through a companion loader).
pub(crate) fn missing_companion_loader(
    kind: crate::error::CompanionFileKind,
    asset_path: String,
) -> impl Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static {
    move || {
        Err(crate::PaksmithError::AssetParse {
            asset_path: asset_path.clone(),
            fault: crate::error::AssetParseFault::MissingCompanionFile { kind },
        })
    }
}

/// Read one `FCompressedChunkInfo` (two little-endian i64s) from
/// `buf` at `*pos`, advancing `*pos`. `None` when fewer than 16
/// bytes remain — callers surface their own truncation fault with
/// positional context.
fn read_chunk_info(buf: &[u8], pos: &mut usize) -> Option<(i64, i64)> {
    let end = pos.checked_add(CHUNK_INFO_WIRE_SIZE)?;
    let bytes = buf.get(*pos..end)?;
    *pos = end;
    let compressed = i64::from_le_bytes(bytes[..8].try_into().ok()?);
    let uncompressed = i64::from_le_bytes(bytes[8..].try_into().ok()?);
    Some((compressed, uncompressed))
}

/// Decompress a `BULKDATA_SerializeCompressedZLIB` bulk-data payload.
///
/// The on-disk layout is the engine's chunked `FCompressedChunkInfo`
/// framing (NOT a bare zlib stream — see #644): a tag record
/// (`PACKAGE_FILE_TAG` or `ARCHIVE_V2_HEADER_TAG`, plus the
/// compression chunk size), for v2 an inline compression-format
/// byte, a summary record (total compressed / uncompressed sizes), a
/// chunk table of `ceil(total_uncompressed / chunk_size)` entries
/// whose per-field sums MUST equal the summary, then the chunk
/// streams back to back: independent zlib streams, or under v2 format
/// byte 1 (None) the bytes themselves, under byte 4 (Gzip) one gzip
/// member each and under byte 5 (LZ4) one raw LZ4 block each. Layout
/// verified against the CUE4Parse reference
/// (`FArchive.SerializeCompressedNew`) and independent community
/// decoders; see `docs/formats/asset/bulk-data.md`.
///
/// Paksmith deviations (documented in the format doc): byte-swapped
/// (big-endian) tags are rejected rather than swap-decoded; the
/// summary's uncompressed total must equal
/// `expected_size` (ElementCount) exactly, not merely fit within it;
/// a record of more than one chunk needs a chunk size of at least
/// `MIN_BULK_DATA_CHUNK_SIZE`, where CUE4Parse only asserts a positive
/// one; the chunk streams must fill the input exactly, and each chunk's zlib
/// stream or gzip member must end where its chunk does (no trailing
/// bytes after either); a None chunk must store exactly its
/// uncompressed size; a zlib, LZ4 or Gzip chunk claiming 0 bytes
/// decodes when its stream decodes to nothing, where CUE4Parse fails a
/// decode that writes no bytes; an LZ4 chunk decodes even when its block
/// breaks LZ4's end-of-block condition 2 or 3, which CUE4Parse rejects in
/// most cases; v2 Oodle surfaces `UnsupportedBulkCompression`.
///
/// SECURITY invariants (Phase 3 audit F1 discipline):
/// - `expected_size` (the decompressed claim) is capped at
///   `MAX_BULK_DATA_SIZE` before any parsing — the per-record
///   ceiling, independent of the resolver's package budget.
/// - The chunk table's byte size is bounded by the REAL remaining
///   input length before it is walked, and the table is validated
///   and consumed in place (never materialized into an owned
///   buffer) — a lying summary cannot force any table-proportional
///   allocation.
/// - The output buffer is reserved for the smaller of
///   `compressed.len()` and `expected_size + 1`: never more than the
///   bytes present, and at most one byte past the claim the resolver
///   budget-checks before calling. Growth past it is through fallible
///   reservations never past `expected_size + 1`: a zlib or Gzip chunk
///   grows it only for bytes it has produced, its read bounded by
///   `take(chunk_uncompressed + 1)`; a None chunk is copied only when
///   its length is its claim; before an LZ4 chunk decodes, the buffer
///   grows, doubling within that bound, to hold the smaller of the
///   chunk's claim and 255 times its length; and the chunk-table sums
///   equal `expected_size`.
/// - The chunk-size floor caps a multi-chunk record that passes at
///   262,144 chunks under `MAX_BULK_DATA_SIZE`: for zlib or Gzip, one
///   decoder build, then a reset per later chunk. What it does not bound
///   is in `docs/formats/asset/bulk-data.md`.
///
/// Used by `BulkDataResolver::resolve` and the `__test_utils` bench
/// accessor (`crate::testing::bench::zlib_decompress`); `pub(crate)`
/// for the latter.
#[allow(
    clippy::too_many_lines,
    reason = "linear wire-format validation sequence; splitting would scatter the framing invariants"
)]
pub(crate) fn decompress_zlib(
    compressed: &[u8],
    expected_size: i64,
    asset_path: &str,
) -> crate::Result<Vec<u8>> {
    use flate2::bufread::{GzDecoder, ZlibDecoder};

    // Defense in depth: re-assert the sign-check from
    // FByteBulkData::read_from in case this function is called from
    // a future site that bypasses the read-side check.
    if expected_size < 0 {
        return Err(crate::PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: crate::error::AssetParseFault::BulkDataElementCountNegative {
                count: expected_size,
            },
        });
    }
    #[allow(clippy::cast_sign_loss, reason = "validated >= 0 above")]
    let expected = expected_size as u64;

    // Per-record ceiling on the decompressed claim (R1 panel):
    // parity with the read-side SizeOnDisk cap for uncompressed
    // blobs, and the absolute transient-output bound the
    // single-stream decoder carried via `take(MAX_BULK_DATA_SIZE)`.
    // Without it, the resolver's 16 GiB package budget alone would
    // let a single crafted record decompress to 16 GiB (previously
    // possible only across two 8 GiB records).
    if expected > MAX_BULK_DATA_SIZE {
        return Err(crate::PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: crate::error::AssetParseFault::BulkDataSizeExceeded {
                size: expected,
                cap: MAX_BULK_DATA_SIZE,
            },
        });
    }

    // A zero-size record serializes NO payload bytes at all (the
    // engine early-outs before writing any framing).
    if expected == 0 && compressed.is_empty() {
        return Ok(Vec::new());
    }

    let fail = |reason: String| decode_failed(asset_path, "zlib", reason);

    let mut pos = 0usize;

    // 1. Tag record: (magic tag, compression chunk size).
    let (tag_raw, tag_chunk_size) = read_chunk_info(compressed, &mut pos)
        .ok_or_else(|| fail("truncated framing header (tag record)".to_string()))?;
    #[allow(
        clippy::cast_sign_loss,
        reason = "bit-pattern comparison against magic tags"
    )]
    let tag = tag_raw as u64;
    let v1_tag = u64::from(crate::asset::version::PACKAGE_FILE_TAG);
    let is_v2 = tag == ARCHIVE_V2_HEADER_TAG;
    if tag != v1_tag && !is_v2 {
        // The reference decoder byte-swap-decodes these; paksmith
        // parses little-endian cooked content only and fails loud.
        let swapped_forms = [
            u64::from(crate::asset::version::PACKAGE_FILE_TAG_SWAPPED),
            v1_tag.swap_bytes(),
            ARCHIVE_V2_HEADER_TAG.swap_bytes(),
        ];
        if swapped_forms.contains(&tag) {
            return Err(fail(format!(
                "byte-swapped (big-endian) chunk framing is unsupported \
                 (tag 0x{tag:016X}); paksmith parses little-endian cooked content only"
            )));
        }
        return Err(fail(format!(
            "bad chunked-framing tag 0x{tag:016X} \
             (expected PACKAGE_FILE_TAG or ARCHIVE_V2_HEADER_TAG)"
        )));
    }

    // 2. v2 header: inline compression-format byte. A v1 header's
    // chunks are zlib.
    let format = if is_v2 {
        let format_byte = *compressed
            .get(pos)
            .ok_or_else(|| fail("truncated framing header (v2 format byte)".to_string()))?;
        pos += 1;
        let unsupported = |method: &'static str| crate::PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: crate::error::AssetParseFault::UnsupportedBulkCompression { method },
        };
        match format_byte {
            1 => ChunkFormat::Uncompressed,
            3 => ChunkFormat::Zlib,
            4 => ChunkFormat::Gzip,
            5 => ChunkFormat::Lz4,
            2 => return Err(unsupported("Oodle")),
            0 => {
                return Err(fail(
                    "v2 framing with an inline FString-named compression format \
                     is unsupported (no known bulk-data producer)"
                        .to_string(),
                ));
            }
            other => return Err(fail(format!("unknown v2 compression-format byte {other}"))),
        }
    } else {
        ChunkFormat::Zlib
    };

    // 3. Compression chunk size, honoring the legacy sentinel quirk:
    // a chunk-size field carrying PACKAGE_FILE_TAG itself means
    // "128 KiB" (files written before the size was stored).
    let sentinel = i64::from(crate::asset::version::PACKAGE_FILE_TAG);
    let chunk_size = if tag_chunk_size == sentinel {
        LOADING_COMPRESSION_CHUNK_SIZE
    } else {
        tag_chunk_size
    };
    if chunk_size <= 0 {
        return Err(fail(format!(
            "nonpositive compression chunk size {chunk_size}"
        )));
    }

    // 4. Summary record: total compressed / uncompressed sizes.
    let (total_comp, total_unc) = read_chunk_info(compressed, &mut pos)
        .ok_or_else(|| fail("truncated framing header (summary record)".to_string()))?;
    if total_comp < 0 || total_unc < 0 {
        return Err(fail(format!(
            "negative summary size (compressed {total_comp}, uncompressed {total_unc})"
        )));
    }

    // 5. The summary's uncompressed total IS the record's decompressed
    // byte-count claim; it must match ElementCount exactly. (The
    // reference decoder allows <=; for `FByteBulkData` the writer
    // always emits ==, so a mismatch is a corruption signal.)
    #[allow(clippy::cast_sign_loss, reason = "validated >= 0 above")]
    if total_unc as u64 != expected {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "non-negative; 32-bit hosts with > 4 GiB claims are unsupported"
        )]
        return Err(crate::PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: crate::error::AssetParseFault::BulkDataDecompressLengthMismatch {
                expected: expected_size,
                actual: total_unc as usize,
            },
        });
    }

    // 6. Chunk count = ceil(total_unc / chunk_size), overflow-checked.
    let chunk_count = total_unc
        .checked_add(chunk_size - 1)
        .map(|n| n / chunk_size)
        .ok_or_else(|| {
            fail(format!(
                "chunk count overflow (uncompressed total {total_unc})"
            ))
        })?;
    let chunk_count = usize::try_from(chunk_count).map_err(|_| {
        fail(format!(
            "chunk count {chunk_count} exceeds the address space"
        ))
    })?;

    // 6b. Chunk-size floor for records of more than one chunk (#846).
    if chunk_count > 1 && chunk_size < MIN_BULK_DATA_CHUNK_SIZE {
        return Err(crate::PaksmithError::AssetParse {
            asset_path: asset_path.to_string(),
            fault: crate::error::AssetParseFault::BulkDataChunkSizeTooSmall {
                chunk_size,
                chunk_count,
                minimum: MIN_BULK_DATA_CHUNK_SIZE,
            },
        });
    }

    // 7. SECURITY: the chunk table must physically fit in the
    // remaining input BEFORE it is walked — a lying summary cannot
    // push the table slice past the bytes actually present (and the
    // table is never materialized, so no allocation scales with it
    // either).
    let remaining = compressed.len() - pos;
    let table_bytes = chunk_count
        .checked_mul(CHUNK_INFO_WIRE_SIZE)
        .filter(|&n| n <= remaining)
        .ok_or_else(|| {
            fail(format!(
                "truncated chunk table: {chunk_count} chunks need more bytes than \
                 the {remaining} remaining"
            ))
        })?;

    // 8. Chunk table, first pass: entries are non-negative;
    // per-field sums must equal the summary totals
    // (reference-decoder parity). The table is validated IN PLACE —
    // never materialized into an owned Vec — so a 512 MiB input
    // cannot force a second table-sized allocation (Copilot R6:
    // the entries are consumed exactly once, in order, by the
    // decode pass below).
    let table_region = &compressed[pos..pos + table_bytes];
    pos += table_bytes;
    let mut sum_comp: i64 = 0;
    let mut sum_unc: i64 = 0;
    let (table_entries, _) = table_region.as_chunks::<CHUNK_INFO_WIRE_SIZE>();
    for entry in table_entries {
        let mut entry_pos = 0usize;
        let (chunk_comp, chunk_unc) = read_chunk_info(entry, &mut entry_pos)
            .ok_or_else(|| fail("truncated chunk table entry".to_string()))?;
        if chunk_comp < 0 || chunk_unc < 0 {
            return Err(fail(format!(
                "negative chunk table entry (compressed {chunk_comp}, uncompressed {chunk_unc})"
            )));
        }
        sum_comp = sum_comp
            .checked_add(chunk_comp)
            .ok_or_else(|| fail("chunk table compressed-size sum overflow".to_string()))?;
        sum_unc = sum_unc
            .checked_add(chunk_unc)
            .ok_or_else(|| fail("chunk table uncompressed-size sum overflow".to_string()))?;
    }
    if sum_comp != total_comp {
        return Err(fail(format!(
            "chunk table compressed-size sum {sum_comp} != summary {total_comp} (sum mismatch)"
        )));
    }
    if sum_unc != total_unc {
        return Err(fail(format!(
            "chunk table uncompressed-size sum {sum_unc} != summary {total_unc} (sum mismatch)"
        )));
    }

    // 9. The chunk streams must consume the rest of the input
    // exactly: SizeOnDisk delimits the framing, so both a shortfall
    // and trailing bytes are corruption / crafted-input signals.
    let streams_len = compressed.len() - pos;
    #[allow(clippy::cast_sign_loss, reason = "validated >= 0 above")]
    let sum_comp_u64 = sum_comp as u64;
    if sum_comp_u64 > streams_len as u64 {
        return Err(fail(format!(
            "truncated chunk streams: table claims {sum_comp_u64} bytes, {streams_len} remain"
        )));
    }
    if sum_comp_u64 < streams_len as u64 {
        return Err(fail(format!(
            "{} trailing byte(s) after the final chunk stream",
            streams_len as u64 - sum_comp_u64
        )));
    }

    // 10. Chunk table, second pass: decompress chunk by chunk,
    // appending into one output buffer. Entry values were validated
    // non-negative in the first pass. SECURITY (Phase 3 audit F1):
    // reserve no more than the bytes actually present (bounded by
    // MAX_BULK_DATA_COMPRESSED_SIZE = 512 MiB upstream), so a lying
    // count can never enlarge it. Deflate's empty blocks let an input
    // of any length decode to one byte, so the reservation is also
    // capped at the budget-charged `expected` + 1 (#846). Each zlib or
    // Gzip chunk's read is bounded by `take(chunk_unc + 1)`: the `+ 1` makes an
    // over-long stream detectable while capping a decompression bomb
    // at one byte past the table's claim, and the table sums were
    // pinned to `expected` above. The reservation's own `+ 1` holds
    // that byte, so an input longer than the claim never grows the
    // buffer, and for a shorter one every growth, whatever the chunk
    // format, stops at `expected` + 1.
    let ceiling = usize::try_from(expected).map_or(usize::MAX, |claim| claim.saturating_add(1));
    let mut out: Vec<u8> = Vec::new();
    crate::error::try_reserve_asset(
        &mut out,
        compressed.len().min(ceiling),
        asset_path,
        crate::seams::AssetSeam::DecompressedBulkDataBytes,
    )?;
    let mut zlib: Option<ZlibDecoder<&[u8]>> = None;
    let mut gzip: Option<GzDecoder<&[u8]>> = None;
    for (index, entry) in table_entries.iter().enumerate() {
        let mut entry_pos = 0usize;
        let (chunk_comp, chunk_unc) = read_chunk_info(entry, &mut entry_pos)
            .ok_or_else(|| fail("truncated chunk table entry".to_string()))?;
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "validated non-negative in the first pass; bounded by streams_len (a usize) via the sum check above"
        )]
        let chunk_len = chunk_comp as usize;
        // In-bounds: sum(chunk_comp) == streams_len exactly (step 9),
        // and `pos` advances by each stream's length in turn.
        let stream = &compressed[pos..pos + chunk_len];
        pos += chunk_len;
        #[allow(clippy::cast_sign_loss, reason = "validated >= 0 above")]
        let claim = chunk_unc as u64;
        #[cfg(test)]
        let capacity = out.capacity();
        match format {
            ChunkFormat::Uncompressed => {
                copy_uncompressed_chunk(stream, &mut out, claim, index, asset_path)?;
            }
            ChunkFormat::Zlib => {
                inflate_chunk(
                    &mut zlib, stream, &mut out, claim, ceiling, index, asset_path,
                )?;
            }
            ChunkFormat::Lz4 => {
                decode_lz4_chunk(stream, &mut out, claim, ceiling, index, asset_path)?;
            }
            ChunkFormat::Gzip => {
                inflate_chunk(
                    &mut gzip, stream, &mut out, claim, ceiling, index, asset_path,
                )?;
            }
        }
        #[cfg(test)]
        CHUNK_OUTPUT_GROWTHS
            .with(|grown| grown.update(|n| n + u64::from(out.capacity() != capacity)));
    }
    Ok(out)
}

/// A flate2 decoder that a record's chunks share: built for its first
/// chunk and reset for each later one.
trait ChunkInflater<'a>: std::io::Read {
    /// The method a chunk's decode fault names.
    const METHOD: &'static str;
    /// What a chunk holds, for the fault that bytes follow it.
    const STREAM: &'static str;

    /// A decoder reading `stream`.
    fn open(stream: &'a [u8]) -> Self;

    /// This decoder, cleared, reading `stream`.
    fn reset_to(&mut self, stream: &'a [u8]);

    /// The bytes of a `chunk_len`-byte chunk left after its stream, once
    /// the stream has decoded to its end.
    fn unread(&self, chunk_len: usize) -> u64;
}

impl<'a> ChunkInflater<'a> for flate2::bufread::ZlibDecoder<&'a [u8]> {
    const METHOD: &'static str = "zlib";
    const STREAM: &'static str = "zlib stream";

    fn open(stream: &'a [u8]) -> Self {
        #[cfg(test)]
        count_chunk_decoder_built();
        Self::new(stream)
    }

    fn reset_to(&mut self, stream: &'a [u8]) {
        let _ = self.reset(stream);
    }

    /// `total_in` counts the bytes the inflater consumed. A stream that
    /// decoded to its claim below the `take` limit reached its end
    /// (flate2 1.1.10 errors on a stream cut short), so `total_in` covers
    /// the whole stream, Adler-32 included.
    fn unread(&self, chunk_len: usize) -> u64 {
        (chunk_len as u64).saturating_sub(self.total_in())
    }
}

impl<'a> ChunkInflater<'a> for flate2::bufread::GzDecoder<&'a [u8]> {
    const METHOD: &'static str = "Gzip";
    const STREAM: &'static str = "gzip member";

    fn open(stream: &'a [u8]) -> Self {
        #[cfg(test)]
        count_chunk_decoder_built();
        Self::new(stream)
    }

    fn reset_to(&mut self, stream: &'a [u8]) {
        let _ = self.reset(stream);
    }

    /// The decoder reads the member's trailer before it ends, and leaves
    /// the bytes after the member in the chunk it reads.
    fn unread(&self, _chunk_len: usize) -> u64 {
        self.get_ref().len() as u64
    }
}

/// Inflate chunk `index`, `stream`, onto `out` with the record's
/// `decoder`. It must decode to exactly its `claim` and end where the
/// chunk does; `out` grows only as bytes arrive, up to `ceiling`.
fn inflate_chunk<'a, D: ChunkInflater<'a>>(
    decoder: &mut Option<D>,
    stream: &'a [u8],
    out: &mut Vec<u8>,
    claim: u64,
    ceiling: usize,
    index: usize,
    asset_path: &str,
) -> crate::Result<()> {
    use std::io::Read;

    let fail = |reason: String| decode_failed(asset_path, D::METHOD, reason);
    // Resetting the record's decoder for each later chunk clears its
    // window and byte counts, so no chunk can copy another's bytes and
    // the unread count below is this chunk's.
    if let Some(reused) = decoder.as_mut() {
        reused.reset_to(stream);
    }
    let decoder = decoder.get_or_insert_with(|| D::open(stream));
    let mut limited = decoder.take(claim + 1);
    let produced = crate::fallible_read::read_to_end_within(
        &mut limited,
        out,
        ceiling,
        crate::error::asset_reserved(
            asset_path,
            crate::seams::AssetSeam::DecompressedBulkDataBytes,
        ),
        |e| fail(format!("chunk {index}: {e}")),
    )?;
    if produced as u64 != claim {
        return Err(fail(length_mismatch(index, produced, claim)));
    }
    let unread = limited.get_ref().unread(stream.len());
    if unread > 0 {
        return Err(fail(format!(
            "chunk {index}: {unread} byte(s) after its {}",
            D::STREAM
        )));
    }
    Ok(())
}

/// How the chunks of a [`decompress_zlib`] record are encoded: its v2
/// format byte, or zlib under a v1 header.
#[derive(Clone, Copy, Debug)]
enum ChunkFormat {
    /// Format byte 1, None: a chunk holds its bytes as they are.
    Uncompressed,
    /// Format byte 3, and every v1 chunk.
    Zlib,
    /// Format byte 5: a chunk is one raw LZ4 block.
    Lz4,
    /// Format byte 4: a chunk is one gzip member.
    Gzip,
}

/// A [`decompress_zlib`] fault: `method`'s decode of `asset_path` failed.
fn decode_failed(asset_path: &str, method: &'static str, reason: String) -> crate::PaksmithError {
    crate::PaksmithError::AssetParse {
        asset_path: asset_path.to_string(),
        fault: crate::error::AssetParseFault::BulkDataCompressionDecodeFailed { method, reason },
    }
}

/// Append chunk `index`, the `stream` of a None record, to `out`. It must
/// hold exactly its `claim`.
fn copy_uncompressed_chunk(
    stream: &[u8],
    out: &mut Vec<u8>,
    claim: u64,
    index: usize,
    asset_path: &str,
) -> crate::Result<()> {
    if stream.len() as u64 != claim {
        return Err(decode_failed(
            asset_path,
            "None",
            format!(
                "chunk {index} stores {} bytes, expected {claim}",
                stream.len()
            ),
        ));
    }
    crate::error::try_reserve_asset(
        out,
        stream.len(),
        asset_path,
        crate::seams::AssetSeam::DecompressedBulkDataBytes,
    )?;
    out.extend_from_slice(stream);
    Ok(())
}

/// Append chunk `index`, the raw LZ4 block `stream`, decoded to `out`. It
/// must decode to exactly its `claim`. Before it decodes, `out` grows by
/// doubling, up to `ceiling`, to hold the block's output bound.
fn decode_lz4_chunk(
    stream: &[u8],
    out: &mut Vec<u8>,
    claim: u64,
    ceiling: usize,
    index: usize,
    asset_path: &str,
) -> crate::Result<()> {
    use crate::codec::{self, Codec, CodecError};

    let fail = |reason: String| decode_failed(asset_path, "LZ4", reason);
    let too_large = |bound: u64| {
        fail(format!(
            "chunk {index}: output bound {bound} exceeds the address space"
        ))
    };
    let mut reserve = crate::error::asset_reserved(
        asset_path,
        crate::seams::AssetSeam::DecompressedBulkDataBytes,
    );
    let bound = codec::lz4_block_output_cap(claim, stream.len() as u64);
    let room = usize::try_from(bound).map_err(|_| too_large(bound))?;
    crate::fallible_read::grow_within(out, room, ceiling, &mut reserve)?;
    let start = out.len();
    codec::decode_block(Codec::Lz4, stream, out, claim, reserve).map_err(|e| match e {
        CodecError::Reserve(e) => e,
        CodecError::Decode(message) => fail(format!("chunk {index}: {message}")),
        CodecError::BoundExceedsPlatformUsize(bound) => too_large(bound),
        CodecError::ContextUnavailable => {
            fail(format!("chunk {index}: decoder context unavailable"))
        }
    })?;
    let produced = out.len() - start;
    if produced as u64 != claim {
        return Err(fail(length_mismatch(index, produced, claim)));
    }
    Ok(())
}

/// The reason a zlib, LZ4 or Gzip chunk's decode fault gives when chunk
/// `index` decoded to `produced` bytes instead of its `claim`.
fn length_mismatch(index: usize, produced: usize, claim: u64) -> String {
    format!("chunk {index} decompressed to {produced} bytes, expected {claim}")
}

/// Counts one [`ChunkInflater::open`] on this thread.
#[cfg(test)]
fn count_chunk_decoder_built() {
    CHUNK_DECODERS_BUILT.with(|built| built.update(|n| n + 1));
}

#[cfg(test)]
thread_local! {
    /// Chunk decoders [`decompress_zlib`] has built on this thread.
    static CHUNK_DECODERS_BUILT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Chunks whose decode grew [`decompress_zlib`]'s output buffer on
    /// this thread.
    static CHUNK_OUTPUT_GROWTHS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::property::test_utils::make_ctx;
    #[cfg(feature = "__test_utils")]
    use crate::codec::LZ4_END_CONDITION_BREAKS;
    #[cfg(feature = "__test_utils")]
    use crate::testing::bench::{
        EMPTY_STORED_BLOCK, FOUR_EMPTY_DYNAMIC_BLOCKS, FOUR_EMPTY_FIXED_BLOCKS,
        PRESET_DICTIONARY_HEADER, compress_framed_with, gzip_stream, shared_history_probe,
        zlib_compress_framed_with as frame_zlib, zlib_framing, zlib_padded_stream, zlib_stream,
        zlib_stream_corrupt_after,
    };

    /// Build an `AssetContext` carrying a data-resource table (#642).
    fn ctx_with_resources(
        entries: Vec<crate::asset::data_resource::FObjectDataResource>,
    ) -> crate::asset::AssetContext {
        let mut ctx = make_ctx(&[]);
        ctx.data_resources = std::sync::Arc::new(entries);
        ctx
    }

    fn resource_entry(
        legacy_flags: u32,
        serial_offset: i64,
        serial_size: i64,
        raw_size: i64,
    ) -> crate::asset::data_resource::FObjectDataResource {
        crate::asset::data_resource::FObjectDataResource {
            flags: 0,
            cooked_index: 0,
            serial_offset,
            duplicate_serial_offset: -1,
            serial_size,
            raw_size,
            outer_index: 1,
            legacy_bulk_data_flags: legacy_flags,
        }
    }

    /// Indexed form (#642): the wire is ONE i32 index; the entry supplies
    /// the classic fields, with `NoOffsetFixUp` synthesized (entry
    /// offsets are absolute — CUE4Parse applies no fix-up on this path).
    #[test]
    fn read_from_ctx_indexed_translates_entry() {
        let ctx = ctx_with_resources(vec![resource_entry(
            FLAG_PAYLOAD_IN_SEPARATE_FILE,
            0x100,
            64,
            64,
        )]);
        let wire = 0i32.to_le_bytes();
        let record =
            FByteBulkData::read_from_ctx(&mut std::io::Cursor::new(&wire[..]), &ctx, "t").unwrap();
        assert_eq!(record.offset_in_file, 0x100);
        assert_eq!(record.size_on_disk, 64);
        assert_eq!(record.element_count, 64);
        assert!(record.flags.payload_in_separate_file());
        assert!(
            record.flags.no_offset_fixup(),
            "NoOffsetFixUp must be synthesized — entry offsets are absolute"
        );
    }

    /// An inline-flagged entry's payload bytes still follow the i32
    /// in-stream and must be consumed (cursor lands past them). #642.
    #[test]
    fn read_from_ctx_indexed_consumes_inline_payload() {
        use byteorder::{LittleEndian, ReadBytesExt};
        let ctx = ctx_with_resources(vec![resource_entry(
            FLAG_FORCE_INLINE_PAYLOAD | FLAG_PAYLOAD_AT_END_OF_FILE,
            0,
            8,
            8,
        )]);
        let mut wire = Vec::new();
        wire.extend_from_slice(&0i32.to_le_bytes()); // index
        wire.extend_from_slice(&[0xABu8; 8]); // inline payload
        wire.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // sentinel
        let mut cur = std::io::Cursor::new(&wire[..]);
        let record = FByteBulkData::read_from_ctx(&mut cur, &ctx, "t").unwrap();
        assert_eq!(record.size_on_disk, 8);
        let sentinel = cur.read_u32::<LittleEndian>().unwrap();
        assert_eq!(sentinel, 0xDEAD_BEEF, "inline payload must be consumed");
    }

    /// Zero is a VALID `raw_size`/`serial_size` (empty payloads exist in
    /// real cooked content) — the negative-value guards must be strict
    /// `< 0`, not `<= 0`. Boundary-pins both sign checks in
    /// `read_indexed_inner`. #642.
    #[test]
    fn read_from_ctx_indexed_zero_sizes_accepted() {
        let ctx = ctx_with_resources(vec![resource_entry(
            FLAG_PAYLOAD_AT_END_OF_FILE,
            0x40,
            0,
            0,
        )]);
        let wire = 0i32.to_le_bytes();
        let record =
            FByteBulkData::read_from_ctx(&mut std::io::Cursor::new(&wire[..]), &ctx, "t").unwrap();
        assert_eq!(record.element_count, 0);
        assert_eq!(record.size_on_disk, 0);
        assert_eq!(record.offset_in_file, 0x40);
    }

    /// The equality-tested inline flag states (`BULKDATA_None` == 0 and
    /// exactly `LazyLoadable`) must ALSO consume their in-stream payload
    /// on the indexed path — the synthesized NoOffsetFixUp bit must not
    /// leak into `payload_is_inline`'s `== 0` / `== LAZY_LOADABLE` arms
    /// (CUE4Parse gates the advance on the raw LegacyBulkDataFlags). #642.
    #[test]
    fn read_from_ctx_indexed_inline_equality_flags_consume_payload() {
        use byteorder::{LittleEndian, ReadBytesExt};
        for legacy in [0u32, FLAG_LAZY_LOADABLE] {
            let ctx = ctx_with_resources(vec![resource_entry(legacy, 0, 8, 8)]);
            let mut wire = Vec::new();
            wire.extend_from_slice(&0i32.to_le_bytes()); // index
            wire.extend_from_slice(&[0xCDu8; 8]); // inline payload
            wire.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // sentinel
            let mut cur = std::io::Cursor::new(&wire[..]);
            let (record, payload) =
                FByteBulkData::read_from_ctx_capturing_inline(&mut cur, &ctx, "t").unwrap();
            assert_eq!(
                payload.as_deref(),
                Some(&[0xCDu8; 8][..]),
                "legacy flags {legacy:#x}: inline payload must be captured"
            );
            assert!(
                record.flags.no_offset_fixup(),
                "legacy flags {legacy:#x}: NoOffsetFixUp still synthesized on the record"
            );
            let sentinel = cur.read_u32::<LittleEndian>().unwrap();
            assert_eq!(
                sentinel, 0xDEAD_BEEF,
                "legacy flags {legacy:#x}: cursor must land past the payload"
            );
        }
    }

    /// A BadDataVersion-only (0x8000) indexed entry is NOT inline and
    /// consumes NOTHING after the i32 — CUE4Parse's DataResourceMap
    /// branch returns the legacy flags verbatim (the BadDataVersion
    /// clear + tail skip are classic-path-only), so `0x8000 != 0` gates
    /// as not-inline. Pins the deliberate ABSENCE of classic-path
    /// normalization on the indexed read. #642.
    #[test]
    fn read_from_ctx_indexed_bad_data_version_not_inline() {
        use byteorder::{LittleEndian, ReadBytesExt};
        let ctx = ctx_with_resources(vec![resource_entry(FLAG_BAD_DATA_VERSION, 0x40, 8, 8)]);
        let mut wire = Vec::new();
        wire.extend_from_slice(&0i32.to_le_bytes()); // index
        wire.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // sentinel DIRECTLY after
        let mut cur = std::io::Cursor::new(&wire[..]);
        let (record, payload) =
            FByteBulkData::read_from_ctx_capturing_inline(&mut cur, &ctx, "t").unwrap();
        assert_eq!(
            payload, None,
            "0x8000 is not BULKDATA_None here — no consumption"
        );
        assert!(
            record.flags.has_bad_data_version(),
            "the verbatim legacy flags keep BadDataVersion on the record"
        );
        let sentinel = cur.read_u32::<LittleEndian>().unwrap();
        assert_eq!(
            sentinel, 0xDEAD_BEEF,
            "cursor must sit immediately after the i32 index"
        );
    }

    /// Out-of-range / negative indices fail closed (`DataResourceIndexOob`)
    /// — paksmith deliberately does NOT copy CUE4Parse's rewind-and-guess
    /// fallback. #642.
    #[test]
    fn read_from_ctx_index_oob_rejected() {
        let ctx = ctx_with_resources(vec![resource_entry(FLAG_PAYLOAD_AT_END_OF_FILE, 0, 4, 4)]);
        for bad in [1i32, 5, -1, i32::MIN] {
            let wire = bad.to_le_bytes();
            let err = FByteBulkData::read_from_ctx(&mut std::io::Cursor::new(&wire[..]), &ctx, "t")
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    crate::PaksmithError::AssetParse {
                        fault: crate::error::AssetParseFault::DataResourceIndexOob {
                            index,
                            entry_count: 1,
                        },
                        ..
                    } if index == bad
                ),
                "index {bad} must fail closed, got {err:?}"
            );
        }
    }

    /// A non-zero `cooked_index` (numbered `.NNN.ubulk` sidecars) is
    /// fail-closed — no numbered companion loaders exist. #642.
    #[test]
    fn read_from_ctx_cooked_index_fail_closed() {
        let mut entry = resource_entry(FLAG_PAYLOAD_IN_SEPARATE_FILE, 0, 4, 4);
        entry.cooked_index = 2;
        let ctx = ctx_with_resources(vec![entry]);
        let wire = 0i32.to_le_bytes();
        let err = FByteBulkData::read_from_ctx(&mut std::io::Cursor::new(&wire[..]), &ctx, "t")
            .unwrap_err();
        assert!(
            matches!(err, crate::PaksmithError::UnsupportedFeature { .. }),
            "cooked_index != 0 must fail closed, got {err:?}"
        );
        let long = crate::untrusted::test_support::long_path();
        let err = FByteBulkData::read_from_ctx(&mut std::io::Cursor::new(&wire[..]), &ctx, &long)
            .unwrap_err();
        crate::untrusted::test_support::assert_message_clamps_long_path(&err);
    }

    /// With an EMPTY table and no `payload_base`, `read_from_ctx` is the
    /// classic read — a classic-wire record parses identically. #642.
    #[test]
    fn read_from_ctx_empty_table_is_classic() {
        let ctx = ctx_with_resources(Vec::new());
        let mut wire = Vec::new();
        wire.extend_from_slice(&FLAG_PAYLOAD_AT_END_OF_FILE.to_le_bytes());
        wire.extend_from_slice(&16i32.to_le_bytes()); // element_count
        wire.extend_from_slice(&16u32.to_le_bytes()); // size_on_disk
        wire.extend_from_slice(&0x40i64.to_le_bytes()); // offset
        let via_ctx =
            FByteBulkData::read_from_ctx(&mut std::io::Cursor::new(&wire[..]), &ctx, "t").unwrap();
        let classic = FByteBulkData::read_from(&mut std::io::Cursor::new(&wire[..]), "t").unwrap();
        assert_eq!(via_ctx, classic);
    }

    /// Negative entry sizes (crafted table) fail closed. #642.
    #[test]
    fn read_from_ctx_negative_entry_sizes_rejected() {
        let ctx = ctx_with_resources(vec![resource_entry(FLAG_PAYLOAD_AT_END_OF_FILE, 0, 4, -4)]);
        let wire = 0i32.to_le_bytes();
        let err = FByteBulkData::read_from_ctx(&mut std::io::Cursor::new(&wire[..]), &ctx, "t")
            .unwrap_err();
        assert!(matches!(
            err,
            crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataElementCountNegative { .. },
                ..
            }
        ));
        let ctx = ctx_with_resources(vec![resource_entry(FLAG_PAYLOAD_AT_END_OF_FILE, 0, -4, 4)]);
        let err = FByteBulkData::read_from_ctx(&mut std::io::Cursor::new(&wire[..]), &ctx, "t")
            .unwrap_err();
        assert!(matches!(
            err,
            crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::NegativeValue { .. },
                ..
            }
        ));
    }

    /// Pins the chunked-framing wire constants against the reference
    /// values (CUE4Parse `FArchive.SerializeCompressedNew` +
    /// `Compression.cs`; cross-anchored against community decoders).
    /// Kills arithmetic/shift mutants on the const expressions, and
    /// pair-anchors the v2 tag's low 32 bits to `PACKAGE_FILE_TAG`.
    #[test]
    fn framing_constants_pin_expected_values() {
        assert_eq!(ARCHIVE_V2_HEADER_TAG, 0x2222_2222_9E2A_83C1);
        assert_eq!(
            ARCHIVE_V2_HEADER_TAG & 0xFFFF_FFFF,
            u64::from(crate::asset::version::PACKAGE_FILE_TAG),
            "v2 tag's low 32 bits are PACKAGE_FILE_TAG"
        );
        assert_eq!(LOADING_COMPRESSION_CHUNK_SIZE, 131_072, "128 KiB");
        assert_eq!(CHUNK_INFO_WIRE_SIZE, 16, "two LE i64s");
    }

    /// Pins the cap values directly. Kills cargo-mutants
    /// arithmetic mutations on the constant definitions (e.g.
    /// `8 * 1024 * 1024 * 1024` → `8 + 1024 + 1024 + 1024`
    /// would produce 4120, not 8 GiB; this assertion catches the
    /// drift). Also pins values against accidental tightening or
    /// loosening — every cap is documented in the parent module's
    /// doc-comments with a calibrated value; changing the constant
    /// without updating the doc-comment is a frequent drift mode
    /// (see commit `3bf6370`).
    #[test]
    fn caps_pin_expected_values() {
        assert_eq!(MAX_BULK_DATA_SIZE, 8_589_934_592, "8 GiB");
        assert_eq!(MAX_BULK_DATA_COMPRESSED_SIZE, 536_870_912, "512 MiB");
        assert_eq!(MAX_UBULK_FILE_SIZE, 17_179_869_184, "16 GiB");
        assert_eq!(MAX_BULK_DATA_RECORDS_PER_EXPORT, 256);
        assert_eq!(
            MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE, 17_179_869_184,
            "16 GiB"
        );
        assert_eq!(MIN_BULK_DATA_CHUNK_SIZE, 32_768, "32 KiB");
    }

    /// Pins each `__test_utils`-gated accessor to return its
    /// corresponding constant. Kills cargo-mutants body-replacement
    /// mutations (e.g. `fn max_bulk_data_size() -> u64 { 0 }` would
    /// pass any test that doesn't actually call the accessor — this
    /// assertion forces an exact match against the constant). The
    /// pair (`caps_pin_expected_values` + this test) gives full
    /// mutation coverage on both the constant arithmetic and the
    /// accessor body.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn accessors_return_constants() {
        assert_eq!(max_bulk_data_size(), MAX_BULK_DATA_SIZE);
        assert_eq!(
            max_bulk_data_compressed_size(),
            MAX_BULK_DATA_COMPRESSED_SIZE
        );
        assert_eq!(max_ubulk_file_size(), MAX_UBULK_FILE_SIZE);
        assert_eq!(
            max_bulk_data_records_per_export(),
            MAX_BULK_DATA_RECORDS_PER_EXPORT
        );
        assert_eq!(
            max_total_bulk_data_bytes_per_package(),
            MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE
        );
        assert_eq!(min_bulk_data_chunk_size(), MIN_BULK_DATA_CHUNK_SIZE);
    }

    // BulkDataFlags accessor + validate tests. Each test isolates
    // exactly one bit pattern so a regression on any single accessor
    // surfaces independently. Hex literals match the bit catalog in
    // `docs/formats/texture/mips-and-streaming.md` §BulkDataFlags.

    #[test]
    fn flags_payload_at_end_of_file_detected() {
        let f = BulkDataFlags::from(0x0000_0001);
        assert!(f.payload_at_end_of_file());
        assert!(!f.payload_in_separate_file());
        assert!(!f.size_64_bit());
    }

    #[test]
    fn flags_payload_in_separate_file_detected() {
        let f = BulkDataFlags::from(0x0000_0100);
        assert!(!f.payload_at_end_of_file());
        assert!(f.payload_in_separate_file());
    }

    #[test]
    fn flags_size_64_bit_detected() {
        let f = BulkDataFlags::from(0x0000_2000);
        assert!(f.size_64_bit());
    }

    #[test]
    fn flags_zlib_compressed_detected() {
        let f = BulkDataFlags::from(0x0000_0002);
        assert!(f.is_zlib_compressed());
        assert!(!f.is_lzo_compressed());
        assert!(!f.is_bitwindow_compressed());
    }

    #[test]
    fn flags_lzo_compressed_detected() {
        let f = BulkDataFlags::from(0x0000_0010);
        assert!(!f.is_zlib_compressed());
        assert!(f.is_lzo_compressed());
        assert!(!f.is_bitwindow_compressed());
    }

    #[test]
    fn flags_bitwindow_compressed_detected() {
        let f = BulkDataFlags::from(0x0000_0200);
        assert!(!f.is_zlib_compressed());
        assert!(!f.is_lzo_compressed());
        assert!(f.is_bitwindow_compressed());
    }

    #[test]
    fn flags_optional_payload_detected() {
        let f = BulkDataFlags::from(0x0000_0800);
        assert!(f.optional_payload());
    }

    #[test]
    fn flags_no_offset_fixup_detected() {
        let f = BulkDataFlags::from(0x0001_0000);
        assert!(f.no_offset_fixup());
    }

    #[test]
    fn flags_duplicate_non_optional_detected() {
        let f = BulkDataFlags::from(0x0000_4000);
        assert!(f.has_duplicate_non_optional());
    }

    #[test]
    fn flags_bad_data_version_detected() {
        let f = BulkDataFlags::from(0x0000_8000);
        assert!(f.has_bad_data_version());
    }

    #[test]
    fn flags_validate_rejects_reserved_bit_19() {
        // Bit 19 is reserved per the catalog.
        let f = BulkDataFlags::from(0x0008_0000);
        match f.validate() {
            Err(crate::error::AssetParseFault::UnknownBulkDataFlags { bits }) => {
                assert_eq!(bits, 0x0008_0000);
            }
            other => panic!("expected UnknownBulkDataFlags, got {other:?}"),
        }
    }

    #[test]
    fn flags_validate_rejects_reserved_bit_31() {
        // Bit 31 (0x8000_0000) is reserved.
        let f = BulkDataFlags::from(0x8000_0000);
        assert!(matches!(
            f.validate(),
            Err(crate::error::AssetParseFault::UnknownBulkDataFlags { bits: 0x8000_0000 }),
        ));
    }

    #[test]
    fn flags_validate_accepts_all_documented_bits() {
        // Bits 0-18 + 28-30 are all allocated per the catalog. The
        // mask 0x7007_FFFF must accept the maximum-valid pattern.
        let allocated: u32 = 0x7007_FFFF;
        let f = BulkDataFlags::from(allocated);
        assert!(f.validate().is_ok());
    }

    #[test]
    fn flags_validate_accepts_zero() {
        // An all-zeros flag word has no reserved bits set; validate()
        // is concerned with reserved-bit rejection, NOT with tier
        // routing (that's BulkDataNoTierFlag, fired elsewhere).
        let f = BulkDataFlags::from(0x0000_0000);
        assert!(f.validate().is_ok());
    }

    #[test]
    fn flags_is_any_compressed_covers_all_three_codecs() {
        // Co-located accessor that ORs the three compression flags.
        // Tested independently because `read_from` consumes it via a
        // single `is_compressed` binding; without per-flag pinning
        // here, a regression that drops one of the three from the
        // OR would survive `read_from`'s tests if only the still-
        // covered flag was exercised at that level.
        assert!(BulkDataFlags::from(FLAG_SERIALIZE_COMPRESSED_ZLIB).is_any_compressed());
        assert!(BulkDataFlags::from(FLAG_COMPRESSED_LZO).is_any_compressed());
        assert!(BulkDataFlags::from(FLAG_SERIALIZE_COMPRESSED_BITWINDOW).is_any_compressed());
        assert!(!BulkDataFlags::from(0).is_any_compressed());
        assert!(!BulkDataFlags::from(FLAG_PAYLOAD_AT_END_OF_FILE).is_any_compressed());
    }

    #[test]
    fn flags_zero_means_all_accessors_false() {
        // Comprehensive negative test for all 10 named-bit accessors.
        // Kills cargo-mutants `-> true` mutations (accessor always
        // returns true, defeating the bit check) AND `& -> |`
        // mutations (bitwise-AND replaced with OR makes accessor
        // always-true when the bit is unset but in the mask). A
        // zero-flag input is the unique signal that distinguishes
        // real bitwise-AND from any always-true variant.
        //
        // Each per-bit positive test (e.g. `flags_optional_payload_detected`)
        // covers the bit-set case; this test covers the bit-unset case
        // for every accessor.
        let f = BulkDataFlags::from(0x0000_0000);
        assert!(!f.payload_at_end_of_file());
        assert!(!f.payload_in_separate_file());
        assert!(!f.optional_payload());
        assert!(!f.no_offset_fixup());
        assert!(!f.size_64_bit());
        assert!(!f.is_zlib_compressed());
        assert!(!f.is_lzo_compressed());
        assert!(!f.is_bitwindow_compressed());
        assert!(!f.has_duplicate_non_optional());
        assert!(!f.has_bad_data_version());
        assert!(!f.has_unused());
    }

    #[test]
    fn flag_constants_pin_expected_values() {
        // Pins every `FLAG_*` constant + `VALID_FLAG_MASK` to its
        // documented bit position. Kills cargo-mutants arithmetic
        // mutations on the bit-shift expressions AND catches
        // accidental wide-value typos (e.g. `0x1000_1000` instead
        // of `0x0000_1000`) that would slip past the mask check
        // because the typo'd bit happens to be in the valid range.
        // Catalog source: `docs/formats/texture/mips-and-streaming.md`
        // §BulkDataFlags.
        assert_eq!(FLAG_PAYLOAD_AT_END_OF_FILE, 0x0000_0001);
        assert_eq!(FLAG_SERIALIZE_COMPRESSED_ZLIB, 0x0000_0002);
        assert_eq!(FLAG_FORCE_SINGLE_ELEMENT, 0x0000_0004);
        assert_eq!(FLAG_SINGLE_USE, 0x0000_0008);
        assert_eq!(FLAG_COMPRESSED_LZO, 0x0000_0010);
        assert_eq!(FLAG_UNUSED, 0x0000_0020);
        assert_eq!(FLAG_FORCE_INLINE_PAYLOAD, 0x0000_0040);
        assert_eq!(FLAG_FORCE_STREAM_PAYLOAD, 0x0000_0080);
        assert_eq!(FLAG_PAYLOAD_IN_SEPARATE_FILE, 0x0000_0100);
        assert_eq!(FLAG_SERIALIZE_COMPRESSED_BITWINDOW, 0x0000_0200);
        assert_eq!(FLAG_FORCE_NOT_INLINE, 0x0000_0400);
        assert_eq!(FLAG_OPTIONAL_PAYLOAD, 0x0000_0800);
        assert_eq!(FLAG_MEMORY_MAPPED, 0x0000_1000);
        assert_eq!(FLAG_SIZE_64_BIT, 0x0000_2000);
        assert_eq!(FLAG_DUPLICATE_NON_OPTIONAL, 0x0000_4000);
        assert_eq!(FLAG_BAD_DATA_VERSION, 0x0000_8000);
        assert_eq!(FLAG_NO_OFFSET_FIXUP, 0x0001_0000);
        assert_eq!(FLAG_WORKSPACE_DOMAIN, 0x0002_0000);
        assert_eq!(FLAG_LAZY_LOADABLE, 0x0004_0000);
        assert_eq!(FLAG_ALWAYS_ALLOW_DISCARD, 0x1000_0000);
        assert_eq!(FLAG_HAS_ASYNC_READ_PENDING, 0x2000_0000);
        assert_eq!(FLAG_DATA_IS_MEMORY_MAPPED, 0x4000_0000);
        assert_eq!(VALID_FLAG_MASK, 0x7007_FFFF);
    }

    // `FByteBulkData::read_from` wire-format reader tests.
    //
    // The records are hand-built byte arrays that mirror the wire
    // shape in the doc-comment on `read_from`. Each test isolates
    // one branch of the parser (Size64Bit, BadDataVersion,
    // DuplicateNonOptional, cap enforcement, sign-check).

    #[test]
    fn read_minimal_inline_record() {
        // 24 bytes: flags(0x0001) + ElementCount(4096 i32)
        //         + SizeOnDisk(4096 u32) + OffsetInFile(512 i64).
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&FLAG_PAYLOAD_AT_END_OF_FILE.to_le_bytes());
        bytes.extend_from_slice(&4096_i32.to_le_bytes());
        bytes.extend_from_slice(&4096_u32.to_le_bytes());
        bytes.extend_from_slice(&512_i64.to_le_bytes());

        let mut cur = std::io::Cursor::new(bytes.clone());
        let record = FByteBulkData::read_from(&mut cur, "test.uasset").expect("read");
        assert!(record.flags.payload_at_end_of_file());
        assert!(!record.flags.size_64_bit());
        assert_eq!(record.element_count, 4096);
        assert_eq!(record.size_on_disk, 4096);
        assert_eq!(record.offset_in_file, 512);
        assert_eq!(cur.position(), bytes.len() as u64);
    }

    #[test]
    fn read_size_64_bit_widens_fields() {
        // ElementCount + SizeOnDisk widen to 8 bytes when Size64Bit
        // is set. Wire shape: u32 flags + i64 element_count + u64
        // size_on_disk + i64 offset_in_file.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SIZE_64_BIT).to_le_bytes());
        bytes.extend_from_slice(&4096_i64.to_le_bytes());
        bytes.extend_from_slice(&4096_u64.to_le_bytes());
        bytes.extend_from_slice(&512_i64.to_le_bytes());

        let mut cur = std::io::Cursor::new(bytes.clone());
        let record = FByteBulkData::read_from(&mut cur, "test.uasset").expect("read");
        assert!(record.flags.size_64_bit());
        assert_eq!(record.element_count, 4096);
        assert_eq!(record.size_on_disk, 4096);
        assert_eq!(cur.position(), bytes.len() as u64);
    }

    /// A 20-byte (`!Size64Bit`) bulk header with the given flags + `SizeOnDisk`,
    /// followed by `payload` bytes in-stream. `ElementCount` = `SizeOnDisk`.
    fn inline_record(flags: u32, size_on_disk: u32, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&i32::try_from(size_on_disk).unwrap().to_le_bytes());
        b.extend_from_slice(&size_on_disk.to_le_bytes());
        b.extend_from_slice(&0_i64.to_le_bytes());
        b.extend_from_slice(payload);
        b
    }

    /// Read `bytes` as one record and return where the cursor stopped.
    fn read_and_pos(bytes: &[u8]) -> u64 {
        let mut cur = std::io::Cursor::new(bytes);
        let _record = FByteBulkData::read_from(&mut cur, "t").expect("read");
        cur.position()
    }

    #[test]
    fn read_skips_in_stream_inline_payload() {
        // ForceInlinePayload: the `SizeOnDisk` payload bytes follow the 20-byte
        // header in-stream, so the cursor must advance past them (header + 3) for
        // the next field to read at the right offset — mirroring CUE4Parse
        // `TBulkData`'s `Ar.Position += SizeOnDisk`.
        let bytes = inline_record(FLAG_FORCE_INLINE_PAYLOAD, 3, &[0xAA, 0xBB, 0xCC, 0x5A]);
        assert_eq!(read_and_pos(&bytes), 23); // 20 header + 3 payload (sentinel 0x5A left)
    }

    /// The reader behind both context-aware entry points records a whole in-stream
    /// payload's start (base + header end); a short one records none (only capture may fail).
    #[test]
    fn read_from_ctx_records_where_an_in_stream_payload_starts() {
        const PREFIX: u64 = 7;
        let read_at = |wire: &[u8], ctx: &crate::asset::AssetContext, capture| {
            let mut bytes = vec![0xEE; usize::try_from(PREFIX).unwrap()];
            bytes.extend_from_slice(wire);
            let mut cur = std::io::Cursor::new(&bytes[..]);
            cur.set_position(PREFIX);
            let read = FByteBulkData::read_from_ctx_inner(&mut cur, ctx, "t", capture);
            let read = read.inspect_err(|err| assert!(capture, "sink failed: {err}"));
            read.ok().and_then(|(record, _)| record.in_stream_offset)
        };
        let mut ctx = make_ctx(&[]);
        ctx.payload_base = Some(1000);
        let bad_data_version = [inline_record(FLAG_BAD_DATA_VERSION, 4, &[0, 0]), vec![1; 4]];
        let unused = FLAG_FORCE_INLINE_PAYLOAD | FLAG_UNUSED;
        let classic = [
            (inline_record(0x48, 4, &[1; 4]), Some(1000 + PREFIX + 20)),
            (bad_data_version.concat(), Some(1000 + PREFIX + 22)),
            (inline_record(0x48, 0, &[]), Some(1000 + PREFIX + 20)),
            (inline_record(FLAG_PAYLOAD_AT_END_OF_FILE, 4, &[1; 4]), None),
            (inline_record(unused, 4, &[1; 4]), None),
            (inline_record(0x48, 4, &[1; 2]), None),
        ];
        for (wire, expected) in &classic {
            for capture in [false, true] {
                assert_eq!(read_at(wire, &ctx, capture), *expected, "{wire:02x?}");
            }
        }
        ctx.payload_base = None;
        assert_eq!(read_at(&classic[0].0, &ctx, true), None, "no base");

        let mut indexed = ctx_with_resources(
            [0, FLAG_LAZY_LOADABLE, FLAG_BAD_DATA_VERSION]
                .map(|flags| resource_entry(flags, 0, 4, 4))
                .to_vec(),
        );
        indexed.payload_base = Some(1000);
        let at = Some(1000 + PREFIX + 4);
        for (index, expected) in [(0i32, at), (1, at), (2, None)] {
            let mut wire = index.to_le_bytes().to_vec();
            wire.extend_from_slice(&[1; 4]);
            for capture in [false, true] {
                assert_eq!(read_at(&wire, &indexed, capture), expected, "{index}");
            }
        }
    }

    /// 4.18 `T_Worm_A`'s inline mip header records the OffsetInFile its cooker stored.
    #[test]
    fn in_stream_offset_matches_a_cooked_inline_mips_stored_offset() {
        let mut bytes = [vec![0u8; 320], inline_record(0x48, 2048, &[0; 2048])].concat();
        bytes[332..334].copy_from_slice(&[0x89, 0x04]); // the cooked OffsetInFile
        let mut ctx = make_ctx(&[]);
        ctx.payload_base = Some(821);
        let mut cur = std::io::Cursor::new(&bytes[..]);
        cur.set_position(320);
        let record = FByteBulkData::read_from_ctx(&mut cur, &ctx, "t").unwrap();
        assert_eq!(record.offset_in_file, 1161);
        assert_eq!(record.in_stream_offset, Some(1161));
    }

    #[test]
    fn read_from_ctx_capturing_inline_returns_inline_payload_bytes() {
        // ForceInlinePayload: the SizeOnDisk payload bytes are CAPTURED (not
        // sunk), and the cursor still advances past them. (#563 consumer.)
        let bytes = inline_record(FLAG_FORCE_INLINE_PAYLOAD, 3, &[0xAA, 0xBB, 0xCC, 0x5A]);
        let mut cur = std::io::Cursor::new(bytes.as_slice());
        let (record, payload) =
            FByteBulkData::read_from_ctx_capturing_inline(&mut cur, &make_ctx(&[]), "t")
                .expect("read");
        assert_eq!(record.size_on_disk, 3);
        assert_eq!(payload.as_deref(), Some(&[0xAA, 0xBB, 0xCC][..]));
        assert_eq!(cur.position(), 23, "header (20) + 3 payload consumed");
    }

    #[test]
    fn read_from_ctx_capturing_inline_returns_none_for_separate_file() {
        // PayloadAtEndOfFile (external .ubulk): not inline → no bytes captured,
        // cursor stops at the 20-byte header.
        let bytes = inline_record(FLAG_PAYLOAD_AT_END_OF_FILE, 3, &[0xAA, 0xBB, 0xCC]);
        let mut cur = std::io::Cursor::new(bytes.as_slice());
        let (_record, payload) =
            FByteBulkData::read_from_ctx_capturing_inline(&mut cur, &make_ctx(&[]), "t")
                .expect("read");
        assert!(payload.is_none(), "separate-file payload not captured");
        assert_eq!(cur.position(), 20);
    }

    #[test]
    fn read_from_truncated_inline_payload_advances_and_eofs_on_next_read() {
        // Sink path (`read_from`): SizeOnDisk claims 4 inline bytes but only 2 are
        // present. `read_from` silently copies what's available (no error HERE);
        // the caller sees the short read when the NEXT field read EOFs. This is the
        // documented asymmetry with `read_from_ctx_capturing_inline` (which faults
        // immediately) — both are EOF-safe. Pins the sink-copy behavior.
        let bytes = inline_record(FLAG_FORCE_INLINE_PAYLOAD, 4, &[0xAA, 0xBB]);
        let mut cur = std::io::Cursor::new(bytes.as_slice());
        let _record =
            FByteBulkData::read_from(&mut cur, "t").expect("sink tolerates a short payload");
        assert_eq!(
            cur.position(),
            bytes.len() as u64,
            "the sink consumed the available payload bytes; a next read would EOF"
        );
    }

    #[test]
    fn read_from_ctx_capturing_inline_truncated_payload_is_eof() {
        // SizeOnDisk claims 4 inline bytes but only 2 are present → typed EOF on
        // the BulkDataInlinePayload field (not a short/partial capture).
        let bytes = inline_record(FLAG_FORCE_INLINE_PAYLOAD, 4, &[0xAA, 0xBB]);
        let mut cur = std::io::Cursor::new(bytes.as_slice());
        let err = FByteBulkData::read_from_ctx_capturing_inline(&mut cur, &make_ctx(&[]), "t")
            .unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::PaksmithError::AssetParse {
                    fault: crate::error::AssetParseFault::UnexpectedEof {
                        field: crate::error::AssetWireField::BulkDataInlinePayload
                    },
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn read_from_ctx_capturing_inline_keeps_its_payload_capacity_at_its_size() {
        let bytes = inline_record(FLAG_FORCE_INLINE_PAYLOAD, 30_000, &vec![0xAA; 30_000]);
        let mut cur = std::io::Cursor::new(bytes.as_slice());
        let (_record, payload) =
            FByteBulkData::read_from_ctx_capturing_inline(&mut cur, &make_ctx(&[]), "t")
                .expect("read");
        let payload = payload.expect("an inline payload is captured");
        assert_eq!(payload, vec![0xAA; 30_000]);
        assert_eq!(payload.capacity(), 30_000);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn read_from_ctx_capturing_inline_growth_failure_is_allocation_failed() {
        let bytes = inline_record(FLAG_FORCE_INLINE_PAYLOAD, 30_000, &vec![0xAA; 30_000]);
        let mut cur = std::io::Cursor::new(bytes.as_slice());
        // Two 8 KiB reads have reserved 16,384 bytes. The third growth would
        // double to 32,768, so the 30,000-byte SizeOnDisk caps it.
        let _guard = crate::testing::oom::arm_at(
            crate::seams::SeamSite::Asset(crate::seams::AssetSeam::BulkDataBytes),
            2,
        );
        match FByteBulkData::read_from_ctx_capturing_inline(&mut cur, &make_ctx(&[]), "t") {
            Err(crate::PaksmithError::AssetParse {
                fault:
                    crate::error::AssetParseFault::AllocationFailed {
                        context, requested, ..
                    },
                ..
            }) => assert_eq!(
                (context, requested),
                (crate::error::AssetAllocationContext::BulkDataBytes, 13_616)
            ),
            other => panic!("expected AllocationFailed, got {other:?}"),
        }
    }

    #[test]
    fn read_does_not_skip_payload_at_end_of_file() {
        // PayloadAtEndOfFile (the cooked norm): payload is at `OffsetInFile`, not
        // in-stream, so the cursor stops at the 20-byte header.
        let bytes = inline_record(FLAG_PAYLOAD_AT_END_OF_FILE, 3, &[0xAA, 0xBB, 0xCC]);
        assert_eq!(read_and_pos(&bytes), 20);
    }

    #[test]
    fn read_skips_inline_for_none_and_exact_lazy_loadable() {
        // flags == None (0) → inline.
        assert_eq!(read_and_pos(&inline_record(0, 2, &[0x11, 0x22])), 22);
        // flags == exactly LazyLoadable → inline.
        assert_eq!(
            read_and_pos(&inline_record(FLAG_LAZY_LOADABLE, 2, &[0x11, 0x22])),
            22
        );
        // LazyLoadable + another bit (not exact, no force-inline) → NOT inline.
        let mixed = inline_record(
            FLAG_LAZY_LOADABLE | FLAG_PAYLOAD_AT_END_OF_FILE,
            2,
            &[0x11, 0x22],
        );
        assert_eq!(read_and_pos(&mixed), 20);
    }

    #[test]
    fn read_no_inline_skip_when_size_zero_or_unused() {
        // ForceInlinePayload but SizeOnDisk == 0 → the oracle's early-exit, no
        // skip (the trailing byte stays unread).
        assert_eq!(
            read_and_pos(&inline_record(FLAG_FORCE_INLINE_PAYLOAD, 0, &[0xAA])),
            20
        );
        // ForceInlinePayload + Unused (with SizeOnDisk > 0) → early-exit, no skip.
        let unused = inline_record(FLAG_FORCE_INLINE_PAYLOAD | FLAG_UNUSED, 2, &[0xAA, 0xBB]);
        assert_eq!(read_and_pos(&unused), 20);
    }

    #[test]
    fn read_inline_skip_uses_post_bad_data_version_clear_flags() {
        // A record whose only flag is BadDataVersion: `read_from` clears that bit
        // (and consumes its 2-byte tail), so `flags_out == None (0)` → inline →
        // the payload is skipped. Pins that the inline check runs on the
        // post-clear flags (matching CUE4Parse's clear-then-test order).
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&FLAG_BAD_DATA_VERSION.to_le_bytes()); // only bit 15
        bytes.extend_from_slice(&2_i32.to_le_bytes()); // ElementCount
        bytes.extend_from_slice(&2_u32.to_le_bytes()); // SizeOnDisk = 2
        bytes.extend_from_slice(&0_i64.to_le_bytes()); // OffsetInFile
        bytes.extend_from_slice(&0xABCD_u16.to_le_bytes()); // BadDataVersion tail
        bytes.extend_from_slice(&[0x11, 0x22]); // 2 inline payload bytes
        // 20 header + 2 bad-data tail + 2 payload = 24.
        assert_eq!(read_and_pos(&bytes), 24);
    }

    #[test]
    fn payload_is_inline_matches_oracle_condition() {
        // ForceInlinePayload bit (even among other flags) → inline.
        assert!(BulkDataFlags::from(FLAG_FORCE_INLINE_PAYLOAD).payload_is_inline());
        assert!(
            BulkDataFlags::from(FLAG_FORCE_INLINE_PAYLOAD | FLAG_PAYLOAD_AT_END_OF_FILE)
                .payload_is_inline()
        );
        // Exactly LazyLoadable → inline; LazyLoadable + extra bit → NOT (no force).
        assert!(BulkDataFlags::from(FLAG_LAZY_LOADABLE).payload_is_inline());
        assert!(
            !BulkDataFlags::from(FLAG_LAZY_LOADABLE | FLAG_PAYLOAD_AT_END_OF_FILE)
                .payload_is_inline()
        );
        // Exactly None (0) → inline.
        assert!(BulkDataFlags::from(0).payload_is_inline());
        // PayloadAtEndOfFile / separate-file (cooked) → NOT inline.
        assert!(!BulkDataFlags::from(FLAG_PAYLOAD_AT_END_OF_FILE).payload_is_inline());
        assert!(!BulkDataFlags::from(FLAG_PAYLOAD_IN_SEPARATE_FILE).payload_is_inline());
    }

    #[test]
    fn has_unused_detects_the_bit() {
        assert!(BulkDataFlags::from(FLAG_UNUSED).has_unused());
        assert!(BulkDataFlags::from(FLAG_UNUSED | FLAG_PAYLOAD_AT_END_OF_FILE).has_unused());
    }

    #[test]
    fn read_rejects_negative_element_count() {
        // ElementCount = -1 → BulkDataElementCountNegative.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&FLAG_PAYLOAD_AT_END_OF_FILE.to_le_bytes());
        bytes.extend_from_slice(&(-1_i32).to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&0_i64.to_le_bytes());

        let mut cur = std::io::Cursor::new(bytes);
        match FByteBulkData::read_from(&mut cur, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataElementCountNegative { count },
                ..
            }) => assert_eq!(count, -1),
            other => panic!("expected BulkDataElementCountNegative, got {other:?}"),
        }
    }

    #[test]
    fn read_rejects_unknown_flags() {
        // Bit 19 is reserved.
        let mut bytes = Vec::new();
        let bad = FLAG_PAYLOAD_AT_END_OF_FILE | 0x0008_0000;
        bytes.extend_from_slice(&bad.to_le_bytes());
        // Don't bother filling the rest — validate fires first.
        let mut cur = std::io::Cursor::new(bytes);
        match FByteBulkData::read_from(&mut cur, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::UnknownBulkDataFlags { bits },
                ..
            }) => assert_eq!(bits, bad),
            other => panic!("expected UnknownBulkDataFlags, got {other:?}"),
        }
    }

    #[test]
    fn read_rejects_size_above_uncompressed_cap() {
        // 9 GiB SizeOnDisk with Size64Bit set, uncompressed → cap fires.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SIZE_64_BIT).to_le_bytes());
        bytes.extend_from_slice(&0_i64.to_le_bytes());
        bytes.extend_from_slice(&(9_u64 * 1024 * 1024 * 1024).to_le_bytes());
        bytes.extend_from_slice(&0_i64.to_le_bytes());

        let mut cur = std::io::Cursor::new(bytes);
        match FByteBulkData::read_from(&mut cur, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataSizeExceeded { size, cap },
                ..
            }) => {
                assert_eq!(size, 9 * 1024 * 1024 * 1024);
                assert_eq!(cap, MAX_BULK_DATA_SIZE);
            }
            other => panic!("expected BulkDataSizeExceeded, got {other:?}"),
        }
    }

    #[test]
    fn read_rejects_compressed_size_above_compressed_cap() {
        // 1 GiB SizeOnDisk with zlib compression flag set → compressed
        // cap (512 MiB) fires BEFORE the uncompressed cap. Without
        // the compressed-cap fork, this would slip past since 1 GiB
        // < 8 GiB.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SIZE_64_BIT | FLAG_SERIALIZE_COMPRESSED_ZLIB)
                .to_le_bytes(),
        );
        bytes.extend_from_slice(&0_i64.to_le_bytes());
        bytes.extend_from_slice(&(1024_u64 * 1024 * 1024).to_le_bytes());
        bytes.extend_from_slice(&0_i64.to_le_bytes());

        let mut cur = std::io::Cursor::new(bytes);
        match FByteBulkData::read_from(&mut cur, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataCompressedSizeExceeded { size, cap },
                ..
            }) => {
                assert_eq!(size, 1024 * 1024 * 1024);
                assert_eq!(cap, MAX_BULK_DATA_COMPRESSED_SIZE);
            }
            other => panic!("expected BulkDataCompressedSizeExceeded, got {other:?}"),
        }
    }

    #[test]
    fn read_rejects_lzo_compressed_size_above_compressed_cap() {
        // LZO-only compression triggers `is_compressed = true` via the
        // middle term of `zlib || lzo || bitwindow`. Kills cargo-mutants
        // mutations on the right `||` (which precedence-folds to
        // `zlib || (lzo && bitwindow)` — for LZO-only that mutation
        // evaluates false, defeating the compressed-cap check).
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SIZE_64_BIT | FLAG_COMPRESSED_LZO).to_le_bytes(),
        );
        bytes.extend_from_slice(&0_i64.to_le_bytes());
        bytes.extend_from_slice(&(1024_u64 * 1024 * 1024).to_le_bytes());
        bytes.extend_from_slice(&0_i64.to_le_bytes());

        let mut cur = std::io::Cursor::new(bytes);
        match FByteBulkData::read_from(&mut cur, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataCompressedSizeExceeded { size, .. },
                ..
            }) => assert_eq!(size, 1024 * 1024 * 1024),
            other => panic!("expected BulkDataCompressedSizeExceeded, got {other:?}"),
        }
    }

    #[test]
    fn read_rejects_bitwindow_compressed_size_above_compressed_cap() {
        // BitWindow-only compression — distinguishes the third term of
        // `zlib || lzo || bitwindow` so cargo-mutants `||` mutations
        // on any of the three positions get killed for at least one
        // compression flag.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SIZE_64_BIT | FLAG_SERIALIZE_COMPRESSED_BITWINDOW)
                .to_le_bytes(),
        );
        bytes.extend_from_slice(&0_i64.to_le_bytes());
        bytes.extend_from_slice(&(1024_u64 * 1024 * 1024).to_le_bytes());
        bytes.extend_from_slice(&0_i64.to_le_bytes());

        let mut cur = std::io::Cursor::new(bytes);
        match FByteBulkData::read_from(&mut cur, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataCompressedSizeExceeded { size, .. },
                ..
            }) => assert_eq!(size, 1024 * 1024 * 1024),
            other => panic!("expected BulkDataCompressedSizeExceeded, got {other:?}"),
        }
    }

    #[test]
    fn read_accepts_compressed_size_at_exactly_compressed_cap() {
        // Boundary test: size == MAX_BULK_DATA_COMPRESSED_SIZE (512 MiB)
        // must PASS (the cap is a strict-greater check, not `>=`).
        // Kills cargo-mutants `> -> >=` mutation on the compressed cap.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SIZE_64_BIT | FLAG_SERIALIZE_COMPRESSED_ZLIB)
                .to_le_bytes(),
        );
        bytes.extend_from_slice(&0_i64.to_le_bytes());
        bytes.extend_from_slice(&MAX_BULK_DATA_COMPRESSED_SIZE.to_le_bytes());
        bytes.extend_from_slice(&0_i64.to_le_bytes());

        let mut cur = std::io::Cursor::new(bytes);
        let record = FByteBulkData::read_from(&mut cur, "test.uasset")
            .expect("size exactly at compressed cap must be accepted");
        assert_eq!(record.size_on_disk, MAX_BULK_DATA_COMPRESSED_SIZE);
    }

    #[test]
    fn read_accepts_size_at_exactly_uncompressed_cap() {
        // Boundary test for the uncompressed cap. Size == 8 GiB exactly
        // must PASS (strict-greater check). Kills cargo-mutants
        // `> -> >=` mutation on the uncompressed cap.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SIZE_64_BIT).to_le_bytes());
        bytes.extend_from_slice(&0_i64.to_le_bytes());
        bytes.extend_from_slice(&MAX_BULK_DATA_SIZE.to_le_bytes());
        bytes.extend_from_slice(&0_i64.to_le_bytes());

        let mut cur = std::io::Cursor::new(bytes);
        let record = FByteBulkData::read_from(&mut cur, "test.uasset")
            .expect("size exactly at uncompressed cap must be accepted");
        assert_eq!(record.size_on_disk, MAX_BULK_DATA_SIZE);
    }

    #[test]
    fn read_skips_bad_data_version_tail_and_clears_flag() {
        // BadDataVersion: 2-byte ushort follows OffsetInFile and is
        // discarded; the flag is cleared in the returned record.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_BAD_DATA_VERSION).to_le_bytes(),
        );
        bytes.extend_from_slice(&4096_i32.to_le_bytes());
        bytes.extend_from_slice(&4096_u32.to_le_bytes());
        bytes.extend_from_slice(&512_i64.to_le_bytes());
        bytes.extend_from_slice(&[0xDE, 0xAD]); // the discarded ushort

        let mut cur = std::io::Cursor::new(bytes.clone());
        let record = FByteBulkData::read_from(&mut cur, "test.uasset").expect("read");
        // Flag cleared per the wire-format spec.
        assert!(!record.flags.has_bad_data_version());
        // Other flags preserved.
        assert!(record.flags.payload_at_end_of_file());
        // Cursor MUST be at end of input — the 2 trailing bytes were
        // consumed by read_from, not left for downstream readers.
        assert_eq!(cur.position(), bytes.len() as u64);
    }

    #[test]
    fn read_skips_duplicate_non_optional_block_16_bytes_no_size64() {
        // DuplicateNonOptional + no Size64Bit → 16-byte skip:
        // u32 DupFlags + u32 DupSize + i64 DupOffset.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_DUPLICATE_NON_OPTIONAL).to_le_bytes(),
        );
        bytes.extend_from_slice(&4096_i32.to_le_bytes());
        bytes.extend_from_slice(&4096_u32.to_le_bytes());
        bytes.extend_from_slice(&512_i64.to_le_bytes());
        bytes.extend_from_slice(&[0xAA; 16]); // duplicate block

        let mut cur = std::io::Cursor::new(bytes.clone());
        let record = FByteBulkData::read_from(&mut cur, "test.uasset").expect("read");
        assert!(record.flags.has_duplicate_non_optional());
        // The duplicate block was consumed.
        assert_eq!(cur.position(), bytes.len() as u64);
    }

    #[test]
    fn read_skips_duplicate_non_optional_block_20_bytes_with_size64() {
        // DuplicateNonOptional + Size64Bit → 20-byte skip:
        // u32 DupFlags + u64 DupSize + i64 DupOffset.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_DUPLICATE_NON_OPTIONAL | FLAG_SIZE_64_BIT)
                .to_le_bytes(),
        );
        bytes.extend_from_slice(&4096_i64.to_le_bytes());
        bytes.extend_from_slice(&4096_u64.to_le_bytes());
        bytes.extend_from_slice(&512_i64.to_le_bytes());
        bytes.extend_from_slice(&[0xAA; 20]); // duplicate block, wider DupSize

        let mut cur = std::io::Cursor::new(bytes.clone());
        let record = FByteBulkData::read_from(&mut cur, "test.uasset").expect("read");
        assert!(record.flags.has_duplicate_non_optional());
        assert!(record.flags.size_64_bit());
        assert_eq!(cur.position(), bytes.len() as u64);
    }

    #[test]
    fn read_truncated_flags_returns_eof() {
        // Empty input → EOF reading the first u32.
        let bytes: Vec<u8> = Vec::new();
        let mut cur = std::io::Cursor::new(bytes);
        match FByteBulkData::read_from(&mut cur, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::UnexpectedEof { field },
                ..
            }) => assert_eq!(field, crate::error::AssetWireField::BulkDataFlags),
            other => panic!("expected UnexpectedEof[BulkDataFlags], got {other:?}"),
        }
    }

    #[test]
    fn read_truncated_offset_returns_eof() {
        // Bytes for flags + element_count + size_on_disk but not
        // offset_in_file → EOF at offset.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&FLAG_PAYLOAD_AT_END_OF_FILE.to_le_bytes());
        bytes.extend_from_slice(&4096_i32.to_le_bytes());
        bytes.extend_from_slice(&4096_u32.to_le_bytes());
        // OffsetInFile bytes missing.
        let mut cur = std::io::Cursor::new(bytes);
        match FByteBulkData::read_from(&mut cur, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::UnexpectedEof { field },
                ..
            }) => assert_eq!(field, crate::error::AssetWireField::BulkDataOffsetInFile),
            other => panic!("expected UnexpectedEof[BulkDataOffsetInFile], got {other:?}"),
        }
    }

    #[test]
    fn read_truncated_bad_data_version_tail_returns_eof() {
        // BadDataVersion set but the 2-byte tail is missing.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_BAD_DATA_VERSION).to_le_bytes(),
        );
        bytes.extend_from_slice(&4096_i32.to_le_bytes());
        bytes.extend_from_slice(&4096_u32.to_le_bytes());
        bytes.extend_from_slice(&512_i64.to_le_bytes());
        // Tail bytes missing.
        let mut cur = std::io::Cursor::new(bytes);
        match FByteBulkData::read_from(&mut cur, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::UnexpectedEof { field },
                ..
            }) => assert_eq!(
                field,
                crate::error::AssetWireField::BulkDataBadDataVersionTail
            ),
            other => panic!("expected UnexpectedEof[BulkDataBadDataVersionTail], got {other:?}"),
        }
    }

    #[test]
    fn read_truncated_duplicate_block_returns_eof() {
        // DuplicateNonOptional set but the trailing block missing.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_DUPLICATE_NON_OPTIONAL).to_le_bytes(),
        );
        bytes.extend_from_slice(&4096_i32.to_le_bytes());
        bytes.extend_from_slice(&4096_u32.to_le_bytes());
        bytes.extend_from_slice(&512_i64.to_le_bytes());
        // Duplicate block missing.
        let mut cur = std::io::Cursor::new(bytes);
        match FByteBulkData::read_from(&mut cur, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::UnexpectedEof { field },
                ..
            }) => assert_eq!(field, crate::error::AssetWireField::BulkDataDuplicateBlock),
            other => panic!("expected UnexpectedEof[BulkDataDuplicateBlock], got {other:?}"),
        }
    }

    // `BulkData` widening tests. Construction inside the module
    // (same-crate) is allowed despite `#[non_exhaustive]`; these
    // tests pin the field shape so a regression that renames or
    // reorders the fields breaks here, not in a downstream consumer.

    #[test]
    fn bulk_data_constructs_with_all_fields() {
        let record = make_zero_record();
        let payload = vec![0xAA; 16];
        let bulk = BulkData {
            bytes: payload.clone(),
            record: record.clone(),
            tier: BulkDataTier::Inline,
        };

        assert_eq!(bulk.bytes, payload);
        assert_eq!(bulk.record, record);
        assert_eq!(bulk.tier, BulkDataTier::Inline);
    }

    #[test]
    fn bulk_data_carries_tier_discriminant() {
        // Each of the four tiers round-trips through the struct.
        // Pins against a regression that swaps the `tier` field
        // type or drops a variant from the enum.
        for tier in [
            BulkDataTier::Inline,
            BulkDataTier::UexpResident,
            BulkDataTier::Streaming,
            BulkDataTier::OptionalStreaming,
        ] {
            let bulk = BulkData {
                bytes: Vec::new(),
                record: make_zero_record(),
                tier,
            };
            assert_eq!(bulk.tier, tier);
        }
    }

    #[test]
    fn bulk_read_ledger_refuses_past_the_source_length() {
        let ledger = BulkReadLedger::default();
        assert_eq!(ledger.charge(BulkDataTier::Streaming, 3, 5), Ok(()));
        assert_eq!(ledger.charge(BulkDataTier::Streaming, 2, 5), Ok(()));
        assert_eq!(ledger.charge(BulkDataTier::Streaming, 1, 5), Err(6));
        assert_eq!(ledger.charge(BulkDataTier::Streaming, 0, 5), Err(6));
    }

    #[test]
    fn bulk_read_ledger_keeps_one_count_per_source() {
        let ledger = BulkReadLedger::default();
        assert_eq!(ledger.charge(BulkDataTier::Inline, 4, 8), Ok(()));
        assert_eq!(ledger.charge(BulkDataTier::UexpResident, 4, 8), Ok(()));
        assert_eq!(ledger.charge(BulkDataTier::Inline, 1, 8), Err(9));
        assert_eq!(ledger.charge(BulkDataTier::Streaming, 8, 8), Ok(()));
        assert_eq!(ledger.charge(BulkDataTier::OptionalStreaming, 8, 8), Ok(()));
        assert_eq!(ledger.charge(BulkDataTier::OptionalStreaming, 1, 8), Err(9));
        assert_eq!(ledger.charge(BulkDataTier::Streaming, 1, 8), Err(9));
    }

    // BulkDataResolver tests. Gated on `__test_utils` because the
    // `new_for_test*` constructors are. CI runs `cargo test
    // --workspace --all-features` so these execute in CI.

    /// Build a test record with the given flags + size + offset.
    /// Test inputs always fit in the narrower wire types; allowed
    /// casts capture that invariant.
    #[cfg(feature = "__test_utils")]
    #[allow(
        clippy::cast_possible_wrap,
        clippy::cast_possible_truncation,
        reason = "test inputs are always small bounded values"
    )]
    fn record_with(flags: u32, size_on_disk: u64, offset_in_file: i64) -> FByteBulkData {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&flags.to_le_bytes());
        if BulkDataFlags::from(flags).size_64_bit() {
            bytes.extend_from_slice(&(size_on_disk as i64).to_le_bytes());
            bytes.extend_from_slice(&size_on_disk.to_le_bytes());
        } else {
            bytes.extend_from_slice(&(size_on_disk as i32).to_le_bytes());
            bytes.extend_from_slice(&(size_on_disk as u32).to_le_bytes());
        }
        bytes.extend_from_slice(&offset_in_file.to_le_bytes());
        let mut cur = std::io::Cursor::new(bytes);
        FByteBulkData::read_from(&mut cur, "test.uasset").expect("record parses")
    }

    /// A resolver over a 300-byte package and an end-of-file record it
    /// resolves.
    #[cfg(feature = "__test_utils")]
    fn tail_record_resolver() -> (BulkDataResolver, FByteBulkData) {
        let mut uasset = vec![0xAA; 100];
        uasset.extend_from_slice(&[0xBB; 200]);
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 16, 32);
        (BulkDataResolver::new_for_test(uasset, 100, 0), record)
    }

    /// The resolver keeps the allocation of the `Vec` it is handed instead
    /// of copying it into a fresh `Arc<[u8]>` (#846). A copy allocates its
    /// destination while the source is live, so the addresses can never
    /// match; non-empty because an empty `Vec`'s pointer is a sentinel.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolver_keeps_the_stitched_allocation() {
        let stitched = vec![0xAA_u8; 64];
        let data = stitched.as_ptr();
        let resolver = BulkDataResolver::new_for_test(stitched, 64, 0);
        assert_eq!(
            resolver.stitched.as_ptr(),
            data,
            "stitched bytes were copied"
        );
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_span_clamps_a_long_asset_path() {
        use crate::untrusted::test_support::{long_path, long_path_cut};

        let (resolver, record) = tail_record_resolver();
        let path = long_path();

        let rec = crate::test_spans::SpanRecorder::capture_until(
            || {
                let _ = resolver.resolve(&record, &path).expect("resolve");
            },
            |r| r.count("bulk_resolve") == 1,
        );

        assert_eq!(
            rec.field("bulk_resolve", "asset_path").as_deref(),
            Some(long_path_cut().as_str())
        );
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_emits_a_bulk_resolve_span() {
        // #665: bulk-data resolution is an operation boundary.
        let (resolver, record) = tail_record_resolver();
        let uncharged = || {
            let _ = resolver.resolve(&record, "test.uasset").expect("resolve");
        };
        let charged = || {
            let ledger = BulkReadLedger::default();
            let _ = resolver
                .resolve_charged(&record, "test.uasset", &ledger)
                .expect("resolve_charged");
        };
        let entry_points: [&dyn Fn(); 2] = [&uncharged, &charged];
        for resolve in entry_points {
            let rec = crate::test_spans::SpanRecorder::capture_until(resolve, |r| {
                r.count("bulk_resolve") == 1
            });
            assert_eq!(
                rec.count("bulk_resolve"),
                1,
                "resolving bulk data must emit exactly one bulk_resolve span; got {:?}",
                rec.names()
            );
            assert_eq!(
                rec.field("bulk_resolve", "asset_path").as_deref(),
                Some("test.uasset")
            );
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_inline_tier_returns_uasset_slice() {
        // 100-byte header (offsets < 100 → inline), 200 bytes of
        // uexp-resident payload. BulkDataStartOffset = 0.
        let (resolver, record) = tail_record_resolver();
        let data = resolver.resolve(&record, "test.uasset").expect("resolve");
        assert_eq!(data.tier, BulkDataTier::Inline);
        assert_eq!(data.bytes.len(), 16);
        assert!(data.bytes.iter().all(|&b| b == 0xAA));
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_uexp_resident_returns_uexp_slice() {
        let mut uasset = vec![0xAA; 100];
        uasset.extend_from_slice(&[0xBB; 200]);
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 16, 120);
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 0);
        let data = resolver.resolve(&record, "test.uasset").expect("resolve");
        assert_eq!(data.tier, BulkDataTier::UexpResident);
        assert_eq!(data.bytes.len(), 16);
        assert!(data.bytes.iter().all(|&b| b == 0xBB));
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_offset_fixup_applies_bulk_start_offset() {
        // BulkDataStartOffset = 50, OffsetInFile = 30 → resolved = 80.
        let mut uasset = vec![0xAA; 100];
        uasset.extend_from_slice(&[0xBB; 200]);
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 8, 30);
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 50);
        let data = resolver.resolve(&record, "test.uasset").expect("resolve");
        // resolved = 80 < 100 → still inline.
        assert_eq!(data.tier, BulkDataTier::Inline);
        assert!(data.bytes.iter().all(|&b| b == 0xAA));
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_no_offset_fixup_bypasses_bulk_start() {
        let uasset = vec![0xAA; 200];
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_NO_OFFSET_FIXUP, 8, 50);
        let resolver = BulkDataResolver::new_for_test(uasset, 200, 999);
        let data = resolver.resolve(&record, "test.uasset").expect("resolve");
        // bulk_data_start_offset (999) NOT applied; resolved = 50.
        assert_eq!(data.bytes.len(), 8);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    #[allow(
        clippy::cast_possible_wrap,
        clippy::cast_possible_truncation,
        reason = "test inputs are always small bounded values"
    )]
    fn resolve_zlib_decompresses() {
        // End-to-end through the resolver: a 200_000-byte payload in
        // engine chunked framing (two 128 KiB-boundary chunks — the
        // multi-chunk path) resolves to the original bytes.
        let original: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let compressed = frame_zlib(&original, 131_072, (TEST_V1_TAG, TEST_CHUNK_128K), None);

        let mut uasset = vec![0u8; 64];
        uasset.extend_from_slice(&compressed);
        let uasset_len = uasset.len();
        let compressed_size = compressed.len() as u64;
        let original_len = original.len() as i64;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SERIALIZE_COMPRESSED_ZLIB).to_le_bytes(),
        );
        bytes.extend_from_slice(&(original_len as i32).to_le_bytes());
        bytes.extend_from_slice(&(compressed_size as u32).to_le_bytes());
        bytes.extend_from_slice(&64_i64.to_le_bytes());
        let mut cur = std::io::Cursor::new(bytes);
        let record = FByteBulkData::read_from(&mut cur, "test.uasset").expect("parse");

        let resolver = BulkDataResolver::new_for_test(uasset, uasset_len as u64, 0);
        let data = resolver.resolve(&record, "test.uasset").expect("resolve");
        assert_eq!(data.bytes, original);
        // Tier disambiguation: 64 < total_header_size (uasset_len = 64 + compressed)
        // → inline (offset 64 < total_header_size).
        assert_eq!(data.tier, BulkDataTier::Inline);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_rejects_oob_offset() {
        let uasset = vec![0u8; 100];
        // offset 80 + size 50 = 130 > 100.
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 50, 80);
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 0);
        match resolver.resolve(&record, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault:
                    crate::error::AssetParseFault::BulkDataOffsetOob {
                        offset,
                        size,
                        file_size,
                        ..
                    },
                ..
            }) => {
                assert_eq!(offset, 80);
                assert_eq!(size, 50);
                assert_eq!(file_size, 100);
            }
            other => panic!("expected BulkDataOffsetOob, got {other:?}"),
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_rejects_offset_fixup_overflow() {
        let uasset = vec![0u8; 100];
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 1, i64::MAX - 10);
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 20);
        match resolver.resolve(&record, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataOffsetFixupOverflow { .. },
                ..
            }) => {}
            other => panic!("expected BulkDataOffsetFixupOverflow, got {other:?}"),
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_streaming_loads_from_ubulk() {
        let ubulk_bytes = vec![0xCC; 32];
        let uasset = vec![0u8; 100];
        let record = record_with(FLAG_PAYLOAD_IN_SEPARATE_FILE, 16, 0);
        let resolver =
            BulkDataResolver::new_for_test_with_ubulk(uasset, 100, 0, ubulk_bytes.clone());
        let data = resolver.resolve(&record, "test.uasset").expect("resolve");
        assert_eq!(data.tier, BulkDataTier::Streaming);
        assert_eq!(data.bytes.len(), 16);
        assert!(data.bytes.iter().all(|&b| b == 0xCC));
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_optional_streaming_loads_from_uptnl() {
        let uptnl_bytes = vec![0xDD; 32];
        let uasset = vec![0u8; 100];
        let record = record_with(FLAG_PAYLOAD_IN_SEPARATE_FILE | FLAG_OPTIONAL_PAYLOAD, 16, 0);
        let resolver =
            BulkDataResolver::new_for_test_with_uptnl(uasset, 100, 0, uptnl_bytes.clone());
        let data = resolver.resolve(&record, "test.uasset").expect("resolve");
        assert_eq!(data.tier, BulkDataTier::OptionalStreaming);
        assert_eq!(data.bytes.len(), 16);
        assert!(data.bytes.iter().all(|&b| b == 0xDD));
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_missing_ubulk_when_streaming_errors_typed() {
        let uasset = vec![0u8; 100];
        let record = record_with(FLAG_PAYLOAD_IN_SEPARATE_FILE, 8, 0);
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 0);
        match resolver.resolve(&record, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault:
                    crate::error::AssetParseFault::MissingCompanionFile {
                        kind: crate::error::CompanionFileKind::Ubulk,
                    },
                ..
            }) => {}
            other => panic!("expected MissingCompanionFile(Ubulk), got {other:?}"),
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_missing_uptnl_when_optional_streaming_errors_typed() {
        let uasset = vec![0u8; 100];
        let record = record_with(FLAG_PAYLOAD_IN_SEPARATE_FILE | FLAG_OPTIONAL_PAYLOAD, 8, 0);
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 0);
        match resolver.resolve(&record, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault:
                    crate::error::AssetParseFault::MissingCompanionFile {
                        kind: crate::error::CompanionFileKind::Uptnl,
                    },
                ..
            }) => {}
            other => panic!("expected MissingCompanionFile(Uptnl), got {other:?}"),
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_rejects_unsupported_lzo() {
        let uasset = vec![0u8; 100];
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_COMPRESSED_LZO, 8, 0);
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 0);
        match resolver.resolve(&record, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::UnsupportedBulkCompression { method },
                ..
            }) => assert_eq!(method, "LZO"),
            other => panic!("expected UnsupportedBulkCompression(LZO), got {other:?}"),
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_rejects_unsupported_bitwindow() {
        let uasset = vec![0u8; 100];
        let record = record_with(
            FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SERIALIZE_COMPRESSED_BITWINDOW,
            8,
            0,
        );
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 0);
        match resolver.resolve(&record, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::UnsupportedBulkCompression { method },
                ..
            }) => assert_eq!(method, "BitWindow"),
            other => panic!("expected UnsupportedBulkCompression(BitWindow), got {other:?}"),
        }
    }

    /// Cooked separate-file records set `PayloadAtEndOfFile` too: 0x501
    /// before UE 4.26 stores the companion offset less
    /// `BulkDataStartOffset`, 0x10501 stores it as is, and adding
    /// `OptionalPayload` picks the `.uptnl`.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn cooked_separate_file_records_resolve_from_their_companion() {
        use BulkDataTier::{OptionalStreaming, Streaming};
        const BULK_DATA_START: i64 = 4113;
        let ubulk: Vec<u8> = (0..64).collect();
        let uptnl: Vec<u8> = (64..128).collect();
        let cooked =
            FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_FORCE_NOT_INLINE | FLAG_PAYLOAD_IN_SEPARATE_FILE;
        let fixed_up = cooked | FLAG_NO_OFFSET_FIXUP;
        let optional = fixed_up | FLAG_OPTIONAL_PAYLOAD;
        let cases = [
            (cooked, 16 - BULK_DATA_START, Streaming, &ubulk),
            (fixed_up, 16, Streaming, &ubulk),
            (optional, 16, OptionalStreaming, &uptnl),
        ];
        let (u, o) = (ubulk.clone(), uptnl.clone());
        let resolver = BulkDataResolver::new(
            std::sync::Arc::new(vec![0u8; 100]),
            100,
            BULK_DATA_START,
            move || Ok(u.clone()),
            move || Ok(o.clone()),
        );
        for (flags, offset, tier, companion) in cases {
            let data = resolver
                .resolve(&record_with(flags, 8, offset), "test.uasset")
                .unwrap_or_else(|err| panic!("flags 0x{flags:x}: {err}"));
            assert_eq!(data.tier, tier, "flags 0x{flags:x}");
            assert_eq!(data.bytes, companion[16..24], "flags 0x{flags:x}");
        }
    }

    #[test]
    fn check_companion_size_rejects_over_cap() {
        // `> CAP` strict-greater. 101 > 100 → fires. Kills
        // `> -> ==` and similar mutations on the comparison. The
        // helper returns the bare `AssetParseFault` so callers
        // wrap with asset_path on hand.
        let result = check_companion_size(101, 100, CompanionFileKind::Ubulk);
        match result {
            Err(crate::error::AssetParseFault::BulkDataCompanionTooLarge { kind, size, cap }) => {
                assert_eq!(kind, CompanionFileKind::Ubulk);
                assert_eq!(size, 101);
                assert_eq!(cap, 100);
            }
            other => panic!("expected BulkDataCompanionTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn check_companion_size_accepts_at_cap_boundary() {
        // Boundary: actual == cap must PASS (strict-greater, not
        // `>= cap`). Kills `> -> >=` mutation.
        let result = check_companion_size(100, 100, CompanionFileKind::Ubulk);
        assert!(result.is_ok(), "actual == cap must pass; got {result:?}");
    }

    #[test]
    fn check_companion_size_accepts_below_cap() {
        // Defense-in-depth: small value also passes.
        let result = check_companion_size(50, 100, CompanionFileKind::Uptnl);
        assert!(result.is_ok());
    }

    /// Claims 8 and 40 (ElementCount, not framed size) resolve, then a corrupt
    /// zlib record reserves 100 bytes, exactly to the cap, and rolls back.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_all_refunds_only_the_records_that_succeeded() {
        let payload: Vec<u8> = (0..40u8).collect();
        let framed = frame_zlib(&payload, 131_072, (TEST_V1_TAG, TEST_CHUNK_128K), None);
        assert_ne!(framed.len(), payload.len(), "the claims must differ");
        let mut uasset = b"prefix!!".to_vec();
        uasset.extend_from_slice(&framed);
        let corrupt_at = uasset.len();
        uasset.extend_from_slice(&[0xFF; 32]);
        let uasset_len = uasset.len() as u64;
        let resolver = BulkDataResolver::new_for_test(uasset, uasset_len, 0);
        let zlib =
            BulkDataFlags::from(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SERIALIZE_COMPRESSED_ZLIB);
        let ok = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 8, 0);
        let zipped = FByteBulkData::for_test(zlib, 40, framed.len() as u64, 8);
        let corrupt = FByteBulkData::for_test(zlib, 100, 32, i64::try_from(corrupt_at).unwrap());
        let seed = MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE - 148;
        resolver.set_bytes_resolved_for_test(seed);
        match resolver.resolve_all(&[ok.clone(), zipped.clone(), corrupt], "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataCompressionDecodeFailed { .. },
                ..
            }) => {}
            other => {
                panic!("expected decode failure after a successful reservation, got {other:?}")
            }
        }
        assert_eq!(resolver.bytes_resolved_for_test(), seed);

        let bulk = resolver.resolve_all(&[ok, zipped], "test.uasset").unwrap();
        assert_eq!(bulk.len(), 2);
        assert_eq!(bulk[0].bytes, b"prefix!!");
        assert_eq!(bulk[1].bytes, payload);
        assert_eq!(resolver.bytes_resolved_for_test(), seed + 48);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_zlib_decompression_failure_rolls_back_budget() {
        // Compressed record with corrupted payload. The decoder
        // rejects it (0xFF fill = bad framing tag); the resolver must
        // roll back the budget reserve so subsequent resolves see a
        // consistent counter. Kills any regression that drops the
        // `inspect_err` rollback.
        let mut uasset = vec![0u8; 64];
        // Corrupted payload (no valid chunked framing).
        uasset.extend_from_slice(&[0xFF; 32]);
        let uasset_len = uasset.len();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            &(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SERIALIZE_COMPRESSED_ZLIB).to_le_bytes(),
        );
        bytes.extend_from_slice(&100_i32.to_le_bytes()); // claimed decompressed size
        bytes.extend_from_slice(&32_u32.to_le_bytes()); // size_on_disk (compressed)
        bytes.extend_from_slice(&64_i64.to_le_bytes());
        let mut cur = std::io::Cursor::new(bytes);
        let record = FByteBulkData::read_from(&mut cur, "test.uasset").expect("parse");

        let resolver = BulkDataResolver::new_for_test(uasset, uasset_len as u64, 0);
        // Pre-seed so the corrupt record's 100-byte reservation FITS
        // (cap - 105 + 100 = cap - 5), but a leaked reservation plus
        // the 8-byte follow-up would NOT (cap - 5 + 8 > cap). The
        // follow-up on the SAME resolver therefore succeeds only if
        // the failed resolve rolled its reservation back — deleting
        // the `inspect_err` release flips the final expect into
        // BulkDataPackageBudgetExceeded.
        resolver.set_bytes_resolved_for_test(MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE - 105);
        let result = resolver.resolve(&record, "test.uasset");
        match result {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataCompressionDecodeFailed { .. },
                ..
            }) => {}
            // A budget fault here would mean the reservation never
            // succeeded and the rollback path never ran — the test
            // setup, not the rollback, would be broken.
            other => {
                panic!("expected decode failure after a successful reservation, got {other:?}")
            }
        }
        // Follow-up on the SAME resolver: 8 uncompressed bytes fit
        // post-rollback (cap - 105 + 8 = cap - 97), not post-leak.
        let follow_up = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 8, 0);
        let _data = resolver
            .resolve(&follow_up, "test.uasset")
            .expect("rollback restored the headroom the follow-up needs");
    }

    /// Resolve `record` with `seam` armed past its first `skip`
    /// reservations and the budget pre-seeded so the record's 100-byte
    /// claim fits but a leaked claim plus an 8-byte follow-up would not.
    /// Expects `AllocationFailed` with `expected`'s context and requested
    /// size, then the follow-up to fit.
    #[cfg(feature = "__test_utils")]
    fn assert_allocation_failure_rolls_back(
        resolver: &BulkDataResolver,
        record: &FByteBulkData,
        seam: crate::seams::AssetSeam,
        skip: u64,
        expected: (crate::error::AssetAllocationContext, usize),
    ) {
        resolver.set_bytes_resolved_for_test(MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE - 105);
        let guard = crate::testing::oom::arm_at(crate::seams::SeamSite::Asset(seam), skip);
        match resolver.resolve(record, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault:
                    crate::error::AssetParseFault::AllocationFailed {
                        context, requested, ..
                    },
                ..
            }) => assert_eq!((context, requested), expected),
            other => panic!("expected AllocationFailed, got {other:?}"),
        }
        drop(guard);
        let follow_up = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 8, 0);
        let _data = resolver
            .resolve(&follow_up, "test.uasset")
            .expect("rollback restored the headroom the follow-up needs");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_copy_allocation_failure_rolls_back_budget() {
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 100, 0);
        let resolver = BulkDataResolver::new_for_test(vec![0xAA; 200], 200, 0);
        assert_allocation_failure_rolls_back(
            &resolver,
            &record,
            crate::seams::AssetSeam::BulkDataBytes,
            0,
            (crate::error::AssetAllocationContext::BulkDataBytes, 100),
        );
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_zlib_allocation_failure_rolls_back_budget() {
        let framed = crate::testing::bench::zlib_compress_framed(&[0xAB; 100]);
        // A framing no longer than its claim reserves only its own length:
        // this pins the reservation's compressed-length bound.
        assert!(framed.len() <= 100);
        let (resolver, record) = inline_zlib_record(&framed, 100);
        assert_allocation_failure_rolls_back(
            &resolver,
            &record,
            crate::seams::AssetSeam::DecompressedBulkDataBytes,
            0,
            (
                crate::error::AssetAllocationContext::DecompressedBulkDataBytes,
                framed.len(),
            ),
        );
    }

    /// Inflating past the reservation grows through the same seam: the
    /// framing reserves its own length, and the first growth doubles it
    /// but stops at the claim plus one.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_zlib_growth_failure_rolls_back_budget() {
        let framed = crate::testing::bench::zlib_compress_framed(&[0xAB; 100]);
        assert!((51..100).contains(&framed.len()), "{}", framed.len());
        let (resolver, record) = inline_zlib_record(&framed, 100);
        assert_allocation_failure_rolls_back(
            &resolver,
            &record,
            crate::seams::AssetSeam::DecompressedBulkDataBytes,
            1,
            (
                crate::error::AssetAllocationContext::DecompressedBulkDataBytes,
                101,
            ),
        );
    }

    /// A None chunk's copy reserves through the same seam, after the
    /// up-front reservation of the claim plus one.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_none_chunk_reservation_failure_rolls_back_budget() {
        let payload: Vec<u8> = (0..100).collect();
        let framed = frame_v2(&payload, 4096, ChunkFormat::Uncompressed);
        let (resolver, record) = inline_zlib_record(&framed, 100);
        assert_allocation_failure_rolls_back(
            &resolver,
            &record,
            crate::seams::AssetSeam::DecompressedBulkDataBytes,
            1,
            (
                crate::error::AssetAllocationContext::DecompressedBulkDataBytes,
                100,
            ),
        );
    }

    /// An LZ4 or Gzip chunk decoding past the up-front reservation of the
    /// input's length grows the buffer through the same seam: doubling it,
    /// but stopping at the claim plus one.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_lz4_and_gzip_chunk_growth_failures_roll_back_budget() {
        for format in [ChunkFormat::Lz4, ChunkFormat::Gzip] {
            let framed = frame_v2(&[0xAB; 100], 4096, format);
            assert!(
                (51..100).contains(&framed.len()),
                "{format:?}: {}",
                framed.len()
            );
            let (resolver, record) = inline_zlib_record(&framed, 100);
            assert_allocation_failure_rolls_back(
                &resolver,
                &record,
                crate::seams::AssetSeam::DecompressedBulkDataBytes,
                1,
                (
                    crate::error::AssetAllocationContext::DecompressedBulkDataBytes,
                    101,
                ),
            );
        }
    }

    /// A resolver whose stitched buffer holds `framed` after a 64-byte
    /// header, and a zlib record over it claiming `element_count` bytes.
    #[cfg(feature = "__test_utils")]
    fn inline_zlib_record(framed: &[u8], element_count: i64) -> (BulkDataResolver, FByteBulkData) {
        let mut uasset = vec![0u8; 64];
        uasset.extend_from_slice(framed);
        let header_len = uasset.len() as u64;
        let resolver = BulkDataResolver::new_for_test(uasset, header_len, 0);
        let record = FByteBulkData::for_test(
            BulkDataFlags::from(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SERIALIZE_COMPRESSED_ZLIB),
            element_count,
            framed.len() as u64,
            64,
        );
        (resolver, record)
    }

    /// A framing longer than its claim reserves the claim plus one, not
    /// the framing's length.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_zlib_reservation_is_capped_at_the_claim_plus_one() {
        // 100 distinct bytes have no repeats to compress.
        let payload: Vec<u8> = (0..100).collect();
        let framed = frame_zlib(&payload, 131_072, (TEST_V1_TAG, TEST_CHUNK_128K), None);
        assert!(framed.len() > payload.len() + 1);
        let (resolver, record) = inline_zlib_record(&framed, 100);
        assert_allocation_failure_rolls_back(
            &resolver,
            &record,
            crate::seams::AssetSeam::DecompressedBulkDataBytes,
            0,
            (
                crate::error::AssetAllocationContext::DecompressedBulkDataBytes,
                101,
            ),
        );
    }

    /// Deflate lets a valid stream carry any number of empty stored,
    /// fixed-Huffman or dynamic-Huffman blocks, so a long chunk can decode
    /// to one byte (#846).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_zlib_padded_stream_keeps_at_most_its_claim_plus_one() {
        for (padding, groups, len) in [
            (&EMPTY_STORED_BLOCK[..], 200, 1012),
            (&FOUR_EMPTY_FIXED_BLOCKS[..], 200, 1012),
            (&FOUR_EMPTY_DYNAMIC_BLOCKS[..], 22, 1002),
        ] {
            let stream = zlib_padded_stream(padding, groups);
            assert_eq!(stream.len(), len);
            let framed = single_chunk_framing(TEST_CHUNK_128K, &stream, 1);
            let (resolver, record) = inline_zlib_record(&framed, 1);
            let bulk = resolver
                .resolve(&record, "test.uasset")
                .unwrap_or_else(|e| panic!("padding {padding:02X?}: {e}"));
            assert_eq!(bulk.bytes, b"B", "padding {padding:02X?}");
            // `try_reserve_exact` records the requested capacity, so this
            // bound doesn't depend on the allocator.
            let capacity = bulk.bytes.capacity();
            assert!(capacity <= 2, "padding {padding:02X?}: capacity {capacity}");
        }
    }

    /// The budget check runs before the copy: an over-budget record
    /// fails on the budget and never reaches the copy's armed seam.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_charges_the_budget_before_copying() {
        let site = crate::seams::SeamSite::Asset(crate::seams::AssetSeam::BulkDataBytes);
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 100, 0);
        let resolver = BulkDataResolver::new_for_test(vec![0xAA; 200], 200, 0);
        resolver.set_bytes_resolved_for_test(MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE - 50);
        let _guard = crate::testing::oom::arm_at(site, 0);
        match resolver.resolve(&record, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataPackageBudgetExceeded { .. },
                ..
            }) => {}
            other => panic!("expected BulkDataPackageBudgetExceeded, got {other:?}"),
        }
        assert!(
            crate::testing::oom::maybe_fail_at(site).is_err(),
            "the copy's seam fired before the budget check"
        );
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_rejects_no_tier_flag() {
        // Flags valid (zlib bit set) but no tier-routing bit, and an
        // in-stream record with no recorded position.
        let resolver = BulkDataResolver::new_for_test(vec![0u8; 100], 100, 0);
        for wire in [FLAG_SERIALIZE_COMPRESSED_ZLIB, FLAG_FORCE_INLINE_PAYLOAD] {
            match resolver.resolve(&record_with(wire, 8, 0), "test.uasset") {
                Err(crate::PaksmithError::AssetParse {
                    fault: crate::error::AssetParseFault::BulkDataNoTierFlag { flags },
                    ..
                }) => assert_eq!(flags, wire),
                other => panic!("expected BulkDataNoTierFlag, got {other:?}"),
            }
        }
    }

    /// An in-stream payload resolves at its recorded position, ahead of any tier bit and
    /// either fix-up branch: the 4.18 `T_Worm_A` mip's stored 1161 is already stitched.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn an_in_stream_payload_resolves_at_its_recorded_position() {
        let stitched: Vec<u8> = (0..4117u32).map(|i| i.to_le_bytes()[0]).collect();
        let resolver = BulkDataResolver::new_for_test(stitched.clone(), 821, 4113);
        let resolve = |flags, size: u64, offset_in_file, at| {
            let record = FByteBulkData {
                flags: BulkDataFlags::from(flags),
                element_count: i64::try_from(size).unwrap(),
                size_on_disk: size,
                offset_in_file,
                in_stream_offset: Some(at),
            };
            let bulk = resolver.resolve(&record, "t").unwrap();
            (bulk.tier, bulk.bytes)
        };
        let mip = (BulkDataTier::UexpResident, stitched[1161..3209].to_vec());
        let at_4 = (BulkDataTier::Inline, stitched[4..12].to_vec());
        assert_eq!(resolve(0x48, 2048, 1161, 1161), mip);
        assert_eq!(resolve(0x141, 8, i64::MAX, 4), at_4);
        assert_eq!(resolve(0x1_0048, 8, -1, 4), at_4);
        assert_eq!(resolve(0x48, 0, 0, 5), (BulkDataTier::Inline, Vec::new()));
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn decompress_zlib_rejects_negative_element_count() {
        // Defense-in-depth sign check; callers already sign-check
        // at FByteBulkData::read_from, but the helper re-asserts.
        // Direct test on the private helper because the public
        // API path is unreachable when ElementCount < 0 (reader
        // rejects it first). Kills `< -> ==` and `< -> >` mutants.
        let result = decompress_zlib(&[], -1, "test.uasset");
        match result {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataElementCountNegative { count },
                ..
            }) => assert_eq!(count, -1),
            other => panic!("expected BulkDataElementCountNegative, got {other:?}"),
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn decompress_zlib_accepts_zero_element_count() {
        // Boundary: ElementCount = 0 must PASS the `< 0` check (it's
        // strictly-less, not `<= 0`). A zero-size record serializes
        // NO payload bytes at all (the engine early-outs before
        // writing any framing), so empty input + zero count succeeds
        // with an empty payload. Kills the `< -> <=` mutant which
        // would reject zero.
        let result = decompress_zlib(&[], 0, "test.uasset").expect("zero len ok");
        assert_eq!(result, [] as [u8; 0]);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn decompress_zlib_grows_past_compressed_len_pre_size() {
        // SECURITY F1 regression: an input shorter than its claim reserves
        // only the input's length (resolve_zlib_allocation_failure_rolls_back_budget
        // pins that). A highly-compressible payload (200,000 zeros → a
        // few-hundred-byte framed input) decompresses to FAR more, so the decode
        // loop must grow past the reservation to the full output. 200,000 bytes
        // at the default 128 KiB chunk size also exercises the two-chunk path.
        let original = vec![0u8; 200_000];
        let framed = frame_zlib(&original, 131_072, (TEST_V1_TAG, TEST_CHUNK_128K), None);
        assert!(
            framed.len() < original.len() / 100,
            "payload is highly compressible (pre-size << output)"
        );
        let out = decompress_zlib(
            &framed,
            i64::try_from(original.len()).unwrap(),
            "test.uasset",
        )
        .expect("decompress grows past the compressed-len pre-size");
        assert_eq!(out, original);
        // Chunk 1's growth would double the buffer past the claim, so the
        // record's claim plus one caps it.
        assert_eq!(out.capacity(), original.len() + 1);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn decompress_zlib_rejects_decompressed_claim_over_cap() {
        // Per-record ceiling on the decompressed claim (R1 panel):
        // parity with the read-side SizeOnDisk cap for uncompressed
        // blobs, restoring the absolute transient-output bound the
        // single-stream decoder had via `take(MAX_BULK_DATA_SIZE)`.
        // Fires before any framing parse.
        #[allow(clippy::cast_possible_wrap, reason = "8 GiB fits i64 positively")]
        let over = MAX_BULK_DATA_SIZE as i64 + 1;
        match decompress_zlib(&[], over, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataSizeExceeded { size, cap },
                ..
            }) => {
                assert_eq!(size, MAX_BULK_DATA_SIZE + 1);
                assert_eq!(cap, MAX_BULK_DATA_SIZE);
            }
            other => panic!("expected BulkDataSizeExceeded, got {other:?}"),
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn decompress_zlib_accepts_decompressed_claim_at_cap() {
        // Boundary: exactly MAX_BULK_DATA_SIZE passes the cap check
        // (strict >) and proceeds to framing validation — with empty
        // input that surfaces the truncated-header fault, NOT
        // BulkDataSizeExceeded. Kills the `>` → `>=` mutant.
        #[allow(clippy::cast_possible_wrap, reason = "8 GiB fits i64 positively")]
        let at_cap = MAX_BULK_DATA_SIZE as i64;
        expect_decode_failed(decompress_zlib(&[], at_cap, "test.uasset"), "truncated");
    }

    // ---- chunked FCompressedChunkInfo framing (#644) ----
    //
    // Wire literals per the CUE4Parse reference
    // (`FArchive.SerializeCompressedNew` + `Compression.cs`),
    // cross-anchored against independent community implementations
    // (Remnant-2-Save-Parser, revision-go). Tests hardcode the
    // literals independently of the implementation
    // constants so a drifted constant fails loudly here.

    /// `PACKAGE_FILE_TAG` as the i64 the tag record carries.
    #[cfg(feature = "__test_utils")]
    const TEST_V1_TAG: i64 = 0x9E2A_83C1;
    /// `ARCHIVE_V2_HEADER_TAG` = `PACKAGE_FILE_TAG | (0x22222222 << 32)`.
    #[cfg(feature = "__test_utils")]
    const TEST_V2_TAG: i64 = 0x2222_2222_9E2A_83C1;
    /// `LOADING_COMPRESSION_CHUNK_SIZE` (128 KiB).
    #[cfg(feature = "__test_utils")]
    const TEST_CHUNK_128K: i64 = 131_072;

    /// One `FCompressedChunkInfo`: two little-endian i64s.
    #[cfg(feature = "__test_utils")]
    fn chunk_info(compressed: i64, uncompressed: i64) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&compressed.to_le_bytes());
        out.extend_from_slice(&uncompressed.to_le_bytes());
        out
    }

    /// One chunk holding `streams` verbatim, whose table entry and summary
    /// claim its full length and `unc` uncompressed bytes.
    #[cfg(feature = "__test_utils")]
    fn single_chunk_framing(chunk_size: i64, streams: &[u8], unc: i64) -> Vec<u8> {
        chunks_framing_as((TEST_V1_TAG, chunk_size), None, &[(streams, unc)])
    }

    /// The chunked framing of `chunks`, each a stream and its claim, under
    /// the tag record `tag` and the v2 format byte `format_byte`: the
    /// table entries and the summary come from the streams' lengths and
    /// the claims.
    #[cfg(feature = "__test_utils")]
    fn chunks_framing_as(
        tag: (i64, i64),
        format_byte: Option<u8>,
        chunks: &[(&[u8], i64)],
    ) -> Vec<u8> {
        let table: Vec<(i64, i64)> = chunks
            .iter()
            .map(|&(stream, unc)| (i64::try_from(stream.len()).unwrap(), unc))
            .collect();
        let summary = table
            .iter()
            .fold((0, 0), |(comp, unc), &(c, u)| (comp + c, unc + u));
        let streams: Vec<u8> = chunks
            .iter()
            .flat_map(|&(stream, _)| stream)
            .copied()
            .collect();
        zlib_framing(tag, format_byte, summary, &table, &streams)
    }

    /// Expect a zlib `BulkDataCompressionDecodeFailed` whose reason
    /// contains `needle`; panics with the actual result otherwise.
    #[cfg(feature = "__test_utils")]
    #[track_caller]
    fn expect_decode_failed(result: crate::Result<Vec<u8>>, needle: &str) {
        expect_decode_failed_as(result, "zlib", needle);
    }

    /// Expect a `BulkDataCompressionDecodeFailed` for `test.uasset` whose
    /// Display names `method` and gives exactly `reason`.
    #[cfg(feature = "__test_utils")]
    #[track_caller]
    fn expect_decode_failed_exactly(result: crate::Result<Vec<u8>>, method: &str, reason: &str) {
        let fault = result.expect_err(reason);
        assert_eq!(
            fault.to_string(),
            format!(
                "asset deserialization failed for `test.uasset`: \
                 bulk-data {method} decode failed: {reason}"
            )
        );
    }

    /// [`expect_decode_failed`], for a fault naming `expected_method`.
    #[cfg(feature = "__test_utils")]
    #[track_caller]
    fn expect_decode_failed_as(
        result: crate::Result<Vec<u8>>,
        expected_method: &str,
        needle: &str,
    ) {
        match result {
            Err(crate::PaksmithError::AssetParse {
                fault:
                    crate::error::AssetParseFault::BulkDataCompressionDecodeFailed { method, reason },
                ..
            }) => {
                assert_eq!(method, expected_method);
                assert!(
                    reason.contains(needle),
                    "reason {reason:?} does not contain {needle:?}"
                );
            }
            other => panic!("expected BulkDataCompressionDecodeFailed, got {other:?}"),
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_round_trips_single_chunk() {
        let payload: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let framed = frame_zlib(&payload, 131_072, (TEST_V1_TAG, TEST_CHUNK_128K), None);
        let out = decompress_zlib(&framed, 1000, "test.uasset").expect("single chunk");
        assert_eq!(out, payload);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_round_trips_multi_chunk() {
        // 300_000 bytes at 64 KiB chunks → 5 chunks, short last. 64 KiB
        // is not the 128 KiB default, so the tag record's chunk size sets
        // the count.
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 249) as u8).collect();
        let framed = frame_zlib(&payload, 65_536, (TEST_V1_TAG, 65_536), None);
        let out = decompress_zlib(&framed, 300_000, "test.uasset").expect("multi chunk");
        assert_eq!(out, payload);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_chunk_size_tag_quirk_defaults_to_128k() {
        // Legacy quirk: a tag record whose UncompressedSize field is
        // itself PACKAGE_FILE_TAG means "128 KiB chunks". 200_000
        // bytes split at 131_072 → 2 chunks; without the quirk the
        // claimed chunk size (~2.6 GiB) would predict 1 chunk and the
        // table would mismatch.
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 247) as u8).collect();
        let framed = frame_zlib(&payload, 131_072, (TEST_V1_TAG, TEST_V1_TAG), None);
        let out = decompress_zlib(&framed, 200_000, "test.uasset").expect("quirk chunking");
        assert_eq!(out, payload);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_header_zlib_format_round_trips() {
        // v2 header: ARCHIVE_V2_HEADER_TAG + inline format byte 3 (Zlib),
        // 136_072 bytes in three 64 KiB chunks, so the v2 tag record's
        // chunk size sets the count.
        let payload: Vec<u8> = (0..136_072u32).map(|i| (i % 243) as u8).collect();
        let framed = frame_zlib(&payload, 65_536, (TEST_V2_TAG, 65_536), Some(3));
        let out = decompress_zlib(&framed, 136_072, "test.uasset").expect("v2 zlib");
        assert_eq!(out, payload);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_zero_element_count_framed_zero_chunks_ok() {
        // A framing whose totals are zero carries no chunk table and
        // no streams; with ElementCount = 0 it decodes to empty.
        let framed = frame_zlib(&[], 4096, (TEST_V1_TAG, 4096), None);
        let out = decompress_zlib(&framed, 0, "test.uasset").expect("framed zero");
        assert_eq!(out, [] as [u8; 0]);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_framing_hex_anchor() {
        // Byte-level anchor for the v1 framing layout: little-endian
        // i64 pairs. Pins the test builders' field order/width (and
        // through the round-trip, the parser's) against the reference
        // hex: tag record = C1 83 2A 9E 00 00 00 00 | 00 00 02 00 00
        // 00 00 00 (PACKAGE_FILE_TAG, 131072).
        let payload = [0x01u8, 0x02, 0x03, 0x04];
        let framed = frame_zlib(&payload, 131_072, (TEST_V1_TAG, TEST_CHUNK_128K), None);
        assert_eq!(
            &framed[..16],
            &[
                0xC1, 0x83, 0x2A, 0x9E, 0x00, 0x00, 0x00, 0x00, // tag
                0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, // 131072
            ],
            "tag record hex anchor"
        );
        let stream_len = framed.len() - 48; // tag + summary + 1 table entry
        // Summary and the single-chunk table entry carry identical
        // values here: (stream compressed size, 4 uncompressed).
        let expected_info = chunk_info(i64::try_from(stream_len).unwrap(), 4);
        assert_eq!(&framed[16..32], &expected_info[..], "summary record");
        assert_eq!(&framed[32..48], &expected_info[..], "chunk table entry");
        let out = decompress_zlib(&framed, 4, "test.uasset").expect("anchor decodes");
        assert_eq!(out, payload);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_raw_zlib_stream() {
        // THE #644 regression: the old decoder accepted a bare zlib
        // stream, which no engine writer produces for compressed bulk
        // records. A raw stream has no framing tag and must fail loud.
        let raw = zlib_stream(b"hello bulk data world");
        expect_decode_failed(decompress_zlib(&raw, 21, "test.uasset"), "tag");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_unknown_tag() {
        let payload = b"0123456789";
        let mut framed = frame_zlib(payload, 4096, (0x1234_5678, 4096), None);
        expect_decode_failed(decompress_zlib(&framed, 10, "test.uasset"), "tag");
        // Zero tag as well (all-zero header).
        framed = frame_zlib(payload, 4096, (0, 4096), None);
        expect_decode_failed(decompress_zlib(&framed, 10, "test.uasset"), "tag");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    #[allow(clippy::cast_possible_wrap, reason = "bit-pattern tags")]
    fn chunked_zlib_rejects_byte_swapped_tags() {
        // Byte-swapped (big-endian producer) framings are recognized
        // and rejected: paksmith is little-endian-only. All three
        // swapped forms the reference decoder compares against.
        let payload = b"0123456789";
        for tag in [
            0x0000_0000_C183_2A9Ei64,        // PACKAGE_FILE_TAG_SWAPPED
            0xC183_2A9E_0000_0000u64 as i64, // BYTESWAP_ORDER64(v1 tag)
            0xC183_2A9E_2222_2222u64 as i64, // BYTESWAP_ORDER64(v2 tag)
        ] {
            let framed = frame_zlib(payload, 4096, (tag, 4096), None);
            expect_decode_failed(decompress_zlib(&framed, 10, "test.uasset"), "byte-swapped");
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_rejects_named_formats() {
        // v2 format byte 2 names Oodle, which paksmith does not decode on
        // this path — typed unsupported fault, not a corruption fault.
        let framed = frame_zlib(b"0123456789", 4096, (TEST_V2_TAG, 4096), Some(2));
        match decompress_zlib(&framed, 10, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::UnsupportedBulkCompression { method },
                ..
            }) => assert_eq!(method, "Oodle"),
            other => panic!("expected UnsupportedBulkCompression(Oodle), got {other:?}"),
        }
    }

    /// `len` varied bytes with repeats for LZ4 to match.
    #[cfg(feature = "__test_utils")]
    fn varied_payload(len: u32) -> Vec<u8> {
        (0..len).map(|i| (i * 7 % 251) as u8).collect()
    }

    /// [`varied_payload`] in chunks of 32 KiB: a short last chunk follows
    /// three whole ones.
    #[cfg(feature = "__test_utils")]
    fn four_chunk_payload() -> Vec<u8> {
        varied_payload(100_000)
    }

    /// The v2 format byte that names `format`.
    #[cfg(feature = "__test_utils")]
    fn format_byte(format: ChunkFormat) -> u8 {
        match format {
            ChunkFormat::Uncompressed => 1,
            ChunkFormat::Zlib => 3,
            ChunkFormat::Gzip => 4,
            ChunkFormat::Lz4 => 5,
        }
    }

    /// How a `format` chunk is encoded from its bytes.
    #[cfg(feature = "__test_utils")]
    fn chunk_encoder(format: ChunkFormat) -> fn(&[u8]) -> Vec<u8> {
        match format {
            ChunkFormat::Uncompressed => <[u8]>::to_vec,
            ChunkFormat::Zlib => zlib_stream,
            ChunkFormat::Gzip => gzip_stream,
            ChunkFormat::Lz4 => lz4_flex::block::compress,
        }
    }

    /// `payload` in a v2 framing of `format` chunks, split at `chunk_size`,
    /// the tag record's chunk size.
    #[cfg(feature = "__test_utils")]
    fn frame_v2(payload: &[u8], chunk_size: usize, format: ChunkFormat) -> Vec<u8> {
        let tag = (TEST_V2_TAG, i64::try_from(chunk_size).unwrap());
        compress_framed_with(
            payload,
            chunk_size,
            tag,
            Some(format_byte(format)),
            chunk_encoder(format),
        )
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_none_format_round_trips() {
        let payload = four_chunk_payload();
        let framed = frame_v2(&payload, 32_768, ChunkFormat::Uncompressed);
        let out = decompress_zlib(&framed, 100_000, "test.uasset").expect("v2 None");
        assert_eq!(out, payload);
    }

    /// A None chunk must store exactly its claim, even where the table's
    /// sums balance.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_none_chunk_with_mismatched_sizes_is_refused() {
        let streams = vec![0x5Au8; 65_537];
        for (table, needle) in [
            (&[(10, 12)][..], "chunk 0 stores 10 bytes, expected 12"),
            (&[(10, 8)], "chunk 0 stores 10 bytes, expected 8"),
            (
                &[(32_767, 32_768), (32_769, 32_768)],
                "chunk 0 stores 32767 bytes, expected 32768",
            ),
            (
                &[(32_768, 32_768), (32_769, 32_767)],
                "chunk 1 stores 32769 bytes, expected 32767",
            ),
        ] {
            let summary = table
                .iter()
                .fold((0, 0), |(comp, unc), &(c, u)| (comp + c, unc + u));
            let len = usize::try_from(summary.0).unwrap();
            let framed = zlib_framing(
                (TEST_V2_TAG, 32_768),
                Some(1),
                summary,
                table,
                &streams[..len],
            );
            expect_decode_failed_as(
                decompress_zlib(&framed, summary.1, "test.uasset"),
                "None",
                needle,
            );
        }
    }

    /// A framing fault names zlib, the record flag's method, after a v2
    /// format byte as before it.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_framing_faults_name_zlib() {
        let mut framed = frame_v2(b"0123456789", 4096, ChunkFormat::Uncompressed);
        framed.push(0);
        expect_decode_failed(
            decompress_zlib(&framed, 10, "test.uasset"),
            "1 trailing byte(s) after the final chunk stream",
        );
    }

    /// A v2 record of `stream` as its one `format` chunk, claiming `unc`
    /// bytes.
    #[cfg(feature = "__test_utils")]
    fn single_v2_chunk(format: ChunkFormat, stream: &[u8], unc: i64) -> Vec<u8> {
        chunks_framing_as(
            (TEST_V2_TAG, 4096),
            Some(format_byte(format)),
            &[(stream, unc)],
        )
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_lz4_and_gzip_round_trip_within_their_claim_plus_one() {
        let payload = four_chunk_payload();
        for format in [ChunkFormat::Lz4, ChunkFormat::Gzip] {
            let framed = frame_v2(&payload, 32_768, format);
            // The output grows past the up-front reservation of the input's
            // length.
            assert!(framed.len() < payload.len(), "{format:?}: {}", framed.len());
            let out = decompress_zlib(&framed, 100_000, "test.uasset")
                .unwrap_or_else(|e| panic!("{format:?}: {e}"));
            assert_eq!(out, payload, "{format:?}");
            assert!(
                out.capacity() <= 100_001,
                "{format:?}: capacity {}",
                out.capacity()
            );
        }
    }

    /// From an input under 16 KiB, seven of sixty-four 32 KiB LZ4 or Gzip
    /// chunks grow the output, since each growth doubles it toward the
    /// record's claim plus one.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_lz4_and_gzip_chunks_grow_the_output_by_doubling() {
        let payload = b"paksmith".repeat(262_144);
        for format in [ChunkFormat::Lz4, ChunkFormat::Gzip] {
            let framed = frame_v2(&payload, 32_768, format);
            assert!(framed.len() < 16_384, "{format:?}: {}", framed.len());
            let before = CHUNK_OUTPUT_GROWTHS.with(std::cell::Cell::get);
            let out = decompress_zlib(&framed, 2_097_152, "test.uasset")
                .unwrap_or_else(|e| panic!("{format:?}: {e}"));
            assert_eq!(
                CHUNK_OUTPUT_GROWTHS.with(std::cell::Cell::get) - before,
                7,
                "{format:?}"
            );
            assert_eq!(out, payload, "{format:?}");
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_lz4_chunk_short_output_is_decode_failed() {
        let framed = single_v2_chunk(
            ChunkFormat::Lz4,
            &lz4_flex::block::compress(b"01234567"),
            16,
        );
        expect_decode_failed_as(
            decompress_zlib(&framed, 16, "test.uasset"),
            "LZ4",
            "chunk 0 decompressed to 8 bytes, expected 16",
        );
    }

    /// A block that decodes past its claim fails as a decode error of its
    /// chunk, and the record reserves no more than the claim plus one: 17
    /// bytes up front, then the chunk's 16, and nothing after.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_lz4_chunk_over_expansion_is_refused_without_large_reservation() {
        let framed = single_v2_chunk(
            ChunkFormat::Lz4,
            &lz4_flex::block::compress(b"0123456789ABCDEFGHIJ"),
            16,
        );
        let site =
            crate::seams::SeamSite::Asset(crate::seams::AssetSeam::DecompressedBulkDataBytes);
        for (skip, expected) in [(0, 17), (1, 16)] {
            let _guard = crate::testing::oom::arm_at(site, skip);
            match decompress_zlib(&framed, 16, "test.uasset") {
                Err(crate::PaksmithError::AssetParse {
                    fault: crate::error::AssetParseFault::AllocationFailed { requested, .. },
                    ..
                }) => assert_eq!(requested, expected, "skip {skip}"),
                other => panic!("skip {skip}: expected AllocationFailed, got {other:?}"),
            }
        }
        let _guard = crate::testing::oom::arm_at(site, 2);
        expect_decode_failed_as(
            decompress_zlib(&framed, 16, "test.uasset"),
            "LZ4",
            "chunk 0: ",
        );
    }

    /// A raw LZ4 block has no end marker: bytes after its last literals
    /// are read as that sequence's match offset and length, so a chunk
    /// whose block already fills its claim fails to decode when it holds
    /// them: out of input, or past the claim.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_lz4_chunk_with_bytes_after_its_block_is_refused() {
        let block = lz4_flex::block::compress(b"0123456789ABCDEFGHIJ");
        for after in [&[0x00][..], &[0x01, 0x00], &block] {
            let framed = single_v2_chunk(ChunkFormat::Lz4, &[&block, after].concat(), 20);
            expect_decode_failed_as(
                decompress_zlib(&framed, 20, "test.uasset"),
                "LZ4",
                "chunk 0: ",
            );
        }
    }

    /// A chunk whose block breaks LZ4's end-of-block condition 2 or 3
    /// decodes, where CUE4Parse rejects most such blocks.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_lz4_chunk_breaking_an_end_condition_decodes() {
        for (block, expected) in LZ4_END_CONDITION_BREAKS {
            let claim = i64::try_from(expected.len()).unwrap();
            let framed = single_v2_chunk(ChunkFormat::Lz4, block, claim);
            let out = decompress_zlib(&framed, claim, "test.uasset").expect("decodes");
            assert_eq!(out, expected);
        }
    }

    /// Gzip chunks share no history: chunk 1 is a member around the
    /// deflate block of `shared_history_probe`'s second stream, whose one
    /// match copies 3 bytes from 32 KiB before it. A decoder that kept
    /// chunk 0's window would decode it and pass its CRC-32.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_gzip_chunk_members_share_no_history() {
        let (first, second) = shared_history_probe();
        let copied = &first[first.len() - 32_768..][..3];
        let mut crc = flate2::Crc::new();
        crc.update(copied);
        let mut member = vec![0x1F, 0x8B, 0x08, 0, 0, 0, 0, 0, 0, 0xFF];
        member.extend_from_slice(&second[2..7]);
        member.extend_from_slice(&crc.sum().to_le_bytes());
        member.extend_from_slice(&3u32.to_le_bytes());
        let framed = chunks_framing_as(
            (TEST_V2_TAG, TEST_CHUNK_128K),
            Some(format_byte(ChunkFormat::Gzip)),
            &[(&gzip_stream(&first), 131_072), (&member, 3)],
        );
        expect_decode_failed_exactly(
            decompress_zlib(&framed, 131_075, "test.uasset"),
            "Gzip",
            "chunk 1: corrupt gzip stream does not have a matching checksum",
        );
    }

    /// The exact faults a Gzip chunk raises for its length and for bytes
    /// after its member. A short member followed by another fails on its
    /// length, the first check; a member that fills its claim fails on
    /// whatever follows it, a further member included.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_gzip_chunk_faults_display_exactly() {
        let member = gzip_stream(b"0123456789");
        let then = |tail: &[u8]| [member.as_slice(), tail].concat();
        let second = gzip_stream(b"a second member");
        let after_second = format!("chunk 0: {} byte(s) after its gzip member", second.len());
        for (stream, claim, reason) in [
            (
                member.clone(),
                11,
                "chunk 0 decompressed to 10 bytes, expected 11",
            ),
            (
                gzip_stream(b"0123456789A"),
                10,
                "chunk 0 decompressed to 11 bytes, expected 10",
            ),
            (
                [gzip_stream(b"01234"), gzip_stream(b"56789")].concat(),
                10,
                "chunk 0 decompressed to 5 bytes, expected 10",
            ),
            (
                then(&[0x00]),
                10,
                "chunk 0: 1 byte(s) after its gzip member",
            ),
            (
                then(&[0x1F, 0x8B]),
                10,
                "chunk 0: 2 byte(s) after its gzip member",
            ),
            (then(&second), 10, after_second.as_str()),
        ] {
            expect_decode_failed_exactly(
                decompress_zlib(
                    &single_v2_chunk(ChunkFormat::Gzip, &stream, claim),
                    claim,
                    "test.uasset",
                ),
                "Gzip",
                reason,
            );
        }
    }

    /// A member flate2 refuses fails as a decode error of its chunk: a bad
    /// CRC-32, and an empty chunk, which holds no member, whether a fresh
    /// decoder or a reset one reads it.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_gzip_corrupt_member_is_decode_failed() {
        let mut bad_crc = gzip_stream(b"0123456789");
        let at = bad_crc.len() - 8;
        bad_crc[at] ^= 0x01;
        expect_decode_failed_as(
            decompress_zlib(
                &single_v2_chunk(ChunkFormat::Gzip, &bad_crc, 10),
                10,
                "test.uasset",
            ),
            "Gzip",
            "chunk 0: ",
        );
        let member = gzip_stream(&varied_payload(32_769));
        for (chunks, needle) in [
            ([(&[][..], 0), (&member[..], 32_769)], "chunk 0: "),
            ([(&member[..], 32_769), (&[][..], 0)], "chunk 1: "),
        ] {
            let framed = chunks_framing_as(
                (TEST_V2_TAG, 32_768),
                Some(format_byte(ChunkFormat::Gzip)),
                &chunks,
            );
            expect_decode_failed_as(
                decompress_zlib(&framed, 32_769, "test.uasset"),
                "Gzip",
                needle,
            );
        }
    }

    /// A member that decodes past its claim fails on its length, and the
    /// record reserves no more than the claim plus one: 17 bytes up front,
    /// and nothing after, since the read stops a byte past the claim.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_gzip_chunk_past_its_claim_reserves_at_most_its_claim_plus_one() {
        let framed = single_v2_chunk(ChunkFormat::Gzip, &gzip_stream(b"0123456789ABCDEFGHIJ"), 16);
        let site =
            crate::seams::SeamSite::Asset(crate::seams::AssetSeam::DecompressedBulkDataBytes);
        let guard = crate::testing::oom::arm_at(site, 0);
        match decompress_zlib(&framed, 16, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::AllocationFailed { requested, .. },
                ..
            }) => assert_eq!(requested, 17),
            other => panic!("expected AllocationFailed, got {other:?}"),
        }
        drop(guard);
        let _guard = crate::testing::oom::arm_at(site, 1);
        expect_decode_failed_as(
            decompress_zlib(&framed, 16, "test.uasset"),
            "Gzip",
            "chunk 0 decompressed to 17 bytes, expected 16",
        );
    }

    /// A zlib, LZ4 or Gzip chunk claiming 0 bytes decodes when its stream
    /// decodes to nothing, as an empty zlib stream, the one-byte LZ4 block
    /// `00` and an empty gzip member do.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_zero_claim_chunk_decodes_when_its_stream_decodes_to_nothing() {
        let payload = varied_payload(32_769);
        for (format, chunk_1) in [
            (ChunkFormat::Zlib, zlib_stream(b"")),
            (ChunkFormat::Lz4, vec![0x00]),
            (ChunkFormat::Gzip, gzip_stream(b"")),
        ] {
            let framed = chunks_framing_as(
                (TEST_V2_TAG, 32_768),
                Some(format_byte(format)),
                &[(&chunk_encoder(format)(&payload), 32_769), (&chunk_1, 0)],
            );
            let out = decompress_zlib(&framed, 32_769, "test.uasset")
                .unwrap_or_else(|e| panic!("{format:?}: {e}"));
            assert_eq!(out, payload, "{format:?}");
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_rejects_fstring_format_name() {
        // Format byte 0 = inline FString-named format. No known
        // engine writer emits it for bulk data; fail closed without
        // growing an FString parser into this path.
        let payload = b"0123456789";
        let framed = frame_zlib(payload, 4096, (TEST_V2_TAG, 4096), Some(0));
        expect_decode_failed(decompress_zlib(&framed, 10, "test.uasset"), "format");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_v2_rejects_unknown_format_byte() {
        let payload = b"0123456789";
        let framed = frame_zlib(payload, 4096, (TEST_V2_TAG, 4096), Some(9));
        expect_decode_failed(decompress_zlib(&framed, 10, "test.uasset"), "format");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_nonpositive_chunk_size() {
        let payload = b"0123456789";
        for chunk_size in [0i64, -4096] {
            let framed = frame_zlib(payload, 4096, (TEST_V1_TAG, chunk_size), None);
            expect_decode_failed(decompress_zlib(&framed, 10, "test.uasset"), "chunk size");
        }
    }

    /// The fault of a `decompress_zlib` that failed with `AssetParse`;
    /// panics with the actual result otherwise.
    #[cfg(feature = "__test_utils")]
    #[track_caller]
    fn asset_fault(result: crate::Result<Vec<u8>>) -> crate::error::AssetParseFault {
        match result {
            Err(crate::PaksmithError::AssetParse { fault, .. }) => fault,
            other => panic!("expected an AssetParse fault, got {other:?}"),
        }
    }

    /// A record of more than one chunk at exactly 32 KiB decodes (#846).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_accepts_multi_chunk_records_at_the_chunk_size_floor() {
        // 32_769 bytes at 32 KiB chunks: 2 chunks, at the floor exactly.
        let payload: Vec<u8> = (0..32_769u32).map(|i| (i % 251) as u8).collect();
        let framed = frame_zlib(&payload, 32_768, (TEST_V1_TAG, 32_768), None);
        let out = decompress_zlib(&framed, 32_769, "test.uasset").expect("at the floor");
        assert_eq!(out, payload);
    }

    /// A record of more than one chunk under 32 KiB fails after its
    /// summary is checked and before its chunk table is read (#846).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_multi_chunk_records_under_the_chunk_size_floor() {
        use crate::error::AssetParseFault::{
            BulkDataChunkSizeTooSmall, BulkDataDecompressLengthMismatch,
        };

        let too_small = |chunk_size, chunk_count| BulkDataChunkSizeTooSmall {
            chunk_size,
            chunk_count,
            minimum: 32_768,
        };
        // 32_768 bytes at 32_767-byte chunks: 2 chunks, a byte under the floor.
        let payload: Vec<u8> = (0..32_768u32).map(|i| (i % 251) as u8).collect();
        let framed = frame_zlib(&payload, 32_767, (TEST_V1_TAG, 32_767), None);
        let fault = asset_fault(decompress_zlib(&framed, 32_768, "test.uasset"));
        assert_eq!(fault, too_small(32_767, 2));
        // A claim the summary disagrees with still reports that first.
        let fault = asset_fault(decompress_zlib(&framed, 32_767, "test.uasset"));
        let mismatch = BulkDataDecompressLengthMismatch {
            expected: 32_767,
            actual: 32_768,
        };
        assert_eq!(fault, mismatch);
        // 1_000_000 one-byte chunks need a table the input lacks: the floor
        // reports before the table bound does.
        let stream = zlib_stream(&[0u8; 1]);
        let stream_len = i64::try_from(stream.len()).unwrap();
        let framed = zlib_framing(
            (TEST_V1_TAG, 1),
            None,
            (stream_len, 1_000_000),
            &[(stream_len, 1)],
            &stream,
        );
        let fault = asset_fault(decompress_zlib(&framed, 1_000_000, "test.uasset"));
        assert_eq!(fault, too_small(1, 1_000_000));
    }

    /// The floor does not apply to a record of one chunk (#846).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_accepts_one_chunk_under_the_chunk_size_floor() {
        // A byte less than the rejected record above fits in one chunk.
        let payload: Vec<u8> = (0..32_767u32).map(|i| (i % 251) as u8).collect();
        let framed = frame_zlib(&payload, 32_767, (TEST_V1_TAG, 32_767), None);
        let out = decompress_zlib(&framed, 32_767, "test.uasset").expect("one chunk");
        assert_eq!(out, payload);
        let framed = frame_zlib(b"B", 1, (TEST_V1_TAG, 1), None);
        let out = decompress_zlib(&framed, 1, "test.uasset").expect("chunk size 1");
        assert_eq!(out, b"B");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_summary_total_mismatching_element_count() {
        // The summary's total uncompressed size IS the decompressed
        // byte count claim; when it disagrees with ElementCount the
        // record is corrupt. Typed as the length-mismatch fault.
        let payload: Vec<u8> = vec![0xAB; 1000];
        let framed = frame_zlib(&payload, 4096, (TEST_V1_TAG, 4096), None);
        match decompress_zlib(&framed, 999, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault:
                    crate::error::AssetParseFault::BulkDataDecompressLengthMismatch { expected, actual },
                ..
            }) => {
                assert_eq!(expected, 999);
                assert_eq!(actual, 1000);
            }
            other => panic!("expected BulkDataDecompressLengthMismatch, got {other:?}"),
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_negative_summary_fields() {
        let stream = zlib_stream(b"0123456789");
        let stream_len = i64::try_from(stream.len()).unwrap();
        let neg_comp = zlib_framing(
            (TEST_V1_TAG, 4096),
            None,
            (-1, 10),
            &[(stream_len, 10)],
            &stream,
        );
        expect_decode_failed(decompress_zlib(&neg_comp, 10, "test.uasset"), "negative");
        let neg_unc = zlib_framing(
            (TEST_V1_TAG, 4096),
            None,
            (stream_len, -1),
            &[(stream_len, 10)],
            &stream,
        );
        expect_decode_failed(decompress_zlib(&neg_unc, 10, "test.uasset"), "negative");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_truncated_header() {
        // Empty, mid-tag, tag-only, and mid-summary inputs all die
        // with a truncation fault before any allocation.
        let valid = frame_zlib(b"0123456789", 4096, (TEST_V1_TAG, 4096), None);
        for len in [0usize, 15, 16, 24] {
            expect_decode_failed(
                decompress_zlib(&valid[..len], 10, "test.uasset"),
                "truncated",
            );
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_truncated_chunk_table() {
        // Summary claims 1_000_000_000 uncompressed bytes at 128 KiB
        // chunks → 7,630 table entries (about 119 KiB of table), but the
        // input holds one. Must fail on the input-length bound before the
        // table is read. The table is read in place and never allocated,
        // so a lying header cannot force an allocation sized by it (F1
        // discipline at the framing layer).
        let stream = zlib_stream(&[0u8; 1]);
        let stream_len = i64::try_from(stream.len()).unwrap();
        let framed = zlib_framing(
            (TEST_V1_TAG, TEST_CHUNK_128K),
            None,
            (stream_len, 1_000_000_000),
            &[(stream_len, 1)],
            &stream,
        );
        expect_decode_failed(
            decompress_zlib(&framed, 1_000_000_000, "test.uasset"),
            "truncated",
        );
        // Near-boundary variant: the input ends 8 bytes INTO the
        // single table entry (40 bytes total; the entry needs 16
        // past the 32-byte headers). Exercises the `table_bytes <=
        // remaining` bound in its off-by-small window — kills the
        // `remaining = len - pos` → `len + pos` mutant, which would
        // pass the bound and panic on the table slice.
        let valid = frame_zlib(b"0123456789", 4096, (TEST_V1_TAG, 4096), None);
        expect_decode_failed(
            decompress_zlib(&valid[..40], 10, "test.uasset"),
            "truncated",
        );
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_survives_huge_uncompressed_claim() {
        // Huge claims must fail cleanly (no overflow, no panic, no
        // allocation proportional to the claim), at both tiers of
        // defense. An i64::MAX claim dies at the pre-parse
        // MAX_BULK_DATA_SIZE cap before any framing math runs...
        let stream = zlib_stream(&[0u8; 16]);
        let stream_len = i64::try_from(stream.len()).unwrap();
        let framed = zlib_framing(
            (TEST_V1_TAG, 2),
            None,
            (stream_len, i64::MAX),
            &[(stream_len, 16)],
            &stream,
        );
        let result = decompress_zlib(&framed, i64::MAX, "test.uasset");
        assert!(
            matches!(
                result,
                Err(crate::PaksmithError::AssetParse {
                    fault: crate::error::AssetParseFault::BulkDataSizeExceeded { .. },
                    ..
                })
            ),
            "over-cap claim dies at the claim cap, got {result:?}"
        );
        // ...while the largest in-cap claim (exactly 8 GiB at 128 KiB
        // chunks → a 65,536-entry chunk table) exercises the framing
        // math itself: the ceil computation must not overflow, and the
        // table bound must reject a count the bytes present cannot hold.
        #[allow(clippy::cast_possible_wrap, reason = "8 GiB fits i64 positively")]
        let at_cap = MAX_BULK_DATA_SIZE as i64;
        let framed = zlib_framing(
            (TEST_V1_TAG, TEST_CHUNK_128K),
            None,
            (stream_len, at_cap),
            &[(stream_len, 16)],
            &stream,
        );
        expect_decode_failed(decompress_zlib(&framed, at_cap, "test.uasset"), "truncated");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_chunk_table_sum_mismatch() {
        // Chunk-table sums must equal the summary totals (reference
        // decoder parity) — both the compressed and the uncompressed
        // direction.
        let stream = zlib_stream(b"0123456789");
        let stream_len = i64::try_from(stream.len()).unwrap();
        let bad_comp_sum = zlib_framing(
            (TEST_V1_TAG, 4096),
            None,
            (stream_len + 1, 10),
            &[(stream_len, 10)],
            &stream,
        );
        expect_decode_failed(decompress_zlib(&bad_comp_sum, 10, "test.uasset"), "sum");
        let bad_unc_sum = zlib_framing(
            (TEST_V1_TAG, 4096),
            None,
            (stream_len, 10),
            &[(stream_len, 9)],
            &stream,
        );
        expect_decode_failed(decompress_zlib(&bad_unc_sum, 10, "test.uasset"), "sum");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_negative_chunk_table_entry() {
        let stream = zlib_stream(b"0123456789");
        let stream_len = i64::try_from(stream.len()).unwrap();
        let neg_comp = zlib_framing(
            (TEST_V1_TAG, 4096),
            None,
            (stream_len, 10),
            &[(-1, 10)],
            &stream,
        );
        expect_decode_failed(decompress_zlib(&neg_comp, 10, "test.uasset"), "negative");
        let neg_unc = zlib_framing(
            (TEST_V1_TAG, 4096),
            None,
            (stream_len, 10),
            &[(stream_len, -1)],
            &stream,
        );
        expect_decode_failed(decompress_zlib(&neg_unc, 10, "test.uasset"), "negative");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_truncated_chunk_streams() {
        // Table and summary agree, but the stream region is one byte
        // short of the table's compressed-size total.
        let framed = frame_zlib(b"0123456789", 4096, (TEST_V1_TAG, 4096), None);
        expect_decode_failed(
            decompress_zlib(&framed[..framed.len() - 1], 10, "test.uasset"),
            "truncated",
        );
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_zero_valued_chunk_entries_pass_the_negative_check() {
        // The entry check is strictly `< 0`: zero-valued fields are
        // NOT "negative" (the reference decoder has no such check at
        // all, so zero must not be rejected there). Kills both
        // `< 0` → `<= 0` mutants on the entry check.
        //
        // (a) A (0, 10) entry passes the check and fails only later,
        // in the DECODE LOOP — the mutant would misreport it as
        // "negative" from the entry check instead.
        //
        // The needle is `chunk 0` because that is what distinguishes
        // the two, and it does so whichever decode-loop arm fires:
        // both `chunk {i}: {inflate error}` and `chunk {i} decompressed
        // to ...` carry it, while the entry check reads "negative chunk
        // table entry (compressed 0, uncompressed 10)" — no `chunk 0`.
        // Pinning one arm's text would re-break on a decompressor
        // bump, which is exactly what happened: a zero-length slice is
        // not a zlib stream at all, and flate2 1.1.10 moved it from
        // "inflates to 0 bytes" to an "incomplete deflate stream"
        // error, flipping which arm reports it without changing the
        // typed fault or the fail-closed outcome.
        let zero_comp = zlib_framing((TEST_V1_TAG, 4096), None, (0, 10), &[(0, 10)], &[]);
        expect_decode_failed(decompress_zlib(&zero_comp, 10, "test.uasset"), "chunk 0");
        // (b) A (len, 0) entry alongside a real chunk is ACCEPTED:
        // its stream inflates to exactly the claimed 0 bytes and the
        // remaining chunk carries the payload. 128 KiB chunks over a
        // 131_082-byte total → count 2, sums consistent.
        let payload: Vec<u8> = (0..131_082u32).map(|i| (i % 251) as u8).collect();
        let empty_stream = zlib_stream(&[]);
        let full_stream = zlib_stream(&payload);
        let empty_len = i64::try_from(empty_stream.len()).unwrap();
        let full_len = i64::try_from(full_stream.len()).unwrap();
        let mut streams = empty_stream.clone();
        streams.extend_from_slice(&full_stream);
        let zero_unc = zlib_framing(
            (TEST_V1_TAG, TEST_CHUNK_128K),
            None,
            (empty_len + full_len, 131_082),
            &[(empty_len, 0), (full_len, 131_082)],
            &streams,
        );
        let out = decompress_zlib(&zero_unc, 131_082, "test.uasset")
            .expect("zero-uncompressed chunk entry is not negative");
        assert_eq!(out, payload);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_trailing_bytes() {
        // SizeOnDisk delimits the framing exactly; bytes after the final
        // chunk stream are a corruption / crafted-input signal.
        let mut framed = frame_zlib(b"0123456789", 4096, (TEST_V1_TAG, 4096), None);
        framed.push(0xAA);
        expect_decode_failed(decompress_zlib(&framed, 10, "test.uasset"), "trailing");
    }

    /// One of two chunks holds its zlib stream and then two more bytes
    /// (#846). In the second chunk they follow a longer first stream, so
    /// a byte count carried over from it would hide them.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_bytes_after_a_chunk_stream() {
        let first: Vec<u8> = (0..131_072u32).map(|i| (i % 239) as u8).collect();
        for padded in 0..2 {
            let mut table = Vec::new();
            let mut streams = Vec::new();
            for (index, part) in [&first[..], b"89"].into_iter().enumerate() {
                let mut stream = zlib_stream(part);
                if index == padded {
                    stream.extend_from_slice(&[0xAA, 0xAA]);
                }
                table.push((
                    i64::try_from(stream.len()).unwrap(),
                    i64::try_from(part.len()).unwrap(),
                ));
                streams.extend_from_slice(&stream);
            }
            let total_comp = table.iter().map(|&(c, _)| c).sum();
            let framed = zlib_framing(
                (TEST_V1_TAG, TEST_CHUNK_128K),
                None,
                (total_comp, 131_074),
                &table,
                &streams,
            );
            expect_decode_failed(
                decompress_zlib(&framed, 131_074, "test.uasset"),
                &format!("chunk {padded}: 2 byte(s) after its zlib stream"),
            );
        }
    }

    /// A chunk that ends inside its zlib stream's Adler-32, after all of
    /// its output: flate2 1.1.10, the workspace floor, fails the read.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_a_chunk_stream_cut_short() {
        let mut stream = zlib_stream(b"0123456789");
        stream.truncate(stream.len() - 2);
        let framed = single_chunk_framing(4096, &stream, 10);
        // The read fails before the later checks run, so `chunk 0:` matches
        // its reason; flate2's own text is left unpinned, as in the
        // zero-valued-entry test.
        expect_decode_failed(decompress_zlib(&framed, 10, "test.uasset"), "chunk 0:");
    }

    /// One chunk holding a stored zlib stream longer than the inflater's
    /// 32 KiB window, so its output wraps the window before the stream
    /// ends, then `trailing` extra bytes. Returns the payload and the
    /// framing.
    #[cfg(feature = "__test_utils")]
    fn long_stored_chunk_framing(trailing: usize) -> (Vec<u8>, Vec<u8>) {
        use std::io::Write;

        let payload: Vec<u8> = (0..=250u8).cycle().take(40_000).collect();
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::none());
        enc.write_all(&payload).expect("in-memory zlib write");
        let mut streams = enc.finish().expect("in-memory zlib finish");
        assert!(streams.len() > 32 * 1024);
        streams.resize(streams.len() + trailing, 0xAA);
        let unc = i64::try_from(payload.len()).unwrap();
        let framed = single_chunk_framing(65_536, &streams, unc);
        (payload, framed)
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_a_byte_after_a_long_chunk_stream() {
        let (payload, framed) = long_stored_chunk_framing(1);
        let claim = i64::try_from(payload.len()).unwrap();
        expect_decode_failed(
            decompress_zlib(&framed, claim, "test.uasset"),
            "chunk 0: 1 byte(s) after its zlib stream",
        );
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_decodes_a_long_chunk_stream_that_fills_its_chunk() {
        let (payload, framed) = long_stored_chunk_framing(0);
        let claim = i64::try_from(payload.len()).unwrap();
        let out = decompress_zlib(&framed, claim, "test.uasset").expect("exact chunk decodes");
        assert_eq!(out, payload);
    }

    /// A chunk whose stream yields one byte more than its claim, then more
    /// than 32 KiB of empty blocks and a bad block, fails with the
    /// inflater's error: each read hands the inflater the rest of the
    /// chunk's stream, and empty blocks add nothing to its window, so it
    /// reaches the bad block before the over-long read returns (#846).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_reports_corruption_past_a_chunks_claim() {
        let framed = single_chunk_framing(TEST_CHUNK_128K, &zlib_stream_corrupt_after(6_600), 10);
        // The colon excludes the length mismatch, "chunk 0 decompressed to".
        expect_decode_failed(decompress_zlib(&framed, 10, "test.uasset"), "chunk 0:");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_corrupt_chunk_stream() {
        // Garbage bytes where a zlib stream should be → the codec's
        // stream error surfaces through the decode-failed fault.
        let garbage = [0xFFu8; 16];
        let framed = zlib_framing((TEST_V1_TAG, 4096), None, (16, 10), &[(16, 10)], &garbage);
        let result = decompress_zlib(&framed, 10, "test.uasset");
        match result {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataCompressionDecodeFailed { .. },
                ..
            }) => {}
            other => panic!("expected BulkDataCompressionDecodeFailed, got {other:?}"),
        }
    }

    /// Pins flate2's miniz backend for a record's chunks; see
    /// `PRESET_DICTIONARY_HEADER` (#846).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_decodes_with_miniz() {
        let framed = single_chunk_framing(4096, &PRESET_DICTIONARY_HEADER, 1);
        expect_decode_failed(
            decompress_zlib(&framed, 1, "test.uasset"),
            "chunk 0: corrupt deflate stream",
        );
    }

    /// The exact faults a zlib chunk raises: its inflater's error, a length
    /// other than its claim, and bytes after its stream. A short stream
    /// followed by a byte fails on its length, the first check.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_chunk_faults_display_exactly() {
        let mut then_byte = zlib_stream(b"0123456789");
        then_byte.push(0xAA);
        for (streams, claim, reason) in [
            (
                zlib_stream_corrupt_after(0),
                11,
                "chunk 0: corrupt deflate stream",
            ),
            (
                zlib_stream(b"0123456789"),
                11,
                "chunk 0 decompressed to 10 bytes, expected 11",
            ),
            (
                zlib_stream(b"0123456789A"),
                10,
                "chunk 0 decompressed to 11 bytes, expected 10",
            ),
            (
                then_byte.clone(),
                11,
                "chunk 0 decompressed to 10 bytes, expected 11",
            ),
            (then_byte, 10, "chunk 0: 1 byte(s) after its zlib stream"),
        ] {
            let framed = single_chunk_framing(4096, &streams, claim);
            expect_decode_failed_exactly(
                decompress_zlib(&framed, claim, "test.uasset"),
                "zlib",
                reason,
            );
        }
    }

    /// The chunk decoders `decompress_zlib` builds for `framed` on this
    /// thread.
    #[cfg(feature = "__test_utils")]
    fn decoders_built(framed: &[u8], claim: i64) -> u64 {
        let before = CHUNK_DECODERS_BUILT.with(std::cell::Cell::get);
        let _ = decompress_zlib(framed, claim, "test.uasset").expect("framing decodes");
        CHUNK_DECODERS_BUILT.with(std::cell::Cell::get) - before
    }

    /// A zlib or Gzip record's chunks share one decoder, and a record
    /// without chunks builds none (#846).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_and_gzip_build_one_decoder_per_record() {
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 241) as u8).collect();
        let v1 = (TEST_V1_TAG, TEST_CHUNK_128K);
        for (format, chunks, no_chunks) in [
            (
                "zlib",
                frame_zlib(&payload, 131_072, v1, None),
                frame_zlib(&[], 131_072, v1, None),
            ),
            (
                "Gzip",
                frame_v2(&payload, 32_768, ChunkFormat::Gzip),
                frame_v2(&[], 32_768, ChunkFormat::Gzip),
            ),
        ] {
            assert_eq!(decoders_built(&chunks, 300_000), 1, "{format}");
            assert_eq!(decoders_built(&no_chunks, 0), 0, "{format}");
        }
    }

    /// An empty chunk is not a zlib stream, whether it comes first or
    /// follows a chunk whose stream ended (#846).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_rejects_an_empty_chunk_stream() {
        let payload: Vec<u8> = (0..131_073u32).map(|i| (i % 239) as u8).collect();
        let stream = zlib_stream(&payload);
        let len = i64::try_from(stream.len()).unwrap();
        let unc = i64::try_from(payload.len()).unwrap();
        for (table, needle) in [
            ([(0, 0), (len, unc)], "chunk 0:"),
            ([(len, unc), (0, 0)], "chunk 1:"),
        ] {
            let framed = zlib_framing(
                (TEST_V1_TAG, TEST_CHUNK_128K),
                None,
                (len, unc),
                &table,
                &stream,
            );
            expect_decode_failed(decompress_zlib(&framed, unc, "test.uasset"), needle);
        }
    }

    /// Chunks share no history (#846): chunk 1 is `shared_history_probe`'s
    /// second stream. Inflaters that refuse its distance fail it, and so
    /// does miniz, which reads zeros from its cleared window and then fails
    /// the checksum.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_chunk_streams_share_no_history() {
        let (first, second) = shared_history_probe();
        let framed = chunks_framing_as(
            (TEST_V1_TAG, TEST_CHUNK_128K),
            None,
            &[(&zlib_stream(&first), 131_072), (&second, 3)],
        );
        expect_decode_failed(decompress_zlib(&framed, 131_075, "test.uasset"), "chunk 1:");
    }

    /// A shared decoder still checks a later chunk's Adler-32 (#846).
    #[cfg(feature = "__test_utils")]
    #[test]
    fn chunked_zlib_checks_each_chunks_adler32() {
        let payload: Vec<u8> = (0..131_082u32).map(|i| (i % 233) as u8).collect();
        let mut framed = frame_zlib(&payload, 131_072, (TEST_V1_TAG, TEST_CHUNK_128K), None);
        let out = decompress_zlib(&framed, 131_082, "test.uasset").expect("two chunks decode");
        assert_eq!(out, payload);
        *framed.last_mut().unwrap() ^= 0x01;
        expect_decode_failed(decompress_zlib(&framed, 131_082, "test.uasset"), "chunk 1:");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_no_offset_fixup_rejects_negative_offset() {
        // no_offset_fixup branch: offset_in_file = -1 must fire
        // BulkDataOffsetFixupOverflow. Kills `< -> ==` mutant on
        // the `offset_in_file < 0` check (== 0 wouldn't catch -1).
        let uasset = vec![0u8; 100];
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_NO_OFFSET_FIXUP, 8, -1);
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 0);
        match resolver.resolve(&record, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault: crate::error::AssetParseFault::BulkDataOffsetFixupOverflow { offset, fixup },
                ..
            }) => {
                assert_eq!(offset, -1);
                assert_eq!(fixup, 0);
            }
            other => panic!("expected BulkDataOffsetFixupOverflow, got {other:?}"),
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_no_offset_fixup_accepts_zero_offset() {
        // Boundary: no_offset_fixup branch with offset_in_file = 0
        // must PASS the `< 0` check (it's strictly-less). Kills
        // `< -> <=` mutant that would reject zero.
        let uasset = vec![0xAA; 100];
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_NO_OFFSET_FIXUP, 8, 0);
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 0);
        let data = resolver
            .resolve(&record, "test.uasset")
            .expect("zero offset ok");
        assert_eq!(data.bytes.len(), 8);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_inline_vs_uexp_boundary_is_strict_less_than() {
        // Boundary: offset_in_file == total_header_size exactly.
        // Real `<`: 100 < 100 = false → UexpResident.
        // Mutant `<=`: 100 <= 100 = true → Inline (wrong tier).
        // Kills cargo-mutants `< -> <=` at the tier-disambiguation
        // comparison.
        let mut uasset = vec![0xAA; 100];
        uasset.extend_from_slice(&[0xBB; 50]);
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 8, 100);
        let resolver = BulkDataResolver::new_for_test(uasset, 100, 0);
        let data = resolver.resolve(&record, "test.uasset").expect("resolve");
        assert_eq!(data.tier, BulkDataTier::UexpResident);
        assert!(data.bytes.iter().all(|&b| b == 0xBB));
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_accepts_total_at_exactly_cap() {
        // Budget boundary: pre-seed counter at `cap - 100`, resolve
        // a record of exactly 100 bytes → total = cap, which `reserve`
        // admits: only a total past the cap is refused.
        let uasset = vec![0xAA; 1024];
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 100, 0);
        let resolver = BulkDataResolver::new_for_test(uasset, 1024, 0);
        resolver.set_bytes_resolved_for_test(MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE - 100);
        let _data = resolver
            .resolve(&record, "test.uasset")
            .expect("total exactly at cap must pass");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn resolve_rejects_budget_exceeded() {
        // Pre-seed the bytes_resolved counter near the per-package
        // cap (16 GiB) so a small record (200 bytes) tips over, and
        // `reserve` must refuse it.
        let uasset = vec![0u8; 1024];
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 200, 0);
        let resolver = BulkDataResolver::new_for_test(uasset, 1024, 0);
        // Seed within 100 bytes of the cap — record's 200-byte
        // claim_size pushes total to cap + 100.
        resolver.set_bytes_resolved_for_test(MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE - 100);
        match resolver.resolve(&record, "test.uasset") {
            Err(crate::PaksmithError::AssetParse {
                fault:
                    crate::error::AssetParseFault::BulkDataPackageBudgetExceeded { resolved, cap },
                ..
            }) => {
                assert_eq!(cap, MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE);
                assert!(resolved > cap);
            }
            other => panic!("expected BulkDataPackageBudgetExceeded, got {other:?}"),
        }
    }

    /// Concurrent admissions all land: four threads each admit an 8-byte
    /// claim 1,000 times, and the counter ends at exactly their sum.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn concurrent_claims_are_all_counted() {
        let resolver = BulkDataResolver::new_for_test(vec![0u8; 64], 64, 0);
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE, 8, 0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let _ = scope.spawn(|| {
                    for _ in 0..1_000 {
                        let _ = resolver.resolve(&record, "test.uasset").unwrap();
                    }
                });
            }
        });
        assert_eq!(resolver.bytes_resolved_for_test(), 4 * 1_000 * 8);
    }

    /// A refused claim is never stored, even for a moment: while one
    /// thread is refused a zlib claim near `i64::MAX` over and over, every
    /// value another thread reads stays within the cap.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn a_refused_claim_never_shows_on_the_shared_counter() {
        let resolver = BulkDataResolver::new_for_test(vec![0u8; 64], 64, 0);
        let huge = FByteBulkData::for_test(
            BulkDataFlags::from(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SERIALIZE_COMPRESSED_ZLIB),
            i64::MAX,
            0,
            0,
        );
        std::thread::scope(|scope| {
            let refused = scope.spawn(|| {
                for _ in 0..200_000 {
                    assert!(matches!(
                        resolver.resolve(&huge, "test.uasset"),
                        Err(crate::PaksmithError::AssetParse {
                            fault: crate::error::AssetParseFault::BulkDataPackageBudgetExceeded {
                                ..
                            },
                            ..
                        })
                    ));
                }
            });
            while !refused.is_finished() {
                let seen = resolver.bytes_resolved_for_test();
                assert!(seen <= MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE, "saw {seen}");
            }
        });
    }

    /// A record of `size_on_disk` bytes at `offset_in_file` in the `.uptnl`
    /// (`optional`) or the `.ubulk`.
    #[cfg(feature = "__test_utils")]
    fn companion_record(optional: bool, size_on_disk: u64, offset_in_file: i64) -> FByteBulkData {
        let tier = if optional { FLAG_OPTIONAL_PAYLOAD } else { 0 };
        record_with(
            FLAG_PAYLOAD_IN_SEPARATE_FILE | FLAG_NO_OFFSET_FIXUP | tier,
            size_on_disk,
            offset_in_file,
        )
    }

    /// A resolver whose `.uptnl` (`optional`) or `.ubulk` loader is `load`;
    /// the other companion is missing.
    #[cfg(feature = "__test_utils")]
    fn companion_resolver(
        optional: bool,
        load: impl Fn() -> crate::Result<Vec<u8>> + Send + Sync + 'static,
    ) -> BulkDataResolver {
        let missing = |kind| missing_companion_loader(kind, "test".to_string());
        let stitched = std::sync::Arc::default();
        if optional {
            BulkDataResolver::new(stitched, 0, 0, missing(CompanionFileKind::Ubulk), load)
        } else {
            BulkDataResolver::new(stitched, 0, 0, load, missing(CompanionFileKind::Uptnl))
        }
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn a_failed_companion_load_is_not_retried() {
        for optional in [false, true] {
            let (loads, loader) =
                counting_loader(|| Err(std::io::Error::from_raw_os_error(2).into()));
            let resolver = companion_resolver(optional, loader);
            let record = companion_record(optional, 16, 0);

            let first = resolver.resolve(&record, "a.uasset").unwrap_err();
            let again = resolver.resolve(&record, "a.uasset").unwrap_err();

            assert_eq!(loads.load(std::sync::atomic::Ordering::SeqCst), 1);
            let (crate::PaksmithError::Io(first), crate::PaksmithError::Io(again)) = (first, again)
            else {
                panic!("expected two Io errors (optional = {optional})");
            };
            assert_eq!(first.raw_os_error(), Some(2));
            assert_eq!(again.raw_os_error(), Some(2));
            assert_eq!(again.to_string(), first.to_string());
            let field = if optional {
                "uptnl_loaded"
            } else {
                "ubulk_loaded"
            };
            assert!(format!("{resolver:?}").contains(&format!("{field}: Some(false)")));
        }
    }

    /// A second charge of one region trips the ledger, and the trip comes
    /// before the budget reservation, so it leaves the per-package budget
    /// untouched.
    #[cfg(feature = "__test_utils")]
    #[test]
    fn a_region_charged_twice_trips_the_ledger_before_the_budget() {
        use crate::asset::property::test_utils::assert_parse_reads_exceed_source;

        let resolver = BulkDataResolver::new_for_test((0..10).collect::<Vec<u8>>(), 10, 0);
        let record = record_with(FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_NO_OFFSET_FIXUP, 6, 0);
        let ledger = BulkReadLedger::default();
        resolver.set_bytes_resolved_for_test(MAX_TOTAL_BULK_DATA_BYTES_PER_PACKAGE - 12);

        let first = resolver
            .resolve_charged(&record, "a.uasset", &ledger)
            .unwrap();
        assert_eq!(first.bytes, (0..6).collect::<Vec<u8>>());
        assert_parse_reads_exceed_source(
            resolver.resolve_charged(&record, "a.uasset", &ledger),
            BulkDataTier::Inline,
            12,
            10,
        );

        let fits_exactly = resolver.resolve(&record, "a.uasset");
        assert!(fits_exactly.is_ok(), "{fits_exactly:?}");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn a_failed_parse_decode_still_spends_its_source_bytes() {
        use crate::asset::property::test_utils::assert_parse_reads_exceed_source;

        let resolver = BulkDataResolver::new_for_test(vec![0xFF; 32], 0, 0);
        let record = record_with(
            FLAG_PAYLOAD_AT_END_OF_FILE | FLAG_SERIALIZE_COMPRESSED_ZLIB,
            32,
            0,
        );
        let ledger = BulkReadLedger::default();

        let first = resolver
            .resolve_charged(&record, "a.uasset", &ledger)
            .unwrap_err();
        let again = resolver.resolve_charged(&record, "a.uasset", &ledger);

        assert!(
            matches!(
                first,
                crate::PaksmithError::AssetParse {
                    fault: crate::error::AssetParseFault::BulkDataCompressionDecodeFailed { .. },
                    ..
                }
            ),
            "{first:?}"
        );
        assert_parse_reads_exceed_source(again, BulkDataTier::UexpResident, 64, 32);
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn an_oversized_companion_is_size_checked_once() {
        let (loads, loader) = counting_loader(|| Ok(vec![0; 5]));
        let cache = std::sync::OnceLock::new();

        for _ in 0..2 {
            let err = load_companion(&cache, &loader, CompanionFileKind::Ubulk, 4, "a.uasset")
                .unwrap_err();
            let crate::PaksmithError::AssetParse { fault, asset_path } = err else {
                panic!("expected AssetParse, got {err:?}");
            };
            assert_eq!(
                fault,
                crate::error::AssetParseFault::BulkDataCompanionTooLarge {
                    kind: CompanionFileKind::Ubulk,
                    size: 5,
                    cap: 4,
                }
            );
            assert_eq!(asset_path, "a.uasset");
        }
        assert_eq!(loads.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            matches!(cache.get(), Some(Err(_))),
            "the oversized bytes must not be kept"
        );
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn a_loaded_companion_is_loaded_once() {
        let ubulk: Vec<u8> = (0..64).collect();
        let (loads, loader) = counting_loader(move || Ok(ubulk.clone()));
        let resolver = companion_resolver(false, loader);

        let a = resolver
            .resolve(&companion_record(false, 16, 0), "a.uasset")
            .unwrap();
        let b = resolver
            .resolve(&companion_record(false, 16, 32), "a.uasset")
            .unwrap();

        assert_eq!(a.bytes, (0..16).collect::<Vec<u8>>());
        assert_eq!(b.bytes, (32..48).collect::<Vec<u8>>());
        assert_eq!(loads.load(std::sync::atomic::Ordering::SeqCst), 1);
        let debug = format!("{resolver:?}");
        assert!(debug.contains("ubulk_loaded: Some(true)"), "{debug}");
        assert!(debug.contains("uptnl_loaded: None"), "{debug}");
    }

    #[cfg(feature = "__test_utils")]
    #[test]
    fn concurrent_first_resolves_share_one_load() {
        const CALLERS: usize = 8;
        let (loads, loader) = counting_loader(|| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            Ok(vec![0; 16])
        });
        let resolver = companion_resolver(false, loader);
        let record = companion_record(false, 16, 0);
        let start = std::sync::Barrier::new(CALLERS);

        std::thread::scope(|s| {
            for _ in 0..CALLERS {
                let _ = s.spawn(|| {
                    let _ = start.wait();
                    let payload = resolver.resolve(&record, "a.uasset").unwrap();
                    assert_eq!(payload.bytes, [0; 16]);
                });
            }
        });

        assert_eq!(loads.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
